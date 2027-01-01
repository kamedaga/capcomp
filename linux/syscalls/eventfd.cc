#include "eventfd.h"
#include "lifecycle.h"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr uint64_t Magic = 0x5a434f4d50455646ULL;
constexpr uint64_t Max_counter = UINT64_MAX - 1;
constexpr unsigned Efd_semaphore = 1;
constexpr size_t Counter_offset = (sizeof(Shared_futex::State) + alignof(Event_fd::Counter) - 1)
                                  & ~(alignof(Event_fd::Counter) - 1);
static_assert(Counter_offset + sizeof(Event_fd::Counter) <= Page_size, "eventfdの状態は1ページに収める");
std::vector<std::weak_ptr<Event_fd>> objects;

void remember(std::shared_ptr<Event_fd> const &event)
{
    objects.erase(std::remove_if(objects.begin(), objects.end(), [](auto const &entry) { return entry.expired(); }), objects.end());
    objects.push_back(event);
}

long add_counter(Thread_state &thread, Event_fd &event, Io_vector const &vector)
{
    if (vector.size != sizeof(uint64_t))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    uint64_t value;
    if (!Guest_access(space).load(vector.base, value))
        return -EFAULT;
    if (value == UINT64_MAX)
        return -EINVAL;
    auto &counter = event.counter();
    unsigned retries = 0;
    for (;;) {
        uint32_t expected = __atomic_load_n(&counter.sequence, __ATOMIC_ACQUIRE);
        uint64_t current = __atomic_load_n(&counter.value, __ATOMIC_ACQUIRE);
        if (current <= Max_counter && value <= Max_counter - current) {
            if (!__atomic_compare_exchange_n(&counter.value, &current, current + value, false,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (++retries == 32) {
                    if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
                    wait_for_object_retry();
                    retries = 0;
                }
                continue;
            }
            if (value)
                event.notify(Ready_read);
            return sizeof(value);
        }
        if (__atomic_load_n(&counter.flags, __ATOMIC_RELAXED) & O_NONBLOCK)
            return -EAGAIN;
        long result = event.wait(thread, expected);
        if (result < 0 && result != -EAGAIN)
            return result;
    }
}

long read_counter(Thread_state &thread, Event_fd &event, Io_vector const *vectors, size_t count, size_t total)
{
    if (total < sizeof(uint64_t))
        return -EINVAL;
    auto &counter = event.counter();
    auto &space = *thread.process->address_space;
    unsigned retries = 0;
    for (;;) {
        uint32_t expected;
        bool consumed = false, contended = false;
        {
            Guest_access access(space);
            // 待機中のmunmapにも対応し、消費する8 byteだけを検査する。
            size_t checked = 0;
            for (size_t i = 0; i < count && checked < sizeof(uint64_t); ++i) {
                size_t bytes = std::min<size_t>(sizeof(uint64_t) - checked, vectors[i].size);
                if (bytes && !space.writable(vectors[i].base, bytes))
                    return -EFAULT;
                checked += bytes;
            }
            expected = __atomic_load_n(&counter.sequence, __ATOMIC_ACQUIRE);
            uint64_t current = __atomic_load_n(&counter.value, __ATOMIC_ACQUIRE);
            if (current) {
                uint64_t value = counter.semaphore_mode ? 1 : current;
                contended = !__atomic_compare_exchange_n(&counter.value, &current, current - value, false,
                                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                if (!contended) {
                    size_t copied = 0;
                    auto source = reinterpret_cast<unsigned char const *>(&value);
                    for (size_t i = 0; i < count && copied < sizeof(value); ++i) {
                        size_t bytes = std::min<size_t>(sizeof(value) - copied, vectors[i].size);
                        if (bytes)
                            std::memcpy(reinterpret_cast<void *>(vectors[i].base), source + copied, bytes);
                        copied += bytes;
                    }
                    consumed = true;
                }
            }
        }
        if (contended) {
            if (++retries == 32) {
                if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
                wait_for_object_retry();
                retries = 0;
            }
            continue;
        }
        if (consumed) {
            // 飽和で待っていたwriterにも空きができたことを通知する。
            event.notify(Ready_write);
            return sizeof(uint64_t);
        }
        if (__atomic_load_n(&counter.flags, __ATOMIC_RELAXED) & O_NONBLOCK)
            return -EAGAIN;
        long result = event.wait(thread, expected);
        if (result < 0 && result != -EAGAIN)
            return result;
    }
}
}

Event_fd::Counter &Event_fd::counter()
{
    return *reinterpret_cast<Counter *>(event.page.data + Counter_offset);
}

long Event_fd::wait(Thread_state &thread, uint32_t expected)
{
    if (!published.load()) {
        ++sleepers;
        long result = wait_local_event(thread, &counter().sequence, expected, published);
        --sleepers;
        return result;
    }
    Files_guard files;
    return wait_shared_event(thread, std::shared_ptr<Shared_futex>(shared_from_this(), &event), &counter().sequence, expected);
}

void Event_fd::notify(uint32_t events)
{
    // 値を書き換えた後で世代を進める。照合・待機登録の間の通知を失わない。
    __atomic_add_fetch(&counter().sequence, 1, __ATOMIC_SEQ_CST);
    readiness.notify(events);
    if (published.load()) {
        Files_guard files;
        wake_shared_event(std::shared_ptr<Shared_futex>(shared_from_this(), &event));
    } else if (sleepers.load())
        wake_local_event(&counter().sequence);
}

long Event_fd::publish()
{
    long result = event.prepare();
    if (result < 0) return result;
    // 公開と待機登録の競合は待機列のロック下で解決する。登録済みの
    // 読み手・書き手は値を再検査してから共有待機表に移る。
    if (!published.exchange(true))
        wake_local_event(&counter().sequence);
    return readiness.prepare();
}

long create_eventfd(Thread_state &thread, Registers const &r)
{
    uint64_t flags = r.rax == 290 ? r.rsi : 0;
    if (flags & ~uint64_t(Efd_semaphore | O_CLOEXEC | O_NONBLOCK))
        return -EINVAL;
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    auto memory = thread.process->address_space->memory;
    if (!memory.is_valid())
        return -EACCES;
    auto event = std::make_shared<Event_fd>();
    long result = event->event.page.allocate(Page_size, memory);
    if (result < 0)
        return result == -L4_EPERM || result == -L4_EACCESS ? -EACCES : -ENOMEM;
    event->counter() = {Magic, uint32_t(r.rdi), 0, uint32_t(O_RDWR | (flags & O_NONBLOCK)),
                        bool(flags & Efd_semaphore), {}};
    event->readiness.attach(event->counter().readiness);
    event->event.owner_id = event->event.allocate_owner();
    auto file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Eventfd;
    file->eventfd = event;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    thread.files->replace(fd, std::move(description), bool(flags & O_CLOEXEC));
    remember(event);
    return fd;
}

long transfer_eventfd(Thread_state &thread, File_description &file, Io_vector const *vectors,
                      size_t count, size_t total, bool write)
{
    auto &event = *file.object->eventfd;
    if (!write)
        return read_counter(thread, event, vectors, count, total);
    long written = 0;
    for (size_t i = 0; i < count; ++i) {
        long result = add_counter(thread, event, vectors[i]);
        if (result < 0)
            return written ? written : result;
        written += result;
    }
    return written;
}

unsigned eventfd_events(File_description &file)
{
    uint64_t value = __atomic_load_n(&file.object->eventfd->counter().value, __ATOMIC_ACQUIRE);
    return (value ? 1 : 0) | (value < Max_counter ? 4 : 0) | (value == UINT64_MAX ? 8 : 0);
}

long snapshot_eventfd(Event_fd &event, Native_task &child, l4_cap_idx_t &slot)
{
    long result = event.publish();
    if (result < 0)
        return result;
    result = child.add_cap(event.event.page.cap.get(), L4_CAP_FPAGE_RW, &slot);
    if (result < 0)
        return result;
    // 共有状態の直後に通知capを並べ、子で同じ待機表を復元する。
    for (size_t i = 0; i < Futex_cap_count; ++i) {
        l4_cap_idx_t notification;
        result = child.add_cap(event.event.notifications[i].get(), L4_CAP_FPAGE_RWS, &notification);
        if (result < 0)
            return result;
    }
    l4_cap_idx_t first;
    return export_readiness(event.readiness, child, first);
}

std::shared_ptr<Event_fd> import_eventfd(L4Re::Util::Unique_cap<L4Re::Dataspace> page,
                          Futex_caps notifications, Shared_directory names,
                          uint32_t owner)
{
    for (auto const &entry : objects)
        if (auto event = entry.lock())
            if (same_object(event->event.page.cap.get(), page.get()))
                return event;
    auto event = std::make_shared<Event_fd>();
    event->event.page.cap = std::move(page);
    if (event->event.page.attach(Page_size, L4Re::Rm::F::RW) < 0 || event->counter().magic != Magic)
        return {};
    event->readiness.restore(event->counter().readiness, std::move(names));
    event->published.store(true);
    event->event.notifications = std::move(notifications);
    event->event.owner_id = owner ? owner : event->event.allocate_owner();
    if (!event->event.owner_id) return {};
    remember(event);
    return event;
}
}
