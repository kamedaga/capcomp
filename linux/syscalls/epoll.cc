#include "timerfd.h"
#include "epoll.h"
#include "lifecycle.h"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <optional>

namespace Capcomp {
namespace {
struct __attribute__((packed)) Epoll_event {
    uint32_t events;
    uint64_t data;
};
static_assert(sizeof(Epoll_event) == 12, "Linux x86-64のepoll_eventは12 byte");
constexpr unsigned Always = 8 | 16;
constexpr unsigned Edge = 1U << 31, One_shot = 1U << 30;
// サスペンドしないためEPOLLWAKEUPで追加の電源管理は不要。
constexpr unsigned Supported = (1U << 29) | Edge | One_shot | 1 | 2 | 4 | Always | 0x40 | 0x80 | 0x100 | 0x200 | 0x2000;
constexpr int64_t Second = 1000000000;

int64_t now_ns(clockid_t clock)
{
    timespec time;
    clock_gettime(clock, &time);
    return int64_t(time.tv_sec) * Second + time.tv_nsec;
}

std::shared_ptr<File_description> get_file(Thread_state &thread, uint64_t fd)
{
    fd = uint32_t(fd);
    return thread.files->share(fd);
}
}

Epoll_set::~Epoll_set()
{
    while (!watches.empty())
        remove(watches.back());
}

void Epoll_set::queue(std::shared_ptr<Epoll_watch> const &watch)
{
    if (watch->active && watch->armed && !watch->queued) {
        if (watch->delivering) {
            watch->pending = true;
            return;
        }
        watch->queued = true;
        ready.push_back(watch);
        changed.notify();
    }
}

void Epoll_set::remove(std::shared_ptr<Epoll_watch> const &entry)
{
    auto watch = entry;
    watch->active = false;
    watch->queued = false;
    if (watch->source)
        watch->source->unsubscribe(watch.get());
    watch->source = nullptr;
    if (auto file = watch->file.lock())
        file->epoll_watches.erase(std::remove_if(file->epoll_watches.begin(), file->epoll_watches.end(),
            [&](auto const &item) { return item.expired() || item.lock() == watch; }), file->epoll_watches.end());
    ready.erase(std::remove(ready.begin(), ready.end(), watch), ready.end());
    scheduled.erase(std::remove(scheduled.begin(), scheduled.end(), watch), scheduled.end());
    watches.erase(std::remove(watches.begin(), watches.end(), watch), watches.end());
}

void epoll_queue(std::shared_ptr<Epoll_watch> const &watch)
{
    if (auto epoll = watch->epoll.lock())
        epoll->queue(watch);
}

void epoll_notify(std::shared_ptr<Epoll_watch> const &watch, uint32_t events)
{
    if (!watch->armed)
        return;
    auto file = watch->file.lock();
    if (!file)
        return;
    // socketpairの両端は同じ通知実体を持つが、準備状態は端点ごとに異なる。
    if (file->object->socket)
        events >>= 16 * file->object->socket_side;
    unsigned interested = events & ((watch->events & 0xffff) | Always);
    if (interested && (readiness_events(*file) & (interested | Ready_retry)))
        epoll_queue(watch);
}

void epoll_target_closed(File_description &file)
{
    // dupされたfdが残っている間はFile_descriptionも残る。
    auto watches = std::move(file.epoll_watches);
    for (auto const &entry : watches)
        if (auto watch = entry.lock())
            if (auto epoll = watch->epoll.lock())
                epoll->remove(watch);
}

long epoll_move_source(File_description &file, Readiness_source &source)
{
    for (auto const &entry : file.epoll_watches) {
        auto watch = entry.lock();
        if (!watch)
            continue;
        auto previous = watch->source;
        if (previous == &source)
            continue;
        long result = source.subscribe(watch);
        if (result < 0)
            return result;
        if (previous)
            previous->unsubscribe(watch.get());
        epoll_queue(watch);
    }
    notify_state_change();
    return 0;
}

unsigned epoll_events(Epoll_set const &epoll, std::shared_ptr<File_ops> &busy)
{
    bool retry = false;
    for (auto const &watch : epoll.ready)
        if (watch->active && watch->armed)
            if (auto file = watch->file.lock()) {
                unsigned events = poll_readiness(*file, busy);
                if (busy) return 0;
                if (events & Ready_retry) retry = true;
                if (events & (watch->events | Always)) return 1;
            }
    return retry ? Ready_retry : 0;
}

long create_epoll(Thread_state &thread, Registers const &r)
{
    unsigned flags = r.rax == 291 ? uint32_t(r.rdi) : 0;
    if ((flags & ~O_CLOEXEC) || (r.rax == 213 && int32_t(r.rdi) <= 0))
        return -EINVAL;
    auto object = std::make_shared<File_object>();
    object->kind = File_object::Kind::Epoll;
    object->epoll = std::make_shared<Epoll_set>();
    auto file = std::make_shared<File_description>();
    file->object = std::move(object);
    file->flags = O_RDWR;
    return thread.files->install(std::move(file), flags & O_CLOEXEC);
}

long control_epoll(Thread_state &thread, Registers const &r)
{
    auto epfile = get_file(thread, r.rdi);
    auto file = get_file(thread, r.rdx);
    if (!epfile || !file)
        return -EBADF;
    auto epoll = epfile->object->epoll;
    if (!epoll || epfile == file)
        return -EINVAL;
    auto source = readiness_source(*file);
    if (!source)
        return -EPERM;
    unsigned op = r.rsi;
    if (op != 1 && op != 2 && op != 3)
        return -EINVAL;
    auto existing = std::find_if(epoll->watches.begin(), epoll->watches.end(), [&](auto const &watch) {
        return watch->fd == uint32_t(r.rdx) && watch->file.lock() == file;
    });
    if (op == 1 && existing != epoll->watches.end())
        return -EEXIST;
    if (op != 1 && existing == epoll->watches.end())
        return -ENOENT;
    if (op == 2) {
        epoll->remove(*existing);
        return 0;
    }
    Epoll_event event;
    if (!thread.process->address_space->readable(r.r10, sizeof(event)))
        return -EFAULT;
    std::memcpy(&event, reinterpret_cast<void const *>(r.r10), sizeof(event));
    if (!thread.suspend.effective)
        event.events &= ~(1U << 29);
    bool polled = file->object->ops && file->object->ops->poll_interval_ns();
    // サンプリングの間に起きたエッジは復元できない。
    if ((polled && (event.events & Edge)) || (event.events & ~Supported))
        return -EOPNOTSUPP;
    std::shared_ptr<Epoll_watch> watch;
    if (op == 1) {
        watch = std::make_shared<Epoll_watch>();
        watch->epoll = epoll;
        watch->file = file;
        watch->fd = r.rdx;
        long result = source->subscribe(watch);
        if (result < 0)
            return result;
        epoll->watches.push_back(watch);
        if (file->object->timer || polled)
            epoll->scheduled.push_back(watch);
        file->epoll_watches.push_back(watch);
    } else
        watch = *existing;
    watch->armed = true;
    watch->events = event.events;
    watch->data = event.data;
    epoll->queue(watch);
    notify_state_change();
    return 0;
}

static long wait_epoll_events(Thread_state &thread, Registers const &r)
{
    auto epfile = get_file(thread, r.rdi);
    if (!epfile)
        return -EBADF;
    auto epoll = epfile->object->epoll;
    int maxevents = r.rdx;
    if (!epoll || maxevents <= 0 || maxevents > INT_MAX / int(sizeof(Epoll_event)))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    size_t bytes = size_t(maxevents) * sizeof(Epoll_event);
    Device_scope consumer(epoll->delivery);
    int timeout = r.r10;
    int64_t deadline = timeout < 0 ? INT64_MAX : now_ns(CLOCK_MONOTONIC) + int64_t(timeout) * 1000000;
    for (;;) {
        std::optional<Files_guard> files(std::in_place);
        if (!Guest_access(space).output(r.rsi, bytes))
            return -EFAULT;
        // 最短のtimer期限まで直接眠る。専用threadや周期的な確認は不要。
        int64_t wake = deadline;
        for (auto const &watch : epoll->scheduled) {
            auto file = watch->file.lock();
            if (!file || !watch->armed) continue;
            if (auto &ops = file->object->ops) {
                wake = std::min(wake, now_ns(CLOCK_MONOTONIC) + ops->poll_interval_ns());
                if (!watch->queued && (ops->events() & (watch->events | Always)))
                    epoll->queue(watch);
                continue;
            }
            if (!(watch->events & Ready_read)) continue;
            auto &timer = *file->object->timer;
            if (timer.deadline == watch->last_timer)
                continue;
            if (timer.ready()) {
                watch->last_timer = timer.deadline;
                epoll->queue(watch);
            } else
                wake = std::min(wake, timer.deadline);
        }
        std::vector<std::shared_ptr<Epoll_watch>> delivered;
        std::vector<Epoll_event> output;
        bool rescan = false;
        std::vector<std::shared_ptr<Epoll_watch>> retry;
        while (!epoll->ready.empty() && output.size() < size_t(maxevents)) {
            auto watch = epoll->ready.front();
            epoll->ready.pop_front();
            watch->queued = false;
            auto file = watch->file.lock();
            if (!file || !watch->active || !watch->armed)
                continue;
            auto &ops = file->object->ops;
            auto mutex = ops ? ops->event_mutex() : nullptr;
            unsigned events;
            if (mutex) {
                // デバイスからの通知順は device → Files。逆順には待たない。
                rescan = true;
                files.reset();
                std::lock_guard lock(*mutex);
                files.emplace();
                if (!watch->active || !watch->armed || watch->queued)
                    continue;
                events = ops->events();
            } else
                events = readiness_events(*file);
            if (events & Ready_retry) {
                retry.push_back(watch);
                wake = std::min(wake, now_ns(CLOCK_MONOTONIC) + 1000000);
                continue;
            }
            events &= watch->events | Always;
            if (!events)
                continue;
            // copy_out 中の再通知は次の配送へ。MOD による再設定も失わない。
            watch->delivering = true;
            if (watch->events & One_shot) watch->armed = false;
            output.push_back({events, watch->data});
            delivered.push_back(watch);
        }
        for (auto const &watch : retry) epoll->queue(watch);
        if (!output.empty()) {
            files.reset();
            bool copied = Guest_access(space).copy_out(r.rsi, output.data(), output.size() * sizeof(Epoll_event));
            files.emplace();
            for (auto const &watch : delivered) {
                watch->delivering = false;
                if (!copied) watch->armed = true;
                if (!copied || watch->pending || !(watch->events & Edge))
                    epoll->queue(watch);
                watch->pending = false;
            }
            return copied ? long(output.size()) : -EFAULT;
        }
        if (rescan) continue;
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        if (wake == INT64_MAX)
            epoll->changed.wait(thread);
        else {
            auto current = now_ns(CLOCK_MONOTONIC);
            if (current >= deadline)
                return 0;
            if (current >= wake)
                continue;
            int64_t remaining = std::min(wake - current, 86400 * Second);
            int64_t until = now_ns(CLOCK_REALTIME) + remaining;
            timespec timeout_at{until / Second, until % Second};
            epoll->changed.wait(thread, &timeout_at);
        }
    }
}

long wait_epoll(Thread_state &thread, Registers const &r)
{
    if (r.rax != 281 || !r.r8)
        return wait_epoll_events(thread, r);
    if (r.r9 != sizeof(uint64_t))
        return -EINVAL;
    if (!thread.process->address_space->readable(r.r8, sizeof(uint64_t)))
        return -EFAULT;
    uint64_t old_mask = thread.signal_mask;
    // 一時maskの設定・待機登録・復元は両ロック下で行う。
    std::memcpy(&thread.signal_mask, reinterpret_cast<void const *>(r.r8), sizeof(uint64_t));
    thread.signal_mask &= ~((uint64_t(1) << 8) | (uint64_t(1) << 18));
    long result = wait_epoll_events(thread, r);
    if (result == -EINTR && signal_ready(thread)) {
        thread.saved_signal_mask = old_mask;
        thread.restore_signal_mask = true;
    } else
        thread.signal_mask = old_mask;
    return result;
}
}
