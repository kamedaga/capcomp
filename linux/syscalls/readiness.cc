#include "netlink.h"
#include "evdev.h"
#include "timerfd.h"
#include "readiness.h"
#include "epoll.h"
#include "eventfd.h"
#include "socket_namespace.h"
#include "lifecycle.h"
#include <l4/re/env>
#include <l4/sys/ipc.h>
#include <pthread-l4.h>
#include <algorithm>
#include <cerrno>

namespace Capcomp {
namespace {
// slotはbind中に他Taskがtriggerしないよう予約状態と有効状態を区別する。
constexpr uint32_t Reserved = 1, Armed = 2;
constexpr size_t No_slot = Readiness_observers;
struct Registration {
    uint64_t label;
    Readiness_source *source;
};
std::vector<Registration> registrations;
uint64_t next_label = 4;
pthread_t receiver_thread;
L4::Cap<L4::Thread> receiver;
bool receiver_started = false, receiver_stopping = false;

void *receive_events(void *)
{
    for (;;) {
        l4_umword_t label = 0;
        auto tag = l4_ipc_wait(l4_utcb(), &label, L4_IPC_NEVER);
        lock_state(State_domain::Files);
        if (receiver_stopping) {
            unlock_state();
            return nullptr;
        }
        if (!l4_msgtag_has_error(tag)) {
            auto it = std::find_if(registrations.begin(), registrations.end(), [&](auto const &entry) {
                return entry.label == label;
            });
            if (it != registrations.end())
                it->source->received();
        }
        unlock_state();
    }
}

long start_receiver()
{
    if (!receiver_started) {
        long result = create_native_thread(&receiver_thread, receive_events, nullptr);
        if (result < 0)
            return result;
        receiver_started = true;
        // pthread_createの完了時点でThread capが存在する。監視表の更新中にmutexを解放しない。
        receiver = L4::Cap<L4::Thread>(pthread_l4_cap(receiver_thread));
    }
    if (!receiver.is_valid())
        return -EIO;
    return 0;
}
}

Readiness_source::~Readiness_source()
{
    unbind();
    for (auto const &entry : watches)
        if (auto watch = entry.lock())
            watch->source = nullptr;
}

long Readiness_source::bind()
{
    if (bound.is_valid() || (!device.is_valid() && !published()))
        return 0;
    long result = start_receiver();
    if (result < 0)
        return result;
    // 専用デバイスのIRQにはTask間の監視slotが不要。
    if (device.is_valid())
        return bind_irq(device);
    if (!shared)
        return -EINVAL;
    // IRQは一つの受信threadにbindできる。共有実体内の空きslotを一つだけ取る。
    for (size_t i = 0; i < irqs.size(); ++i) {
        uint32_t free = 0;
        if (!__atomic_compare_exchange_n(&shared->observers[i], &free, Reserved, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        __atomic_store_n(&shared->pending[i], 0, __ATOMIC_RELEASE);
        result = bind_irq(irqs[i].get());
        if (result < 0) {
            __atomic_store_n(&shared->observers[i], 0, __ATOMIC_RELEASE);
            return result;
        }
        slot = i;
        __atomic_store_n(&shared->observers[i], Armed, __ATOMIC_RELEASE);
        return 0;
    }
    return -ENOSPC;
}

long Readiness_source::bind_irq(L4::Cap<L4::Irq> irq)
{
    label = next_label;
    next_label += 4;
    if (l4_error(irq->bind_thread(L4::Ipc::make_cap(receiver, L4_CAP_FPAGE_RWS), label)) < 0)
        return -EIO;
    bound = irq;
    registrations.push_back({label, this});
    if (l4_ipc_error(bound->unmask(), l4_utcb())) {
        unbind();
        return -EIO;
    }
    return 0;
}

void Readiness_source::unbind()
{
    if (!bound.is_valid())
        return;
    if (slot != No_slot)
        __atomic_store_n(&shared->observers[slot], Reserved, __ATOMIC_RELEASE);
    long result = l4_error(bound->detach());
    bound = L4::Cap<L4::Irq>();
    // 古いlabelのIRQが既に配送中でも、次の監視先として扱わない。
    registrations.erase(std::remove_if(registrations.begin(), registrations.end(), [&](auto const &entry) {
        return entry.label == label;
    }), registrations.end());
    if (result >= 0 && slot != No_slot)
        __atomic_store_n(&shared->observers[slot], 0, __ATOMIC_RELEASE);
    slot = No_slot;
    label = 0;
}

long Readiness_source::prepare()
{
    if (!published()) {
        Readiness_caps created;
        auto factory = L4Re::Env::env()->factory();
        if (!factory.is_valid())
            return -L4_EACCESS;
        for (auto &irq : created) {
            irq = L4Re::Util::make_unique_cap<L4::Irq>();
            if (!irq.is_valid())
                return -L4_ENOMEM;
            long result = l4_error(factory->create(irq.get()));
            if (result < 0)
                return result;
        }
        irqs = std::move(created);
        observed.store(true, std::memory_order_release);
    }
    if (watches.empty() && !waiters)
        return 0;
    return bind();
}

void Readiness_source::restore(Readiness_state &state, Readiness_caps received)
{
    shared = &state;
    irqs = std::move(received);
    observed.store(true, std::memory_order_release);
}

long Readiness_source::subscribe(std::shared_ptr<Epoll_watch> const &watch)
{
    long result = bind();
    if (result < 0)
        return result;
    watch->source = this;
    watches.push_back(watch);
    observed.store(true, std::memory_order_release);
    return 0;
}

void Readiness_source::unsubscribe(Epoll_watch const *watch)
{
    watches.erase(std::remove_if(watches.begin(), watches.end(), [&](auto const &entry) {
        auto existing = entry.lock();
        return !existing || existing.get() == watch;
    }), watches.end());
    if (watches.empty() && !waiters) {
        observed.store(published(), std::memory_order_release);
        unbind();
    }
}

long Readiness_source::acquire_waiter(Wait_queue *queue)
{
    long result = bind();
    if (result < 0) return result;
    ++waiters;
    observed.store(true, std::memory_order_release);
    if (queue) pollers.push_back(queue);
    return 0;
}

void Readiness_source::release_waiter(Wait_queue *queue)
{
    // 同一の open を複数の fd で監視する場合、登録も fd ごとに取り消す。
    if (queue)
        pollers.erase(std::find(pollers.begin(), pollers.end(), queue));
    if (!--waiters && watches.empty()) {
        observed.store(published(), std::memory_order_release);
        unbind();
    }
}

void Readiness_source::wake_pollers()
{
    for (auto queue : pollers)
        queue->notify();
}

long Readiness_wait::start()
{
    if (active)
        return 0;
    long result = source.acquire_waiter(queue);
    active = result >= 0;
    return result;
}

void Readiness_source::queue_local(uint32_t events)
{
    wake_pollers();
    for (auto const &entry : watches)
        if (auto watch = entry.lock())
            epoll_notify(watch, events);
}

void Readiness_source::notify(uint32_t events)
{
    // 登録側は購読後に必ず状態を再検査する。外部 Task に公開した IRQ は
    // この Task に監視者がいないときも通知する。
    if (!observed.load(std::memory_order_acquire)) return;
    Files_guard files;
    queue_local(events);
    if (published())
        for (size_t i = 0; i < irqs.size(); ++i)
            if (i != slot && __atomic_load_n(&shared->observers[i], __ATOMIC_ACQUIRE) == Armed) {
                // IRQが合流しても、read/writeとsocketの端点を識別する情報は残す。
                __atomic_fetch_or(&shared->pending[i], events, __ATOMIC_RELEASE);
                irqs[i]->trigger();
            }
    if (!watches.empty() || waiters != pollers.size())
        notify_state_change();
}

void Readiness_source::received()
{
    auto pending = device.is_valid() ? device_pending : &shared->pending[slot];
    uint32_t events = pending ? __atomic_exchange_n(pending, 0, __ATOMIC_ACQ_REL) : Ready_read;
    queue_local(events);
    bound->unmask();
    if (!watches.empty() || waiters != pollers.size())
        notify_state_change();
}

Readiness_source *readiness_source(File_description &file)
{
    auto &object = *file.object;
    if (object.ops) return object.ops->source();
    if (object.evdev) return &object.evdev->readiness;
    if (object.netlink) return &object.netlink->source;
    if (object.inotify) return &object.inotify->readiness;
    if (object.timer)
        return &object.timer->readiness;
    if (object.eventfd)
        return &object.eventfd->readiness;
    if (object.pipe)
        return &object.pipe->readiness;
    if (object.socket)
        return &object.socket->readiness;
    if (object.unix_socket)
        return &object.unix_socket->readiness;
    return nullptr;
}

// Files の内側からデバイスのロックを待つと通知側と逆順になる。
// 競合した場合は待つ対象を保持し、呼出し側で Files を離してから待つ。
unsigned poll_readiness(File_description &file, std::shared_ptr<File_ops> &busy)
{
    auto &ops = file.object->ops;
    auto mutex = ops ? ops->event_mutex() : nullptr;
    if (!mutex) return readiness_events(file);
    std::unique_lock lock(*mutex, std::try_to_lock);
    if (lock) return ops->events();
    busy = ops;
    return 0;
}

unsigned readiness_events(File_description &file)
{
    auto &object = *file.object;
    if (object.ops) return object.ops->events();
    if (object.evdev) return object.evdev->end() != file.offset ? Ready_read : 0;
    if (object.netlink) return Ready_write | (object.netlink->queue.empty() ? 0 : Ready_read);
    if (object.inotify) return object.inotify->removed.empty() ? 0 : Ready_read;
    if (object.timer)
        return object.timer->ready() ? Ready_read : 0;
    unsigned events = 0;
    if (object.eventfd)
        events = eventfd_events(file);
    else if (object.pipe)
        events = pipe_events(file);
    else if (object.kind == File_object::Kind::Socket)
        events = socket_events(file);
    if (events & 1)
        events |= 0x40;
    if (events & 4)
        events |= 0x100;
    return events;
}

long export_readiness(Readiness_source &source, Native_task &child, l4_cap_idx_t &first)
{
    long result = source.prepare();
    if (result < 0)
        return result;
    for (size_t i = 0; i < Readiness_observers; ++i) {
        l4_cap_idx_t slot;
        result = child.add_cap(source.capabilities()[i].get(), L4_CAP_FPAGE_RS, &slot);
        if (result < 0)
            return result;
        if (!i)
            first = slot;
    }
    return 0;
}

Readiness_caps import_readiness(l4_cap_idx_t first)
{
    Readiness_caps irqs;
    for (size_t i = 0; i < irqs.size(); ++i)
        irqs[i] = L4Re::Util::Unique_cap<L4::Irq>(L4::Cap<L4::Irq>(first + i * L4_CAP_OFFSET));
    return irqs;
}

void finish_readiness_receiver()
{
    lock_state();
    receiver_stopping = true;
    bool started = receiver_started;
    unlock_state();
    if (started) {
        l4_ipc_send(receiver.cap(), l4_utcb(), l4_msgtag(0, 0, 0, 0), L4_IPC_NEVER);
        pthread_join(receiver_thread, nullptr);
    }
}
}
