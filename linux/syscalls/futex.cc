#include "../resources.h"
#include "lifecycle.h"
#include "futex.h"
#include "control.h"
#include <l4/re/env>
#include <algorithm>
#include <atomic>
#include <list>
#include <cerrno>
#include <climits>
#include <cstring>

namespace Capcomp {
uint32_t Shared_futex::allocate_owner()
{
    auto &next = state().next_owner;
    uint32_t old = __atomic_load_n(&next, __ATOMIC_RELAXED);
    do {
        if (old == UINT32_MAX) return 0;
    } while (!__atomic_compare_exchange_n(&next, &old, old + 1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return old + 1;
}

long Shared_futex::prepare()
{
    if (ready()) return 0;
    auto factory = resource_caps().kernel;
    if (!factory.is_valid()) return -EACCES;
    auto first = L4Re::Util::make_unique_cap<L4::Semaphore>();
    Shared_directory names;
    if (!first.is_valid()) return -ENOMEM;
    long rc = l4_error(factory->create(first.get()));
    if (rc < 0) return rc;
    rc = create_directory(names);
    if (rc < 0) return rc;
    notifications[0] = L4Re::Util::Unique_cap<void>(first.release());
    notifications[1] = L4Re::Util::Unique_cap<void>(names.release());
    local.notify();
    return 0;
}

long Shared_futex::map_waiters(size_t count, bool create)
{
    return count <= 1 ? 0 : pages.ensure(directory(), count - 1, create);
}

Shared_futex::Waiter &Shared_futex::waiter(size_t slot)
{
    return slot ? pages[slot - 1] : state().first;
}

long Shared_futex::notification(size_t slot, bool create, L4::Cap<L4::Semaphore> &out)
{
    if (!slot) {
        out = first();
        return 0;
    }
    if (signals.size() < slot) signals.resize(slot);
    auto &cached = signals[slot - 1];
    if (long error = notification_cap(directory(), slot, create, cached)) return error;
    out = cached.get();
    return 0;
}

namespace {
enum Futex_operation : unsigned {
    Wait = 0,
    Wake = 1,
    Requeue = 3,
    Compare_requeue = 4,
    Lock_pi = 6,
    Unlock_pi = 7,
    Trylock_pi = 8,
    Lock_pi2 = 13,
    Wait_bitset = 9,
    Wake_bitset = 10,
};
constexpr uint64_t Operation_mask = 127;
constexpr uint64_t Private = 128;
constexpr uint64_t Clock_realtime = 256;
constexpr int64_t Nanoseconds_per_second = 1000000000;

struct Waiter {
    Address_space *space;
    std::atomic<uintptr_t> address;
    uint32_t bits;
    Thread_state &thread;
    Futex_wait ready{};
};
struct Linux_time {
    int64_t seconds;
    int64_t nanoseconds;
};

struct Shared_key {
    std::shared_ptr<Memory_backing> backing;
    size_t offset = 0;
    explicit operator bool() const { return bool(backing); }
};

Shared_key shared_key(Address_space const &space, uintptr_t address, L4::Cap<L4::Semaphore> *notification = nullptr)
{
    for (auto const &span : space.mappings.spans) {
        if (address < span.address || address - span.address >= span.mapped_size())
            continue;
        if (span.backing->shared_futex && span.backing->shared_futex->ready())
            return {span.backing, span.offset + address - span.address};
        if (notification)
            *notification = span.backing->change_notification.get();
        break;
    }
    return {};
}

class Shared_lock : public Shared_object_lock<uint32_t> {
public:
    explicit Shared_lock(Shared_futex &futex)
    : Shared_object_lock(futex.state().locked, futex.owner_id) {}
};

struct Shared_wake {
    Shared_futex::Waiter *waiter;
    L4::Cap<L4::Semaphore> signal;
};
using Wake_batch = std::vector<Shared_wake>;

long shared_wake_locked(Shared_futex &futex, size_t offset,
                        int count, uint32_t bits, Wake_batch &batch)
{
    auto extent = futex.state().extent;
    if (long error = futex.map_waiters(extent, false)) return error;
    for (size_t slot = 0; slot < extent && batch.size() < size_t(count); ++slot) {
        auto &waiter = futex.waiter(slot);
        if (waiter.owner && !waiter.awakened && waiter.offset == offset && (waiter.bits & bits)) {
            L4::Cap<L4::Semaphore> signal;
            if (long error = futex.notification(slot, false, signal)) return error;
            batch.push_back({&waiter, signal});
        }
    }
    for (auto const &wake : batch) {
        wake.waiter->awakened = true;
        __atomic_store_n(&wake.waiter->notifier, futex.owner_id, __ATOMIC_RELEASE);
    }
    return 0;
}

int send_wakes(Shared_futex &futex, Wake_batch const &batch)
{
    int woken = 0;
    for (auto const &wake : batch) {
        auto &waiter = *wake.waiter;
        // 起床したthreadが直ちに共有lockを取れるよう、通知はlockの外で行う。
        // 通知完了までnotifierを残し、別の待機者への誤通知を防ぐ。
        if (l4_ipc_error(wake.signal->up(), l4_utcb())) {
            Shared_lock lock(futex);
            if (lock) waiter.awakened = false;
            __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
        } else {
            ++woken;
            __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
        }
    }
    return !woken && !batch.empty() ? -EIO : woken;
}

int wake_shared_impl(Shared_futex &futex, size_t offset, int count, uint32_t bits)
{
    Wake_batch batch;
    {
        Shared_lock lock(futex);
        if (!lock) return -EBUSY;
        if (long error = shared_wake_locked(futex, offset, count, bits, batch)) return error;
    }
    return send_wakes(futex, batch);
}

int wake_shared(Shared_key const &key, int count, uint32_t bits)
{
    return wake_shared_impl(*key.backing->shared_futex, key.offset, count, bits);
}

long requeue_shared(Registers const &r, Shared_key const &source,
                    Shared_key const &destination, bool compare)
{
    // 待機者が参照している表を変えずに移せる、同一の実体内のrequeueに対応する。
    if (!source || !destination || source.backing != destination.backing)
        return -EOPNOTSUPP;
    int wake_count = int32_t(r.rdx), move_count = int32_t(r.r10);
    if (source.offset == destination.offset || wake_count < 0 || move_count < 0)
        return -EINVAL;
    Wake_batch batch;
    int moved = 0;
    {
        Shared_lock lock(*source.backing->shared_futex);
        if (!lock) return -EBUSY;
        if (compare && __atomic_load_n(reinterpret_cast<uint32_t const *>(r.rdi), __ATOMIC_SEQ_CST)
                       != uint32_t(r.r9))
            return -EAGAIN;
        long error = shared_wake_locked(*source.backing->shared_futex, source.offset, wake_count, UINT32_MAX, batch);
        if (error < 0) return error;
        auto &futex = *source.backing->shared_futex;
        for (size_t slot = 0; slot < futex.state().extent; ++slot) {
            auto &waiter = futex.waiter(slot);
            if (moved == move_count)
                break;
            if (waiter.owner && !waiter.awakened && waiter.offset == source.offset) {
                waiter.offset = destination.offset;
                ++moved;
            }
        }
    }
    int woken = send_wakes(*source.backing->shared_futex, batch);
    return woken < 0 ? (moved ? moved : woken) : woken + moved;
}

bool before(timespec const &a, timespec const &b)
{
    return a.tv_sec < b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec < b.tv_nsec);
}

struct Local_shared_wait {
    Thread_state &thread;
    L4::Cap<L4::Semaphore> semaphore;
    bool interrupted = false;
};
// native Task内のsignal処理から待機を解除するため、Processロック内だけで参照する。
std::vector<Local_shared_wait *> local_shared_waits;

l4_timeout_t wait_timeout(timespec const &now, timespec const &deadline)
{
    uint64_t seconds = deadline.tv_sec - now.tv_sec;
    if (seconds > L4_TIMEOUT_US_MAX / 1000000)
        return l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(L4_TIMEOUT_US_MAX));
    int64_t micros = static_cast<int64_t>(seconds) * 1000000 + (deadline.tv_nsec - now.tv_nsec + 999) / 1000;
    uint64_t duration = std::min<uint64_t>(std::max<int64_t>(micros, 1), L4_TIMEOUT_US_MAX);
    return l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(duration));
}

long wait_shared(Thread_state &thread, uintptr_t address, std::shared_ptr<Shared_futex> const &shared, size_t offset,
                 uint32_t expected, uint32_t bits, bool timed, timespec const &deadline)
{
    auto &futex = *shared;
    size_t slot = 0;
    L4::Cap<L4::Semaphore> signal;
    {
        Shared_lock lock(futex);
        if (!lock) return -EBUSY;
        // 別TaskのWAKEとも同じlockで直列化し、照合と登録の間の通知を失わない。
        if (__atomic_load_n(reinterpret_cast<uint32_t const *>(address), __ATOMIC_SEQ_CST) != expected)
            return -EAGAIN;
        auto &extent = futex.state().extent;
        if (long error = futex.map_waiters(extent, false)) return error;
        for (; slot < extent; ++slot) {
            auto &waiter = futex.waiter(slot);
            if (!waiter.owner && !__atomic_load_n(&waiter.notifier, __ATOMIC_ACQUIRE)) break;
        }
        if (slot == UINT32_MAX) return -EAGAIN;
        if (long error = futex.map_waiters(slot + 1, true)) return error;
        if (long error = futex.notification(slot, true, signal)) return error;
        auto &waiter = futex.waiter(slot);
        waiter.offset = offset;
        waiter.bits = bits;
        waiter.awakened = false;
        waiter.owner = futex.owner_id;
        if (slot == extent) ++extent;
    }

    // timeoutとの競合で残った通知を除く。新しい通知を消費してもawakenedで判定できる。
    for (unsigned i = 0; i < 3; ++i)
        if (l4_error(signal->down(L4_IPC_RECV_TIMEOUT_0)) < 0)
            break;
    auto &entry = futex.waiter(slot);
    Local_shared_wait local{thread, signal};
    local_shared_waits.push_back(&local);
    long result = 0;
    long ipc_error = 0;
    for (;;) {
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        {
            Shared_lock lock(futex);
            if (!lock) {
                if (thread.process->group_exiting || signal_ready(thread))
                    result = -EINTR;
                else if (timed && !before(now, deadline))
                    result = -ETIMEDOUT;
                if (result) break;
                wait_for_object_retry();
                continue;
            }
            if (entry.awakened)
                break;
            if (thread.process->group_exiting || signal_ready(thread))
                result = -EINTR;
            else if (timed && !before(now, deadline))
                result = -ETIMEDOUT;
            else if (ipc_error < 0 && ipc_error != -L4_EIPC_LO - L4_IPC_RETIMEOUT
                     && ipc_error != -L4_EIPC_LO - L4_IPC_RECANCELED)
                result = -EIO;
            if (result)
                break;
        }
        local.interrupted = false;
        // downの直前にupされてもkernel semaphoreは通知を保持する。
        auto timeout = timed ? wait_timeout(now, deadline) : L4_IPC_NEVER;
        ipc_error = wait_semaphore(thread, local.semaphore, timeout);
    }
    {
        Shared_lock lock(futex);
        // timeoutとWAKEが競合しても、成功と報告された起床を取りこぼさない。
        if (lock) {
            if (entry.awakened) result = 0;
            entry.owner = 0;
        } else {
            // この slot を再利用可能にするのは回収処理だけ。Task 停止時の回収とも重複できる。
            auto owner = futex.owner_id;
            defer_object_work([shared, slot, owner] {
                Shared_lock retry(*shared);
                if (!retry) return false;
                auto &waiter = shared->waiter(slot);
                if (waiter.owner == owner) waiter.owner = 0;
                return true;
            });
        }
    }
    local_shared_waits.erase(std::remove(local_shared_waits.begin(), local_shared_waits.end(), &local),
                             local_shared_waits.end());
    return result;
}

// PRIVATE futex はアドレス空間と仮想番地を鍵にする。同じ bucket の中でも
// 番地と bitset の両方を照合する。REQUEUE は番号の小さい bucket から取得する。
struct alignas(64) Bucket {
    std::mutex mutex;
    std::list<Waiter *> waiters;
};

auto &wait_buckets()
{
    static Bucket buckets[64];
    return buckets;
}

Bucket &bucket_for(Address_space *space, uintptr_t address)
{
    auto &buckets = wait_buckets();
    auto key = (address >> 2) ^ (address >> 12) ^ (reinterpret_cast<uintptr_t>(space) >> 4);
    return buckets[key % std::size(buckets)];
}

int wake_locked(Bucket &bucket, Address_space *space, uintptr_t address, int count, uint32_t bits)
{
    int woken = 0;
    for (auto waiter : bucket.waiters) {
        if (woken == count)
            break;
        if (waiter->ready.woken() || waiter->space != space || waiter->address != address
            || !(waiter->bits & bits))
            continue;
        waiter->ready.wake();
        ++woken;
    }
    return woken;
}

int wake(Address_space *space, uintptr_t address, int count, uint32_t bits)
{
    auto &bucket = bucket_for(space, address);
    std::lock_guard lock(bucket.mutex);
    return wake_locked(bucket, space, address, count, bits);
}

long requeue(Address_space &space, Registers const &r, bool compare)
{
    uintptr_t destination = r.r8;
    int wake_count = int32_t(r.rdx);
    int move_count = int32_t(r.r10);
    if (destination == r.rdi || wake_count < 0 || move_count < 0)
        return -EINVAL;

    auto &src = bucket_for(&space, r.rdi);
    auto &dst = bucket_for(&space, destination);
    std::unique_lock first(std::min(&src, &dst)->mutex);
    std::unique_lock<std::mutex> second;
    if (&src != &dst)
        second = std::unique_lock(std::max(&src, &dst)->mutex);
    if (compare) {
        Guest_access access(space);
        auto word = static_cast<uint32_t const *>(access.input(r.rdi, sizeof(uint32_t)));
        if (!word) return -EFAULT;
        if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != uint32_t(r.r9))
            return -EAGAIN;
    }
    int woken = wake_locked(src, &space, r.rdi, wake_count, UINT32_MAX);
    int moved = 0;
    for (auto it = src.waiters.begin(); it != src.waiters.end() && moved < move_count;) {
        auto current = it++;
        auto waiter = *current;
        if (waiter->ready.woken() || waiter->space != &space || waiter->address != r.rdi)
            continue;
        if (&src != &dst)
            dst.waiters.splice(dst.waiters.end(), src.waiters, current);
        waiter->address = destination;
        ++moved;
    }
    return woken + moved;
}

long prepare_deadline(Address_space const &space, uintptr_t timeout, unsigned operation,
                      bool realtime, timespec &deadline)
{
    Linux_time time;
    if (!Guest_access(space).load(timeout, time))
        return -EFAULT;
    if (time.seconds < 0 || time.nanoseconds < 0 || time.nanoseconds >= Nanoseconds_per_second)
        return -EINVAL;

    timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    if (operation == Wait) {
        if (time.seconds > INT64_MAX - now.tv_sec - 1)
            return -EINVAL;
        deadline.tv_sec = now.tv_sec + time.seconds;
        deadline.tv_nsec = now.tv_nsec + time.nanoseconds;
    } else if (realtime) {
        deadline.tv_sec = time.seconds;
        deadline.tv_nsec = time.nanoseconds;
    } else {
        // 待機用の条件変数はREALTIMEを使うため、MONOTONICの絶対期限を換算する。
        timespec monotonic;
        clock_gettime(CLOCK_MONOTONIC, &monotonic);
        if (time.seconds > INT64_MAX - now.tv_sec - 1)
            return -EINVAL;
        deadline.tv_sec = now.tv_sec + time.seconds - monotonic.tv_sec;
        deadline.tv_nsec = now.tv_nsec + time.nanoseconds - monotonic.tv_nsec;
    }
    if (deadline.tv_nsec >= Nanoseconds_per_second) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= Nanoseconds_per_second;
    }
    if (deadline.tv_nsec < 0) {
        --deadline.tv_sec;
        deadline.tv_nsec += Nanoseconds_per_second;
    }
    return 0;
}

long sleep_registered(Waiter &waiter, timespec const *deadline)
{
    int error = waiter.ready.wait(waiter.thread, deadline);
    // タイムアウトや signal と REQUEUE が競合したときは、移動先で登録を解除する。
    // WAKE が既に成功件数に含めた場合は、待機側にも成功を返す。
    for (;;) {
        auto &bucket = bucket_for(waiter.space, waiter.address);
        std::lock_guard lock(bucket.mutex);
        if (&bucket_for(waiter.space, waiter.address) != &bucket) continue;
        bucket.waiters.erase(std::find(bucket.waiters.begin(), bucket.waiters.end(), &waiter));
        return waiter.ready.woken() ? 0 : -error;
    }
}

long wait(Thread_state &thread, uintptr_t address, uint32_t expected, uint32_t bits,
          bool timed, timespec const &deadline)
{
    auto &space = *thread.process->address_space;
    Waiter waiter{&space, address, bits, thread};
    {
        auto &bucket = bucket_for(&space, address);
        std::lock_guard lock(bucket.mutex);
        Guest_access access(space);
        auto word = static_cast<uint32_t const *>(access.input(address, sizeof(uint32_t)));
        if (!word) return -EFAULT;
        if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != expected)
            return -EAGAIN;
        bucket.waiters.push_back(&waiter);
    }

    return sleep_registered(waiter, timed ? &deadline : nullptr);
}
}

// Task 内のイベントの鍵は native 番地。ゲストのアドレス空間に属さず、
// FD が再利用されても、保持した open と同じ実体だけが通知を受ける。
long wait_local_event(Thread_state &thread, uint32_t *sequence, uint32_t expected,
                      std::atomic<bool> const &published)
{
    uintptr_t address = reinterpret_cast<uintptr_t>(sequence);
    Waiter waiter{nullptr, address, UINT32_MAX, thread};
    {
        auto &bucket = bucket_for(nullptr, address);
        std::lock_guard lock(bucket.mutex);
        if (published.load() || __atomic_load_n(sequence, __ATOMIC_SEQ_CST) != expected)
            return -EAGAIN;
        bucket.waiters.push_back(&waiter);
    }
    return sleep_registered(waiter, nullptr);
}

void wake_local_event(uint32_t *sequence)
{
    wake(nullptr, reinterpret_cast<uintptr_t>(sequence), INT_MAX, UINT32_MAX);
}

static long wait_notification(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore, l4_timeout_t timeout)
{
    if (thread.process->group_exiting || signal_ready(thread))
        return -EINTR;
    Local_shared_wait local{thread, semaphore};
    local_shared_waits.push_back(&local);
    long result = wait_semaphore(thread, semaphore, timeout);
    local_shared_waits.erase(std::remove(local_shared_waits.begin(), local_shared_waits.end(), &local),
                             local_shared_waits.end());
    if (thread.process->group_exiting || signal_ready(thread))
        return -EINTR;
    if (result == -L4_EIPC_LO - L4_IPC_RETIMEOUT)
        return -ETIMEDOUT;
    return result < 0 ? -EIO : 0;
}

long wait_native_notification(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore)
{
    Process_guard guard;
    return wait_notification(thread, semaphore, L4_IPC_NEVER);
}

long wait_shared_event(Thread_state &thread, std::shared_ptr<Shared_futex> const &shared, uint32_t *sequence, uint32_t expected,
                       timespec const *deadline)
{
    Process_guard guard;
    auto &futex = *shared;
    if (!futex.ready()) {
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        // リングの確認から状態ロック再取得までに届いた通知を取りこぼさない。
        if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != expected)
            return -EAGAIN;
        return futex.local.wait(thread, deadline) == ETIMEDOUT ? -ETIMEDOUT : 0;
    }
    long result = wait_shared(thread, reinterpret_cast<uintptr_t>(sequence), shared, 0,
                              expected, UINT32_MAX, deadline != nullptr, deadline ? *deadline : timespec{});
    if (result != -EBUSY) return result;
    if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
    if (deadline) {
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        if (!before(now, *deadline)) return -ETIMEDOUT;
    }
    wait_for_object_retry();
    return -EAGAIN;
}

// Task を停止してから呼ぶ。別の通知元が up 中のスロットは完了まで再利用しない。
bool Shared_futex::retire(uint32_t owner)
{
    uint32_t expected = owner;
    __atomic_compare_exchange_n(&state().locked, &expected, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    Wake_batch batch;
    {
        Shared_lock lock(*this);
        if (!lock) return false;
        auto extent = state().extent;
        if (map_waiters(extent, false) < 0) return false;
        for (size_t i = 0; i < extent; ++i) {
            auto &waiter = this->waiter(i);
            if (waiter.owner == owner) waiter.owner = 0;
            if (__atomic_load_n(&waiter.notifier, __ATOMIC_ACQUIRE) != owner) continue;
            if (waiter.owner && waiter.awakened) {
                // 死亡した通知元に代わって、選択済みの待機者への通知を完了する。
                L4::Cap<L4::Semaphore> signal;
                if (notification(i, false, signal) < 0) return false;
                batch.push_back({&waiter, signal});
            } else {
                __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
            }
        }
        for (auto const &wake : batch)
            __atomic_store_n(&wake.waiter->notifier, owner_id, __ATOMIC_RELEASE);
    }
    send_wakes(*this, batch);
    return true;
}

void wake_shared_event(std::shared_ptr<Shared_futex> const &shared)
{
    auto &futex = *shared;
    if (!futex.ready()) {
        futex.local.notify();
        return;
    }
    if (futex.wake_pending) return;
    if (wake_shared_impl(futex, 0, INT_MAX, UINT32_MAX) != -EBUSY) return;
    futex.wake_pending = true;
    defer_object_work([shared] {
        if (wake_shared_impl(*shared, 0, INT_MAX, UINT32_MAX) == -EBUSY) return false;
        shared->wake_pending = false;
        return true;
    });
}

void notify_futex_interrupts()
{
    // 制御要求時だけ全待機先を調べる。WAKE と REQUEUE は Process を取得しない。
    for (auto &bucket : wait_buckets()) {
        std::lock_guard lock(bucket.mutex);
        for (auto waiter : bucket.waiters) {
            auto &thread = waiter->thread;
            if (thread.process->group_exiting || thread.process->stopped || signal_ready(thread))
                waiter->ready.interrupt();
        }
    }
    for (auto wait : local_shared_waits) {
        auto &thread = wait->thread;
        if (!wait->interrupted && (thread.process->group_exiting || thread.process->stopped || signal_ready(thread))) {
            if (l4_ipc_error(wait->semaphore->up(), l4_utcb()))
                fail("Cannot interrupt shared futex wait");
            wait->interrupted = true;
        }
    }
}

void wake_futex(Thread_state &thread, uintptr_t address)
{
    auto key = shared_key(*thread.process->address_space, address);
    if (key) {
        if (wake_shared(key, INT_MAX, UINT32_MAX) == -EBUSY)
            defer_object_work([key] { return wake_shared(key, INT_MAX, UINT32_MAX) != -EBUSY; });
        return;
    }
    wake(thread.process->address_space.get(), address, INT_MAX, UINT32_MAX);
}

// BionicのPI mutexは、競合時に所有者のTIDを次の待機者へ直接渡す。
// 同一VMの待機順で引き継ぐ。L4の実行優先度の変更はまだ行わない。
static long pi_mutex(Thread_state &thread, Registers const &r, unsigned op)
{
    constexpr uint32_t Owner = 0x3fffffff, Died = 0x40000000, Waiting = 0x80000000;
    struct Pending {
        Address_space *space;
        uintptr_t address;
        uint32_t tid;
        bool acquired = false;
        Wait_queue ready{};
    };
    static std::vector<Pending *> queue;
    auto &space = *thread.process->address_space;
    if (!space.writable(r.rdi, sizeof(uint32_t))) return -EFAULT;
    auto word = reinterpret_cast<uint32_t *>(r.rdi);
    auto value = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    if (op == Unlock_pi) {
        if ((value & Owner) != thread.tid) return -EPERM;
        for (auto next : queue) {
            if (next->space != &space || next->address != r.rdi || next->acquired) continue;
            __atomic_store_n(word, next->tid | Waiting, __ATOMIC_RELEASE);
            next->acquired = true;
            next->ready.notify();
            return 0;
        }
        __atomic_store_n(word, 0U, __ATOMIC_RELEASE);
        return 0;
    }
    timespec deadline{};
    bool timed = op != Trylock_pi && r.r10;
    if (timed) {
        long error = prepare_deadline(space, r.r10, op, op == Lock_pi || (r.rsi & Clock_realtime), deadline);
        if (error < 0) return error;
    }
    for (;;) {
        if ((value & Owner) == thread.tid) return -EDEADLK;
        if (!(value & Owner)) {
            if (__atomic_compare_exchange_n(word, &value, thread.tid | (value & Died), false,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
        } else {
            if (op == Trylock_pi) return -EAGAIN;
            if (__atomic_compare_exchange_n(word, &value, value | Waiting, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) break;
        }
    }
    Pending entry{&space, r.rdi, uint32_t(thread.tid)};
    queue.push_back(&entry);
    long result = 0;
    while (!entry.acquired) {
        if (thread.process->group_exiting || signal_ready(thread)) { result = -EINTR; break; }
        int error = entry.ready.wait(thread, timed ? &deadline : nullptr);
        if (error == ETIMEDOUT && !entry.acquired) { result = -ETIMEDOUT; break; }
    }
    queue.erase(std::find(queue.begin(), queue.end(), &entry));
    return result;
}

long futex_call(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    if (!(r.rsi & Private)) lock_both_domains();
    if (r.rdi & 3) return -EINVAL;
    unsigned operation = r.rsi & Operation_mask;
    // PRIVATE WAIT は対象バケット内で番地を検査してから値を照合する。
    bool local_wait = (r.rsi & Private) && (operation == Wait || operation == Wait_bitset);
    if (!local_wait && !Guest_access(space).input(r.rdi, 4))
        return -EFAULT;
    if (r.rsi & ~(Operation_mask | Private | Clock_realtime))
        return -ENOSYS;

    bool bitset = operation == Wait_bitset || operation == Wake_bitset;
    uint32_t bits = bitset ? uint32_t(r.r9) : UINT32_MAX;
    if (!bits)
        return -EINVAL;
    if ((r.rsi & Clock_realtime) && operation != Wait_bitset && operation != Lock_pi2)
        return -ENOSYS;

    // PRIVATE指定では従来のVM内の鍵を使う。共有実体は仮想番地でなく実体内offsetで識別する。
    L4::Cap<L4::Semaphore> notification;
    auto key = r.rsi & Private ? Shared_key{} : shared_key(space, r.rdi, &notification);
    switch (operation) {
    case Lock_pi:
    case Lock_pi2:
    case Unlock_pi:
    case Trylock_pi:
        enter_state(State_domain::Process);
        return key ? -ENOSYS : pi_mutex(thread, r, operation);
    case Wake:
    case Wake_bitset:
        if (int32_t(r.rdx) < 0)
            return -EINVAL;
        while (key) {
            long result = wake_shared(key, int32_t(r.rdx), bits);
            if (result != -EBUSY) return result;
            if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
            wait_for_object_retry();
            if (!Guest_access(space).input(r.rdi, 4)) return -EFAULT;
            key = shared_key(space, r.rdi);
        }
        return wake(&space, r.rdi, int32_t(r.rdx), bits);
    case Requeue:
    case Compare_requeue: {
        if ((r.r8 & 3) || !Guest_access(space).input(r.r8, 4))
            return r.r8 & 3 ? -EINVAL : -EFAULT;
        auto destination = r.rsi & Private ? Shared_key{} : shared_key(space, r.r8);
        while (key || destination) {
            long result = requeue_shared(r, key, destination, operation == Compare_requeue);
            if (result != -EBUSY) return result;
            if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
            wait_for_object_retry();
            if (!Guest_access(space).input(r.rdi, 4) || !Guest_access(space).input(r.r8, 4)) return -EFAULT;
            key = shared_key(space, r.rdi);
            destination = shared_key(space, r.r8);
        }
        return requeue(space, r, operation == Compare_requeue);
    }
    case Wait:
    case Wait_bitset:
        break;
    default:
        return -ENOSYS;
    }

    timespec deadline{};
    bool timed = r.r10 != 0;
    if (timed) {
        long error = prepare_deadline(space, r.r10, operation, r.rsi & Clock_realtime, deadline);
        if (error < 0)
            return error;
    }
    while (key) {
        long result = wait_shared(thread, r.rdi, key.backing->shared_futex, key.offset, uint32_t(r.rdx), bits, timed, deadline);
        if (result != -EBUSY) return result;
        if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        if (timed && !before(now, deadline)) return -ETIMEDOUT;
        wait_for_object_retry();
        if (!Guest_access(space).input(r.rdi, 4)) return -EFAULT;
        notification = L4::Cap<L4::Semaphore>();
        key = shared_key(space, r.rdi, &notification);
    }
    // 読取り専用の共有領域では、公開元の通知を待ち、呼出し側が値を再確認する。
    if (notification.is_valid()) {
        if (__atomic_load_n(reinterpret_cast<uint32_t const *>(r.rdi), __ATOMIC_ACQUIRE) != uint32_t(r.rdx))
            return -EAGAIN;
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        if (timed && !before(now, deadline))
            return -ETIMEDOUT;
        return wait_notification(thread, notification, timed ? wait_timeout(now, deadline) : L4_IPC_NEVER);
    }
    return wait(thread, r.rdi, uint32_t(r.rdx), bits, timed, deadline);
}
}
