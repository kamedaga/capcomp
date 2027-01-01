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
long Shared_futex::prepare(size_t count)
{
    if (ready())
        return 0;
    if (!count || count > Max_waiters)
        return -L4_EINVAL;
    auto factory = L4Re::Env::env()->factory();
    if (!factory.is_valid())
        return -L4_EACCESS;
    decltype(semaphores) created;
    for (size_t i = 0; i < count; ++i) {
        auto &semaphore = created[i];
        semaphore = L4Re::Util::make_unique_cap<L4::Semaphore>();
        if (!semaphore.is_valid())
            return -L4_ENOMEM;
        long result = l4_error(factory->create(semaphore.get()));
        if (result < 0)
            return result;
    }
    slots = count;
    semaphores = std::move(created);
    // forkやFD転送で共有を始めるとき、既存のローカル待機も共有側に登録し直す。
    local.notify();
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

bool dead_owner(Process_family const *family, uint32_t owner)
{
    // pidは別Taskと共有した値なので、bitmapの範囲を越えて参照しない。
    return owner && owner < Page_size * 8 && family && family->task_dead(owner);
}

class Shared_lock {
    Shared_futex::State &state;
public:
    Shared_lock(Shared_futex &futex, Process_family const *family) : state(futex.state())
    {
        uint32_t pid = futex.owner_id ? futex.owner_id : native_pid();
        for (unsigned attempts = 0;; ++attempts) {
            uint32_t owner = 0;
            if (__atomic_compare_exchange_n(&state.locked, &owner, pid, false,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
            if (dead_owner(family, owner)
                && __atomic_compare_exchange_n(&state.locked, &owner, pid, false,
                                               __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
            if (attempts < 128) {
                asm volatile("pause");
                continue;
            }
            // 別Taskの低優先度threadも実行できるよう、lockを保持せず短く休む。
            timespec delay{0, 100000};
            nanosleep(&delay, nullptr);
        }
    }
    ~Shared_lock() { __atomic_store_n(&state.locked, 0, __ATOMIC_RELEASE); }
};

void reclaim_waiter(Shared_futex::Waiter &waiter, Process_family const *family)
{
    auto notifier = __atomic_load_n(&waiter.notifier, __ATOMIC_ACQUIRE);
    if (dead_owner(family, notifier)) {
        waiter.awakened = false;
        __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
    }
    if (dead_owner(family, waiter.owner))
        waiter.owner = 0;
}

struct Wake_batch {
    std::array<size_t, Shared_futex::Max_waiters> slots;
    size_t count = 0;
};

void shared_wake_locked(Process_family const *family, Shared_futex &futex, size_t offset,
                        int count, uint32_t bits, Wake_batch &batch)
{
    for (size_t slot = 0; slot < futex.slots && batch.count < size_t(count); ++slot) {
        auto &waiter = futex.state().waiters[slot];
        reclaim_waiter(waiter, family);
        if (waiter.owner && !waiter.awakened && waiter.offset == offset && (waiter.bits & bits)) {
            waiter.awakened = true;
            __atomic_store_n(&waiter.notifier, futex.owner_id ? futex.owner_id : native_pid(), __ATOMIC_RELEASE);
            batch.slots[batch.count++] = slot;
        }
    }
}

int send_wakes(Process_family const *family, Shared_futex &futex, Wake_batch const &batch)
{
    int woken = 0;
    for (size_t i = 0; i < batch.count; ++i) {
        size_t slot = batch.slots[i];
        auto &waiter = futex.state().waiters[slot];
        // 起床したthreadが直ちに共有lockを取れるよう、通知はlockの外で行う。
        // 通知完了までnotifierを残し、別の待機者への誤通知を防ぐ。
        if (l4_ipc_error(futex.semaphores[slot]->up(), l4_utcb())) {
            Shared_lock lock(futex, family);
            waiter.awakened = false;
            __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
        } else {
            ++woken;
            __atomic_store_n(&waiter.notifier, 0, __ATOMIC_RELEASE);
        }
    }
    return !woken && batch.count ? -EIO : woken;
}

int wake_shared_impl(Process_family const *family, Shared_futex &futex, size_t offset, int count, uint32_t bits)
{
    if (futex.owner_id)
        family = nullptr;
    Wake_batch batch;
    {
        Shared_lock lock(futex, family);
        shared_wake_locked(family, futex, offset, count, bits, batch);
    }
    return send_wakes(family, futex, batch);
}

int wake_shared(Thread_state &thread, Shared_key const &key, int count, uint32_t bits)
{
    return wake_shared_impl(thread.process->family.get(), *key.backing->shared_futex, key.offset, count, bits);
}

long requeue_shared(Thread_state &thread, Registers const &r, Shared_key const &source,
                    Shared_key const &destination, bool compare)
{
    // 待機者が参照している表を変えずに移せる、同一の実体内のrequeueに対応する。
    if (!source || !destination || source.backing != destination.backing)
        return -EOPNOTSUPP;
    int wake_count = int32_t(r.rdx), move_count = int32_t(r.r10);
    if (source.offset == destination.offset || wake_count < 0 || move_count < 0)
        return -EINVAL;
    auto family = source.backing->shared_futex->owner_id ? nullptr : thread.process->family.get();
    Wake_batch batch;
    int moved = 0;
    {
        Shared_lock lock(*source.backing->shared_futex, family);
        if (compare && __atomic_load_n(reinterpret_cast<uint32_t const *>(r.rdi), __ATOMIC_SEQ_CST)
                       != uint32_t(r.r9))
            return -EAGAIN;
        shared_wake_locked(family, *source.backing->shared_futex, source.offset, wake_count, UINT32_MAX, batch);
        auto &futex = *source.backing->shared_futex;
        for (size_t slot = 0; slot < futex.slots; ++slot) {
            auto &waiter = futex.state().waiters[slot];
            if (moved == move_count)
                break;
            reclaim_waiter(waiter, family);
            if (waiter.owner && !waiter.awakened && waiter.offset == source.offset) {
                waiter.offset = destination.offset;
                ++moved;
            }
        }
    }
    int woken = send_wakes(family, *source.backing->shared_futex, batch);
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

long wait_shared(Thread_state &thread, uintptr_t address, Shared_futex &futex, size_t offset,
                 uint32_t expected, uint32_t bits, bool timed, timespec const &deadline)
{
    auto family = futex.owner_id ? nullptr : thread.process->family.get();
    size_t slot = 0;
    {
        Shared_lock lock(futex, family);
        // 別TaskのWAKEとも同じlockで直列化し、照合と登録の間の通知を失わない。
        if (__atomic_load_n(reinterpret_cast<uint32_t const *>(address), __ATOMIC_SEQ_CST) != expected)
            return -EAGAIN;
        for (; slot < futex.slots; ++slot) {
            auto &waiter = futex.state().waiters[slot];
            reclaim_waiter(waiter, family);
            if (!waiter.owner && !__atomic_load_n(&waiter.notifier, __ATOMIC_ACQUIRE)) {
                waiter.offset = offset;
                waiter.bits = bits;
                waiter.awakened = false;
                waiter.owner = futex.owner_id ? futex.owner_id : native_pid();
                break;
            }
        }
        if (slot == futex.slots)
            return -ENOMEM;
    }

    // timeoutとの競合で残った通知を除く。新しい通知を消費してもawakenedで判定できる。
    for (unsigned i = 0; i < 3; ++i)
        if (l4_error(futex.semaphores[slot]->down(L4_IPC_RECV_TIMEOUT_0)) < 0)
            break;
    auto &entry = futex.state().waiters[slot];
    Local_shared_wait local{thread, futex.semaphores[slot].get()};
    local_shared_waits.push_back(&local);
    long result = 0;
    long ipc_error = 0;
    for (;;) {
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        {
            Shared_lock lock(futex, family);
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
        Shared_lock lock(futex, family);
        // timeoutとWAKEが競合しても、成功と報告された起床を取りこぼさない。
        if (entry.awakened)
            result = 0;
        entry.owner = 0;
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

long wait_shared_event(Thread_state &thread, Shared_futex &futex, uint32_t *sequence, uint32_t expected,
                       timespec const *deadline)
{
    Process_guard guard;
    if (!futex.ready()) {
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        // リングの確認から状態ロック再取得までに届いた通知を取りこぼさない。
        if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != expected)
            return -EAGAIN;
        return futex.local.wait(thread, deadline) == ETIMEDOUT ? -ETIMEDOUT : 0;
    }
    return wait_shared(thread, reinterpret_cast<uintptr_t>(sequence), futex, 0,
                       expected, UINT32_MAX, deadline != nullptr, deadline ? *deadline : timespec{});
}

void wake_shared_event(Process_family const *family, Shared_futex &futex)
{
    if (futex.ready())
        wake_shared_impl(futex.owner_id ? nullptr : family, futex, 0, INT_MAX, UINT32_MAX);
    else
        futex.local.notify();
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
        wake_shared(thread, key, INT_MAX, UINT32_MAX);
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
        if (key)
            return wake_shared(thread, key, int32_t(r.rdx), bits);
        return wake(&space, r.rdi, int32_t(r.rdx), bits);
    case Requeue:
    case Compare_requeue: {
        if ((r.r8 & 3) || !Guest_access(space).input(r.r8, 4))
            return r.r8 & 3 ? -EINVAL : -EFAULT;
        auto destination = r.rsi & Private ? Shared_key{} : shared_key(space, r.r8);
        if (key || destination)
            return requeue_shared(thread, r, key, destination, operation == Compare_requeue);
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
    if (key)
        return wait_shared(thread, r.rdi, *key.backing->shared_futex, key.offset, uint32_t(r.rdx), bits, timed, deadline);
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
