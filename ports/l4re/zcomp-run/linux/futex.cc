#include "lifecycle.h"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>

namespace Zcomp {
namespace {
enum Futex_operation : unsigned {
    Wait = 0,
    Wake = 1,
    Requeue = 3,
    Compare_requeue = 4,
    Wait_bitset = 9,
    Wake_bitset = 10,
};
constexpr uint64_t Operation_mask = 127;
constexpr uint64_t Private = 128;
constexpr uint64_t Clock_realtime = 256;
constexpr int64_t Nanoseconds_per_second = 1000000000;

struct Waiter {
    Address_space *space;
    uintptr_t address;
    uint32_t bits;
    bool awakened = false;
};
struct Linux_time {
    int64_t seconds;
    int64_t nanoseconds;
};

// 値の照合・登録・起床は、呼出側のruntime mutexで一つの操作として扱う。
std::vector<Waiter *> waiters;

int wake(Address_space *space, uintptr_t address, int count, uint32_t bits)
{
    int woken = 0;
    for (auto waiter : waiters) {
        if (woken == count)
            break;
        if (!waiter->awakened && waiter->space == space && waiter->address == address
            && (waiter->bits & bits)) {
            waiter->awakened = true;
            ++woken;
        }
    }
    if (woken)
        runtime_notify();
    return woken;
}

long requeue(Address_space &space, Registers const &r, bool compare)
{
    uintptr_t destination = r.r8;
    int wake_count = int32_t(r.rdx);
    int move_count = int32_t(r.r10);
    if ((destination & 3) || !space.readable(destination, 4))
        return destination & 3 ? -EINVAL : -EFAULT;
    if (destination == r.rdi || wake_count < 0 || move_count < 0)
        return -EINVAL;
    if (compare && __atomic_load_n(reinterpret_cast<uint32_t const *>(r.rdi), __ATOMIC_SEQ_CST)
                   != uint32_t(r.r9))
        return -EAGAIN;

    int woken = wake(&space, r.rdi, wake_count, UINT32_MAX);
    int moved = 0;
    // muslのcondvarは起床済みwaiterが次のwaiterをmutexへ移す。WAKEだけでは連鎖が止まる。
    for (auto waiter : waiters) {
        if (moved == move_count)
            break;
        if (!waiter->awakened && waiter->space == &space && waiter->address == r.rdi) {
            waiter->address = destination;
            ++moved;
        }
    }
    return woken + moved;
}

long prepare_deadline(Address_space const &space, uintptr_t timeout, unsigned operation,
                      bool realtime, timespec &deadline)
{
    if (!space.readable(timeout, sizeof(Linux_time)))
        return -EFAULT;
    Linux_time time;
    std::memcpy(&time, reinterpret_cast<void const *>(timeout), sizeof(time));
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
        // runtimeの条件変数はREALTIMEを使うため、MONOTONICの絶対期限を換算する。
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

long wait(Thread_state &thread, uintptr_t address, uint32_t expected, uint32_t bits,
          bool timed, timespec const &deadline)
{
    auto &space = *thread.process->address_space;
    // 値の照合と待機登録を同じmutex内で行い、WAKEとの間の取りこぼしを防ぐ。
    if (__atomic_load_n(reinterpret_cast<uint32_t const *>(address), __ATOMIC_SEQ_CST) != expected)
        return -EAGAIN;
    Waiter waiter{&space, address, bits};
    waiters.push_back(&waiter);
    long result = 0;
    while (!waiter.awakened) {
        if (thread.process->group_exiting || signal_ready(thread)) {
            result = -EINTR;
            break;
        }
        int error = timed ? runtime_wait_until(deadline) : (runtime_wait(), 0);
        if (error == ETIMEDOUT && !waiter.awakened) {
            result = -ETIMEDOUT;
            break;
        }
    }
    waiters.erase(std::remove(waiters.begin(), waiters.end(), &waiter), waiters.end());
    return result;
}
}

void wake_futex(Thread_state &thread, uintptr_t address)
{
    wake(thread.process->address_space.get(), address, INT_MAX, UINT32_MAX);
}

long futex_call(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    if ((r.rdi & 3) || !space.readable(r.rdi, 4))
        return r.rdi & 3 ? -EINVAL : -EFAULT;
    if (r.rsi & ~(Operation_mask | Private | Clock_realtime))
        return -ENOSYS;

    unsigned operation = r.rsi & Operation_mask;
    bool bitset = operation == Wait_bitset || operation == Wake_bitset;
    uint32_t bits = bitset ? uint32_t(r.r9) : UINT32_MAX;
    if (!bits)
        return -EINVAL;
    if ((r.rsi & Clock_realtime) && operation != Wait_bitset)
        return -ENOSYS;

    // 非共有VM間の共有mappingはまだないため、PRIVATE指定によらず鍵はAddress_spaceと仮想番地。
    switch (operation) {
    case Wake:
    case Wake_bitset:
        if (int32_t(r.rdx) < 0)
            return -EINVAL;
        return wake(&space, r.rdi, int32_t(r.rdx), bits);
    case Requeue:
    case Compare_requeue:
        return requeue(space, r, operation == Compare_requeue);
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
    return wait(thread, r.rdi, uint32_t(r.rdx), bits, timed, deadline);
}
}
