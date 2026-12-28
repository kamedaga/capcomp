#include "timerfd.h"
#include "epoll.h"
#include "lifecycle.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr int64_t Second = 1000000000;
int64_t now(clockid_t clock)
{
    timespec ts{};
    clock_gettime(clock, &ts);
    return ts.tv_sec * Second + ts.tv_nsec;
}

struct Time {
    int64_t sec, nsec;
    bool valid() const
    {
        return sec >= 0 && nsec >= 0 && nsec < Second && sec <= (INT64_MAX - nsec) / Second;
    }
    int64_t ns() const { return sec * Second + nsec; }
};
struct Setting { Time interval, value; };
}

bool Timer_fd::ready() const { return deadline <= now(CLOCK_MONOTONIC); }

long timer_call(Thread_state &thread, Registers const &r)
{
    if (r.rax == 283) {
        // サスペンドのない環境ではBOOTTIMEとそのALARMは単調時計と一致する。
        constexpr unsigned Boottime = 7, Realtime_alarm = 8, Boottime_alarm = 9;
        bool realtime = r.rdi == CLOCK_REALTIME || r.rdi == Realtime_alarm;
        if (!realtime && r.rdi != CLOCK_MONOTONIC && r.rdi != Boottime && r.rdi != Boottime_alarm)
            return -EINVAL;
        if (r.rsi & ~(O_NONBLOCK | O_CLOEXEC))
            return -EINVAL;
        int i = thread.files->find_free_fd();
        if (i < 0)
            return i;
        auto file = std::make_shared<File_description>();
        file->object = std::make_shared<File_object>();
        file->object->kind = File_object::Kind::Timer;
        file->object->timer = std::make_shared<Timer_fd>();
        file->object->timer->realtime = realtime;
        file->flags = O_RDWR | (r.rsi & O_NONBLOCK);
        thread.files->replace(i, std::move(file), bool(r.rsi & O_CLOEXEC));
        return i;
    }
    auto file = thread.files->get(uint32_t(r.rdi));
    if (!file)
        return -EBADF;
    if (!file->object->timer) return -EINVAL;
    auto &timer = *file->object->timer;
    bool get = r.rax == 287;
    auto output = get ? r.rsi : r.r10;
    auto &space = *thread.process->address_space;
    if ((get || output) && !space.writable(output, sizeof(Setting))) return -EFAULT;
    int64_t current = now(CLOCK_MONOTONIC);
    Setting setting{};
    int64_t deadline = INT64_MAX;
    if (!get) {
        // ゲストからの時計変更は未提供。CANCEL_ON_SETの対象となる時刻変更はない。
        constexpr unsigned Absolute = 1, Cancel_on_set = 2;
        if (r.rsi & ~uint64_t(Absolute | Cancel_on_set)) return -EINVAL;
        if (!space.readable(r.rdx, sizeof(Setting))) return -EFAULT;
        std::memcpy(&setting, reinterpret_cast<void const *>(r.rdx), sizeof(setting));
        if (!setting.value.valid() || !setting.interval.valid()) return -EINVAL;
        if (setting.value.ns()) {
            int64_t delay = setting.value.ns();
            if (r.rsi & Absolute)
                delay -= timer.realtime ? now(CLOCK_REALTIME) : current;
            if (delay >= INT64_MAX - current) return -EOVERFLOW;
            deadline = std::max<int64_t>(0, current + delay);
        }
    }
    if (output) {
        // 絶対時刻指定でも、旧設定は次の満了までの相対時間で返す。
        int64_t remaining = 0;
        if (timer.deadline != INT64_MAX) {
            if (timer.deadline > current) remaining = timer.deadline - current;
            else if (timer.interval) remaining = timer.interval - (current - timer.deadline) % timer.interval;
        }
        Setting old{{timer.interval / Second, timer.interval % Second},
                    {remaining / Second, remaining % Second}};
        std::memcpy(reinterpret_cast<void *>(output), &old, sizeof(old));
    }
    if (get) return 0;
    timer.deadline = deadline;
    timer.interval = setting.interval.ns();
    // まだ満了していなくても、新しい期限でepoll_waitの待ち時間を計算し直す。
    for (auto const &entry : file->epoll_watches)
        if (auto watch = entry.lock())
            if (auto epoll = watch->epoll.lock())
                epoll->changed.notify();
    runtime_notify();
    return 0;
}

long read_timer(Thread_state &thread, File_description &file, Registers const &r)
{
    if (r.rdx < sizeof(uint64_t))
        return -EINVAL;
    auto &timer = *file.object->timer;
    for (;;) {
        int64_t current = now(CLOCK_MONOTONIC);
        if (current >= timer.deadline) {
            if (!thread.process->address_space->writable(r.rsi, sizeof(uint64_t)))
                return -EFAULT;
            int64_t elapsed = current - timer.deadline;
            uint64_t count = timer.interval ? 1 + uint64_t(elapsed / timer.interval) : 1;
            // 再設定時刻を基準にし、処理の遅れが次の周期に累積しないようにする。
            int64_t next = timer.interval ? timer.interval - elapsed % timer.interval : INT64_MAX;
            timer.deadline = next < INT64_MAX - current ? current + next : INT64_MAX;
            std::memcpy(reinterpret_cast<void *>(r.rsi), &count, sizeof(count));
            return sizeof(count);
        }
        if (file.status_flags() & O_NONBLOCK)
            return -EAGAIN;
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        if (timer.deadline == INT64_MAX)
            runtime_wait();
        else {
            int64_t remaining = timer.deadline - current;
            int64_t until = now(CLOCK_REALTIME) + std::min<int64_t>(remaining, 86400 * Second);
            runtime_wait_until({until / Second, until % Second});
        }
    }
}
}
