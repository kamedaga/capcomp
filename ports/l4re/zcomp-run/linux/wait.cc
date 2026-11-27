#include "control.h"
#include "pipe.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Zcomp {
namespace {
constexpr int64_t Nanoseconds_per_second = 1000000000;
constexpr int64_t Nanoseconds_per_millisecond = 1000000;
constexpr size_t Max_poll_fds = 1024;
constexpr unsigned Poll_readable = 1;
constexpr unsigned Poll_writable = 4;
constexpr unsigned Poll_error = 8;
constexpr unsigned Poll_hangup = 16;
constexpr unsigned Poll_invalid = 32;
constexpr unsigned Canonical_input = 2;
constexpr unsigned Clock_nanosleep = 230;
constexpr uint64_t Absolute_time = 1;

struct Time {
    int64_t seconds;
    int64_t nanoseconds;
};
struct Poll_fd {
    int32_t fd;
    int16_t events;
    int16_t returned;
};

int64_t now_ns(clockid_t clock)
{
    timespec time;
    clock_gettime(clock, &time);
    return int64_t(time.tv_sec) * Nanoseconds_per_second + time.tv_nsec;
}

void wait_briefly(int64_t nanoseconds)
{
    int64_t until = now_ns(CLOCK_REALTIME)
        + std::min(nanoseconds, Nanoseconds_per_millisecond);
    timespec deadline{until / Nanoseconds_per_second, until % Nanoseconds_per_second};
    runtime_wait_until(deadline);
}

unsigned poll_events(Thread_state &thread, File_description *description)
{
    if (!description)
        return Poll_invalid;
    auto const &file = *description->object;
    if (file.pipe)
        return pipe_events(*description);
    if (file.terminal) {
        Family_lock lock(*thread.process->family);
        auto &tty = lock.get().terminal;
        bool readable = (tty.attributes.local & Canonical_input ? tty.ready : tty.used) || tty.eof;
        return (readable ? Poll_readable : 0) | Poll_writable;
    }
    if (file.kind == File_object::Kind::Regular || file.temporary)
        return Poll_readable | Poll_writable;
    if (file.kind == File_object::Kind::Console)
        return file.console.is_valid() ? Poll_writable : Poll_error;
    return 0;
}
}

long poll_files(Thread_state &thread, Registers const &r)
{
    if (r.rsi > Max_poll_fds)
        return -EINVAL;
    auto &space = *thread.process->address_space;
    size_t size = r.rsi * sizeof(Poll_fd);
    if (size && (!space.readable(r.rdi, size) || !space.writable(r.rdi, size)))
        return -EFAULT;
    std::array<Poll_fd, Max_poll_fds> fds;
    if (size)
        std::memcpy(fds.data(), reinterpret_cast<void const *>(r.rdi), size);

    int32_t timeout = r.rdx;
    int64_t deadline = timeout < 0 ? INT64_MAX
        : now_ns(CLOCK_MONOTONIC) + int64_t(timeout) * Nanoseconds_per_millisecond;
    for (;;) {
        long ready = 0;
        for (size_t i = 0; i < r.rsi; ++i) {
            auto &fd = fds[i];
            fd.returned = 0;
            if (fd.fd < 0)
                continue;
            unsigned events = poll_events(thread, thread.files->get(fd.fd));
            fd.returned = events & (uint16_t(fd.events) | Poll_error | Poll_hangup | Poll_invalid);
            if (fd.returned)
                ++ready;
        }
        if (ready || now_ns(CLOCK_MONOTONIC) >= deadline) {
            // 待機中にcloseやmunmapが行われた可能性もある。返却時のguest範囲をもう一度確認する。
            if (size && !space.writable(r.rdi, size))
                return -EFAULT;
            for (size_t i = 0; i < r.rsi; ++i) {
                uintptr_t output = r.rdi + i * sizeof(Poll_fd) + offsetof(Poll_fd, returned);
                std::memcpy(reinterpret_cast<void *>(output), &fds[i].returned, sizeof(fds[i].returned));
            }
            return ready;
        }
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        int64_t left = deadline == INT64_MAX ? Nanoseconds_per_millisecond
            : std::max<int64_t>(1, deadline - now_ns(CLOCK_MONOTONIC));
        wait_briefly(left);
    }
}

long sleep_call(Thread_state &thread, Registers const &r)
{
    bool clock_call = r.rax == Clock_nanosleep;
    clockid_t clock = clock_call ? r.rdi : CLOCK_MONOTONIC;
    if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
        return -EINVAL;
    if (clock_call && (r.rsi & ~Absolute_time))
        return -EINVAL;

    auto &space = *thread.process->address_space;
    uintptr_t request = clock_call ? r.rdx : r.rdi;
    uintptr_t remaining = clock_call ? r.r10 : r.rsi;
    if (!space.readable(request, sizeof(Time))
        || (remaining && !space.writable(remaining, sizeof(Time))))
        return -EFAULT;
    Time time;
    std::memcpy(&time, reinterpret_cast<void const *>(request), sizeof(time));
    if (time.seconds < 0 || time.nanoseconds < 0 || time.nanoseconds >= Nanoseconds_per_second
        || time.seconds > (INT64_MAX - time.nanoseconds) / Nanoseconds_per_second)
        return -EINVAL;

    bool absolute = clock_call && (r.rsi & Absolute_time);
    int64_t deadline = time.seconds * Nanoseconds_per_second + time.nanoseconds;
    if (!absolute) {
        int64_t now = now_ns(clock);
        if (deadline > INT64_MAX - now)
            return -EINVAL;
        deadline += now;
    }
    for (;;) {
        int64_t left = deadline - now_ns(clock);
        if (left <= 0)
            return 0;
        if (thread.process->group_exiting || signal_ready(thread)) {
            if (remaining && !absolute) {
                if (!space.writable(remaining, sizeof(Time)))
                    return -EFAULT;
                Time rest{left / Nanoseconds_per_second, left % Nanoseconds_per_second};
                std::memcpy(reinterpret_cast<void *>(remaining), &rest, sizeof(rest));
            }
            return -EINTR;
        }
        wait_briefly(left);
    }
}
}
