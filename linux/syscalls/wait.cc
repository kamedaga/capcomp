#include "timerfd.h"
#include "control.h"
#include "pipe.h"
#include "eventfd.h"
#include "socket_namespace.h"
#include <cstdio>
#include <l4/re/env>
#include "epoll.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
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
    wait_state_change_until(deadline);
}

unsigned poll_events(Thread_state &thread, File_description *description,
                     std::shared_ptr<File_ops> &busy)
{
    if (!description)
        return Poll_invalid;
    auto const &file = *description->object;
    if (readiness_source(*description))
        return poll_readiness(*description, busy);
    if (file.epoll)
        return epoll_events(*file.epoll, busy);
    if (file.terminal) {
        Family_lock lock(*thread.process->family);
        auto &tty = lock.get().terminal;
        bool readable = (tty.attributes.local & Canonical_input ? tty.ready : tty.used) || tty.eof;
        return (readable ? Poll_readable : 0) | Poll_writable;
    }
    if (file.kind == File_object::Kind::Regular || file.kind == File_object::Kind::Memfd || file.temporary)
        return Poll_readable | Poll_writable;
    if (file.kind == File_object::Kind::Console)
        return file.console.is_valid() ? Poll_writable : Poll_error;
    return 0;
}
}

static long poll_until(Thread_state &thread, Registers const &r, int64_t deadline)
{
    if (r.rsi > Max_poll_fds)
        return -EINVAL;
    auto &space = *thread.process->address_space;
    size_t size = r.rsi * sizeof(Poll_fd);
    std::array<Poll_fd, Max_poll_fds> fds;
    if (size && (!space.writable(r.rdi, size) || !Guest_access(space).copy_in(fds.data(), r.rdi, size)))
        return -EFAULT;

    struct Subscription {
        std::shared_ptr<File_description> file;
        Readiness_source *source = nullptr;
        std::unique_ptr<Readiness_wait> wait;
    };
    // 端末と epoll 自体の監視は、ほかの状態変更と共通の通知を使う。
    // それ以外はこの poll が登録した監視元とシグナルだけで起床する。
    Wait_queue events_changed;
    std::vector<Subscription> subscriptions;
    bool global = false;
    for (;;) {
        std::shared_ptr<File_ops> busy;
        bool needs_global = false;
        int64_t wake = deadline;
        long ready = 0;
        for (size_t i = 0; i < r.rsi; ++i) {
            auto &fd = fds[i];
            fd.returned = 0;
            if (fd.fd < 0)
                continue;
            auto file = thread.files->get(fd.fd);
            if (file && (file->object->epoll || file->object->terminal))
                needs_global = true;
            unsigned events = poll_events(thread, file, busy);
            if (busy) break;
            fd.returned = events & (uint16_t(fd.events) | Poll_error | Poll_hangup | Poll_invalid);
            if (fd.returned)
                ++ready;
        }
        if (busy) {
            State_release release;
            std::lock_guard wait(*busy->event_mutex());
            continue;
        }
        if (ready || now_ns(CLOCK_MONOTONIC) >= deadline) {
            // 待機中にcloseやmunmapが行われた可能性もある。返却時のguest範囲をもう一度確認する。
            Guest_access access(space);
            auto dest = static_cast<unsigned char *>(access.output(r.rdi, size));
            if (size && !dest)
                return -EFAULT;
            for (size_t i = 0; i < r.rsi; ++i) {
                auto output = dest + i * sizeof(Poll_fd) + offsetof(Poll_fd, returned);
                std::memcpy(output, &fds[i].returned, sizeof(fds[i].returned));
            }
            return ready;
        }
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        if (needs_global != global) {
            subscriptions.clear();
            global = needs_global;
        }
        if (subscriptions.empty())
            subscriptions.resize(r.rsi);
        bool changed = false;
        for (size_t i = 0; i < r.rsi; ++i) {
            uint32_t fd = fds[i].fd;
            auto file = thread.files->share(fd);
            auto source = file ? readiness_source(*file) : nullptr;
            if (file && file->object->timer && (fds[i].events & Ready_read))
                wake = std::min(wake, file->object->timer->deadline);
            if (file && file->object->ops)
                if (auto interval = file->object->ops->poll_interval_ns())
                    wake = std::min(wake, now_ns(CLOCK_MONOTONIC) + interval);
            auto &subscription = subscriptions[i];
            if (subscription.file == file && subscription.source == source)
                continue;
            subscription.wait.reset();
            subscription.file = std::move(file);
            subscription.source = source;
            if (source) {
                subscription.wait = std::make_unique<Readiness_wait>(*source, global ? nullptr : &events_changed);
                long result = subscription.wait->start();
                if (result < 0)
                    return result;
            }
            changed = true;
        }
        // 登録前に到着したデータも、待機を開始する前に再確認する。
        if (changed)
            continue;
        if (wake == INT64_MAX) {
            if (global) wait_state_change();
            else events_changed.wait(thread);
        } else {
            int64_t left = std::min(wake - now_ns(CLOCK_MONOTONIC), 86400 * Nanoseconds_per_second);
            if (left <= 0)
                continue;
            int64_t until = now_ns(CLOCK_REALTIME) + left;
            timespec timeout{until / Nanoseconds_per_second, until % Nanoseconds_per_second};
            if (global) wait_state_change_until(timeout);
            else events_changed.wait(thread, &timeout);
        }
    }
}

long poll_files(Thread_state &thread, Registers const &r)
{
    int64_t now = now_ns(CLOCK_MONOTONIC);
    if (r.rax != 271) {
        int32_t timeout = r.rdx;
        return poll_until(thread, r, timeout < 0 ? INT64_MAX : now + int64_t(timeout) * Nanoseconds_per_millisecond);
    }
    // Bionicのpollはppoll経由。既存の準備状態の判定を共用する。
    auto &space = *thread.process->address_space;
    int64_t deadline = INT64_MAX;
    if (r.rdx) {
        Time time;
        if (!space.writable(r.rdx, sizeof(time)) || !Guest_access(space).load(r.rdx, time))
            return -EFAULT;
        if (time.seconds < 0 || time.nanoseconds < 0 || time.nanoseconds >= Nanoseconds_per_second)
            return -EINVAL;
        if (time.seconds <= (INT64_MAX - now - time.nanoseconds) / Nanoseconds_per_second)
            deadline = now + time.seconds * Nanoseconds_per_second + time.nanoseconds;
    }
    uint64_t old_mask = thread.signal_mask;
    if (r.r10) {
        if (r.r8 != sizeof(uint64_t))
            return -EINVAL;
        if (!Guest_access(space).load(r.r10, thread.signal_mask))
            return -EFAULT;
        thread.signal_mask &= ~((uint64_t(1) << 8) | (uint64_t(1) << 18)); // SIGKILL/SIGSTOP
    }
    long result = poll_until(thread, r, deadline);
    if (r.r10) {
        if (result == -EINTR && signal_ready(thread)) {
            // 一時maskで配送し、handlerから復帰するときに元のmaskへ戻す。
            thread.saved_signal_mask = old_mask;
            thread.restore_signal_mask = true;
        } else
            thread.signal_mask = old_mask;
    }
    if (r.rdx && (result >= 0 || result == -EINTR)) {
        int64_t remaining = std::max<int64_t>(0, deadline - now_ns(CLOCK_MONOTONIC));
        Time time{remaining / Nanoseconds_per_second, remaining % Nanoseconds_per_second};
        if (!Guest_access(space).store(r.rdx, time) && result >= 0)
            return -EFAULT;
    }
    return result;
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
    Time time;
    if (!Guest_access(space).load(request, time) || (remaining && !space.writable(remaining, sizeof(Time))))
        return -EFAULT;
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
                Time rest{left / Nanoseconds_per_second, left % Nanoseconds_per_second};
                if (!Guest_access(space).store(remaining, rest))
                    return -EFAULT;
            }
            return -EINTR;
        }
        wait_briefly(left);
    }
}
}
