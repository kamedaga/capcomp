#include <charconv>
#include "../extension.h"
#include "netlink.h"
#include <l4/util/util.h>
#include "timerfd.h"
#include "../guest.h"
#include "../task.h"
#include "lifecycle.h"
#include "identity.h"
#include "random.h"
#include "pipe.h"
#include "memfd.h"
#include "eventfd.h"
#include "epoll.h"
#include "drm.h"
#include "evdev.h"
#include "socket.h"
#include "socket_namespace.h"
#include "temporary.h"
#include "ram_files.h"
#include "terminal.h"
#include <l4/sys/vcon.h>
#include <l4/sys/kip.h>
#include <l4/sys/scheduler>
#include <l4/re/env>
#include <l4/sys/thread>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>

namespace Capcomp {

long write_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto description = thread.files->share(uint32_t(r.rdi));
    if (!description)
        return -EBADF;
    if (description->object->eventfd) {
        Io_vector vector{r.rsi, r.rdx};
        return transfer_eventfd(thread, *description, &vector, 1, r.rdx, true);
    }
    enter_state(State_domain::Files);
    if (description->object->netlink)
        return netlink_io(thread, r, description->object->netlink);
    if (description->object->ops)
        return description->object->ops->write(thread, r);
    auto kind = description->object->kind;
    if (kind == File_object::Kind::Timer_slack) {
        Process_guard guard;
        if ((description->flags & O_ACCMODE) == O_RDONLY) return -EACCES;
        char text[21];
        if (!r.rdx || r.rdx > sizeof(text)) return -EINVAL;
        if (!Guest_access(space).copy_in(text, r.rsi, r.rdx)) return -EFAULT;
        auto end = text + r.rdx;
        if (end[-1] == '\n') --end;
        uint64_t slack;
        auto result = std::from_chars(text, end, slack);
        if (result.ec != std::errc{} || result.ptr != end) return -EINVAL;
        for (auto t : thread.process->threads)
            if (!t->exited() && t->tid == description->object->inode) {
                t->timer_slack = slack ? slack : 50000;
                return r.rdx;
            }
        return -ESRCH;
    }
    if (kind == File_object::Kind::Null)
        return (description->flags & O_ACCMODE) == O_RDONLY ? -EBADF : long(std::min<uint64_t>(r.rdx, 0x7ffff000));
    if (!description->object->terminal && kind != File_object::Kind::Console && kind != File_object::Kind::Pipe_write
        && kind != File_object::Kind::Temporary && kind != File_object::Kind::Socket && kind != File_object::Kind::Memfd)
        return -EBADF;
    if ((description->object->temporary || description->object->terminal)
        && (__atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_RDONLY)
        return -EBADF;
    // 既定のlogへのフォールバックは、明示的な出力権限の不足を隠してしまう。
    if (!description->object->terminal && kind == File_object::Kind::Console && !description->object->console.is_valid())
        return -EACCES;
    if (r.rdx > LONG_MAX)
        return -EINVAL;
    if (!r.rdx)
        return 0;
    if (!space.readable(r.rsi, r.rdx))
        return -EFAULT;
    if (description->object->terminal)
        return terminal_write(thread, *description, r.rsi, r.rdx);
    Io_vector vector{r.rsi, r.rdx};
    if (kind == File_object::Kind::Memfd)
        return transfer_memfd(thread, *description, &vector, 1, r.rdx, true);
    if (kind == File_object::Kind::Socket)
        return transfer_socket(thread, *description, &vector, 1, r.rdx, true);
    if (kind == File_object::Kind::Pipe_write)
        return transfer_pipe(thread, *description, &vector, 1, r.rdx, true);
    if (kind == File_object::Kind::Temporary)
        return transfer_temporary(thread, *description, &vector, 1, r.rdx, true);
    size_t written = 0;
    while (written < r.rdx) {
        size_t chunk = r.rdx - written;
        if (chunk > L4_VCON_WRITE_SIZE)
            chunk = L4_VCON_WRITE_SIZE;
        long result = l4_vcon_write(description->object->console.cap(),
            reinterpret_cast<char const *>(r.rsi + written), chunk);
        if (result < 0)
            return written ? static_cast<long>(written) : -EIO;
        if (!result)
            break;
        written += result;
    }
    return static_cast<long>(written);
}

static long write_vector(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    // iovec自体もゲストのメモリであり、ネイティブABIのポインタとして盲目的に渡さない。
    auto description = thread.files->share(uint32_t(r.rdi));
    Registers part = r;
    part.rax = 1; // writev の各要素を write として渡す。
    part.rdx = 0;
    if (!description)
        return -EBADF;
    bool eventfd = description->object->kind == File_object::Kind::Eventfd;
    // 擬似ファイルでは長さ0のwriteにも意味がある。引数検査では発行しない。
    long result = eventfd || description->object->ops ? 0 : write_file(thread, part);
    if (result < 0)
        return result;
    if (r.rdx > 1024)
        return -EINVAL;
    if (!r.rdx)
        return 0;
    std::array<Io_vector, 1024> vectors;
    if (!Guest_access(space).copy_in(vectors.data(), r.rsi, r.rdx * sizeof(Io_vector)))
        return -EFAULT;
    uint64_t total = 0;
    for (uint64_t i = 0; i < r.rdx; ++i) {
        auto const &vector = vectors[i];
        if (vector.size > uint64_t(LONG_MAX) - total)
            return -EINVAL;
        total += vector.size;
        if (!eventfd && vector.size && !space.readable(vector.base, vector.size))
            return -EFAULT;
    }
    if (eventfd)
        return total ? transfer_eventfd(thread, *description, vectors.data(), r.rdx, total, true) : 0;
    if (description->object->kind == File_object::Kind::Memfd)
        return transfer_memfd(thread, *description, vectors.data(), r.rdx, total, true);
    if (description->object->kind == File_object::Kind::Socket)
        return transfer_socket(thread, *description, vectors.data(), r.rdx, total, true);
    if (description->object->pipe)
        return transfer_pipe(thread, *description, vectors.data(), r.rdx, total, true);
    if (description->object->temporary)
        return transfer_temporary(thread, *description, vectors.data(), r.rdx, total, true);
    long written = 0;
    for (uint64_t i = 0; i < r.rdx; ++i) {
        auto const &vector = vectors[i];
        part.rsi = vector.base;
        part.rdx = vector.size;
        // 端末IPC中にfdがclose・再利用されても、writev開始時の出力先を使い続ける。
        result = description->object->terminal
            ? terminal_write(thread, *description, vector.base, vector.size) : write_file(thread, part);
        if (result < 0)
            return written ? written : result;
        written += result;
        if (uint64_t(result) != vector.size)
            break;
    }
    return written;
}

// initから渡されたTask専用の作業ディレクトリ内で相対パスを解決する。
static long change_directory(Thread_state &thread, Registers const &r)
{
    std::string name;
    long result = path_at(thread, AT_FDCWD, r.rdi, name);
    if (result == -EISDIR) {
        thread.filesystem->cwd.clear();
        return 0;
    }
    if (result < 0) return result;
    if (!ram_path(thread, name)) return -ENOENT;
    std::shared_ptr<File_object> file;
    result = ram_open(thread, name, 0, 0, file);
    if (result < 0 && result != -EISDIR) return result;
    if (!file || file->kind != File_object::Kind::Directory) return -ENOTDIR;
    thread.filesystem->cwd = std::move(name);
    return 0;
}

static long current_directory(Thread_state &thread, Registers const &r)
{
    std::string path = "/" + thread.filesystem->cwd;
    size_t bytes = path.size() + 1;
    if (!r.rsi) return -EINVAL;
    if (r.rsi < bytes) return -ERANGE;
    if (!Guest_access(*thread.process->address_space).copy_out(r.rdi, path.c_str(), bytes))
        return -EFAULT;
    return bytes;
}

static long read_clock(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    // ScudoはMONOTONIC_COARSEの時刻0を解放済み（ゼロ化済み）の印に使う。
    // 粗い時計は通常の時計で代用し、サスペンドのない環境ではBOOTTIMEも単調時計に合わせる。
    constexpr unsigned Monotonic_raw = 4, Realtime_coarse = 5, Monotonic_coarse = 6, Boottime = 7;
    auto clock = r.rdi;
    if (clock == Realtime_coarse)
        clock = CLOCK_REALTIME;
    // KIP の時計は時刻合わせによる周波数補正を受けない。
    if (clock == Monotonic_raw || clock == Monotonic_coarse || clock == Boottime)
        clock = CLOCK_MONOTONIC;
    constexpr unsigned Thread_cpu = 3;
    if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC && clock != Thread_cpu)
        return -EINVAL;
    timespec now;
    if (clock != CLOCK_REALTIME) {
        l4_kernel_clock_t us;
        if (clock == Thread_cpu) {
            L4::Cap<L4::Thread> target(__atomic_load_n(&thread.native_thread, __ATOMIC_ACQUIRE));
            if (!target.is_valid() || l4_error(target->stats_time(&us)) < 0) return -EIO;
        } else
            us = l4_kip_clock(l4re_kip());
        now.tv_sec = us / 1000000;
        now.tv_nsec = us % 1000000 * 1000;
    } else if (clock_gettime(CLOCK_REALTIME, &now)) {
        return -EIO;
    }
    static_assert(sizeof(now) == 16);
    Guest_access access(space);
    return access.store(r.rsi, now) ? 0 : -EFAULT;
}

static long read_timeval(Address_space const &space, Registers const &r)
{
    timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now))
        return -EIO;
    Guest_access access(space);
    auto tv = r.rdi ? access.output(r.rdi, 16) : nullptr;
    auto tz = r.rsi ? access.output(r.rsi, 8) : nullptr;
    if ((r.rdi && !tv) || (r.rsi && !tz))
        return -EFAULT;
    int64_t values[] = {now.tv_sec, now.tv_nsec / 1000};
    if (r.rdi)
        std::memcpy(tv, values, sizeof(values));
    if (r.rsi) {
        // ゲストの時刻はUTCとして提供する。旧timezone ABIには夏時間を設定しない。
        int32_t timezone[2]{};
        std::memcpy(tz, timezone, sizeof(timezone));
    }
    return 0;
}

static long read_random(Guest_access const &access, Registers const &r)
{
    if (r.rdx & ~uint64_t(3))
        return -EINVAL;
    if (r.rsi > LONG_MAX)
        return -EFAULT;
    if (!r.rsi)
        return 0;
    auto dest = access.output(r.rdi, r.rsi);
    return dest ? hardware_random(dest, r.rsi) : -EFAULT;
}

static long memory_barrier(Address_space &space, Registers const &r)
{
    constexpr unsigned Private = 8, Register_private = 16;
    if (r.rsi)
        return -EINVAL;
    // ローカルのフェンスだけで成立するのは、全スレッドの実行先が同じCPUの場合だけ。
    l4_umword_t mask;
    bool single = cpu_mask(mask) == 0 && mask && !(mask & (mask - 1));
    if (!r.rdi)
        return single ? Private | Register_private : 0;
    if (!single)
        return -EINVAL;
    if (r.rdi == Register_private) {
        space.private_barrier = true;
        return 0;
    }
    if (r.rdi != Private)
        return -EINVAL;
    if (!space.private_barrier)
        return -EPERM;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return 0;
}

static long scheduler_call(Thread_state &thread, Registers const &r)
{
    bool priority = r.rax == 140 || r.rax == 141;
    if (priority && r.rdi != 0)
        return -EINVAL;
    int32_t id = priority ? r.rsi : r.rdi;
    auto target = &thread;
    if (id) {
        auto &threads = thread.process->threads;
        auto it = std::find_if(threads.begin(), threads.end(),
                               [id](auto t) { return !t->exited() && t->tid == uint32_t(id); });
        if (it == threads.end())
            return id < 0 ? -EINVAL : -ESRCH;
        target = *it;
    }
    // niceはゲストの論理値。nativeの優先度はLauncherが渡すscheduler proxyが決める。
    if (r.rax == 141) {
        int value = std::clamp(int32_t(r.rdx), -20, 19);
        // RLIMIT_NICEは下限のnice値を20から引いた値で表す。
        if (value < target->nice && uint64_t(20 - value) > thread.process->nice_limit[0])
            return -EACCES;
        target->nice = value;
        return 0;
    }
    if (r.rax == 140)
        return 20 - std::min(target->nice, target->inherited_nice);
    auto &space = *thread.process->address_space;
    auto &sched = target->scheduling_policy;
    if (r.rax == 145) return sched.policy;
    if (r.rax == 143)
        return Guest_access(space).copy_out(r.rsi, &sched.priority, sizeof(int32_t)) ? 0 : -EFAULT;
    if (r.rax == 142 || r.rax == 144) {
        int policy = r.rax == 142 ? sched.policy : int(r.rsi);
        int32_t value;
        if (!Guest_access(space).copy_in(&value, r.rax == 142 ? r.rsi : r.rdx, sizeof(value)))
            return -EFAULT;
        int base = policy & ~Scheduling_policy::Reset_on_fork;
        if (base != 0 && base != 1 && base != 2) return -EINVAL;
        if (base ? value < 1 || value > 99 : value != 0) return -EINVAL;
        if (!thread.process->allow_realtime &&
            ((base && (policy != sched.policy || value > sched.priority)) ||
             ((sched.policy & ~policy) & Scheduling_policy::Reset_on_fork)))
            return -EPERM;
        sched = {policy, value};
        return 0;
    }
    l4_umword_t mask;
    long result = cpu_mask(mask);
    if (result < 0)
        return result;
    if (r.rsi < sizeof(mask))
        return -EINVAL;
    if (!space.writable(r.rdx, sizeof(mask)))
        return -EFAULT;
    std::memcpy(reinterpret_cast<void *>(r.rdx), &mask, sizeof(mask));
    return sizeof(mask);
}

struct Override {
    Syscall call = nullptr;
    State_domain state = State_domain::Both;
};
static Override overrides[512];

bool try_read_time(Thread_state &thread, Registers &r)
{
    // filterは当該スレッドだけが設定し、設定後の命令列は不変。
    // 禁止された呼出しの処理は通常のdispatch_syscallに一元化する。
    if ((r.rax != 228 && r.rax != 96) || overrides[r.rax].call
        || !__atomic_load_n(&thread.time_entry_enabled, __ATOMIC_ACQUIRE)
        || thread.execution.fault_signal || (thread.filter && !permits(*thread.filter, r)))
        return false;
    auto &space = *thread.process->address_space;
    ++thread.counters.calls;
    r.rax = r.rax == 228 ? read_clock(thread, r) : read_timeval(space, r);
    return true;
}

void register_syscall(unsigned number, Syscall handler, State_domain state)
{
    if (number >= std::size(overrides) || !handler || overrides[number].call)
        fail("Invalid or duplicate syscall override", number);
    if (state != State_domain::Both && state != State_domain::Files && state != State_domain::Running)
        fail("Invalid syscall state", number);
    overrides[number] = {handler, state};
    if (number == 39) override_getpid = true;
    if (number == 186) override_gettid = true;
}

long dispatch_syscall(Registers &r, Thread_state &thread)
{
    ++thread.counters.calls;
    if (thread.filter && !permits(*thread.filter, r)) {
        lock_both_domains();
        std::printf("[linux-comp] Seccomp denied syscall %lu\n", r.rax);
        thread.process->termination_signal = 31; // SIGSYS
        exit_thread(thread, 128 + 31, true);
        return -EPERM;
    }
    if (r.rax < std::size(overrides) && overrides[r.rax].call) {
        auto &operation = overrides[r.rax];
        enter_state(operation.state);
        return operation.call(thread, r);
    }
    return linux_syscall(thread, r);
}

static long control_call(Thread_state &thread, Registers &r)
{
    lock_both_domains();
    auto &space = *thread.process->address_space;
    auto &counters = thread.counters;
    switch (r.rax) {
    case 28: // madvise
        return advise_memory(thread, r);
    case 149: // mlock
    case 150: // munlock
        return lock_memory(thread, r, r.rax == 149);
    case 302: // prlimit64
        if (r.rsi != 7) return -ENOSYS;
        if (r.rdi && r.rdi != thread.process->pid) return -ESRCH;
        [[fallthrough]];
    case 160: // setrlimit
    case 97: { // getrlimit
        if (r.rax == 302 || r.rdi == 7) {
            auto &process = *thread.process;
            uint64_t previous[] = {thread.files->limit, process.nofile_hard};
            auto input = r.rax == 302 ? r.rdx : r.rax == 160 ? r.rsi : 0;
            auto output = r.rax == 302 ? r.r10 : r.rax == 97 ? r.rsi : 0;
            if (r.rax != 302 && !r.rsi) return -EFAULT;
            Guest_access access(space);
            if (input) {
                uint64_t next[2];
                if (!access.copy_in(next, input, sizeof(next))) return -EFAULT;
                if (next[0] > next[1]) return -EINVAL;
                if (next[1] > process.nofile_hard) return -EPERM;
                process.nofile_hard = next[1];
                for (auto peer : process.threads)
                    if (peer->files) peer->files->limit = next[0];
            }
            if (output && !access.copy_out(output, previous, sizeof(previous))) return -EFAULT;
            return 0;
        }
        if (r.rdi == 8 || r.rdi == 13) { // RLIMIT_MEMLOCK / RLIMIT_NICE
            auto &limits = r.rdi == 8 ? thread.process->memlock : thread.process->nice_limit;
            if (r.rax == 160) {
                if (!space.readable(r.rsi, sizeof(limits))) return -EFAULT;
                uint64_t values[2];
                memcpy(values, reinterpret_cast<void *>(r.rsi), sizeof(values));
                if (values[0] > values[1]) return -EINVAL;
                if (values[1] > limits[1]) return -EPERM;
                memcpy(limits, values, sizeof(values));
            } else {
                if (!space.writable(r.rsi, sizeof(limits))) return -EFAULT;
                memcpy(reinterpret_cast<void *>(r.rsi), limits, sizeof(limits));
            }
            return 0;
        }
        if (r.rax == 160) return -EINVAL;
        // pthread_getattr_npは主スレッドのスタック下限をこの値とmapsから求める。
        uint64_t limit;
        switch (r.rdi) {
        case 2: limit = UINT64_MAX; break; // RLIMIT_DATA に独立した上限はない
        case 6: limit = UINT64_MAX; break; // RLIMIT_NPROC の UID 別制限は設けていない
        case 3: limit = space.info.stack_limit; break;
        default: return -EINVAL;
        }
        uint64_t limits[] = {limit, limit};
        if (!space.writable(r.rsi, sizeof(limits)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rsi), limits, sizeof(limits));
        return 0;
    }
    case 125: case 126: // capget, capset
    case 105: case 106: // setuid, setgid
    case 113: case 114: // setreuid, setregid
    case 116: // setgroups
    case 117: // setresuid
    case 119: // setresgid
        return identity_call(thread, r);
    case 56: // clone
    case 57: // fork
    case 58: // vfork
        return clone_process(thread, r);
    case 61: // wait4
        ++counters.waits;
        return wait_child(thread, r);
    case 59: // execve
        return exec_process(thread, r);
    case 62: // kill
    case 200: // tkill
    case 234: // tgkill
        return send_signal(thread, r);
    case 109: // setpgid
    case 111: // getpgrp
    case 112: // setsid
    case 121: // getpgid
    case 124: // getsid
        return process_group_call(thread, r);
    case 247: // waitid
        ++counters.waitids;
        return wait_child_id(thread, r);
    case 13: // rt_sigaction
    case 14: // rt_sigprocmask
    case 34: // pause
    case 127: // rt_sigpending
    case 128: // rt_sigtimedwait
    case 130: // rt_sigsuspend
    case 131: // sigaltstack
        ++counters.signals;
        return signal_call(thread, r);
    case 15: // rt_sigreturn
        ++counters.signals;
        return restore_signal(thread, r);
    case 77: // ftruncate
        return truncate_memfd(thread, r);
    case 18: { // pwrite64
        auto file = thread.files->share(uint32_t(r.rdi));
        if (!file)
            return -EBADF;
        if (file->object->kind == File_object::Kind::Eventfd)
            return -ESPIPE;
        if (file->object->kind != File_object::Kind::Memfd)
            return -EOPNOTSUPP;
        if (r.r10 > INT64_MAX || r.rdx > LONG_MAX)
            return -EINVAL;
        if (r.rdx && !space.readable(r.rsi, r.rdx))
            return -EFAULT;
        Io_vector vector{r.rsi, r.rdx};
        size_t position = r.r10;
        return transfer_memfd(thread, *file, &vector, 1, r.rdx, true, &position);
    }
    case 324: // membarrier
        return memory_barrier(space, r);
    case 140: // getpriority(PRIO_PROCESS)
    case 141: // setpriority(PRIO_PROCESS)
    case 142: // sched_setparam
    case 144: // sched_setscheduler
    case 143: // sched_getparam
    case 145: // sched_getscheduler
    case 204: // sched_getaffinity
        return scheduler_call(thread, r);
    case 25: // mremap
        return remap_memory(thread, r);
    case 157: // prctl
        return process_control(thread, r);
    case 60: // exit
    case 231: // exit_group
        exit_thread(thread, r.rdi & 255, r.rax == 231);
        return 0;
    default:
        // Linux番号をそのままFiascoへ渡すと、全く別のカーネル操作になる。
        // 配布済みバイナリの失敗原因を特定できるよう、未対応番号の初回だけを診断へ残す。
        if (r.rax < 512) {
            static unsigned char logged[512 / 8]{};
            unsigned char mask = static_cast<unsigned char>(1U << (r.rax & 7));
            if (!(__atomic_fetch_or(&logged[r.rax >> 3], mask, __ATOMIC_RELAXED) & mask))
                std::printf("[linux-comp] Unsupported Linux syscall: number=%llu\n",
                            static_cast<unsigned long long>(r.rax));
        } else {
            std::printf("[linux-comp] Unsupported Linux syscall: number=%llu\n",
                        static_cast<unsigned long long>(r.rax));
        }
        return -ENOSYS;
    }
}

static long file_call(Thread_state &thread, Registers &r)
{
    enter_state(State_domain::Files);
    auto &counters = thread.counters;
    if (r.rax == 19 || r.rax == 20 || (r.rax >= 42 && r.rax <= 55 && r.rax != 53) || r.rax == 288) {
        auto file = thread.files->get(r.rdi);
        if (file && file->object->netlink) return netlink_io(thread, r, file->object->netlink);
        // Socket writev/readv preserve datagram boundaries, including Netlink.
        if (file && file->object->ops &&
            (r.rax >= 42 || (file->object->ops->mode() & 0170000) == 0140000)) {
            auto ops = file->object->ops;
            return ops->socket_call(thread, r);
        }
    }
    switch (r.rax) {
    case 7: // poll
    case 271: // ppoll
        return poll_files(thread, r);
    case 54: // setsockopt
    case 55: // getsockopt
        return unix_socket_option(thread, r);
    case 73: { // flock
        if (!thread.files->get(r.rdi)) return -EBADF;
        auto file = thread.files->share(unsigned(r.rdi));
        for (;;) {
            long result = lock_temporary(*file, r.rsi);
            if (result != -EAGAIN || (r.rsi & 4)) return result;
            if (signal_ready(thread) || thread.process->group_exiting) return -EINTR;
            unlock_state();
            l4_sleep(1);
            lock_state();
        }
    }
    case 32: // dup
    case 33: // dup2
    case 72: // fcntl
    case 292: // dup3
        return control_fd(thread, r);
    case 41: // socket
        if (r.rdi == 16) return create_netlink(thread, r);
        return create_unix_socket(thread, r);
    case 42: // connect
        return connect_unix_socket(thread, r);
    case 43: // accept
    case 288: // accept4
        return accept_unix_socket(thread, r);
    case 44: // sendto
        return socket_address_io(thread, r, true);
    case 45: // recvfrom
        return socket_address_io(thread, r, false);
    case 48: // shutdown
        return shutdown_socket(thread, r);
    case 49: // bind
        return bind_unix_socket(thread, r);
    case 50: // listen
        return listen_unix_socket(thread, r);
    case 51: // getsockname
        return name_unix_socket(thread, r, false);
    case 52: // getpeername
        return name_unix_socket(thread, r, true);
    case 53: // socketpair
        return create_socketpair(thread, r);
    case 46: // sendmsg
        return socket_message(thread, r, true);
    case 47: // recvmsg
        return socket_message(thread, r, false);
    case 22: // pipe
    case 293: // pipe2
        return create_pipe(thread, r);
    case 79: // getcwd
        return current_directory(thread, r);
    case 80: // chdir
        return change_directory(thread, r);
    case 217: // getdents64
        return read_directory(thread, r);
    case 213: // epoll_create
    case 291: // epoll_create1
        return create_epoll(thread, r);
    case 233: // epoll_ctl
        return control_epoll(thread, r);
    case 253: // inotify_init
    case 254: // inotify_add_watch
    case 255: // inotify_rm_watch
    case 294: // inotify_init1
        return inotify_call(thread, r);
    case 283: // timerfd_create
    case 287: // timerfd_gettime
    case 286: // timerfd_settime
        return timer_call(thread, r);
    case 284: // eventfd
    case 290: // eventfd2
        return create_eventfd(thread, r);
    case 319: // memfd_create
        return create_memfd(thread, r);
    case 95: { // umask
        uint32_t old = thread.filesystem->umask;
        thread.filesystem->umask = r.rdi & 0777;
        return old;
    }
    case 2: // open
    case 257: // openat
        return open_file(thread, r);
    case 3: // close
        ++counters.closes;
        return close_file(thread, r.rdi);
    case 5: // fstat
        ++counters.stats;
        return stat_file(thread, r);
    case 4: // stat
    case 6: // lstat
        ++counters.stats;
        return stat_path(thread, r);
    case 21: // access
        return access_file(thread, r);
    case 262: // newfstatat
    case 332: // statx
        ++counters.stats;
        return stat_at(thread, r);
    case 269: // faccessat
        return access_at(thread, r);
    case 137: // statfs
    case 138: // fstatfs
        return statfs_file(thread, r);
    case 8: // lseek
        ++counters.seeks;
        return seek_file(thread, r);
    case 17: // pread64
        ++counters.preads;
        return pread_file(thread, r);
    case 19: // readv
        ++counters.readvs;
        return read_vector(thread, r);
    case 20: // writev
        ++counters.writevs;
        return write_vector(thread, r);
    case 89: // readlink
    case 267: // readlinkat
        return read_link(thread, r);
    case 74: // fsync
    case 75: // fdatasync
    case 93: // fchown
    case 91: { // fchmod
        auto file = thread.files->get(uint32_t(r.rdi));
        if (!file || (file->flags & Linux_o_path)) return -EBADF;
        if (r.rax == 93 && file->object->ops) return file->object->ops->chown(r.rsi, r.rdx);
        if (!file->object->ram_attrs) return -EOPNOTSUPP;
        // RAM上への書込みは完了済みで、永続化先はない。
        if (r.rax == 74 || r.rax == 75) return 0;
        long result = refresh_dirs(*thread.filesystem);
        if (result < 0) return result;
        if (r.rax == 93)
            result = ram_chown(thread, *file->object, r.rsi, r.rdx);
        else {
            auto &mode = file->object->ram_attrs->mode;
            mode = (mode & 0170000) | (r.rsi & 07777);
        }
        return result < 0 ? result : publish_dirs(*thread.filesystem);
    }
    case 188: case 189: case 190: // setxattr
    case 191: case 192: case 193: // getxattr
    case 197: case 198: case 199: // removexattr
        return file_xattr(thread, r);
    case 82: // rename
    case 264: // renameat
    case 316: // renameat2
    case 87: // unlink
    case 263: // unlinkat
    case 90: // chmod
    case 92: // chown
    case 260: // fchownat
    case 268: // fchmodat
    case 84: // rmdir
    case 83: // mkdir
    case 258: // mkdirat
        return change_path(thread, r);
    default:
        return control_call(thread, r);
    }
}

long linux_syscall(Thread_state &thread, Registers &r)
{
    auto &space = *thread.process->address_space;
    auto &counters = thread.counters;
    switch (r.rax) {
    case 0: // read
        ++counters.reads;
        return read_file(thread, r);
    case 1: // write
        ++counters.writes;
        return write_file(thread, r);
    case 63: { // uname
        static constexpr char names[6][65] = {"Linux", "capcomp", "6.1.0-capcomp", "#1", "x86_64", "(none)"};
        return Guest_access(space).store(r.rdi, names) ? 0 : -EFAULT;
    }
    case 27: // mincore
        return with_guest_memory(space, [&](auto &access) { return memory_residency(space, access, r); });
    case 102: case 104: // getuid, getgid
    case 107: case 108: // geteuid, getegid
    case 115: case 118: case 120: // getgroups, getresuid, getresgid
        return identity_call(thread, r);
    case 39: // getpid
        return thread.process->pid;
    case 35: // nanosleep
    case 230: // clock_nanosleep
        enter_state(State_domain::Process);
        return sleep_call(thread, r);
    case 202: // futex
        ++counters.futexes;
        return futex_call(thread, r);
    case 24: // sched_yield
        unlock_state();
        sched_yield();
        lock_state();
        return 0;
    case 228: // clock_gettime
        return read_clock(thread, r);
    case 96: // gettimeofday
        return read_timeval(space, r);
    case 318: // getrandom
        return with_guest_memory(space, [&](auto &access) { return read_random(access, r); });
    case 323: // userfaultfd
        // ゲストへのページフォールト委譲は提供しない。ARTは通常のGCへ切り替える。
        return -EOPNOTSUPP;
    case 146: // sched_get_priority_max
    case 147: // sched_get_priority_min
        switch (int(r.rdi)) {
        case 1: case 2: return r.rax == 146 ? 99 : 1;
        case 0: case 3: case 5: case 6: return 0;
        default: return -EINVAL;
        }
    case 110: // getppid
        // CLONE_VM では同一 Task の親が並行して養子縁組を行う。
        if (thread.process->parent_record) enter_state(State_domain::Process);
        return parent_pid(*thread.process);
    case 16: { // ioctl
        ++counters.ioctls;
        auto args = r;
        args.rsi = uint32_t(r.rsi);
        // モジュールは取得した open を保持し、デバイス自身のロックで処理する。
        // VFS 内蔵の ioctl は Files を取得した後に FD の対応を確定する。
        auto file = thread.files->share(uint32_t(r.rdi));
        if (!file) return -EBADF;
        if (!file->object->ops) {
            enter_state(State_domain::Files);
            file = thread.files->share(uint32_t(r.rdi));
            if (!file) return -EBADF;
        }
        if (file->object->ops)
            return file->object->ops->ioctl(thread, *file, args);
        if (file->object->evdev)
            return file->object->evdev->ioctl(thread, args);
        if (file->object->drm)
            return drm_ioctl(thread, args);
        Process_guard guard;
        return terminal_ioctl(thread, args);
    }
    case 232: // epoll_wait
    case 281: // epoll_pwait
        if (r.rax == 281 && r.r8) lock_both_domains();
        return wait_epoll(thread, r);
    case 9: // mmap
        enter_state(r.r10 & MAP_ANONYMOUS ? State_domain::Maps : State_domain::Both);
        ++counters.mmaps;
        return map_memory(thread, r);
    case 26: // msync
        enter_state(State_domain::Maps);
        return sync_memory(thread, r);
    case 10: // mprotect
        enter_state(State_domain::Maps);
        ++counters.mprotects;
        return protect_memory(thread, r);
    case 11: // munmap
        enter_state(State_domain::Maps);
        ++counters.munmaps;
        return unmap_memory(thread, r);
    case 158: // arch_prctl
        ++counters.arch_prctls;
        return arch_prctl(thread, r);
    case 186: // gettid
        // LinuxのTIDはnativeのCapability selectorやpthread識別子とは別物。
        return thread.tid;
    case 218: // set_tid_address
        ++counters.tid_sets;
        thread.clear_child_tid = r.rdi;
        return thread.tid;
    default:
        return file_call(thread, r);
    }
}
}
