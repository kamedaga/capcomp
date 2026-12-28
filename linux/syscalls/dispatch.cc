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
#include <l4/sys/scheduler>
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {

long write_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto description = thread.files->share(uint32_t(r.rdi));
    if (!description)
        return -EBADF;
    if (description->object->ops)
        return description->object->ops->write(thread, r);
    auto kind = description->object->kind;
    if (kind == File_object::Kind::Timer_slack) {
        // 現在のタイマーは通常値だけを扱う。異なる遅延の指定は拒否する。
        if ((description->flags & O_ACCMODE) == O_RDONLY)
            return -EACCES;
        auto const &threads = thread.process->threads;
        if (std::none_of(threads.begin(), threads.end(), [&](auto t) {
                return !t->exited && t->tid == description->object->inode;
            }))
            return -ESRCH;
        if (r.rdx != 5 && r.rdx != 6)
            return -EINVAL;
        if (!space.readable(r.rsi, r.rdx))
            return -EFAULT;
        return std::memcmp(reinterpret_cast<void const *>(r.rsi), "50000\n", r.rdx) ? -EOPNOTSUPP : long(r.rdx);
    }
    if (kind == File_object::Kind::Null)
        return (description->flags & O_ACCMODE) == O_RDONLY ? -EBADF : long(std::min<uint64_t>(r.rdx, 0x7ffff000));
    if (kind == File_object::Kind::Eventfd) {
        Io_vector vector{r.rsi, r.rdx};
        return transfer_eventfd(thread, *description, &vector, 1, r.rdx, true);
    }
    if (!description->object->terminal && kind != File_object::Kind::Console && kind != File_object::Kind::Pipe_write
        && kind != File_object::Kind::Temporary && kind != File_object::Kind::Socket && kind != File_object::Kind::Memfd)
        return -EBADF;
    if ((description->object->temporary || description->object->terminal)
        && (__atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_RDONLY)
        return -EBADF;
    // 既定のlogへのフォールバックは、明示的な出力権限の不足を隠してしまう。
    if (kind == File_object::Kind::Console && !description->object->console.is_valid())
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
        return transfer_temporary(*description, &vector, 1, r.rdx, true);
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
    if (!space.readable(r.rsi, r.rdx * sizeof(Io_vector)))
        return -EFAULT;
    std::array<Io_vector, 1024> vectors;
    std::memcpy(vectors.data(), reinterpret_cast<void const *>(r.rsi), r.rdx * sizeof(Io_vector));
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
        return transfer_temporary(*description, vectors.data(), r.rdx, total, true);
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
    if (!thread.process->address_space->writable(r.rdi, bytes)) return -EFAULT;
    std::memcpy(reinterpret_cast<void *>(r.rdi), path.c_str(), bytes);
    return bytes;
}

static long read_clock(Address_space &space, Registers const &r)
{
    // ScudoはMONOTONIC_COARSEの時刻0を解放済み（ゼロ化済み）の印に使う。
    // 粗い時計は通常の時計で代用し、サスペンドのない環境ではBOOTTIMEも単調時計に合わせる。
    constexpr unsigned Realtime_coarse = 5, Monotonic_coarse = 6, Boottime = 7;
    auto clock = r.rdi;
    if (clock == Realtime_coarse)
        clock = CLOCK_REALTIME;
    if (clock == Monotonic_coarse || clock == Boottime)
        clock = CLOCK_MONOTONIC;
    if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
        return -EINVAL;
    if (!space.writable(r.rsi, 2 * sizeof(int64_t)))
        return -EFAULT;
    timespec now;
    if (clock_gettime(clock, &now))
        return -EIO;
    int64_t values[] = {now.tv_sec, now.tv_nsec};
    std::memcpy(reinterpret_cast<void *>(r.rsi), values, sizeof(values));
    return 0;
}

static long read_timeval(Address_space &space, Registers const &r)
{
    if ((r.rdi && !space.writable(r.rdi, 16)) || (r.rsi && !space.writable(r.rsi, 8)))
        return -EFAULT;
    timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now))
        return -EIO;
    int64_t values[] = {now.tv_sec, now.tv_nsec / 1000};
    if (r.rdi)
        std::memcpy(reinterpret_cast<void *>(r.rdi), values, sizeof(values));
    if (r.rsi) {
        // ゲストの時刻はUTCとして提供する。旧timezone ABIには夏時間を設定しない。
        int32_t timezone[2]{};
        std::memcpy(reinterpret_cast<void *>(r.rsi), timezone, sizeof(timezone));
    }
    return 0;
}

static long read_random(Address_space &space, Registers const &r)
{
    if (r.rdx & ~uint64_t(3))
        return -EINVAL;
    if (r.rsi > LONG_MAX || (r.rsi && !space.writable(r.rdi, r.rsi)))
        return -EFAULT;
    if (!r.rsi)
        return 0;
    return hardware_random(reinterpret_cast<void *>(r.rdi), r.rsi);
}

long cpu_mask(l4_umword_t &mask)
{
    auto scheduler = L4Re::Env::env()->scheduler();
    if (!scheduler.is_valid())
        return -EACCES;
    auto cpus = l4_sched_cpu_set(0, 0);
    l4_umword_t limit = 0;
    if (l4_error(scheduler->info(&limit, &cpus)) < 0)
        return -EIO;
    if (limit > sizeof(mask) * 8)
        return -EOPNOTSUPP;
    mask = cpus.map;
    return 0;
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
                               [id](auto t) { return !t->exited && t->tid == uint32_t(id); });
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
        return 20 - target->nice;
    auto &space = *thread.process->address_space;
    if (r.rax == 144) {
        // リアルタイム優先度は付与されていない。通常ポリシーへの復帰だけ受け付ける。
        if (!space.readable(r.rdx, sizeof(int32_t))) return -EFAULT;
        int32_t value;
        std::memcpy(&value, reinterpret_cast<void *>(r.rdx), sizeof(value));
        int policy = int(r.rsi) & ~0x40000000;
        if (policy == 1 || policy == 2)
            return value >= 1 && value <= 99 ? -EPERM : -EINVAL;
        return !policy && !value ? 0 : -EINVAL;
    }
    if (r.rax == 145)
        return 0; // SCHED_OTHER
    if (r.rax == 143) {
        if (!space.writable(r.rsi, sizeof(int32_t)))
            return -EFAULT;
        int32_t priority = 0;
        std::memcpy(reinterpret_cast<void *>(r.rsi), &priority, sizeof(priority));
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

static Syscall overrides[512];

void register_syscall(unsigned number, Syscall handler)
{
    if (number >= std::size(overrides) || !handler || overrides[number])
        fail("Invalid or duplicate syscall override", number);
    overrides[number] = handler;
}

static long dispatch_locked(Registers &r, Thread_state &thread)
{
    ++thread.process->counters.calls;
    if (thread.filter && !permits(*thread.filter, r.rax)) {
        std::printf("[linux-comp] Seccomp denied syscall %lu\n", r.rax);
        thread.process->termination_signal = 31; // SIGSYS
        exit_thread(thread, 128 + 31, true);
        return -EPERM;
    }
    if (r.rax < std::size(overrides) && overrides[r.rax])
        return overrides[r.rax](thread, r);
    return linux_syscall(thread, r);
}

long linux_syscall(Thread_state &thread, Registers &r)
{
    auto &space = *thread.process->address_space;
    auto &counters = thread.process->counters;
    if (r.rax <= 1 || r.rax == 19 || r.rax == 20 || (r.rax >= 42 && r.rax <= 55 && r.rax != 53) || r.rax == 288) {
        auto file = thread.files->get(r.rdi);
        if (file && file->object->netlink) return netlink_io(thread, r, file->object->netlink);
        if (file && file->object->ops && r.rax >= 42) {
            auto ops = file->object->ops;
            return ops->socket_call(thread, r);
        }
    }
    switch (r.rax) {
    case 63: { // uname
        static constexpr char names[6][65] = {"Linux", "capcomp", "6.1.0-capcomp", "#1", "x86_64", "(none)"};
        if (!space.writable(r.rdi, sizeof(names)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rdi), names, sizeof(names));
        return 0;
    }
    case 27: // mincore
        return memory_residency(thread, r);
    case 28: // madvise
        return advise_memory(thread, r);
    case 149: // mlock
    case 150: // munlock
        return lock_memory(thread, r, r.rax == 149);
    case 160: // setrlimit
    case 97: { // getrlimit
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
        if (r.rdi != 3 && r.rdi != 7)
            return -EINVAL;
        uint64_t limit = r.rdi == 3 ? space.info.stack_limit : thread.files->limit;
        uint64_t limits[] = {limit, limit};
        if (!space.writable(r.rsi, sizeof(limits)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rsi), limits, sizeof(limits));
        return 0;
    }
    case 54: // setsockopt
    case 55: // getsockopt
        return unix_socket_option(thread, r);
    case 125: case 126: // capget, capset
    case 102: case 104: // getuid, getgid
    case 107: case 108: // geteuid, getegid
    case 105: case 106: // setuid, setgid
    case 113: case 114: // setreuid, setregid
    case 115: case 116: // getgroups, setgroups
    case 117: case 118: // setresuid, getresuid
    case 119: case 120: // setresgid, getresgid
        return identity_call(thread, r);
    case 39: // getpid
        return thread.process->pid;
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
    case 7: // poll
    case 271: // ppoll
        return poll_files(thread, r);
    case 35: // nanosleep
    case 230: // clock_nanosleep
        return sleep_call(thread, r);
    case 109: // setpgid
    case 111: // getpgrp
    case 112: // setsid
    case 121: // getpgid
    case 124: // getsid
        return process_group_call(thread, r);
    case 73: { // flock
        if (!thread.files->get(r.rdi)) return -EBADF;
        auto file = thread.files->share(unsigned(r.rdi));
        for (;;) {
            long result = lock_temporary(*file, r.rsi);
            if (result != -EAGAIN || (r.rsi & 4)) return result;
            if (signal_ready(thread) || thread.process->group_exiting) return -EINTR;
            runtime_unlock();
            l4_sleep(1);
            runtime_lock();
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
    case 202: // futex
        ++counters.futexes;
        return futex_call(thread, r);
    case 24: // sched_yield
        runtime_unlock();
        sched_yield();
        runtime_lock();
        return 0;
    case 228: // clock_gettime
        return read_clock(space, r);
    case 96: // gettimeofday
        return read_timeval(space, r);
    case 217: // getdents64
        return read_directory(thread, r);
    case 213: // epoll_create
    case 291: // epoll_create1
        return create_epoll(thread, r);
    case 233: // epoll_ctl
        return control_epoll(thread, r);
    case 232: // epoll_wait
    case 281: // epoll_pwait
        return wait_epoll(thread, r);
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
    case 77: // ftruncate
        return truncate_memfd(thread, r);
    case 18: { // pwrite64
        auto file = thread.files->get(uint32_t(r.rdi));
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
    case 318: // getrandom
        return read_random(space, r);
    case 323: // userfaultfd
        // ゲストへのページフォールト委譲は提供しない。ARTは通常のGCへ切り替える。
        return -EOPNOTSUPP;
    case 324: // membarrier
        return memory_barrier(space, r);
    case 146: // sched_get_priority_max
    case 147: // sched_get_priority_min
        switch (int(r.rdi)) {
        case 1: case 2: return r.rax == 146 ? 99 : 1;
        case 0: case 3: case 5: case 6: return 0;
        default: return -EINVAL;
        }
    case 140: // getpriority(PRIO_PROCESS)
    case 141: // setpriority(PRIO_PROCESS)
    case 144: // sched_setscheduler
    case 143: // sched_getparam
    case 145: // sched_getscheduler
    case 204: // sched_getaffinity
        return scheduler_call(thread, r);
    case 110: // getppid
        return parent_pid(*thread.process);
    case 95: { // umask
        uint32_t old = thread.filesystem->umask;
        thread.filesystem->umask = r.rdi & 0777;
        return old;
    }
    case 0: // read
        ++counters.reads;
        return read_file(thread, r);
    case 1: // write
        ++counters.writes;
        return write_file(thread, r);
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
    case 25: // mremap
        return remap_memory(thread, r);
    case 9: // mmap
        ++counters.mmaps;
        return map_memory(thread, r);
    case 26: // msync
        return sync_memory(thread, r);
    case 10: // mprotect
        ++counters.mprotects;
        return protect_memory(thread, r);
    case 11: // munmap
        ++counters.munmaps;
        return unmap_memory(thread, r);
    case 16: { // ioctl
        ++counters.ioctls;
        // muslのioctlは符号付きintを渡す。Linuxのcmdは下位32ビット。
        auto args = r;
        args.rsi = uint32_t(r.rsi);
        auto file = thread.files->get(uint32_t(r.rdi));
        if (file && file->object->ops)
            return file->object->ops->ioctl(thread, args);
        if (file && file->object->evdev)
            return file->object->evdev->ioctl(thread, args);
        if (file && file->object->drm)
            return drm_ioctl(thread, args);
        return terminal_ioctl(thread, args);
    }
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
    case 157: // prctl
        return process_control(thread, r);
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
    case 74: // fsync
    case 75: // fdatasync
    case 93: // fchown
    case 91: { // fchmod
        auto file = thread.files->get(uint32_t(r.rdi));
        if (!file || (file->flags & Linux_o_path)) return -EBADF;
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
    case 60: // exit
    case 231: // exit_group
        exit_thread(thread, r.rdi & 255, r.rax == 231);
        return 0;
    default:
        // Linux番号をそのままFiascoへ渡すと、全く別のカーネル操作になる。
        // 配布済みバイナリの失敗原因を特定できるよう、未対応番号を診断へ残す。
        std::printf("[linux-comp] Unsupported Linux syscall: number=%llu\n",
                    static_cast<unsigned long long>(r.rax));
        return -ENOSYS;
    }
}

static void restart_interrupted_call(Thread_state &thread, Registers &r, uint64_t number)
{
    // 未転送のI/Oとwaitはhandler復帰後に同じcallqを再実行する。timeout付きfutexとは分ける。
    unsigned signal = ready_signal(thread);
    if (int64_t(r.rax) == -EINTR
        && (number == 0 || number == 1 || number == 19 || number == 20 || number == 61 || number == 247)
        && signal_ready(thread) && (thread.process->signal_actions->entries[signal].flags & 0x10000000)) {
        r.rax = number;
        *reinterpret_cast<uint64_t *>(thread.execution.guest_rsp) -= 2;
    }
}

extern "C" long capcomp_l4_dispatch(Registers *r, Thread_state *current)
{
    runtime_lock();
    auto &thread = *current;
    active_syscall = &thread;
    thread.in_syscall = true;
    thread.collect_cached_calls();
    sync_control(*thread.process);
    control_checkpoint(thread);
    if (thread.process->group_exiting)
        exit_thread(thread, thread.process->group_status, false);
    if (!thread.exited) {
        uint64_t number = r->rax;
        r->rax = dispatch_locked(*r, thread);
        sync_control(*thread.process);
        control_checkpoint(thread);
        if (thread.process->group_exiting && !thread.exited)
            exit_thread(thread, thread.process->group_status, false);
        if (!thread.exited) {
            restart_interrupted_call(thread, *r, number);
            deliver_signal(thread, *r);
        }
    }
    // signal mask変更やrt_sigreturn後も、保留・終了状態を確認してから再び高速経路を許可する。
    thread.refresh_getpid_cache();
    long result = r->rax;
    thread.in_syscall = false;
    active_syscall = nullptr;
    runtime_unlock();
    if (thread.next_image)
        capcomp_finish(0);
    // 非局所復帰でmutexの解放やC++の後始末を飛ばさないよう、入口への復帰は最後に行う。
    if (thread.exited)
        capcomp_finish(thread.exit_status);
    return result;
}
}
