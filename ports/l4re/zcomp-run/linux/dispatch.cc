#include "../runtime.h"
#include "../task.h"
#include "lifecycle.h"
#include "identity.h"
#include "pipe.h"
#include "temporary.h"
#include "terminal.h"
#include <l4/sys/vcon.h>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace Zcomp {

long write_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    std::shared_ptr<File_description> description;
    if (uint32_t(r.rdi) < Max_fds)
        description = thread.files->entries[uint32_t(r.rdi)].description;
    if (!description)
        return -EBADF;
    auto kind = description->object->kind;
    if (!description->object->terminal && kind != File_object::Kind::Console && kind != File_object::Kind::Pipe_write
        && kind != File_object::Kind::Temporary)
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
    auto description = uint32_t(r.rdi) < Max_fds ? thread.files->entries[uint32_t(r.rdi)].description : nullptr;
    Registers part = r;
    part.rdx = 0;
    long result = write_file(thread, part);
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
        if (vector.size && !space.readable(vector.base, vector.size))
            return -EFAULT;
    }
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

static long current_directory(Address_space &space, Registers const &r)
{
    if (!r.rsi)
        return -EINVAL;
    if (r.rsi < 2)
        return -ERANGE;
    if (!space.writable(r.rdi, 2))
        return -EFAULT;
    std::memcpy(reinterpret_cast<void *>(r.rdi), "/", 2);
    return 2;
}

static long read_clock(Address_space &space, Registers const &r)
{
    if (r.rdi != CLOCK_REALTIME && r.rdi != CLOCK_MONOTONIC)
        return -EINVAL;
    if (!space.writable(r.rsi, 2 * sizeof(int64_t)))
        return -EFAULT;
    timespec now;
    if (clock_gettime(r.rdi, &now))
        return -EIO;
    int64_t values[] = {now.tv_sec, now.tv_nsec};
    std::memcpy(reinterpret_cast<void *>(r.rsi), values, sizeof(values));
    return 0;
}

static long dispatch_locked(Registers &r, Thread_state &thread)
{
    auto &space = *thread.process->address_space;
    auto &counters = thread.process->counters;
    ++counters.calls;
    switch (r.rax) {
    case 102: // getuid
    case 107: // geteuid
        return Guest_uid;
    case 104: // getgid
    case 108: // getegid
        return Guest_gid;
    case 105: // setuid
        return set_guest_identity(r.rdi, Guest_uid);
    case 106: // setgid
        return set_guest_identity(r.rdi, Guest_gid);
    case 39: // getpid
        return thread.process->pid;
    case 56: // clone
    case 57: // fork
    case 58: // vfork
        ++counters.clones;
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
    case 32: // dup
    case 33: // dup2
    case 72: // fcntl
    case 292: // dup3
        return control_fd(thread, r);
    case 22: // pipe
    case 293: // pipe2
        return create_pipe(thread, r);
    case 79: // getcwd
        return current_directory(space, r);
    case 247: // waitid
        ++counters.waitids;
        return wait_child_id(thread, r);
    case 13: // rt_sigaction
    case 14: // rt_sigprocmask
    case 34: // pause
    case 127: // rt_sigpending
    case 128: // rt_sigtimedwait
    case 130: // rt_sigsuspend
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
    case 2: { // open
        ++counters.legacy_opens;
        // 旧openの名前解決もopenatと同じ公開namespaceに限定し、別経路を作らない。
        Registers translated = r;
        translated.rdi = static_cast<uint64_t>(-100);
        translated.rsi = r.rdi;
        translated.rdx = r.rsi;
        translated.r10 = r.rdx;
        return open_file(thread, translated);
    }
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
    case 8: // lseek
        ++counters.seeks;
        return seek_file(thread, r);
    case 9: // mmap
        ++counters.mmaps;
        return map_memory(thread, r);
    case 10: // mprotect
        ++counters.mprotects;
        return protect_memory(thread, r);
    case 11: // munmap
        ++counters.munmaps;
        return unmap_memory(thread, r);
    case 16: // ioctl
        ++counters.ioctls;
        return terminal_ioctl(thread, r);
    case 17: // pread64
        ++counters.preads;
        return pread_file(thread, r);
    case 19: // readv
        ++counters.readvs;
        return read_vector(thread, r);
    case 20: // writev
        ++counters.writevs;
        return write_vector(thread, r);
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
    case 257: // openat
        ++counters.opens;
        return open_file(thread, r);
    case 60: // exit
    case 231: // exit_group
        exit_thread(thread, r.rdi & 255, r.rax == 231);
        return 0;
    default:
        // Linux番号をそのままFiascoへ渡すと、全く別のカーネル操作になる。
        // 配布済みバイナリの失敗原因を特定できるよう、未対応番号を診断へ残す。
        std::printf("[zcomp-run] Unsupported Linux syscall: number=%llu\n",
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

extern "C" long zcomp_l4_dispatch(Registers *r, Thread_state *current)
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
        zcomp_finish(0);
    // 非局所復帰でmutexの解放やC++の後始末を飛ばさないよう、入口への復帰は最後に行う。
    if (thread.exited)
        zcomp_finish(thread.exit_status);
    return result;
}
}
