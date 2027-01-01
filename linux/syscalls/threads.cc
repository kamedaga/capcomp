#include "syscalls.h"
#include "lifecycle.h"
#include "socket.h"
#include "control.h"
#include <l4/sys/thread.h>
#include <elf.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdio>

namespace Capcomp {
namespace {
constexpr uint64_t Vm = 0x100;
constexpr uint64_t Fs = 0x200;
constexpr uint64_t Files = 0x400;
constexpr uint64_t Sighand = 0x800;
constexpr uint64_t Thread = 0x10000;
constexpr uint64_t Sysvsem = 0x40000;
constexpr uint64_t Settls = 0x80000;
constexpr uint64_t Parent_tid = 0x100000;
constexpr uint64_t Clear_tid = 0x200000;
constexpr uint64_t Detached = 0x400000;
constexpr uint64_t Child_tid = 0x1000000;
constexpr uint64_t Exit_signal_mask = 255;
constexpr uint64_t Signal_child = 17;
struct Worker {
    pthread_t native;
    pthread_mutex_t start = PTHREAD_MUTEX_INITIALIZER;
    ~Worker() { pthread_mutex_destroy(&start); }
    std::unique_ptr<Thread_state> thread;
    bool completed = false;
};
std::vector<std::unique_ptr<Worker>> workers;
extern "C" void capcomp_park();
extern "C" void capcomp_abort();

void try_stop_guest(Thread_state &thread)
{
    if (thread.phase != Thread_phase::Guest)
        return;
    auto cap = __atomic_load_n(&thread.native_thread, __ATOMIC_ACQUIRE);
    if (!cap || fault_in_progress(thread.execution))
        return;
    uintptr_t park = reinterpret_cast<uintptr_t>(capcomp_park);
    l4_addr_t ip = park;
    l4_addr_t sp = ~0UL;
    l4_umword_t flags = 0;
    auto tag = l4_thread_ex_regs_ret(cap, &ip, &sp, &flags);
    if (l4_error(tag) < 0)
        fail("Cannot park a guest thread", l4_error(tag));
    if (ip != park) thread.parked_ip = ip;
    // Fiascoは例外IPC中の変更を成功扱いで無視し得る。停止の成立を読戻しで確認する。
    l4_addr_t observed = ~0UL;
    sp = ~0UL;
    flags = 0;
    tag = l4_thread_ex_regs_ret(cap, &observed, &sp, &flags);
    if (l4_error(tag) < 0)
        fail("Cannot inspect a parked guest thread", l4_error(tag));
    if (observed != park)
        return;
    auto &space = *thread.process->address_space;
    bool guest = thread.parked_ip < Page_size || space.accessible(thread.parked_ip, 1, PF_X);
    // 単なるIPの観測後に書換えると、その間にnative lockへ入れる。先に無副作用のループへ固定する。
    // native IPCをcancelしない。待機列やmutexの後始末は元の処理とsyscall安全点に任せる。
    uintptr_t destination = guest ? reinterpret_cast<uintptr_t>(switch_guest_gs ? capcomp_gs_abort : capcomp_abort) : thread.parked_ip;
    tag = l4_thread_ex_regs(cap, destination, ~0UL, 0);
    if (l4_error(tag) < 0)
        fail("Cannot resume a parked guest thread", l4_error(tag));
    // 最後の変更も例外中なら無視されるため、parked_ipは次の試行まで保持する。
}

void stop_group(Thread_state &caller, int status)
{
    auto &process = *caller.process;
    process.group_exiting = true;
    process.group_status = status;
    // native入口の途中は強制破棄しないため、次のgetpidが終了用の通常入口へ進むようにする。
    for (auto thread : process.threads)
        thread->refresh_id_cache();
    for (;;) {
        bool remaining = false;
        for (auto thread : process.threads) {
            if (thread == &caller)
                continue;
            remaining = true;
            try_stop_guest(*thread);
        }
        if (!remaining)
            return;
        notify_control_change();
        // 同じmutexが必要な後始末へ実行権を渡す。yieldだけでは低優先度Threadを飢餓にし得る。
        // native復帰途中を観測した場合も再試行できるよう、通知待ちは短いtimeout付きにする。
        timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += 1000000;
        if (deadline.tv_nsec >= 1000000000) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= 1000000000;
        }
        wait_state_change_until(deadline);
    }
}

void *run_guest(void *argument)
{
    auto &worker = *static_cast<Worker *>(argument);
    pthread_mutex_lock(&worker.start);
    pthread_mutex_unlock(&worker.start);
    if (!worker.thread)
        return nullptr;
    auto &thread = *worker.thread;
    lock_state();
    bool skip = thread.process->group_exiting;
    if (skip)
        exit_thread(thread, thread.process->group_status, false);
    unlock_state();
    if (!skip) {
        bind_execution(thread.execution);
        capcomp_resume(&thread.execution);
        unbind_execution(thread.execution);
        if (thread.next_image)
            run_exec_images(thread);
    }
    lock_state();
    worker.completed = true;
    notify_control_change();
    unlock_state();
    return nullptr;
}

void collect_workers()
{
    for (size_t i = 0; i < workers.size();) {
        if (!workers[i]->completed) {
            ++i;
            continue;
        }
        auto worker = std::move(workers[i]);
        workers.erase(workers.begin() + i);
        // nativeの終了処理にもCPUが必要。状態ロックを持ったままjoinしない。
        unlock_state();
        pthread_join(worker->native, nullptr);
        lock_state();
    }
}

void prepare_child_execution(Thread_state &thread, Thread_state const &parent,
                              Registers const &r, uint64_t flags)
{
    auto &execution = thread.execution;
    execution.guest_rsp = r.rsi - 8;
    execution.guest_gs = parent.execution.guest_gs;
    execution.guest_fs = flags & Settls ? r.r8 : parent.execution.guest_fs;
    Registers child = r;
    child.rax = 0;
    child.rcx = *reinterpret_cast<uint64_t const *>(parent.execution.guest_rsp);
    child.r11 = r.flags;
    std::memcpy(reinterpret_cast<void *>(execution.guest_rsp), &child.rcx, 8);
    auto frame = execution.stack + sizeof(execution.stack) - sizeof(Registers);
    std::memcpy(frame, &child, sizeof(child));
    copy_guest_fx(frame - Fx_state_size, parent.execution, r);
}

long validate_clone(Thread_state &parent, Registers const &r)
{
    uint64_t flags = r.rdi;
    auto &space = *parent.process->address_space;
    // 共有スタックで親子を復帰させると互いのフレームを上書きする。vforkは別経路が必要。
    if (!r.rsi)
        return -EINVAL;
    if (r.rsi < 8 || !space.writable(r.rsi - 8, 8))
        return -EFAULT;
    if ((flags & Parent_tid) && !space.writable(r.rdx, 4))
        return -EFAULT;
    if ((flags & Child_tid) && !space.writable(r.r10, 4))
        return -EFAULT;
    if ((flags & Settls) && r.r8 >= 0x0000800000000000ULL)
        return -EPERM;
    return 0;
}

long publish_thread(Thread_state &parent, Registers const &r, Worker &worker)
{
    uint64_t flags = r.rdi;
    control_checkpoint(parent);
    if (parent.process->group_exiting)
        return -EINTR;
    if (long result = validate_clone(parent, r))
        return result;
    long id = allocate_id(*parent.process, flags & Thread ? Id_kind::Thread : Id_kind::Process);
    if (id < 0) return id;
    uint32_t tid = id;
    auto process = parent.process;
    std::shared_ptr<Child_task> record;
    if (!(flags & Thread)) {
        process = std::make_shared<Process_state>();
        process->identity = parent.process->identity;
        std::memcpy(process->nice_limit, parent.process->nice_limit, sizeof(process->nice_limit));
        std::memcpy(process->memlock, parent.process->memlock, sizeof(process->memlock));
        process->pid = tid;
        process->address_space = parent.process->address_space;
        process->process_index = parent.process->process_index;
        process->signal_actions = flags & Sighand ? parent.process->signal_actions
            : std::make_shared<Signal_actions>(*parent.process->signal_actions);
        record = std::make_shared<Child_task>();
        record->pid = tid;
        record->clone_child = !(flags & Exit_signal_mask);
        record->phase = Child_task::Running;
        record->parent = parent.process;
        process->parent_record = record;
        process->signal_endpoint = std::make_shared<Signal_endpoint>();
        long error = grant_signals(parent, tid, *process->signal_endpoint, false);
        if (error < 0) {
            cancel_signals(*parent.process, tid);
            process->process_index->release_id(tid);
            retire_process_id(tid);
            return error;
        }
    }
    worker.thread = std::make_unique<Thread_state>(process, tid);
    auto &thread = *worker.thread;
    thread.comm = parent.comm;
    thread.filter = parent.filter;
    thread.suspend = parent.suspend;
    thread.nice = parent.scheduling_policy.child_nice(parent.nice);
    thread.scheduling_policy = parent.scheduling_policy.child();
    thread.scheduling_group = parent.scheduling_group;
    thread.no_new_privs = parent.no_new_privs;
    thread.timer_slack = parent.timer_slack;
    process->sync_scheduling = parent.process->sync_scheduling;
    thread.files = flags & Files ? parent.files : std::make_shared<Fd_table>(*parent.files);
    thread.filesystem = flags & Fs ? parent.filesystem : std::make_shared<Fs_context>(*parent.filesystem);
    if (!(flags & Thread)) {
        process->files = thread.files;
        process->filesystem = thread.filesystem;
    }
    thread.signal_mask = parent.signal_mask;
    thread.clear_child_tid = flags & Clear_tid ? r.r10 : 0;
    prepare_child_execution(thread, parent, r, flags);
    register_thread(thread);
    if (record) {
        parent.process->children.push_back(record);
        process->process_index->start(record);
    } else {
        process->process_index->add_thread(tid, process->pid);
    }
    // startの解放前に親子のTIDを公開する。
    if (flags & Parent_tid)
        std::memcpy(reinterpret_cast<void *>(r.rdx), &tid, sizeof(tid));
    if (flags & Child_tid)
        std::memcpy(reinterpret_cast<void *>(r.r10), &tid, sizeof(tid));
    return tid;
}

}

long clone_shared(Thread_state &parent, Registers const &r)
{
    uint64_t flags = r.rdi;
    constexpr uint64_t Supported = Exit_signal_mask | Vm | Fs | Files | Sighand | Thread | Sysvsem
                                 | Settls | Parent_tid | Clear_tid | Child_tid | Detached;
    if (flags & ~Supported)
        return -EOPNOTSUPP;
    if (!(flags & Vm) || ((flags & Thread) && !(flags & Sighand)))
        return -EINVAL;
    if ((flags & Exit_signal_mask) != 0 && (flags & Exit_signal_mask) != Signal_child)
        return -EOPNOTSUPP;
    if ((flags & Thread) && (flags & Exit_signal_mask))
        return -EINVAL;
    // join中には状態ロックを解放するので、guestから渡されたアドレスの検査より先に回収する。
    collect_workers();
    control_checkpoint(parent);
    if (parent.process->group_exiting)
        return -EINTR;
    if (long result = validate_clone(parent, r))
        return result;
    // nativeスレッドの生成中は他のsyscallを止めない。
    // 子はゲストの状態に触れる前にstartで待つ。
    auto worker = std::make_unique<Worker>();
    pthread_mutex_lock(&worker->start);
    long error;
    {
        State_release release;
        error = create_native_thread(&worker->native, run_guest, worker.get(), true);
    }
    if (error < 0) {
        pthread_mutex_unlock(&worker->start);
        return error;
    }
    // 生成中にmunmapやグループ終了があり得るため、登録直前に再検査する。
    long tid = publish_thread(parent, r, *worker);
    if (tid < 0) {
        pthread_mutex_unlock(&worker->start);
        State_release release;
        if (int error = pthread_join(worker->native, nullptr))
            fail("Cannot join unpublished thread", error);
        return tid;
    }
    workers.push_back(std::move(worker));
    pthread_mutex_unlock(&workers.back()->start);
    if (verbose_startup)
        std::printf("[capcomp-clone] parent=%u child=%ld vm=shared group=%s files=%s\n",
                    parent.process->pid, tid, flags & Thread ? "shared" : "separate",
                    flags & Files ? "shared" : "copied");
    return tid;
}

// execの失敗し得る準備をすべて終えてから呼ぶ。呼出元が残るので親への終了通知は発生しない。
void retire_exec_peers(Thread_state &thread)
{
    auto &process = *thread.process;
    if (process.threads.size() > 1) {
        stop_group(thread, 0);
        process.group_exiting = false;
    }
    // 非leaderによるexecでも、新imageは元のプロセスのPIDをTIDとして開始する。
    if (thread.tid != process.pid) {
        device_thread_exit(thread.tid);
        if (process.process_index) {
            process.process_index->drop_thread(thread.tid);
            retire_process_id(thread.tid);
        }
        thread.tid = process.pid;
    }
}

void exit_thread(Thread_state &thread, int status, bool group)
{
    auto &process = *thread.process;
    if (thread.exited())
        return;
    // 最初の終了要求を採用する。競合したexit_groupが互いの完了を待つ循環を作らない。
    if (group && !process.group_exiting)
        stop_group(thread, status);
    thread.exit_status = process.group_exiting ? process.group_status : status;
    thread.phase = Thread_phase::Exited;
    if (process.process_index && thread.tid != process.pid) {
        process.process_index->drop_thread(thread.tid);
        retire_process_id(thread.tid);
    }
    device_thread_exit(thread.tid);
    thread.next_image.reset();
    thread.refresh_id_cache();
    thread.collect_cached_calls();
    if (thread.clear_child_tid && process.address_space->writable(thread.clear_child_tid, 4)) {
        __atomic_store_n(reinterpret_cast<int *>(thread.clear_child_tid), 0, __ATOMIC_RELEASE);
        wake_futex(thread, thread.clear_child_tid);
    }
    if (auto backing = thread.retiring_stack.lock()) {
        // 他スレッドが同じ番地を置換していれば、新しい写像には触れない。
        auto page = thread.retiring_stack_page;
        auto &spans = process.address_space->mappings.spans;
        if (std::any_of(spans.begin(), spans.end(), [&](auto const &span) {
            return span.backing == backing && span.address <= page && page < span.end();
        })) {
            Registers unmap{};
            unmap.rdi = page;
            unmap.rsi = Page_size;
            if (unmap_memory(thread, unmap) < 0)
                fail("Cannot release exiting thread stack");
        }
    }
    process.retired_counters.add(thread.counters);
    auto &threads = process.threads;
    threads.erase(std::remove(threads.begin(), threads.end(), &thread), threads.end());
    --process.address_space->execution_threads;
    // group leaderが先にexitしても、他スレッドのfd表は残す。独立した表はこの時点で解放する。
    if (process.files == thread.files)
        process.files.reset();
    if (process.filesystem == thread.filesystem)
        process.filesystem.reset();
    thread.files.reset();
    if (retiring_fork_task(process) && thread.filesystem.unique() && thread.filesystem->root.unique())
        thread.filesystem->root->retire_cache();
    thread.filesystem.reset();
    // 最後の実行スレッドが消えるまでは、Linuxプロセスの終了を親へ通知しない。
    if (threads.empty()) {
        process.exit_status = thread.exit_status;
        process_exited(thread);
    }
    notify_control_change();
}

extern "C" [[noreturn]] void capcomp_abort_thread(Thread_state *thread)
{
    lock_state();
    exit_thread(*thread, thread->process->group_status, false);
    int status = thread->exit_status;
    unlock_state();
    // libpthreadの終了・join経路は飛ばさず、保存済みのnative呼出元へ戻す。
    capcomp_finish(status, &thread->execution);
}

void finish_runtime()
{
    lock_state();
    // rootのSYS_exitも他スレッドを即破棄しない。停止後もnative Threadの回収完了まで待つ。
    for (;;) {
        bool running = false;
        for (auto const &worker : workers)
            if (!worker->completed)
                running = true;
        if (!running)
            break;
        wait_state_change();
    }
    collect_workers();
    drain_native_children();
    unlock_state();
    finish_control();
    finish_receiver();
    finish_socket_receiver();
    finish_devices();
    finish_readiness_receiver();
}
}
