#include "control.h"
#include "identity.h"
#include "terminal.h"
#include <l4/re/env>
#include <l4/sys/thread.h>
#include <algorithm>
#include <cerrno>

namespace Capcomp {
thread_local Thread_state *active_syscall = nullptr;
namespace {
std::vector<std::weak_ptr<Process_state>> local_processes;
pthread_t controller;
bool started = false;
bool stopping = false;
extern "C" void capcomp_park();
extern "C" void capcomp_async_entry();

constexpr unsigned Signal_kill = 9;
constexpr unsigned Signal_child = 17;
constexpr unsigned Signal_continue = 18;
constexpr unsigned Signal_stop = 19;
constexpr unsigned Last_stop_signal = 22;
constexpr uint64_t Ignore_handler = 1;
constexpr uint64_t No_child_stop = 1;
constexpr unsigned Tkill = 200;
constexpr unsigned Tgkill = 234;
constexpr unsigned Get_process_group = 111;
constexpr unsigned Create_session = 112;
constexpr unsigned Get_target_group = 121;
constexpr unsigned Get_target_session = 124;

constexpr uint64_t signal_bit(unsigned signal)
{
    return uint64_t(1) << (signal - 1);
}
constexpr uint64_t Stop_signals = signal_bit(Signal_stop) | (uint64_t(7) << Signal_stop);
constexpr uint64_t Resume_signals = signal_bit(Signal_continue) | signal_bit(Signal_kill);

bool redirect_guest(Thread_state &thread)
{
    if (thread.in_syscall)
        return true;
    auto cap = __atomic_load_n(&thread.native_thread, __ATOMIC_ACQUIRE);
    if (!cap)
        return false;

    uintptr_t park = reinterpret_cast<uintptr_t>(capcomp_park);
    l4_addr_t ip = park;
    l4_addr_t sp = ~0UL;
    l4_umword_t flags = 0;
    auto tag = l4_thread_ex_regs_ret(cap, &ip, &sp, &flags);
    if (l4_error(tag) < 0)
        fail("Cannot inspect a running guest", l4_error(tag));
    if (ip != park)
        thread.parked_ip = ip;

    // 例外IPC中は変更が反映されない場合があるため、停止先を読み戻して確認する。
    l4_addr_t observed = ~0UL;
    sp = ~0UL;
    flags = 0;
    tag = l4_thread_ex_regs_ret(cap, &observed, &sp, &flags);
    if (l4_error(tag) < 0)
        fail("Cannot confirm a guest pause", l4_error(tag));
    if (observed != park)
        return false;

    auto &space = *thread.process->address_space;
    bool guest = thread.parked_ip < Page_size || space.accessible(thread.parked_ip, 1, PF_X);
    uintptr_t destination = thread.parked_ip;
    if (guest) {
        // guestのred zoneへ戻り番地を積まず、全レジスタを専用stackへ保存する入口へ移す。
        thread.execution.anchor[6] = destination;
        destination = reinterpret_cast<uintptr_t>(switch_guest_gs ? capcomp_gs_async_entry : capcomp_async_entry);
    }
    tag = l4_thread_ex_regs(cap, destination, ~0UL, 0);
    if (l4_error(tag) < 0)
        fail("Cannot redirect a guest thread", l4_error(tag));
    thread.parked_ip = 0;
    return false;
}

void notify_job_change(Process_state &parent, Child_task &child, Process_record const &record)
{
    bool stopped = record.stops != child.notified_stops;
    bool continued = record.continues != child.notified_continues;
    child.notified_stops = record.stops;
    child.notified_continues = record.continues;
    child.group = record.group;
    if (!stopped && !continued)
        return;

    auto const &action = parent.signal_actions->entries[Signal_child];
    if (action.handler != Ignore_handler && !(action.flags & No_child_stop)) {
        parent.pending_signals |= signal_bit(Signal_child);
        parent.child_info = {};
        parent.child_info.signo = Signal_child;
        parent.child_info.code = stopped ? 5 : 6;
        parent.child_info.uid = Guest_uid;
        parent.child_info.pid = child.pid;
        parent.child_info.status = stopped ? record.stop_signal : Signal_continue;
    }
    runtime_notify();
}

void service_process(Process_state &process)
{
    sync_control(process);
    auto &family = *process.family;
    uint32_t death = __atomic_load_n(&family.control().death_generation, __ATOMIC_ACQUIRE);
    uint32_t terminal = __atomic_load_n(&family.control().terminal_generation, __ATOMIC_ACQUIRE);
    // 端末入力と強制終了は既存の制御経路で検出し、待機側には変更時だけ通知する。
    if (death != family.observed_death || terminal != family.observed_terminal) {
        family.observed_death = death;
        family.observed_terminal = terminal;
        runtime_notify();
    }
    bool paused = process.stopped;
    for (auto thread : process.threads) {
        if (process.stopped)
            paused &= redirect_guest(*thread);
        else if (signal_ready(*thread) || process.group_exiting)
            redirect_guest(*thread);
        thread->refresh_getpid_cache();
    }
    {
        Family_lock lock(*process.family);
        auto record = find_record(lock.get(), process.pid);
        if (record && paused && record->state != Process_record::Stopped) {
            record->state = Process_record::Stopped;
            record->stop_signal = process.stop_signal;
            ++record->stops;
        }
    }
    for (auto const &child : process.children) {
        auto record = process_record(process, child->pid);
        if (record.pid)
            notify_job_change(process, *child, record);
    }
}

timespec control_poll_deadline()
{
    timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 1000000;
    if (deadline.tv_nsec >= 1000000000) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= 1000000000;
    }
    return deadline;
}

void *control_loop(void *)
{
    for (;;) {
        runtime_lock();
        if (stopping) {
            runtime_unlock();
            return nullptr;
        }
        poll_terminal();
        for (auto const &weak : local_processes) {
            auto process = weak.lock();
            if (!process || !process->family || process->exited)
                continue;
            service_process(*process);
        }
        runtime_wait_until(control_poll_deadline());
        runtime_unlock();
    }
}

bool matches_signal_target(Process_record const &record, int32_t target, uint32_t group)
{
    if (target > 0)
        return record.pid == uint32_t(target);
    if (target == 0)
        return record.group == group;
    if (target == -1)
        return record.pid != 1;
    return uint64_t(record.group) == uint64_t(-int64_t(target));
}
}

Process_record *find_record(Family_control &state, uint32_t pid)
{
    for (auto &record : state.processes) {
        if (record.pid == pid && pid)
            return &record;
    }
    return nullptr;
}

Process_record process_record(Process_state const &process, uint32_t pid)
{
    if (!process.family)
        return {};
    Family_lock lock(*process.family);
    auto record = find_record(lock.get(), pid);
    return record ? *record : Process_record{};
}

long add_process_record(Process_state &parent, uint32_t pid, uint32_t native_task)
{
    Family_lock lock(*parent.family);
    auto source = find_record(lock.get(), parent.pid);
    for (auto &record : lock.get().processes) {
        if (record.pid && !(record.reaped && record.state == Process_record::Exited))
            continue;
        record = {};
        record.pid = pid;
        record.parent = parent.pid;
        record.native_task = native_task;
        record.group = source ? source->group : 1;
        record.session = source ? source->session : 1;
        return 0;
    }
    return -EAGAIN;
}

void reap_process_record(Process_state &process, uint32_t pid)
{
    if (!process.family)
        return;
    Family_lock lock(*process.family);
    if (auto record = find_record(lock.get(), pid))
        record->reaped = 1;
}

void record_exec(Process_state &process)
{
    if (!process.family)
        return;
    Family_lock lock(*process.family);
    if (auto record = find_record(lock.get(), process.pid))
        record->executed = 1;
}

void record_exit(Process_state &process)
{
    if (!process.family)
        return;
    Family_lock lock(*process.family);
    if (auto record = find_record(lock.get(), process.pid))
        record->state = Process_record::Exited;
}

void register_control_process(std::shared_ptr<Process_state> const &process)
{
    for (auto const &weak : local_processes) {
        if (weak.lock() == process)
            return;
    }
    local_processes.push_back(process);
}

void start_control()
{
    if (started)
        return;
    long error = create_native_thread(&controller, control_loop, nullptr);
    if (error < 0)
        fail("Cannot start process control", error);
    started = true;
}

void finish_control()
{
    runtime_lock();
    stopping = true;
    runtime_notify();
    runtime_unlock();
    if (started)
        pthread_join(controller, nullptr);
}

long queue_signal(Family_control &state, int32_t target, unsigned signal, uint32_t group, uint32_t session)
{
    long found = 0;
    for (auto &record : state.processes) {
        if (!record.pid || record.state == Process_record::Exited)
            continue;
        if (!matches_signal_target(record, target, group) || (session && record.session != session))
            continue;
        if (signal) {
            if (signal == Signal_continue)
                record.pending &= ~Stop_signals;
            if (signal >= Signal_stop && signal <= Last_stop_signal)
                record.pending &= ~signal_bit(Signal_continue);
            record.pending |= signal_bit(signal);
        }
        ++found;
    }
    return found ? 0 : -ESRCH;
}

long send_signal(Thread_state &thread, Registers const &r)
{
    uint64_t signal = r.rax == Tgkill ? r.rdx : r.rsi;
    if (signal > 64)
        return -EINVAL;
    if (r.rax == Tkill || r.rax == Tgkill) {
        uint32_t tid = r.rax == Tgkill ? r.rsi : r.rdi;
        for (auto const &weak : local_processes) {
            auto process = weak.lock();
            if (!process || (r.rax == Tgkill && uint32_t(r.rdi) != process->pid))
                continue;
            for (auto target : process->threads) {
                if (target->tid != tid)
                    continue;
                if (signal == Signal_kill || signal == Signal_continue || signal == Signal_stop) {
                    long error = ensure_family(*process);
                    if (error < 0)
                        return error;
                    Family_lock lock(*process->family);
                    return queue_signal(lock.get(), process->pid, signal, 0, 0);
                }
                if (signal)
                    target->pending_signals |= signal_bit(signal);
                runtime_notify();
                return 0;
            }
        }
        return -ESRCH;
    }
    long error = ensure_family(*thread.process);
    if (error < 0)
        return error;
    Family_lock lock(*thread.process->family);
    auto own = find_record(lock.get(), thread.process->pid);
    // 名前解決の対象は受領した家族のDataspace内だけ。他Taskのcapを探索・要求する経路は作らない。
    return queue_signal(lock.get(), int32_t(r.rdi), signal, own ? own->group : 1, 0);
}

long process_group_call(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    long error = ensure_family(process);
    if (error < 0)
        return error;
    Family_lock lock(*process.family);
    auto &state = lock.get();
    auto own = find_record(state, process.pid);
    if (!own)
        return -ESRCH;
    if (r.rax == Get_process_group)
        return own->group;

    uint32_t pid = r.rdi ? uint32_t(r.rdi) : process.pid;
    auto target = find_record(state, pid);
    if (r.rax == Get_target_group || r.rax == Get_target_session) {
        if (!target || target->state == Process_record::Exited)
            return -ESRCH;
        return r.rax == Get_target_group ? target->group : target->session;
    }
    if (r.rax == Create_session) {
        for (auto const &record : state.processes) {
            if (record.pid && record.state != Process_record::Exited && record.group == process.pid)
                return -EPERM;
        }
        own->group = process.pid;
        own->session = process.pid;
        return process.pid;
    }

    if (int32_t(r.rsi) < 0)
        return -EINVAL;
    if (!target || target->state == Process_record::Exited
        || (target != own && target->parent != process.pid))
        return -ESRCH;
    if (target != own && target->executed)
        return -EACCES;
    if (target->session != own->session || target->session == target->pid)
        return -EPERM;

    uint32_t group = r.rsi ? uint32_t(r.rsi) : pid;
    if (group != pid) {
        bool found = false;
        // 先頭の子が終了しても、未回収なら後続のパイプ要素が同じgroupへ参加できる。
        for (auto const &record : state.processes) {
            if (record.pid && !record.reaped && record.group == group && record.session == own->session)
                found = true;
        }
        if (!found)
            return -EPERM;
    }
    target->group = group;
    return 0;
}

void sync_control(Process_state &process)
{
    if (!process.family)
        return;
    uint64_t pending;
    {
        Family_lock lock(*process.family);
        auto record = find_record(lock.get(), process.pid);
        if (!record)
            return;
        pending = record->pending;
        record->pending = 0;
        if ((pending & Resume_signals) && record->state == Process_record::Stopped) {
            record->state = Process_record::Running;
            if (pending & signal_bit(Signal_continue))
                ++record->continues;
        }
    }
    if (pending & Resume_signals) {
        process.stopped = false;
        process.pending_signals &= ~Stop_signals;
        for (auto thread : process.threads)
            thread->pending_signals &= ~Stop_signals;
    }
    if (pending & Stop_signals)
        process.pending_signals &= ~signal_bit(Signal_continue);
    process.pending_signals |= pending;

    // defaultの停止はuser handlerを呼ばない。nativeのlockやTLSを保ったまま全threadを静止させる。
    for (unsigned signal = Signal_stop; signal <= Last_stop_signal; ++signal) {
        uint64_t bit = signal_bit(signal);
        if (!(process.pending_signals & bit)
            || (signal != Signal_stop && process.signal_actions->entries[signal].handler))
            continue;
        bool deliverable = signal == Signal_stop;
        for (auto thread : process.threads) {
            if (!(thread->signal_mask & bit))
                deliverable = true;
        }
        if (deliverable) {
            process.pending_signals &= ~bit;
            process.stopped = true;
            process.stop_signal = signal;
        }
    }
    if (process.pending_signals & signal_bit(Signal_kill))
        process.stopped = false;
    if (pending)
        runtime_notify();
}

void control_checkpoint(Thread_state &thread)
{
    // forkを待たせていたスレッドは、複製の開始までゲストに戻さない。
    if (thread.process->fork_waiting) {
        pthread_cond_broadcast(&runtime_changed);
        while (thread.process->fork_waiting)
            pthread_cond_wait(&runtime_changed, &runtime_mutex);
    }
    while (thread.process->stopped && !thread.process->group_exiting)
        pthread_cond_wait(&runtime_changed, &runtime_mutex);
}

extern "C" long capcomp_l4_async(Registers *r, Thread_state *current)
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
    else
        deliver_signal(thread, *r);
    thread.refresh_getpid_cache();
    thread.in_syscall = false;
    active_syscall = nullptr;
    runtime_unlock();
    if (thread.exited)
        capcomp_finish(thread.exit_status);
    return r->rax;
}
}
