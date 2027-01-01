#include "control.h"
#include "identity.h"
#include <l4/re/env>
#include <l4/sys/thread.h>
#include <algorithm>
#include <cerrno>
#include "../object_work_queue.h"

namespace Capcomp {
namespace {
std::vector<std::weak_ptr<Process_state>> local_processes;
pthread_t controller;
bool started = false;
bool stopping = false;
Object_work_queue object_work;
extern "C" void capcomp_park();
extern "C" void capcomp_async_entry();

constexpr unsigned Signal_kill = 9;
constexpr unsigned Signal_child = 17;
constexpr unsigned Signal_continue = 18;
constexpr unsigned Signal_stop = 19;
constexpr unsigned Last_stop_signal = 22;
constexpr uint64_t Ignore_handler = 1;
constexpr uint64_t No_child_stop = 1;
constexpr uint64_t signal_bit(unsigned signal)
{
    return uint64_t(1) << (signal - 1);
}
constexpr uint64_t Stop_signals = signal_bit(Signal_stop) | (uint64_t(7) << Signal_stop);
constexpr uint64_t Resume_signals = signal_bit(Signal_continue) | signal_bit(Signal_kill);

bool redirect_guest(Thread_state &thread)
{
    if (thread.phase != Thread_phase::Guest)
        return true;
    auto cap = __atomic_load_n(&thread.native_thread, __ATOMIC_ACQUIRE);
    if (!cap || fault_in_progress(thread.execution))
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

void notify_job_change(Process_state &parent, Child_task &child, Job_record const &record)
{
    bool stopped = record.stops != child.notified_stops;
    bool continued = record.continues != child.notified_continues;
    child.notified_stops = record.stops;
    child.notified_continues = record.continues;
    if (stopped || continued || child.group != record.group)
        parent.child_events.notify();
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
    notify_control_change();
}

void service_process(Process_state &process)
{
    sync_control(process);
    auto &index = *process.process_index;
    if (index.is_root()) index.jobs().poll(index, process.pid);
    auto terminal = index.events().terminal();
    if (terminal != process.observed_terminal) {
        process.observed_terminal = terminal;
        notify_control_change();
    }
    bool paused = process.stopped;
    for (auto thread : process.threads) {
        if (process.sync_scheduling && !thread->exited() && !process.group_exiting)
            process.sync_scheduling(*thread);
        if (process.stopped)
            paused &= redirect_guest(*thread);
        else if (signal_ready(*thread) || process.group_exiting)
            redirect_guest(*thread);
        thread->refresh_id_cache();
    }
    if (paused && !process.stop_reported)
        report_stop(process, process.stop_signal);
    for (auto const &child : process.children) {
        if (child->phase != Child_task::Running) continue;
        auto record = index.events().read(child->pid);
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
        lock_state();
        if (stopping) {
            unlock_state();
            return nullptr;
        }
        object_work.retry(32);
        for (auto const &weak : local_processes) {
            auto process = weak.lock();
            if (!process || !process->process_index || process->exited)
                continue;
            service_process(*process);
        }
        wait_state_change_until(control_poll_deadline());
        unlock_state();
    }
}


}

void request_checkpoint(Thread_state &thread)
{
    // 計算だけのスレッドにも、非同期signalと同じレジスタ退避を経て安全点へ入らせる。
    redirect_guest(thread);
}

void register_control_process(std::shared_ptr<Process_state> const &process)
{
    for (auto const &weak : local_processes) {
        if (weak.lock() == process)
            return;
    }
    local_processes.push_back(process);
}

void defer_object_work(std::function<bool()> work)
{
    object_work.defer(std::move(work));
    Process_guard guard;
    start_control();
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
    lock_state();
    stopping = true;
    notify_control_change();
    unlock_state();
    if (started)
        pthread_join(controller, nullptr);
}

void sync_control(Process_state &process)
{
    if (!process.process_index)
        return;
    uint64_t pending = receive_signals(process);
    // マスク解除で配達可能になった停止シグナルは、共有状態に変化がなくても処理する。
    if (!pending && !(process.pending_signals & (Stop_signals | signal_bit(Signal_kill))))
        return;
    if (pending & Resume_signals) {
        process.stopped = false;
        process.pending_signals &= ~Stop_signals;
        for (unsigned sig = Signal_stop; sig <= Last_stop_signal; ++sig) process.signal_sources.erase(sig);
        for (auto thread : process.threads) {
            thread->pending_signals &= ~Stop_signals;
            for (unsigned sig = Signal_stop; sig <= Last_stop_signal; ++sig) thread->signal_sources.erase(sig);
        }
    }
    if (pending & Stop_signals) {
        process.pending_signals &= ~signal_bit(Signal_continue);
        process.signal_sources.erase(Signal_continue);
    }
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
            process.signal_sources.erase(signal);
            process.stopped = true;
            process.stop_signal = signal;
        }
    }
    if (process.pending_signals & signal_bit(Signal_kill))
        process.stopped = false;
    if (pending)
        notify_control_change();
}
}
