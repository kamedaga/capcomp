#pragma once

#include "../task.h"
#include "execution.h"

namespace Capcomp {
// Thread_stateやFDを参照しない処理だけを対象とする。Syscallのままなので
// forkはこの処理の完了を待つ。並行する写像変更はGuest_accessの解放を待つ。
template<typename Operation>
long with_guest_memory(Address_space &space, Operation operation)
{
    bool parallel = space.execution_threads > 1;
    long result;
    {
        Guest_access access(space);
        if (parallel)
            unlock_state();
        result = operation(access);
    }
    if (parallel)
        lock_state();
    return result;
}

void register_thread(Thread_state &thread);
void publish_file_faults(Thread_state &thread);

uint32_t allocate_tid(Process_state &process, long *error, bool same_group = false);
long ensure_family(Process_state &process);
uint32_t native_pid();
L4::Cap<L4::Thread> child_receiver();
void register_child(std::shared_ptr<Process_state> const &process,
                    std::shared_ptr<Child_task> const &child);
void unregister_child(std::shared_ptr<Child_task> const &child);
uint32_t parent_pid(Process_state const &process);
bool retiring_fork_task(Process_state const &process);
void process_exited(Thread_state &thread);
void release_vfork(Process_state &process);
void drain_native_children();
void child_exited(Process_state &parent, Child_task &child, int status, int signal = 0);
long clone_shared(Thread_state &thread, Registers const &registers);
void retire_exec_peers(Thread_state &thread);
void exit_thread(Thread_state &thread, int status, bool group);
extern "C" [[noreturn]] void capcomp_abort_thread(Thread_state *thread);
void finish_runtime();
void finish_receiver();

long futex_call(Thread_state &thread, Registers const &registers);
void wake_futex(Thread_state &thread, uintptr_t address);
long wait_child_id(Thread_state &thread, Registers const &registers);

long signal_call(Thread_state &thread, Registers const &registers);
bool signal_ready(Thread_state const &thread);
void deliver_signal(Thread_state &thread, Registers &registers);
long restore_signal(Thread_state &thread, Registers &registers);
}
