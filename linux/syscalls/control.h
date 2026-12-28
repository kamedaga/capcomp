#pragma once
#include "lifecycle.h"
#include "control_state.h"

namespace Capcomp {
class Family_lock {
    Family_control &state;
public:
    explicit Family_lock(Process_family &family) : state(family.control())
    {
        // このlock内では共有データだけを操作し、IPCやnativeメモリ確保を行わない。
        while (__atomic_exchange_n(&state.locked, 1, __ATOMIC_ACQUIRE))
            __asm__ volatile("pause");
    }

    ~Family_lock()
    {
        __atomic_store_n(&state.locked, 0, __ATOMIC_RELEASE);
    }

    Family_control &get() { return state; }
};
Process_record *find_record(Family_control &state, uint32_t pid);
Process_record process_record(Process_state const &process, uint32_t pid);
long add_process_record(Process_state &parent, uint32_t pid, uint32_t native_task);
void reap_process_record(Process_state &process, uint32_t pid);
void record_exec(Process_state &process);
void record_exit(Process_state &process);
long process_group_call(Thread_state &thread, Registers const &registers);
long send_signal(Thread_state &thread, Registers const &registers);
long poll_files(Thread_state &thread, Registers const &registers);
long sleep_call(Thread_state &thread, Registers const &registers);
long queue_signal(Family_control &state, int32_t target, unsigned signal, uint32_t group, uint32_t session);
void register_control_process(std::shared_ptr<Process_state> const &process);
void start_control();
void finish_control();
void sync_control(Process_state &process);
extern thread_local Thread_state *active_syscall;
void control_checkpoint(Thread_state &thread);
unsigned ready_signal(Thread_state const &thread);
extern "C" long capcomp_l4_async(Registers *registers, Thread_state *thread);
}
