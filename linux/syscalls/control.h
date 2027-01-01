#pragma once
#include "lifecycle.h"
#include <functional>

namespace Capcomp {
void record_exec(Process_state &process);
long process_group_call(Thread_state &thread, Registers const &registers);
long send_signal(Thread_state &thread, Registers const &registers);
long poll_files(Thread_state &thread, Registers const &registers);
long sleep_call(Thread_state &thread, Registers const &registers);
void register_control_process(std::shared_ptr<Process_state> const &process);
void start_control();
void defer_object_work(std::function<bool()> work);
void finish_control();
void sync_control(Process_state &process);
void request_checkpoint(Thread_state &thread);
unsigned ready_signal(Thread_state const &thread);
}
