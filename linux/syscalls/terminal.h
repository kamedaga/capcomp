#pragma once
#include "control.h"

namespace Capcomp {
void initialize_terminal(Thread_state &thread);
void poll_terminal();
long terminal_read(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size);
long terminal_write(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size);
long terminal_ioctl(Thread_state &thread, Registers const &registers);
}
