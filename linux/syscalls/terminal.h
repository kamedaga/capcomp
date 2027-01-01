#pragma once
#include "control.h"

namespace Capcomp {
constexpr uint32_t Console_device = (5 << 8) | 1; // /dev/console
void initialize_terminal(Thread_state &thread);
long terminal_read(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size);
long terminal_write(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size);
long terminal_ioctl(Thread_state &thread, Registers const &registers);
}
