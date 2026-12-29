#include "capcomp.h"

extern "C" {
int puts(char const *);
int snprintf(char *, __SIZE_TYPE__, char const *, ...);
// libstdc++ uses this weak reference to enable atomic reference counting.
int pthread_cancel(unsigned long) __attribute__((weak));
int sum_values();
extern int initialized;
thread_local volatile int main_value;
}

__attribute__((constructor)) static void initialize()
{
    // Forward reference into the second module, before its constructor.
    if (!initialized && sum_values() == 0) main_value = 30;
}

// The runtime formatter uses x87 for floating-point arguments. Its wrapper
// must preserve the caller's x87 registers and environment, including TOP.
static bool check_formatter()
{
    alignas(16) unsigned char original[512], before[512]{}, after[512]{};
    char buffer[16];
    asm volatile("fxsave64 %0; fninit; fldpi; fld1; fxsave64 %1"
                 : "=m"(original), "+m"(before) :: "memory");
    int count = snprintf(buffer, sizeof(buffer), "%.2f", 1.25);
    asm volatile("fxsave64 %0; fxrstor64 %1" : "+m"(after) : "m"(original) : "memory");
    for (unsigned i = 0; i < 160; ++i)
        if (before[i] != after[i]) return false;
    return count == 4 && buffer[0] == '1' && buffer[1] == '.' && buffer[2] == '2' && buffer[3] == '5';
}

extern "C" int capcomp_main(int argc, char **argv)
{
    if (argc != 2 || argv[1][0] != 'X' || argv[1][1] || argv[2]) return 1;
    if (initialized != 1 || main_value != 30 || sum_values() != 37) return 2;
    if (!pthread_cancel) return 3;
    if (capcomp_preserves_x87_state()) return 4; // unmarked modules
    if (!check_formatter()) return 5;
    puts("PASS: Runtime modules initialized");
    return sum_values();
}
