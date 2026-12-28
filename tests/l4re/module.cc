#include "capcomp.h"

extern "C" {
int puts(char const *);
int sum_values();
extern int initialized;
thread_local volatile int main_value;
}

__attribute__((constructor)) static void initialize()
{
    // Forward reference into the second module, before its constructor.
    if (!initialized && sum_values() == 0) main_value = 30;
}

extern "C" int capcomp_main(int argc, char **argv)
{
    if (argc != 2 || argv[1][0] != 'X' || argv[1][1] || argv[2]) return 1;
    if (initialized != 1 || main_value != 30 || sum_values() != 37) return 2;
    puts("PASS: Runtime modules initialized");
    return sum_values();
}
