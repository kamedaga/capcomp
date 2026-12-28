extern "C" {
extern thread_local volatile int main_value;
thread_local volatile int other_value;
int initialized;
int sum_values() { return main_value + other_value; }
}

// The first module must be relocated as well as initialized before this runs.
__attribute__((constructor)) static void initialize()
{
    if (main_value == 30 && !other_value && !initialized) {
        other_value = 7;
        initialized = 1;
    }
}
