#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { Threads = 2, Iterations = 100 };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static unsigned ready, start, counter;
static long process, tids[Threads];
static _Thread_local unsigned tls_value = 7;
static volatile sig_atomic_t signal_armed, signal_received;
static unsigned char alternate_stack[32768];
static volatile sig_atomic_t on_alternate_stack;
static void caught_signal(int signal)
{
    uintptr_t address = (uintptr_t)&signal;
    on_alternate_stack = address >= (uintptr_t)alternate_stack
        && address - (uintptr_t)alternate_stack < sizeof(alternate_stack);
    if (signal == SIGUSR1) signal_received = 1;
}

static void require(int ok, char const *step)
{
    if (!ok) { fprintf(stderr, "FAIL: pthread %s (errno=%d)\n", step, errno); _exit(1); }
}

static void *worker(void *argument)
{
    unsigned id = (uintptr_t)argument;
    require(tls_value == 7 && getpid() == process, "initial TLS and shared PID");
    tids[id] = syscall(SYS_gettid);
    tls_value = id + 100;
    require(pthread_mutex_lock(&lock) == 0, "worker lock");
    ++ready;
    require(pthread_cond_broadcast(&condition) == 0, "notify ready");
    while (!start) require(pthread_cond_wait(&condition, &lock) == 0, "wait start");
    require(pthread_mutex_unlock(&lock) == 0, "worker unlock");
    for (unsigned i = 0; i < Iterations; ++i) {
        require(pthread_mutex_lock(&lock) == 0, "counter lock");
        ++counter;
        require(pthread_mutex_unlock(&lock) == 0, "counter unlock");
        require(syscall(SYS_sched_yield) == 0 && tls_value == id + 100, "private TLS after yield");
    }
    return (void *)(uintptr_t)(id + 10);
}

static void *compute_with_signal(void *unused)
{
    (void)unused;
    stack_t old_stack, stack = {.ss_sp = alternate_stack, .ss_size = sizeof(alternate_stack)};
    require(sigaltstack(&stack, &old_stack) == 0, "register alternate signal stack");
    int damaged;
    // armed後はsyscallを一度も呼ばない。非同期の入口とsigreturnの両方が状態を保つ必要がある。
    __asm__ volatile(
        "movabs $0x13579bdf2468ace0, %%rax\n"
        "mov %%rax, %%rcx\n mov %%rax, %%r11\n"
        "mov %%rax, -8(%%rsp)\n mov %%rax, -128(%%rsp)\n"
        "pcmpeqd %%xmm0, %%xmm0\n std\n movl $1, %[armed]\n"
        "1: cmpl $0, %[received]\n je 1b\n"
        "xor %[result], %[result]\n movabs $0x13579bdf2468ace0, %%rdx\n"
        "cmp %%rdx, %%rax\n jne 2f\n cmp %%rdx, %%rcx\n jne 2f\n cmp %%rdx, %%r11\n jne 2f\n"
        "cmp %%rdx, -8(%%rsp)\n jne 2f\n cmp %%rdx, -128(%%rsp)\n jne 2f\n"
        "pmovmskb %%xmm0, %%edx\n cmp $65535, %%edx\n jne 2f\n"
        "pushfq\n pop %%rdx\n test $0x400, %%edx\n jz 2f\n jmp 3f\n"
        "2: mov $1, %[result]\n 3: cld\n"
        : [result] "=&r"(damaged), [armed] "=m"(signal_armed)
        : [received] "m"(signal_received)
        : "rax", "rcx", "rdx", "r11", "xmm0", "cc", "memory");
    require(!damaged && tls_value == 7, "async signal preserved GPR, flags, XMM, red zone, and TLS");
    require(on_alternate_stack && sigaltstack(&old_stack, NULL) == 0, "alternate stack delivery and restore");
    return 0;
}

int main(void)
{
    process = getpid();
    pthread_attr_t attributes;
    // 大きい既定stackで資源枠を増やさず、小さい枠でも別TLSと同期を検査する。
    require(pthread_attr_init(&attributes) == 0 && pthread_attr_setstacksize(&attributes, 65536) == 0,
            "thread attributes");
    pthread_t threads[Threads];
    for (unsigned i = 0; i < Threads; ++i)
        require(pthread_create(&threads[i], &attributes, worker, (void *)(uintptr_t)i) == 0, "create");
    require(pthread_attr_destroy(&attributes) == 0 && pthread_mutex_lock(&lock) == 0, "main lock");
    while (ready != Threads) require(pthread_cond_wait(&condition, &lock) == 0, "wait ready");
    start = 1;
    require(pthread_cond_broadcast(&condition) == 0 && pthread_mutex_unlock(&lock) == 0, "start workers");
    for (unsigned i = 0; i < Threads; ++i) {
        void *result;
        require(pthread_join(threads[i], &result) == 0 && (uintptr_t)result == i + 10, "join");
        require(tids[i] > 0 && tids[i] != process, "worker TID");
    }
    require(tids[0] != tids[1] && counter == Threads * Iterations && tls_value == 7, "shared counter and private TLS");
    struct sigaction action = {.sa_handler = caught_signal, .sa_flags = SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    require(sigaction(SIGUSR1, &action, 0) == 0 && pthread_attr_init(&attributes) == 0
            && pthread_attr_setstacksize(&attributes, 65536) == 0
            && pthread_create(&threads[0], &attributes, compute_with_signal, 0) == 0, "start signal computation");
    while (!signal_armed) syscall(SYS_sched_yield);
    require(pthread_kill(threads[0], SIGUSR1) == 0 && pthread_join(threads[0], 0) == 0
            && pthread_attr_destroy(&attributes) == 0, "interrupt and join computation");
    require(pthread_mutex_destroy(&lock) == 0 && pthread_cond_destroy(&condition) == 0, "destroy synchronization");
    puts("PASS: Pthread create/join, private TLS, mutex, condition variable, and futex.");
    puts("PASS: Async signal preserved GPR, flags, XMM, red zone, and TLS.");
    return 0;
}
