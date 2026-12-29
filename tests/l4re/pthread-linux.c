#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <sys/wait.h>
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

// FSはmuslのTLS。GSはゲストが独立して利用し、各スレッドに別の値を設定する。
enum { Set_gs = 0x1001, Set_fs = 0x1002, Get_fs = 0x1003, Get_gs = 0x1004 };
static const uintptr_t cookies[] = {0xabe1, 0xabe2, 0xabe3};
static uintptr_t read_gs(void)
{
    uintptr_t value;
    __asm__ volatile("mov %%gs:0, %0" : "=r"(value) :: "memory");
    return value;
}

static volatile sig_atomic_t fx_signal;

static void change_fx(int signo)
{
    const unsigned mxcsr = 0x5f80;
    __asm__ volatile("fninit; fldz; ldmxcsr %0; pxor %%xmm15, %%xmm15"
                     :: "m"(mxcsr) : "memory", "xmm15");
    fx_signal = signo;
}

static int clone_fx(void *expected)
{
    _Alignas(16) unsigned char actual[512];
    __asm__ volatile("fxsave64 %0" : "=m"(actual) :: "memory");
    return memcmp(expected, actual, 416) != 0;
}

// muslのsyscallラッパーは整数引数だけを使う。復帰直後に、別のlibc呼出しを
// 挟まず実レジスタを読み、親とfork先の両方で比較する。
static long check_fx_call(long nr, long a, long b, long c)
{
    _Alignas(16) unsigned char original[512], before[512] = {0}, after[512] = {0};
    const unsigned mxcsr = 0x3f80;
    __asm__ volatile("fxsave64 %0; fninit; fld1; fldpi; ldmxcsr %2;"
                     "pcmpeqd %%xmm15, %%xmm15; fxsave64 %1"
                     : "=m"(original), "+m"(before) : "m"(mxcsr) : "memory", "xmm15");
    static _Alignas(16) unsigned char stack[16384];
    long result = nr == SYS_clone
        ? clone(clone_fx, stack + sizeof(stack), CLONE_VM | SIGCHLD, before)
        : syscall(nr, a, b, c, 0L, 0L, 0L);
    __asm__ volatile("fxsave64 %0; fxrstor64 %1"
                     : "+m"(after) : "m"(original) : "memory");
    if (nr == SYS_clone) {
        int status;
        require(result > 0 && waitpid(result, &status, 0) == result
                && WIFEXITED(status) && !WEXITSTATUS(status), "clone child FP state");
    }
    require(!memcmp(before, after, 416), "x87, MXCSR and XMM after syscall");
    return result;
}

static void check_fx(void)
{
    struct sigaction action = {.sa_handler = change_fx}, old;
    sigemptyset(&action.sa_mask);
    require(!sigaction(SIGUSR2, &action, &old), "install FP handler");
    struct timespec now;
    require(!check_fx_call(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&now, 0), "clock with FP state");
    require(!check_fx_call(SYS_tgkill, process, syscall(SYS_gettid), SIGUSR2)
            && fx_signal == SIGUSR2, "synchronous signal and sigreturn with FP state");
    require(!sigaction(SIGUSR2, &old, NULL), "reset FP handler");
    long child = check_fx_call(SYS_fork, 0, 0, 0);
    require(child >= 0, "fork with FP state");
    if (!child) _exit(0);
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
            "child FP state");
    check_fx_call(SYS_clone, 0, 0, 0);
    puts("PASS: x87, MXCSR and XMM across syscall, signal return, fork and clone.");
}

static uintptr_t *check_segments(void)
{
    uintptr_t high = 0x100004000ULL, base = 0;
    require(!syscall(SYS_arch_prctl, Set_gs, high) && syscall(SYS_gettid) > 0
            && !syscall(SYS_arch_prctl, Get_gs, &base) && base == high, "64-bit GS base");
    // GET_GSの記録値だけでなく、forkや非同期復帰後も実際の高位GSから読む。
    uintptr_t *page = mmap((void *)0x1000004000ULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(page != MAP_FAILED && (uintptr_t)page > UINT32_MAX, "map high GS");
    *page = cookies[0];
    require(!syscall(SYS_arch_prctl, Set_gs, page) && read_gs() == cookies[0], "set main GS");

    uintptr_t fs, value;
    require(!syscall(SYS_arch_prctl, Get_fs, &fs), "save guest FS");
    page[1] = 0xbbcc;
    require(!syscall(SYS_arch_prctl, Set_fs, page + 1), "set high FS");
    long tid = syscall(SYS_gettid);
    __asm__ volatile("mov %%fs:0, %0" : "=r"(value) :: "memory");
    if (syscall(SYS_arch_prctl, Set_fs, fs))
        __builtin_trap();
    require(tid > 0 && value == page[1] && read_gs() == cookies[0] && tls_value == 7,
            "independent high FS and GS");
    return page;
}

// ゲストからは直接触らず、syscallの出力と保護変更・同一番地への再写像を競合させる。
static unsigned char *page;
static unsigned probing, finished;

static void probe(unsigned id)
{
    void *dest = page + id * 64;
    long rc = syscall(SYS_clock_gettime, CLOCK_MONOTONIC, dest);
    require(!rc || (rc == -1 && errno == EFAULT), "clock copy during remap");
    rc = syscall(SYS_gettimeofday, dest, (unsigned char *)dest + 16);
    require(!rc || (rc == -1 && errno == EFAULT), "timeval copy during remap");
    rc = syscall(SYS_mincore, page, 4096, dest);
    require(!rc || (rc == -1 && (errno == EFAULT || errno == ENOMEM)), "mincore during remap");
}

static void change_page(void)
{
    while (__atomic_load_n(&probing, __ATOMIC_ACQUIRE) != Threads)
        syscall(SYS_sched_yield);
    for (unsigned i = 0; i < 32; ++i) {
        require(!mprotect(page, 4096, PROT_NONE), "deny access");
        require(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, page) == -1 && errno == EFAULT,
                "inaccessible clock output");
        require(syscall(SYS_gettimeofday, page, NULL) == -1 && errno == EFAULT,
                "inaccessible timeval output");
        if (i % 4 == 0) {
            require(!munmap(page, 4096), "concurrent unmap");
            require(mmap(page, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                         -1, 0) == page, "fixed remap");
        } else
            require(!mprotect(page, 4096, PROT_READ | PROT_WRITE), "restore access");
        require(!syscall(SYS_clock_gettime, CLOCK_MONOTONIC, page + 128), "restored clock output");
    }
    __atomic_store_n(&finished, 1, __ATOMIC_RELEASE);
}

static void *worker(void *argument)
{
    unsigned id = (uintptr_t)argument;
    require(tls_value == 7 && getpid() == process, "initial TLS and shared PID");
    require(read_gs() == cookies[0], "inherited GS");
    require(!syscall(SYS_arch_prctl, Set_gs, &cookies[id+1]), "set worker GS");
    tids[id] = syscall(SYS_gettid);
    tls_value = id + 100;
    require(pthread_mutex_lock(&lock) == 0, "worker lock");
    ++ready;
    require(pthread_cond_broadcast(&condition) == 0, "notify ready");
    while (!start) require(pthread_cond_wait(&condition, &lock) == 0, "wait start");
    require(pthread_mutex_unlock(&lock) == 0, "worker unlock");
    __atomic_add_fetch(&probing, 1, __ATOMIC_RELEASE);
    do {
        probe(id);
    } while (!__atomic_load_n(&finished, __ATOMIC_ACQUIRE));
    for (unsigned i = 0; i < Iterations; ++i) {
        require(pthread_mutex_lock(&lock) == 0, "counter lock");
        ++counter;
        require(pthread_mutex_unlock(&lock) == 0, "counter unlock");
        // ワーカーだけが行う通常経路とキャッシュ経路を終了後の集計でも確認する。
        require(syscall(SYS_lseek, -1, 0, SEEK_SET) == -1 && errno == EBADF, "worker seek");
        require(syscall(SYS_getpid) == process, "worker cached PID");
        require(syscall(SYS_gettid) == tids[id], "worker cached TID");
        require(read_gs() == cookies[id+1], "GS after cached TID");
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

static unsigned waiters;

static void *compete_for_child(void *arg)
{
    pid_t pid = *(pid_t *)arg;
    __atomic_add_fetch(&waiters, 1, __ATOMIC_RELEASE);
    int status;
    pid_t result = waitpid(pid, &status, 0);
    if (result == -1 && errno == ECHILD)
        return NULL;
    require(result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 29, "concurrent wait status");
    return arg;
}

static void check_waiters(pthread_attr_t const *attr)
{
    int gate[2];
    require(!pipe(gate), "create child gate");
    pid_t pid = syscall(SYS_fork);
    require(pid >= 0, "fork for competing waiters");
    if (!pid) {
        char byte;
        close(gate[1]);
        _exit(read(gate[0], &byte, 1) == 1 ? 29 : 1);
    }
    close(gate[0]);
    pthread_t a, b;
    require(!pthread_create(&a, attr, compete_for_child, &pid)
            && !pthread_create(&b, attr, compete_for_child, &pid), "start competing waiters");
    while (__atomic_load_n(&waiters, __ATOMIC_ACQUIRE) != 2)
        syscall(SYS_sched_yield);
    require(write(gate[1], "!", 1) == 1, "release child");
    close(gate[1]);
    void *first, *second;
    require(!pthread_join(a, &first) && !pthread_join(b, &second)
            && ((first == &pid && !second) || (second == &pid && !first)), "reap child exactly once");
    puts("PASS: Two waiters reaped one child exactly once.");
}

static unsigned waiting_signal;

static void *wait_masked_signal(void *unused)
{
    (void)unused;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    require(!pthread_sigmask(SIG_BLOCK, &set, NULL), "block worker signal");
    __atomic_store_n(&waiting_signal, 1, __ATOMIC_RELEASE);
    struct timespec limit = {2, 0};
    require(sigtimedwait(&set, NULL, &limit) == SIGUSR2, "wait for directed masked signal");
    return NULL;
}

static void check_pending_signals(void)
{
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    require(!pthread_sigmask(SIG_BLOCK, &set, &old), "block shared signal");
    require(!kill(getpid(), SIGUSR2) && !pthread_kill(pthread_self(), SIGUSR2), "two pending sources");
    struct timespec zero = {0, 0};
    require(sigtimedwait(&set, NULL, &zero) == SIGUSR2 && sigtimedwait(&set, NULL, &zero) == SIGUSR2,
            "consume private and shared signals separately");
    require(!pthread_sigmask(SIG_SETMASK, &old, NULL), "restore signal mask");
}

struct Stream {
    int ends[2];
    unsigned seed;
};

static void *write_stream(void *arg)
{
    struct Stream *stream = arg;
    unsigned char data[4096];
    for (unsigned block = 0; block < 64; ++block) {
        for (unsigned j = 0; j < sizeof(data); ++j)
            data[j] = stream->seed + block + j;
        for (size_t sent = 0; sent < sizeof(data);) {
            ssize_t n = write(stream->ends[0], data + sent, sizeof(data) - sent);
            require(n > 0, "write concurrent stream");
            sent += n;
        }
    }
    require(!close(stream->ends[0]), "close stream writer");
    return NULL;
}

static void check_streams(pthread_attr_t *attr)
{
    struct Stream streams[2] = {{.seed = 7}, {.seed = 193}};
    pthread_t writers[2];
    for (unsigned i = 0; i < 2; ++i) {
        require(!socketpair(AF_UNIX, SOCK_STREAM, 0, streams[i].ends), "create socketpair");
        require(!pthread_create(&writers[i], attr, write_stream, &streams[i]), "start stream writer");
    }
    // 読取り単位を送信とずらし、短いreadとリング境界の両方を通す。
    unsigned char data[1009];
    for (size_t pos = 0; pos < 64 * 4096;) {
        size_t bytes = 64 * 4096 - pos;
        if (bytes > sizeof(data)) bytes = sizeof(data);
        for (unsigned i = 0; i < 2; ++i) {
            for (size_t done = 0; done < bytes;) {
                ssize_t n = read(streams[i].ends[1], data + done, bytes - done);
                require(n > 0, "read concurrent stream");
                done += n;
            }
            for (size_t j = 0; j < bytes; ++j)
                require(data[j] == (unsigned char)(streams[i].seed + (pos + j) / 4096 + pos + j),
                        "concurrent stream contents");
        }
        pos += bytes;
    }
    for (unsigned i = 0; i < 2; ++i)
        require(read(streams[i].ends[1], data, 1) == 0 && !pthread_join(writers[i], NULL)
                && !close(streams[i].ends[1]), "stream EOF and join");
    puts("PASS: Concurrent Unix socket streams and EOF.");
}

struct Socket_reader {
    int fd;
    unsigned stage;
};

static void interrupt_read(int sig) { (void)sig; }

static void *read_across_fork(void *arg)
{
    struct Socket_reader *reader = arg;
    char byte;
    __atomic_store_n(&reader->stage, 1, __ATOMIC_RELEASE);
    require(read(reader->fd, &byte, 1) == -1 && errno == EINTR, "interrupt socket read");
    __atomic_store_n(&reader->stage, 2, __ATOMIC_RELEASE);
    ssize_t n;
    do {
        n = read(reader->fd, &byte, 1);
    } while (n < 0 && errno == EINTR);
    require(n == 1 && byte == 'F', "socket read across fork");
    return NULL;
}

static void check_socket_wait(pthread_attr_t *attr)
{
    int pair[2];
    struct sigaction action = {.sa_handler = interrupt_read}, old;
    sigemptyset(&action.sa_mask);
    require(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && !sigaction(SIGUSR2, &action, &old),
            "prepare interruptible socket");
    struct Socket_reader reader = {.fd = pair[0]};
    pthread_t thread;
    require(!pthread_create(&thread, attr, read_across_fork, &reader), "start socket reader");
    // 最初のsignalがreadより先に届いても、待機を実際に中断するまで繰り返す。
    while (__atomic_load_n(&reader.stage, __ATOMIC_ACQUIRE) != 2) {
        if (__atomic_load_n(&reader.stage, __ATOMIC_ACQUIRE) == 1)
            require(!pthread_kill(thread, SIGUSR2), "signal socket reader");
        usleep(1000);
    }
    // forkでローカル待機から共有待機へ移った後、子の書込みだけで復帰できること。
    pid_t child = syscall(SYS_fork);
    require(child >= 0, "fork during socket wait");
    if (!child)
        _exit(write(pair[1], "F", 1) == 1 ? 0 : 1);
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
            "socket writer child");
    require(!pthread_join(thread, NULL) && !close(pair[0]) && !close(pair[1])
            && !sigaction(SIGUSR2, &old, NULL), "finish socket wait");
    puts("PASS: Signal interruption and fork during Unix socket read.");
}

// 同じ穴の取得は一方だけが成功する。PROT_NONEの実体化と置換が
// 競合した場合も、置換したページを古い編集結果で上書きしてはならない。
enum { Race_bytes = 4 * 4096, Race_rounds = 16 };
static pthread_barrier_t map_barrier;
static unsigned char *race_addr;
static int claimed[2];

static void *race_mapping(void *arg)
{
    unsigned id = (uintptr_t)arg;
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    for (unsigned i = 0; i < Race_rounds; ++i) {
        pthread_barrier_wait(&map_barrier);
        void *p = mmap(race_addr, Race_bytes, PROT_READ | PROT_WRITE,
                       flags | MAP_FIXED_NOREPLACE, -1, 0);
        claimed[id] = p == race_addr;
        require(claimed[id] || (p == MAP_FAILED && errno == EEXIST), "competing noreplace");
        pthread_barrier_wait(&map_barrier);
        if (!id) {
            require(claimed[0] + claimed[1] == 1, "exactly one noreplace winner");
            require(mmap(race_addr, Race_bytes, PROT_NONE, flags | MAP_FIXED, -1, 0) == race_addr,
                    "reserve race range");
        }
        pthread_barrier_wait(&map_barrier);
        if (id) {
            require(!mprotect(race_addr, Race_bytes, PROT_READ | PROT_WRITE), "materialize reservation");
        } else {
            require(mmap(race_addr, Race_bytes, PROT_READ | PROT_WRITE,
                         flags | MAP_FIXED, -1, 0) == race_addr, "replace reservation");
            race_addr[Race_bytes-1] = 0x76;
        }
        pthread_barrier_wait(&map_barrier);
        if (!id) {
            require(race_addr[Race_bytes-1] == 0x76, "replacement survived mprotect");
            require(!munmap(race_addr, Race_bytes), "release race range");
        }
    }
    return 0;
}

static void check_mapping_race(pthread_attr_t *attr)
{
    pthread_t other;
    race_addr = mmap(NULL, Race_bytes, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    require(race_addr != MAP_FAILED, "reserve race address");
    require(!pthread_barrier_init(&map_barrier, NULL, 2), "mapping barrier");
    require(!pthread_create(&other, attr, race_mapping, (void *)1), "start competing mapper");
    require(!munmap(race_addr, Race_bytes), "open race range");
    race_mapping(NULL);
    require(!pthread_join(other, NULL) && !pthread_barrier_destroy(&map_barrier), "join competing mapper");
    puts("PASS: Concurrent noreplace and mprotect against fixed replacement.");
}

int main(void)
{
    process = getpid();
    uintptr_t *gs_page = check_segments();
    check_fx();
    pthread_attr_t attributes;
    // 大きい既定stackで資源枠を増やさず、小さい枠でも別TLSと同期を検査する。
    require(pthread_attr_init(&attributes) == 0 && pthread_attr_setstacksize(&attributes, 65536) == 0,
            "thread attributes");
    check_mapping_race(&attributes);
    pthread_t threads[Threads];
    for (unsigned i = 0; i < Threads; ++i)
        require(pthread_create(&threads[i], &attributes, worker, (void *)(uintptr_t)i) == 0, "create");
    require(pthread_attr_destroy(&attributes) == 0 && pthread_mutex_lock(&lock) == 0, "main lock");
    while (ready != Threads) require(pthread_cond_wait(&condition, &lock) == 0, "wait ready");
    page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(page != MAP_FAILED, "shared probe mapping");
    page[0] = 42;
    // 全ワーカーが条件待ちへ入る間にforkする。子は共有中のmutexに触れず終了する。
    pid_t child = syscall(SYS_fork);
    require(child >= 0, "fork with waiting workers");
    if (!child) {
        if (page[0] != 42 || syscall(SYS_getpid) == process || tls_value != 7 || read_gs() != cookies[0])
            _exit(1);
        page[0] = 7;
        _exit(mprotect(page, 4096, PROT_NONE) == 0 ? 23 : 1);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 23,
            "child PID and TLS after fork");
    require(page[0] == 42, "private mapping and protection after fork");
    start = 1;
    require(pthread_cond_broadcast(&condition) == 0 && pthread_mutex_unlock(&lock) == 0, "start workers");
    change_page();
    for (unsigned i = 0; i < Threads; ++i) {
        void *result;
        require(pthread_join(threads[i], &result) == 0 && (uintptr_t)result == i + 10, "join");
        require(tids[i] > 0 && tids[i] != process, "worker TID");
    }
    require(tids[0] != tids[1] && counter == Threads * Iterations && tls_value == 7, "shared counter and private TLS");
    require(!munmap(page, 4096), "release probe page");
    puts("PASS: Concurrent guest access, mprotect, munmap and fixed remap.");
    struct sigaction action = {.sa_handler = caught_signal, .sa_flags = SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    require(sigaction(SIGUSR1, &action, 0) == 0 && pthread_attr_init(&attributes) == 0
            && pthread_attr_setstacksize(&attributes, 65536) == 0
            && pthread_create(&threads[0], &attributes, compute_with_signal, 0) == 0, "start signal computation");
    while (!signal_armed) syscall(SYS_sched_yield);
    // ワーカーはsyscallを発行しない。forkの一時停止でレジスタを破壊してはならない。
    child = syscall(SYS_fork);
    require(child >= 0, "fork with computing peer");
    if (!child)
        _exit(syscall(SYS_gettid) == syscall(SYS_getpid) ? 24 : 1);
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 24,
            "child after interrupting computation");
    require(pthread_kill(threads[0], SIGUSR1) == 0 && pthread_join(threads[0], 0) == 0,
            "interrupt and join computation");
    check_streams(&attributes);
    check_socket_wait(&attributes);
    check_waiters(&attributes);
    check_pending_signals();
    require(!pthread_create(&threads[0], &attributes, wait_masked_signal, NULL), "start signal waiter");
    while (!__atomic_load_n(&waiting_signal, __ATOMIC_ACQUIRE))
        syscall(SYS_sched_yield);
    require(!pthread_kill(threads[0], SIGUSR2) && !pthread_join(threads[0], NULL)
            && !pthread_attr_destroy(&attributes), "wake signal waiter");
    puts("PASS: Fork with a computing peer and separate private and process signals.");
    require(pthread_mutex_destroy(&lock) == 0 && pthread_cond_destroy(&condition) == 0, "destroy synchronization");
    require(read_gs() == cookies[0] && !syscall(SYS_arch_prctl, Set_gs, 0), "restore main GS");
    require(!munmap(gs_page, 4096), "release GS page");
    puts("PASS: GS across syscalls, thread switches and fork.");
    puts("PASS: Pthread create/join, private TLS, mutex, condition variable, and futex.");
    puts("PASS: Async signal preserved GPR, flags, XMM, red zone, and TLS.");
    return 0;
}
