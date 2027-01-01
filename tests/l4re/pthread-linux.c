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
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <poll.h>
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

// Files → Process を取得する ioctl と、Process を保持してゲスト番地を
// 参照する clock_nanosleep を、別のページの保護変更と並行して実行する。
enum { Mapping_readers = 8, Mapping_rounds = 1024 };
struct mapping_access {
    pthread_barrier_t start;
    int fd;
};

static void *query_descriptor(void *arg)
{
    struct mapping_access *race = arg;
    pthread_barrier_wait(&race->start);
    for (int i = 0; i < Mapping_rounds; ++i)
        require(syscall(SYS_ioctl, race->fd, 0x5401, NULL) == -1 && errno == ENOTTY,
                "eventfd terminal query");
    return NULL;
}

static void *read_deadline(void *arg)
{
    struct mapping_access *race = arg;
    const struct timespec expired = {0};
    pthread_barrier_wait(&race->start);
    for (int i = 0; i < Mapping_rounds; ++i)
        require(!clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &expired, NULL),
                "process deadline read");
    return NULL;
}

static void check_mapping_readers(void)
{
    pthread_t workers[Mapping_readers + 1];
    pthread_attr_t attr;
    struct mapping_access race = {.fd = eventfd(0, 0)};
    void *area = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(area != MAP_FAILED && race.fd >= 0, "mapping reader resources");
    require(!pthread_barrier_init(&race.start, NULL, Mapping_readers + 2), "mapping reader barrier");
    require(!pthread_attr_init(&attr) && !pthread_attr_setstacksize(&attr, 8192), "reader stack");
    for (int i = 0; i <= Mapping_readers; ++i)
        require(!pthread_create(&workers[i], &attr, i ? read_deadline : query_descriptor, &race),
                "mapping reader thread");
    pthread_barrier_wait(&race.start);
    for (int i = 0; i < Mapping_rounds; ++i)
        require(!mprotect(area, 4096, (i & 1) ? PROT_READ | PROT_WRITE : PROT_READ),
                "mapping writer progress");
    for (int i = 0; i <= Mapping_readers; ++i)
        require(!pthread_join(workers[i], NULL), "mapping reader progress");
    require(!pthread_attr_destroy(&attr) && !pthread_barrier_destroy(&race.start),
            "finish mapping readers");
    require(!munmap(area, 4096) && !close(race.fd), "release mapping reader resources");
    puts("PASS: Concurrent ioctl, clock_nanosleep and mprotect made progress.");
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

// 同一の実体を異なる権限で分割し、複数回のRM要求にまたがる復元を確認する。
static void check_split_fork(void)
{
    enum { Page = 4096, Pages = 17, Bytes = Page * Pages };
    unsigned char *data = mmap(NULL, Bytes, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(data != MAP_FAILED, "map split region");
    for (int i = 0; i < Pages; ++i) {
        data[i * Page] = i + 1;
        if (i % 2)
            require(!mprotect(data + i * Page, Page, PROT_READ), "split region");
    }
    pid_t child = syscall(SYS_fork);
    require(child >= 0, "fork split region");
    if (!child) {
        for (int i = 0; i < Pages; ++i) {
            if (data[i * Page] != i + 1)
                _exit(1);
            if (!(i % 2))
                data[i * Page] = 0;
        }
        if (mprotect(data, Bytes, PROT_READ | PROT_WRITE))
            _exit(2);
        for (int i = 1; i < Pages; i += 2)
            data[i * Page] = 0;
        _exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status)
            && WEXITSTATUS(status) == 0, "restore split region");
    for (int i = 0; i < Pages; ++i)
        require(data[i * Page] == i + 1, "private split region");
    require(!munmap(data, Bytes), "unmap split region");
    puts("PASS: Split mapping offsets and private writes across fork.");
}

static pthread_barrier_t clone_barrier;

static int check_child_tid(void *arg)
{
    return *(int *)arg != syscall(SYS_gettid);
}

// muslのpthread_create内部の直列化を避け、二つの親から直接cloneする。
static void *clone_parent(void *arg)
{
    _Alignas(16) unsigned char stack[8192];
    for (int i = 0; i < 8; ++i) {
        int parent_tid = -1, child_tid = -1, status;
        pthread_barrier_wait(&clone_barrier);
        int pid = clone(check_child_tid, stack + sizeof(stack),
                        CLONE_VM | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD,
                        &child_tid, &parent_tid, NULL, &child_tid);
        require(pid > 0 && parent_tid == pid, "publish parent TID");
        require(waitpid(pid, &status, 0) == pid && WIFEXITED(status)
                && WEXITSTATUS(status) == 0 && child_tid == pid, "publish child TID");
    }
    return arg;
}

static void check_parallel_clone(pthread_attr_t *attr)
{
    pthread_t other;
    require(!pthread_barrier_init(&clone_barrier, NULL, 2), "clone barrier");
    require(!pthread_create(&other, attr, clone_parent, NULL), "start competing clone");
    clone_parent(NULL);
    require(!pthread_join(other, NULL) && !pthread_barrier_destroy(&clone_barrier), "join clone");
    puts("PASS: Concurrent clone publishes parent and child TIDs.");
}

// Two waiters race for a single notification, then the same watch is rearmed.
// The registered fd is replaced while a duplicate keeps the original file alive.
struct epoll_race {
    int epoll;
    pthread_barrier_t start;
    int seen[2];
};

static void *wait_one_shot(void *arg)
{
    struct epoll_race *race = arg;
    for (unsigned round = 1; round <= 32; ++round) {
        struct epoll_event event;
        pthread_barrier_wait(&race->start);
        int n = epoll_wait(race->epoll, &event, 1, 0);
        require(n == 0 || (n == 1 && event.data.u64 == round && (event.events & EPOLLIN)),
                "one-shot event identity");
        if (n) __atomic_add_fetch(&race->seen[round % 2], 1, __ATOMIC_RELAXED);
        pthread_barrier_wait(&race->start);
    }
    return NULL;
}

static void check_epoll_race(pthread_attr_t *attr)
{
    struct epoll_race race = {.epoll = epoll_create1(0)};
    int fd = eventfd(1, EFD_NONBLOCK);
    int alias = dup(fd);
    int empty = eventfd(0, EFD_NONBLOCK);
    require(race.epoll >= 0 && fd >= 0 && alias >= 0 && empty >= 0, "epoll descriptors");
    require(!pthread_barrier_init(&race.start, NULL, 3), "epoll barrier");
    pthread_t waiters[2];
    for (int i = 0; i < 2; ++i)
        require(!pthread_create(&waiters[i], attr, wait_one_shot, &race), "epoll waiter");
    for (unsigned round = 1; round <= 32; ++round) {
        race.seen[round % 2] = 0;
        struct epoll_event event = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = round};
        require(epoll_ctl(race.epoll, round == 1 ? EPOLL_CTL_ADD : EPOLL_CTL_MOD, fd, &event) == 0,
                "epoll rearm");
        pthread_barrier_wait(&race.start);
        require(dup2(empty, fd) == fd && dup2(alias, fd) == fd, "epoll concurrent fd reuse");
        pthread_barrier_wait(&race.start);
        require(race.seen[round % 2] == 1, "one delivery per rearm");
    }
    for (int i = 0; i < 2; ++i)
        require(!pthread_join(waiters[i], NULL), "epoll join");
    pthread_barrier_destroy(&race.start);
    close(alias);
    close(fd);
    close(empty);
    close(race.epoll);
    puts("PASS: Concurrent epoll one-shot delivery and descriptor reuse.");
}

enum { Private_wait_bits = 128 + 9, Private_wake_bits = 128 + 10, Private_move = 128 + 4 };

struct futex_race {
    int words[65];
    struct timespec limit;
    pthread_barrier_t start;
};

struct futex_arg {
    struct futex_race *race;
    unsigned bit;
};

static void *wait_requeued(void *arg)
{
    struct futex_arg *a = arg;
    pthread_barrier_wait(&a->race->start);
    long rc = syscall(SYS_futex, a->race->words, Private_wait_bits, 0, &a->race->limit, NULL, a->bit);
    require(rc == 0, "requeued futex wake");
    return NULL;
}

static void *wait_timeout(void *arg)
{
    struct timespec timeout = {.tv_nsec = 50000000};
    require(syscall(SYS_futex, arg, 128, 0, &timeout, NULL, 0) == -1 && errno == ETIMEDOUT,
            "requeued waiter timed out");
    return NULL;
}

static void *wait_interrupted(void *word)
{
    struct timespec timeout = {.tv_sec = 5};
    long result = syscall(SYS_futex, word, 128, 0, &timeout, NULL, 0);
    require(result == -1 && errno == EINTR && signal_received, "requeued futex signal");
    return NULL;
}

static void check_futex_interrupt(pthread_attr_t *attr)
{
    int words[2] = {0};
    pthread_t waiter;
    signal_received = 0;
    require(!pthread_create(&waiter, attr, wait_interrupted, words), "interruptible futex waiter");
    // 登録が実際に完了したことを REQUEUE で確認してから fork する。
    for (;;) {
        long moved = syscall(SYS_futex, words, Private_move, 0, 1, words + 1, 0);
        require(moved == 0 || moved == 1, "move interruptible waiter");
        if (moved) break;
        sched_yield();
    }
    pid_t child = fork();
    require(child >= 0, "fork during private wait");
    if (!child)
        _exit(syscall(SYS_futex, words + 1, 129, 1, NULL, NULL, 0) != 0);
    int status;
    require(waitpid(child, &status, 0) == child && status == 0, "private wait not inherited");
    require(!pthread_kill(waiter, SIGUSR1) && !pthread_join(waiter, NULL), "interrupt after fork");
    require(syscall(SYS_futex, words + 1, 129, 1, NULL, NULL, 0) == 0, "interrupt removed waiter");
    puts("PASS: Signal and fork during requeued private futex wait.");
}

struct event_transfer {
    int fd;
    int writer;
    pthread_barrier_t start;
};

static void *wait_event_transfer(void *arg)
{
    struct event_transfer *event = arg;
    pthread_barrier_wait(&event->start);
    eventfd_t value;
    if (event->writer)
        require(!eventfd_write(event->fd, 1), "eventfd unblocked writer");
    else
        require(!eventfd_read(event->fd, &value) && value == 7, "eventfd unblocked reader");
    return NULL;
}

static void check_event_transfer(pthread_attr_t *attr)
{
    for (int writer = 0; writer <= 1; ++writer) {
        struct event_transfer event = {.fd = eventfd(0, 0), .writer = writer};
        require(event.fd >= 0 && !pthread_barrier_init(&event.start, NULL, 2), "blocking eventfd");
        if (writer)
            require(!eventfd_write(event.fd, UINT64_MAX - 1), "saturate eventfd");
        pthread_t waiter;
        require(!pthread_create(&waiter, attr, wait_event_transfer, &event), "eventfd waiter");
        pthread_barrier_wait(&event.start);
        pid_t child = syscall(SYS_fork);
        require(child >= 0, "fork during eventfd wait");
        eventfd_t value;
        if (!child) {
            if (writer)
                _exit(eventfd_read(event.fd, &value) || value != UINT64_MAX - 1);
            _exit(eventfd_write(event.fd, 7) != 0);
        }
        int status;
        require(waitpid(child, &status, 0) == child && status == 0, "child eventfd transfer");
        require(!pthread_join(waiter, NULL), "eventfd resume after fork");
        if (writer)
            require(!eventfd_read(event.fd, &value) && value == 1, "writer resumed once");
        require(!pthread_barrier_destroy(&event.start) && !close(event.fd), "release eventfd");
    }
    puts("PASS: Blocking eventfd reader and saturated writer across fork.");
}

static void check_requeue(pthread_attr_t *attr)
{
    struct futex_race race = {0};
    require(!pthread_barrier_init(&race.start, NULL, 3), "futex barrier");
    for (int round = 0; round < 8; ++round) {
        // 隣接する番地と、同じバケットに入り得る離れた番地の両方を使う。
        int *to = race.words + (round % 2 ? 1 : 64);
        pthread_t threads[2];
        clock_gettime(CLOCK_MONOTONIC, &race.limit);
        race.limit.tv_sec += 3;
        struct futex_arg args[2] = {{&race, 1}, {&race, 2}};
        for (int i = 0; i < 2; ++i)
            require(!pthread_create(&threads[i], attr, wait_requeued, &args[i]), "futex waiter");
        pthread_barrier_wait(&race.start);
        require(syscall(SYS_futex, race.words, Private_move, 0, 2, to, 1) == -1 && errno == EAGAIN,
                "futex compare");
        // Linux は待機中に意図せず起床すると、元のアドレスで WAIT を
        // やり直すことがある。移動数の累計では個々の待機者を識別できない。
        // まず延べ2件を移し、以後も元のキューに戻った待機者を移動する。
        int transfers = 0;
        for (int i = 0; i < 2; ++i) {
            for (;;) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                require(now.tv_sec < race.limit.tv_sec ||
                        (now.tv_sec == race.limit.tv_sec && now.tv_nsec < race.limit.tv_nsec),
                        "requeue wake deadline");
                long moved = syscall(SYS_futex, race.words, Private_move, 0, 2, to, 0);
                require(moved >= 0 && moved <= 2 - i, "futex requeue");
                transfers += moved;
                if (transfers < 2) {
                    sched_yield();
                    continue;
                }
                require(syscall(SYS_futex, to, Private_wake_bits, 2, NULL, NULL, 4) == 0,
                        "unmatched bitset leaves waiters queued");
                long woke = syscall(SYS_futex, to, Private_wake_bits, 2, NULL, NULL, args[i].bit);
                require(woke == 0 || woke == 1, "bitset selects one waiter");
                if (woke)
                    break;
                sched_yield();
            }
            require(!pthread_join(threads[i], NULL), "requeue join");
        }
        require(syscall(SYS_futex, race.words, Private_wake_bits, 2, NULL, NULL, 3) == 0,
                "old queue empty");
    }
    pthread_barrier_destroy(&race.start);
    pthread_t timed;
    require(!pthread_create(&timed, attr, wait_timeout, race.words), "timed futex waiter");
    int source = 0;
    int moved = 0;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    do {
        long n = syscall(SYS_futex, race.words + source, Private_move, 0, 1, race.words + !source, 0);
        require(n == 0 || n == 1, "requeue around timeout");
        if (n) {
            source = !source;
            moved = 1;
        } else if (moved)
            break;
        sched_yield();
        clock_gettime(CLOCK_MONOTONIC, &now);
        require(now.tv_sec - start.tv_sec < 3, "timed waiter progress");
    } while (1);
    require(!pthread_join(timed, NULL), "timeout join");
    for (int i = 0; i < 2; ++i)
        require(syscall(SYS_futex, race.words + i, Private_wake_bits, 1, NULL, NULL, 1) == 0,
                "timed waiter unlinked");
    puts("PASS: Private futex compare, requeue and bitset wake.");
}

struct poll_race {
    int timer;
    int event;
    pthread_barrier_t start;
};

static void *arm_poll(void *arg)
{
    struct poll_race *race = arg;
    pthread_barrier_wait(&race->start);
    struct itimerspec timer = {.it_value = {.tv_nsec = 1000000}};
    require(!timerfd_settime(race->timer, 0, &timer, NULL), "arm polled timer");
    pthread_barrier_wait(&race->start);
    uint64_t one = 1;
    require(write(race->event, &one, sizeof(one)) == sizeof(one), "notify polled aliases");
    return NULL;
}

static void check_poll_wait(pthread_attr_t *attr)
{
    struct poll_race race = {.timer = timerfd_create(CLOCK_MONOTONIC, 0), .event = eventfd(0, 0)};
    int alias = dup(race.event);
    require(race.timer >= 0 && race.event >= 0 && alias >= 0, "poll descriptors");
    require(!pthread_barrier_init(&race.start, NULL, 2), "poll barrier");
    pthread_t worker;
    require(!pthread_create(&worker, attr, arm_poll, &race), "poll notifier");
    struct pollfd fds[] = {{race.event, POLLIN, 0}, {alias, POLLIN, 0}, {race.timer, POLLIN, 0}};
    pthread_barrier_wait(&race.start);
    require(poll(fds, 3, 2000) == 1 && fds[2].revents == POLLIN, "poll deadline changed");
    uint64_t ticks;
    require(read(race.timer, &ticks, sizeof(ticks)) == sizeof(ticks), "read polled timer");
    pthread_barrier_wait(&race.start);
    require(poll(fds, 3, 2000) == 2 && fds[0].revents == POLLIN && fds[1].revents == POLLIN,
            "poll aliases woke together");
    require(!pthread_join(worker, NULL), "poll join");
    pthread_barrier_destroy(&race.start);
    close(alias);
    close(race.event);
    close(race.timer);
    puts("PASS: Poll timer rearm and alias notification.");
}

int main(void)
{
    process = getpid();
    uintptr_t *gs_page = check_segments();
    check_fx();
    check_split_fork();
    pthread_attr_t attributes;
    // 大きい既定stackで資源枠を増やさず、小さい枠でも別TLSと同期を検査する。
    require(pthread_attr_init(&attributes) == 0 && pthread_attr_setstacksize(&attributes, 65536) == 0,
            "thread attributes");
    check_mapping_race(&attributes);
    check_mapping_readers();
    check_epoll_race(&attributes);
    check_requeue(&attributes);
    check_poll_wait(&attributes);
    check_parallel_clone(&attributes);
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
    check_futex_interrupt(&attributes);
    check_event_transfer(&attributes);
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
