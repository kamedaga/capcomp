#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <unistd.h>

static _Thread_local int tls_value = 7;
// 小さいquotaでELF準備が失敗する対照にも使う。BSSを省いた別ELFへ差し替えない。
static volatile char large_bss[64 * 1024];
static void handler(int number) { (void)number; }
static volatile sig_atomic_t pipe_signals;
static volatile sig_atomic_t vfork_value, parent_resumed;
static void pipe_handler(int number) { if (number == SIGPIPE) ++pipe_signals; }
static void require(int ok, char const *step)
{
    if (!ok) { fprintf(stderr, "FAIL: exec %s (errno=%d)\n", step, errno); _exit(1); }
}

static void check_pipes(char const *program)
{
    int p[2], status;
    char bytes[2048];
    require(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0
            && fcntl(p[0], F_GETFD) == FD_CLOEXEC && fcntl(p[1], F_GETFD) == FD_CLOEXEC,
            "pipe2 flags");
    int writer = dup(p[1]);
    require(writer >= 0 && close(p[1]) == 0, "duplicate pipe writer");
    require(read(p[0], bytes, 1) == -1 && errno == EAGAIN, "empty pipe with a duplicated writer is not EOF");
    struct iovec out[] = {{"ab", 2}, {"cd", 2}}, in[] = {{bytes, 1}, {bytes + 1, 3}};
    require(writev(writer, out, 2) == 4 && readv(p[0], in, 2) == 4 && !memcmp(bytes, "abcd", 4), "pipe vectors");
    require(lseek(p[0], 0, SEEK_CUR) == -1 && errno == ESPIPE, "pipe cannot seek");
    require(write(p[0], bytes, 0) == -1 && errno == EBADF
            && read(writer, bytes, 0) == -1 && errno == EBADF, "pipe endpoint direction");
    memset(bytes, 'p', sizeof(bytes));
    size_t filled = 0;
    while (filled < 1024 * 1024) {
        ssize_t size = write(writer, bytes, sizeof(bytes));
        if (size < 0) break;
        filled += size;
    }
    require(errno == EAGAIN && filled >= sizeof(bytes), "bounded nonblocking pipe");
    require(read(p[0], bytes, 1) == 1 && write(writer, "pq", 2) == -1 && errno == EAGAIN,
            "small nonblocking writes remain atomic");
    size_t remaining = filled - 1;
    while (remaining) {
        ssize_t size = read(p[0], bytes, sizeof(bytes));
        require(size > 0 && (size_t)size <= remaining, "drain full pipe");
        remaining -= size;
    }
    require(read(p[0], bytes, 1) == -1 && errno == EAGAIN && close(writer) == 0
            && read(p[0], bytes, 1) == 0 && close(p[0]) == 0, "EOF after the last writer closes");

    require(pipe2(p, O_CLOEXEC) == 0, "pipe for exec");
    require(prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) == 0, "prepare keepcaps");
    pid_t child = fork();
    require(child >= 0, "fork pipe writer");
    if (!child) {
        close(p[0]);
        require(prctl(PR_GET_KEEPCAPS, 0L, 0L, 0L, 0L) == 1, "keepcaps inherited across fork");
        writer = dup(p[1]);
        require(writer >= 0, "duplicate writer before exec");
        char opened[24], closed[24];
        snprintf(opened, sizeof(opened), "%d", writer); snprintf(closed, sizeof(closed), "%d", p[1]);
        char *arguments[] = {(char *)program, "pipe-writer", opened, closed, 0};
        execve(program, arguments, environ);
        require(0, "exec pipe writer returned");
    }
    close(p[1]);
    size_t received = 0;
    for (;;) {
        ssize_t size = read(p[0], bytes, sizeof(bytes));
        require(size >= 0, "read blocking pipe");
        if (!size) break;
        for (ssize_t i = 0; i < size; ++i) require(bytes[i] == 'p', "large write contents");
        received += size;
    }
    require(received == 9000, "large blocking write survived fork/exec and reached EOF");
    require(close(p[0]) == 0 && waitpid(child, &status, 0) == child && status == 0, "reap pipe writer");

    require(pipe(p) == 0 && close(p[0]) == 0, "pipe without readers");
    require(signal(SIGPIPE, SIG_IGN) != SIG_ERR && write(p[1], "x", 1) == -1 && errno == EPIPE,
            "ignored SIGPIPE returns EPIPE");
    require(signal(SIGPIPE, pipe_handler) != SIG_ERR && write(p[1], "x", 1) == -1
            && errno == EPIPE && pipe_signals == 1, "SIGPIPE handler returned to EPIPE");
    sigset_t mask, pending;
    sigemptyset(&mask); sigaddset(&mask, SIGPIPE);
    require(signal(SIGPIPE, SIG_DFL) != SIG_ERR && sigprocmask(SIG_BLOCK, &mask, 0) == 0
            && write(p[1], "x", 1) == -1 && errno == EPIPE
            && sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE), "blocked SIGPIPE remains pending");
    struct timespec timeout = {0};
    require(sigtimedwait(&mask, 0, &timeout) == SIGPIPE && sigprocmask(SIG_UNBLOCK, &mask, 0) == 0,
            "consume blocked SIGPIPE");
    child = fork();
    require(child >= 0, "fork SIGPIPE writer");
    if (!child) { write(p[1], "x", 1); _exit(99); }
    require(close(p[1]) == 0 && waitpid(child, &status, 0) == child
            && WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE, "default SIGPIPE termination");
    puts("PASS: Pipes, duplicated endpoints, nonblocking vectors, atomic writes, fork/exec EOF, and SIGPIPE.");
}

static void check_vfork(char const *program)
{
    // 二つ目のleaseも調べ、slab途中のoffsetを共有時に落とさないことを確認する。
    char *first = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(first != MAP_FAILED && shared != MAP_FAILED, "vfork shared mapping setup");
    pid_t child = vfork();
    require(child >= 0, "vfork");
    if (!child) {
        vfork_value = 10; shared[17] = 'v';
        for (int i = 0; i < 4; ++i) syscall(SYS_sched_yield);
        if (parent_resumed) _exit(90);
        char *arguments[] = {"public.txt", 0};
        execve("public.txt", arguments, environ);
        if (errno != ENOEXEC || parent_resumed) _exit(91);
        vfork_value = 11;
        _exit(23);
    }
    parent_resumed = 1;
    int status;
    require(vfork_value == 11 && shared[17] == 'v' && waitpid(child, &status, 0) == child
            && WIFEXITED(status) && WEXITSTATUS(status) == 23, "shared memory and parent blocked through failed exec to exit");
    parent_resumed = 0;
    child = vfork();
    require(child >= 0, "vfork for exec");
    if (!child) {
        vfork_value = 12; shared[17] = 'e';
        char *arguments[] = {(char *)program, "vfork-exec", 0};
        execve(program, arguments, environ);
        _exit(92);
    }
    parent_resumed = 1;
    require(vfork_value == 12 && shared[17] == 'e' && waitpid(child, &status, 0) == child
            && WIFEXITED(status) && WEXITSTATUS(status) == 31, "vfork exec detached the child's image");
    require(munmap(first, 4096) == 0 && munmap(shared, 4096) == 0, "release vfork mappings");
    puts("PASS: Vfork shared data and mappings, blocked the parent through failed exec, and released it on exec or exit.");
}

int main(int argc, char **argv)
{
    char const *program = argc == 2 && !strcmp(argv[1], "native") ? argv[0] : "/bin/exec-probe";
    int quota = argc == 2 && !strcmp(argv[1], "quota");
    if (argc == 2 && !strcmp(argv[1], "vfork-exec")) {
        require(vfork_value == 0 && tls_value == 7, "vfork exec initialized a new image");
        return 31;
    }
    if (argc == 4 && !strcmp(argv[1], "pipe-writer")) {
        require(prctl(PR_GET_KEEPCAPS, 0L, 0L, 0L, 0L) == 0, "keepcaps reset by exec");
        int writer = atoi(argv[2]), closed = atoi(argv[3]);
        char payload[9000]; memset(payload, 'p', sizeof(payload));
        require(fcntl(closed, F_GETFD) == -1 && errno == EBADF && write(writer, payload, sizeof(payload)) == sizeof(payload),
                "pipe fd retained and CLOEXEC alias closed");
        return 0;
    }
    large_bss[sizeof(large_bss) - 1] = 42;
    if (argc == 5) {
        int fd = atoi(argv[3]), closed = atoi(argv[4]);
        require(getpid() == atoi(argv[2]) && tls_value == 7 && large_bss[0] == 0, "PID retained, TLS and BSS reset");
        require(getenv("PROBE") && !strcmp(getenv("PROBE"), "from-exec"), "environment copied");
        require(fcntl(closed, F_GETFD) == -1 && errno == EBADF, "CLOEXEC fd closed");
        require(fcntl(fd, F_GETFL) & O_NONBLOCK, "shared file status flags retained");
        struct sigaction action;
        sigset_t mask;
        require(sigaction(SIGUSR1, 0, &action) == 0 && action.sa_handler == SIG_DFL, "caught signal action reset");
        require(sigprocmask(SIG_SETMASK, 0, &mask) == 0 && sigismember(&mask, SIGUSR2), "signal mask retained");
        char bytes[2];
        if (!strcmp(argv[1], "child")) {
            require(read(fd, bytes, 2) == 2 && !memcmp(bytes, "ub", 2), "open fd and shared offset retained");
            tls_value = 88;
            char *arguments[] = {argv[0], "final", argv[2], argv[3], argv[4], 0};
            execve(argv[0], arguments, environ);
            require(0, "second exec returned");
        }
        require(!strcmp(argv[1], "final") && read(fd, bytes, 1) == 1 && bytes[0] == 'l', "second exec and shared offset");
        return 23;
    }
    tls_value = 99;
    large_bss[0] = 63;
    char *arguments[] = {(char *)program, "unused", 0};
    require(execve("public.txt", arguments, environ) == -1 && errno == ENOEXEC, "invalid ELF rejected");
    require(execve("/rom/exec-probe", arguments, environ) == -1 && errno == ENOENT, "no startup ROM fallback");
    require(syscall(SYS_execve, program, 1, environ) == -1 && errno == EFAULT, "invalid argv rejected");
    char oversized[50000];
    memset(oversized, 'a', sizeof(oversized) - 1); oversized[sizeof(oversized) - 1] = 0;
    char *too_large[] = {(char *)program, oversized, 0};
    // Linux本体はこれより大きいargvを扱うため、prototype固有の上限はL4Reでだけ検査する。
    if (strcmp(program, argv[0]))
        require(execve(program, too_large, environ) == -1 && errno == E2BIG, "argument budget enforced");
    if (quota) {
        char byte;
        require(read(0, &byte, 1) == -1 && errno == EACCES, "kernel denied input through a read-only Vcon cap");
        require(execve(program, arguments, environ) == -1 && errno == ENOMEM, "preparation quota rejected");
        require(tls_value == 99 && large_bss[0] == 63 && large_bss[sizeof(large_bss) - 1] == 42,
                "old image survived exec failure");
        puts("PASS: Exec preparation failure preserved the old image.");
        return 0;
    }
    check_pipes(program);
    require(prctl(PR_GET_KEEPCAPS, 0L, 0L, 0L, 0L) == 1
            && prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L) == 0, "parent keepcaps independent");
    check_vfork(program);
    if (strcmp(program, argv[0]))
        require(open("/tmp/not-published", O_CREAT | O_WRONLY, 0600) == -1 && errno == EACCES,
                "temporary storage requires its own capability");
    int fd = open("public.txt", O_RDONLY);
    require(fd >= 0 && dup2(fd, 7) == 7 && fcntl(7, F_SETFD, FD_CLOEXEC) == 0, "prepare shared fds");
    require(lseek(fd, 1, SEEK_SET) == 1, "initial file offset");
    struct sigaction action = {.sa_handler = handler};
    sigset_t mask;
    sigemptyset(&action.sa_mask); sigemptyset(&mask); sigaddset(&mask, SIGUSR2);
    require(sigaction(SIGUSR1, &action, 0) == 0 && sigprocmask(SIG_BLOCK, &mask, 0) == 0, "prepare signal state");
    pid_t child = fork();
    require(child >= 0, "fork");
    if (!child) {
        require(fcntl(fd, F_SETFL, O_NONBLOCK) == 0, "update shared file status flags");
        char pid[24], opened[24];
        snprintf(pid, sizeof(pid), "%d", (int)getpid()); snprintf(opened, sizeof(opened), "%d", fd);
        char *next[] = {(char *)program, "child", pid, opened, "7", 0};
        char *environment[] = {"PROBE=from-exec", 0};
        execve(program, next, environment);
        require(0, "first exec returned");
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 23, "reap exec child");
    char byte;
    require(tls_value == 99 && fcntl(7, F_GETFD) == FD_CLOEXEC && (fcntl(fd, F_GETFL) & O_NONBLOCK)
            && read(fd, &byte, 1) == 1 && byte == 'i',
            "parent image and fd table remained private, file offset remained shared");
    require(close(fd) == 0 && close(7) == 0, "close inherited fds");
    puts("PASS: Fork, repeated exec, wait, argv/envp, TLS, signal state, shared fds, and CLOEXEC.");
    return 0;
}
