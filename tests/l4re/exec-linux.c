#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>
#include <sys/time.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <dirent.h>
#include <sys/resource.h>
#include <pthread.h>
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

// syscallのポインタ検査を通らない通常のロード・ストアでも、保護と解除を確認する。
// fork後に新規に割り当てて、CoW継承時のページャとは独立に検査する。
static void check_page_permissions(void)
{
    for (int mode = 0; mode < 3; ++mode) {
        int ready[2];
        require(!pipe(ready), "page permission progress pipe");
        pid_t child = fork();
        require(child >= 0, "fork for page permissions");
        if (!child) {
            void *base = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            require(base != MAP_FAILED, "allocate private page");
            volatile unsigned char *page = base;
            require(!*page, "initial zero page");
            for (unsigned i = 1; i < 17; ++i) {
                *page = i;
                require(!mprotect(base, 4096, PROT_READ) && *page == i, "downgrade keeps data");
                require(!mprotect(base, 4096, PROT_READ | PROT_WRITE), "restore write permission");
            }
            *page = 42;
            if (mode == 0)
                require(!mprotect(base, 4096, PROT_READ) && *page == 42, "read-only page");
            else if (mode == 1)
                require(!mprotect(base, 4096, PROT_NONE), "remove all permissions");
            else
                require(!munmap(base, 4096), "remove private page");
            // 準備中の予期しないSIGSEGVを成功と判定しない。
            require(write(ready[1], "!", 1) == 1, "report protection ready");
            if (mode == 0)
                *page = 43;
            else
                (void)*page;
            _exit(1);
        }
        close(ready[1]);
        int status;
        char marker;
        require(waitpid(child, &status, 0) == child && WIFSIGNALED(status)
                && WTERMSIG(status) == SIGSEGV && read(ready[0], &marker, 1) == 1,
                "native page protection");
        close(ready[0]);
    }
    puts("PASS: Private page permissions and unmapping.");
}

// 親は子から通知されたファイル末尾の範囲を使って例外を分類する。
// 一度通知した範囲を保護変更・置換で取り消した場合も検査する。
static void check_file_faults(void)
{
    enum { Beyond_eof, Denied, Replaced };
    for (int mode = Beyond_eof; mode <= Replaced; ++mode) {
        int ready[2];
        require(!pipe(ready), "file fault progress pipe");
        pid_t child = fork();
        require(child >= 0, "fork for file fault");
        if (!child) {
            int fd = open("public.txt", O_RDONLY);
            require(fd >= 0, "open short file");
            void *base = mmap(NULL, 8192, PROT_NONE, MAP_PRIVATE, fd, 0);
            require(base != MAP_FAILED && !close(fd), "map past EOF");
            unsigned char *end = (unsigned char *)base + 4096;
            require(!mprotect(base, 8192, PROT_READ), "allow read past EOF");
            if (mode == Denied)
                require(!mprotect(end, 4096, PROT_NONE), "deny read past EOF");
            if (mode == Replaced)
                require(mmap(end, 4096, PROT_NONE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
                             -1, 0) == end, "replace page past EOF");
            require(write(ready[1], "!", 1) == 1, "report file fault ready");
            (void)*(volatile unsigned char *)end;
            _exit(1);
        }
        close(ready[1]);
        int status;
        char marker;
        require(waitpid(child, &status, 0) == child && WIFSIGNALED(status)
                && WTERMSIG(status) == (mode == Beyond_eof ? SIGBUS : SIGSEGV)
                && read(ready[0], &marker, 1) == 1, "file fault signal");
        close(ready[0]);
    }
    puts("PASS: File faults after protection changes and replacement.");
}

// 同じフィルタ下で許可した時刻取得と、SIGSYSを要求した時刻取得を両方検査する。
static void check_clock_filter(void)
{
    int ready[2];
    require(!pipe(ready), "clock filter progress pipe");
    pid_t child = fork();
    require(child >= 0, "fork for clock filter");
    if (!child) {
        struct Insn { uint16_t op; uint8_t yes, no; uint32_t value; } code[] = {
            {0x20, 0, 0, 0},                  // load seccomp_data.nr
            {0x15, 0, 1, SYS_clock_gettime},  // if equal, trap
            {0x06, 0, 0, 0x00030000},         // SECCOMP_RET_TRAP
            {0x06, 0, 0, 0x7fff0000},         // SECCOMP_RET_ALLOW
        };
        struct { uint16_t count; struct Insn *data; } filter = {4, code};
        require(!prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L), "set no new privileges");
        require(prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) == 1, "get no new privileges");
        require(!prctl(PR_SET_SECCOMP, 2L, &filter, 0L, 0L), "install clock filter");
        // 追加のフィルタは引数を確認し、先に設定した制限も残す。
        struct Insn args[] = {
            {0x20, 0, 0, 0}, {0x15, 0, 3, SYS_write},
            {0x20, 0, 0, 16}, {0x15, 1, 0, (uint32_t)ready[1]},
            {0x06, 0, 0, 0x00030000}, {0x06, 0, 0, 0x7fff0000},
        };
        filter.count = sizeof args / sizeof *args;
        filter.data = args;
        require(!prctl(PR_SET_SECCOMP, 2L, &filter, 0L, 0L), "stack argument filter");
        struct timespec ts;
        struct timeval tv;
        require(!syscall(SYS_gettimeofday, &tv, NULL), "allowed time syscall");
        require(write(ready[1], "!", 1) == 1, "report clock filter ready");
        syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
        _exit(1);
    }
    close(ready[1]);
    int status;
    char marker;
    require(waitpid(child, &status, 0) == child && WIFSIGNALED(status)
            && WTERMSIG(status) == SIGSYS && read(ready[0], &marker, 1) == 1, "filtered clock syscall");
    close(ready[0]);
    puts("PASS: Clock calls respect seccomp.");
}

static void check_job_membership(void)
{
    pid_t group = getpgrp(), session = getsid(0);
    require(group > 0 && session > 0, "initial job");
    pid_t leader = fork();
    require(leader >= 0, "fork pipeline leader");
    if (!leader) {
        require(getpgrp() == group && getsid(0) == session, "inherit job");
        require(!setpgid(0, 0) && getpgrp() == getpid(), "create group");
        require(setsid() == -1 && errno == EPERM, "group leader cannot create a session");
        _exit(0);
    }
    siginfo_t info = {0};
    require(!waitid(P_PID, leader, &info, WEXITED | WNOWAIT)
            && info.si_code == CLD_EXITED && !info.si_status, "unreaped pipeline leader");
    require(getpgid(leader) == leader && getsid(leader) == session, "query unreaped job");
    pid_t member = fork();
    require(member >= 0, "fork pipeline member");
    if (!member) {
        require(!setpgid(0, leader) && getpgrp() == leader, "join unreaped group");
        require(setsid() == getpid() && getsid(0) == getpid() && getpgrp() == getpid(), "create session");
        require(setpgid(0, group) == -1 && errno == EPERM, "session leader cannot rejoin parent");
        require(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO, "no controlling terminal");
        _exit(0);
    }
    int status;
    require(waitpid(member, &status, 0) == member && status == 0, "reap session leader");
    require(waitpid(leader, &status, 0) == leader && status == 0, "reap pipeline leader");
    require(getpgid(leader) == -1 && errno == ESRCH, "retire group");
    require(getpgrp() == group && getsid(0) == session, "parent job unchanged");
    puts("PASS: Job inheritance, short-lived pipeline leader and session isolation.");
}

static void check_pending_stop(void)
{
    pid_t child = fork();
    require(child >= 0, "fork for pending stop");
    if (!child) {
        // 独立したプロセスグループにし、親と同じセッションで停止・再開を繰り返す。
        require(setpgid(0, 0) == 0 && signal(SIGTSTP, SIG_DFL) != SIG_ERR, "prepare job control");
        sigset_t mask, pending;
        sigemptyset(&mask);
        sigaddset(&mask, SIGTSTP);
        for (int i = 0; i < 3; ++i) {
            require(sigprocmask(SIG_BLOCK, &mask, 0) == 0 && kill(getpid(), SIGTSTP) == 0,
                    "queue blocked stop");
            require(sigpending(&pending) == 0 && sigismember(&pending, SIGTSTP) == 1, "stop pending");
            // 新たな送信がなくても、マスク解除だけで停止する。
            require(sigprocmask(SIG_UNBLOCK, &mask, 0) == 0, "unblock stop");
        }
        _exit(0);
    }
    int status;
    for (int i = 0; i < 3; ++i) {
        require(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status)
                && WSTOPSIG(status) == SIGTSTP, "observe unblocked stop");
        require(kill(child, SIGCONT) == 0, "continue stopped child");
    }
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "reap continued child");
    puts("PASS: Repeated delivery of a blocked stop signal after unmasking.");
}

static void check_fd_exhaustion(void)
{
    enum { Limit = 32 };
    struct rlimit saved;
    require(!syscall(SYS_getrlimit, RLIMIT_NOFILE, &saved), "save nofile");
    struct rlimit low = {Limit, saved.rlim_max};
    require(!syscall(SYS_setrlimit, RLIMIT_NOFILE, &low), "lower nofile");

    int pair[2], pipefd[2], held[Limit];
    require(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair), "rights pair");
    require(!pipe2(pipefd, O_NONBLOCK), "rights pipe");
    unsigned n = 0;
    while (n < Limit && (held[n] = dup(pipefd[0])) >= 0) ++n;
    require(n > 1 && n < Limit && errno == EMFILE, "full table");
    require(epoll_create1(0) < 0 && errno == EMFILE, "epoll at limit");
    int hole = held[--n];
    require(!close(hole), "make one slot");
    int ends[2] = {-1, -1};
    require(pipe(ends) < 0 && errno == EMFILE, "pipe needs two slots");
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) < 0 && errno == EMFILE,
            "socketpair needs two slots");

    // One slot remains. Only the first right can be delivered. The discarded
    // writer must not keep the pipe open after the original writer closes.
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(pipefd))]; } control = {0};
    char byte = 'x';
    struct iovec io = {&byte, 1};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = control.bytes,
                         .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(pipefd));
    memcpy(CMSG_DATA(c), pipefd, sizeof(pipefd));
    require(sendmsg(pair[0], &msg, 0) == 1 && !close(pipefd[1]), "queue pipe rights");
    require(dup2(pipefd[0], pipefd[1]) == pipefd[1], "occupy former writer");
    memset(control.bytes, 0, sizeof(control.bytes));
    require(recvmsg(pair[1], &msg, MSG_CMSG_CLOEXEC) == 1 && (msg.msg_flags & MSG_CTRUNC),
            "partial rights at limit");
    require(c->cmsg_len == CMSG_LEN(sizeof(int)) && c->cmsg_type == SCM_RIGHTS, "one right");
    int received;
    memcpy(&received, CMSG_DATA(c), sizeof(received));
    require(received == hole && fcntl(received, F_GETFD) == FD_CLOEXEC, "reuse only slot");
    require(read(received, &byte, 1) == 0, "discarded writer released");
    require(!close(received) && !close(held[--n]), "free two slots");
    require(!pipe(ends) && !close(ends[0]) && !close(ends[1]), "pipe recovery");
    require(!socketpair(AF_UNIX, SOCK_STREAM, 0, ends) && !close(ends[0]) && !close(ends[1]),
            "socket recovery");
    while (n) require(!close(held[--n]), "release held fd");
    for (int i = 0; i < 2; ++i) require(!close(pair[i]) && !close(pipefd[i]), "close ends");
    require(!syscall(SYS_setrlimit, RLIMIT_NOFILE, &saved), "restore nofile");
    puts("PASS: descriptor exhaustion, truncated rights and reuse.");
}

static void check_descriptor_limits(void)
{
    enum { High = 65536, Count = 1100 };
    struct rlimit original;
    require(!syscall(SYS_getrlimit, RLIMIT_NOFILE, &original), "get descriptor limit");
    struct rlimit limit = {High + 1, original.rlim_max};
    require(!syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &limit, NULL), "raise soft descriptor limit");
    int p[2];
    require(!pipe(p) && dup2(p[1], High) == High, "sparse descriptor");
    struct pollfd *fds = calloc(Count + 1, sizeof(*fds));
    require(fds != NULL, "allocate poll input");
    for (int i = 0; i < Count; ++i) {
        fds[i].fd = dup(p[0]);
        require(fds[i].fd >= 0, "duplicate for directory");
    }
    fds[Count - 1].events = POLLIN;
    int dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    require(dir >= 0, "open large fd directory");
    limit.rlim_cur = Count;
    require(!syscall(SYS_setrlimit, RLIMIT_NOFILE, &limit), "reduce soft descriptor limit");
    require(poll(fds, Count + 1, 0) == -1 && errno == EINVAL, "poll respects soft limit");
    pid_t child = fork();
    require(child >= 0, "fork large descriptor directory");
    if (!child) {
        DIR *directory = fdopendir(dir);
        require(directory != NULL, "open inherited directory");
        int found = 0;
        struct dirent *entry;
        while ((entry = readdir(directory)))
            if (!strcmp(entry->d_name, "65536")) found = 1;
        require(found && !closedir(directory), "read high descriptor from directory");
        require(write(High, "x", 1) == 1, "inherit descriptor above limit");
        _exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && !status, "high descriptor child");
    require(poll(fds, Count, 0) == 1 && (fds[Count - 1].revents & POLLIN), "large poll");
    limit.rlim_cur = High + 1;
    require(!syscall(SYS_setrlimit, RLIMIT_NOFILE, &limit), "raise limit for epoll");
    int ep = epoll_create1(0);
    require(ep >= 0, "create large epoll");
    for (int i = 0; i < Count; ++i) {
        struct epoll_event event = {.events = EPOLLIN, .data.u32 = i};
        require(!epoll_ctl(ep, EPOLL_CTL_ADD, fds[i].fd, &event), "register duplicate fd");
    }
    struct epoll_event *events = calloc(Count, sizeof(*events));
    require(events && epoll_wait(ep, events, Count, 0) == Count, "large epoll wait");
    for (int i = 0; i < Count; ++i) {
        unsigned id = events[i].data.u32;
        require(id < Count && (events[i].events & EPOLLIN) && fds[id].fd >= 0, "unique epoll event");
        require(!close(fds[id].fd), "release duplicate");
        fds[id].fd = -1;
    }
    free(events);
    require(!close(ep), "close large epoll");
    free(fds);
    require(!close(High) && !close(p[0]) && !close(p[1]) && !close(dir), "release sparse descriptors");
    require(!syscall(SYS_setrlimit, RLIMIT_NOFILE, &original), "restore descriptor limit");
    puts("PASS: Sparse descriptor, soft limit, large poll and directory inheritance.");
}

static void check_pipes(char const *program)
{
    int p[2], status;
    char bytes[2048];
    require(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0
            && fcntl(p[0], F_GETFD) == FD_CLOEXEC && fcntl(p[1], F_GETFD) == FD_CLOEXEC,
            "pipe2 flags");
    require(fcntl(p[0], F_SETPIPE_SZ, 8192) == 8192 && fcntl(p[1], F_GETPIPE_SZ) == 8192,
            "shared pipe capacity");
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

static void check_child_proc(pid_t pid)
{
    char path[64], buf[1024], expected[96];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    require(n > 0 && close(fd) == 0, "read child stat");
    buf[n] = 0;
    snprintf(expected, sizeof(expected), "%d (child worker) T %d ", pid, getpid());
    require(!strncmp(buf, expected, strlen(expected)), "child name, state and parent");
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    fd = open(path, O_RDONLY);
    n = read(fd, buf, sizeof(buf) - 1);
    require(n > 0 && close(fd) == 0, "read child status");
    buf[n] = 0;
    snprintf(expected, sizeof(expected), "\nUid:\t%u\t%u\t", getuid(), geteuid());
    require(strstr(buf, expected) != NULL, "child identity");
}

// 親が全員を作り終えるまで各子を待たせ、同時に保持した子を個別に回収する。
static void check_concurrent_children(void)
{
    enum { Count = 10 };
    pid_t children[Count];
    int status;
    for (int i = 0; i < Count; ++i) {
        children[i] = fork();
        require(children[i] >= 0, "fork concurrent children");
        if (!children[i]) {
            require(prctl(PR_SET_NAME, "child worker", 0L, 0L, 0L) == 0, "name child");
            require(kill(getpid(), SIGSTOP) == 0, "stop concurrent child");
            _exit(i);
        }
        require(waitpid(children[i], &status, WUNTRACED) == children[i]
                && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP, "observe stopped child");
    }
    check_child_proc(children[Count - 1]);
    for (int i = Count - 1; i >= 0; --i) {
        require(kill(children[i], SIGCONT) == 0, "resume concurrent child");
        require(waitpid(children[i], &status, 0) == children[i]
                && WIFEXITED(status) && WEXITSTATUS(status) == i, "reap concurrent children");
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", children[Count - 1]);
    require(open(path, O_RDONLY) == -1 && errno == ENOENT, "reaped child disappears from proc");
    puts("PASS: Concurrent children and process records.");
}

// 別の親が所有する子を親の兄弟から観察する。停止、終了、回収の順序は pipe で固定する。
static void check_remote_proc(void)
{
    int ready[2], next[2], status;
    require(!pipe(ready) && !pipe(next), "remote proc pipes");
    pid_t owner = fork();
    require(owner >= 0, "fork remote parent");
    if (!owner) {
        close(ready[0]);
        close(next[1]);
        pid_t pid = fork();
        require(pid >= 0, "fork remote child");
        if (!pid) {
            require(!prctl(PR_SET_NAME, "stopped cousin", 0L, 0L, 0L), "set remote name");
            require(!kill(getpid(), SIGSTOP), "stop remote child");
            require(!prctl(PR_SET_NAME, "exited cousin", 0L, 0L, 0L), "update remote name");
            _exit(32);
        }
        require(waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status), "remote stop");
        char byte;
        require(write(ready[1], &pid, sizeof(pid)) == sizeof(pid) && read(next[0], &byte, 1) == 1,
                "observe remote stop");
        siginfo_t info = {0};
        require(!kill(pid, SIGCONT) && !waitid(P_PID, pid, &info, WEXITED | WNOWAIT)
                && info.si_pid == pid && info.si_status == 32, "remote zombie");
        require(write(ready[1], "z", 1) == 1 && read(next[0], &byte, 1) == 1, "observe remote zombie");
        require(waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 32, "remote reap");
        _exit(0);
    }
    close(ready[1]);
    close(next[0]);
    pid_t observer = fork();
    require(observer >= 0, "fork observer");
    if (!observer) {
        pid_t pid;
        require(read(ready[0], &pid, sizeof(pid)) == sizeof(pid), "receive remote PID");
        char path[64], expected[64], buf[1024], byte;
        snprintf(path, sizeof(path), "/proc/%d/status", pid);
        snprintf(expected, sizeof(expected), "\nPPid:\t%d\n", owner);
        for (int i = 0; i < 2; ++i) {
            if (i) require(read(ready[0], &byte, 1) == 1, "receive remote exit");
            int fd = open(path, O_RDONLY);
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            require(n > 0 && !close(fd), "open cousin status");
            buf[n] = 0;
            require(strstr(buf, expected) && strstr(buf, i ? "State:\tZ" : "State:\tT"), "remote PPid and state");
            const char *comm = i ? "exited cousin\n" : "stopped cousin\n";
            require(strstr(buf, comm) != NULL, "status reflects current name");
            char comm_path[64];
            snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", pid);
            fd = open(comm_path, O_RDONLY);
            n = read(fd, buf, sizeof(buf) - 1);
            require(n == (ssize_t)strlen(comm) && !memcmp(buf, comm, n) && !close(fd),
                    "remote comm matches status");
            require(waitpid(pid, &status, WNOHANG) == -1 && errno == ECHILD, "observer cannot reap");
            require(write(next[1], "!", 1) == 1, "release remote parent");
        }
        require(read(ready[0], &byte, 1) == 0, "remote parent finished");
        require(open(path, O_RDONLY) == -1 && errno == ENOENT, "remote reap removes proc entry");
        _exit(0);
    }
    close(ready[0]);
    close(next[1]);
    require(waitpid(observer, &status, 0) == observer && !status, "reap observer");
    require(waitpid(owner, &status, 0) == owner && !status, "reap remote parent");
    puts("PASS: Remote PPid, stopped child, zombie and reap across sibling Tasks.");
}

struct signal_probe {
    int report;
    pid_t parent;
};

static void expect_sender(int signal, pid_t parent, int code)
{
    struct timespec timeout = {5, 0};
    sigset_t mask;
    siginfo_t info = {0};
    sigemptyset(&mask);
    sigaddset(&mask, signal);
    require(sigtimedwait(&mask, &info, &timeout) == signal, "receive remote signal");
    require(info.si_pid == parent && info.si_uid == getuid() && info.si_code == code,
            "signal identity and origin");
}

static void *directed_receiver(void *arg)
{
    struct signal_probe *probe = arg;
    pid_t tid = syscall(SYS_gettid);
    require(write(probe->report, &tid, sizeof(tid)) == sizeof(tid), "report receiver TID");
    expect_sender(SIGUSR1, probe->parent, SI_TKILL);
    expect_sender(SIGUSR2, probe->parent, SI_TKILL);
    return NULL;
}

static void check_signal_routes(void)
{
    int report[2], status;
    require(!pipe(report), "signal route pipe");
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    sigaddset(&mask, SIGUSR2);
    require(!sigprocmask(SIG_BLOCK, &mask, &old), "block probe signals");
    struct signal_probe probe = {report[1], getpid()};
    pid_t child = fork();
    require(child >= 0, "fork signal receiver");
    if (!child) {
        close(report[0]);
        require(!setpgid(0, 0), "new receiver process group");
        pthread_t worker;
        require(!pthread_create(&worker, NULL, directed_receiver, &probe), "start receiver");
        require(!pthread_join(worker, NULL), "join receiver");
        require(write(report[1], "!", 1) == 1, "report retired TID");
        expect_sender(SIGUSR1, probe.parent, SI_USER);
        expect_sender(SIGUSR2, probe.parent, SI_USER);
        _exit(0);
    }
    close(report[1]);
    pid_t tid;
    char done;
    require(read(report[0], &tid, sizeof(tid)) == sizeof(tid), "read remote TID");
    require(!kill(child, 0) && !syscall(SYS_tgkill, child, tid, 0), "signal zero probe");
    require(syscall(SYS_tgkill, getpid(), tid, 0) < 0 && errno == ESRCH, "reject wrong TGID");
    require(!syscall(SYS_tgkill, child, tid, SIGUSR1) && !syscall(SYS_tkill, tid, SIGUSR2),
            "direct signals to remote worker");
    require(read(report[0], &done, 1) == 1, "await receiver exit");
    // On native Linux pthread_join can wake before the TID leaves the kernel's lookup table.
    long probe_result;
    for (int tries = 0; ; ++tries) {
        probe_result = syscall(SYS_tkill, tid, 0);
        if (probe_result || tries == 100) break;
        usleep(1000);
    }
    require(probe_result == -1 && errno == ESRCH, "retired TID disappears");
    require(!kill(-child, SIGSTOP), "stop receiver group");
    require(waitpid(-child, &status, WUNTRACED) == child && WIFSTOPPED(status)
            && WSTOPSIG(status) == SIGSTOP, "observe group stop");
    require(!kill(child, SIGCONT), "resume receiver");
    require(waitpid(child, &status, WCONTINUED) == child && WIFCONTINUED(status),
            "observe receiver resume");
    require(!kill(child, SIGUSR1) && !kill(-child, SIGUSR2), "PID and process group signals");
    require(waitpid(child, &status, 0) == child && status == 0, "wait signal receiver");
    require(kill(child, 0) < 0 && errno == ESRCH, "retired signal gate");
    require(!sigprocmask(SIG_SETMASK, &old, NULL), "restore probe mask");
    close(report[0]);
    puts("PASS: Signal gates, remote thread identity, process groups and retirement.");
}

static void check_child_lifetime(void)
{
    int status;
    pid_t parent = getpid();
    pid_t child = fork();
    require(child >= 0, "fork waitid child");
    if (!child) _exit(getppid() == parent ? 47 : 99);
    for (int i = 0; i < 2; ++i) {
        siginfo_t info = {0};
        require(!waitid(P_PID, child, &info, WEXITED | WNOWAIT)
                && info.si_pid == child && info.si_code == CLD_EXITED && info.si_status == 47,
                "waitid observes the same zombie");
    }
    char path[64], buf[512], expected[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", child);
    int fd = open(path, O_RDONLY);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    require(n > 0 && !close(fd), "zombie still visible");
    buf[n] = 0;
    snprintf(expected, sizeof(expected), ") Z %d ", parent);
    require(strstr(buf, expected) != NULL, "zombie state and parent");
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 47,
            "waitpid after WNOWAIT");
    require(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD, "no double reap");

    for (int ignore = 0; ignore < 2; ++ignore) {
        struct sigaction saved, action = {0};
        action.sa_handler = ignore ? SIG_IGN : SIG_DFL;
        action.sa_flags = ignore ? 0 : SA_NOCLDWAIT;
        require(!sigaction(SIGCHLD, &action, &saved), "install auto reap");
        child = fork();
        require(child >= 0, "fork auto reap child");
        if (!child) _exit(0);
        require(waitpid(child, &status, 0) == -1 && errno == ECHILD, "automatic child reap");
        require(!sigaction(SIGCHLD, &saved, NULL), "restore SIGCHLD");
    }
    puts("PASS: Child identity, WNOWAIT, single reap and automatic reap.");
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

static unsigned ready_for_exec, exec_started;

static void replace_group(char const *program)
{
    char pid[24];
    snprintf(pid, sizeof(pid), "%d", (int)getpid());
    char *args[] = {(char *)program, "parallel-exec", pid, NULL};
    require(execve("public.txt", args, environ) == -1 && errno == ENOEXEC, "reject invalid threaded exec");
    __atomic_store_n(&exec_started, 1, __ATOMIC_RELEASE);
    // 失敗時は兄弟が動作し続け、成功時には新しいimageから古いstackに戻らない。
    while (!__atomic_load_n(&ready_for_exec, __ATOMIC_ACQUIRE))
        syscall(SYS_sched_yield);
    execve(program, args, environ);
    require(0, "threaded exec returned");
}

static void *wait_until_exec(void *compute)
{
    while (!__atomic_load_n(&exec_started, __ATOMIC_ACQUIRE))
        syscall(SYS_sched_yield);
    __atomic_store_n(&ready_for_exec, 1, __ATOMIC_RELEASE);
    for (;;) {
        if (compute)
            __asm__ volatile("pause");
        else
            syscall(SYS_pause);
    }
    return NULL;
}

static void *worker_exec(void *program)
{
    replace_group(program);
    return NULL;
}

static void check_threaded_exec(char const *program)
{
    for (int worker = 0; worker < 2; ++worker) {
        pid_t pid = fork();
        require(pid >= 0, "fork for threaded exec");
        if (!pid) {
            pthread_t thread;
            pthread_attr_t attr;
            require(!pthread_attr_init(&attr) && !pthread_attr_setstacksize(&attr, 65536)
                    && !pthread_create(&thread, &attr, worker ? worker_exec : wait_until_exec, (void *)program),
                    "start peer for exec");
            if (worker)
                wait_until_exec(NULL);
            replace_group(program);
        }
        int status;
        require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 27,
                "wait for threaded exec");
    }
    puts("PASS: Leader and worker exec, rollback and TID handoff.");
}

// 親の実行写像を維持したまま、子はexecのたびに同じ区間を開き直す。
enum { Code_size = 512 * 1024 };

static void check_jit(void)
{
    struct timespec before, after;
    require(!clock_gettime(CLOCK_MONOTONIC_RAW, &before), "raw monotonic clock");
    int rw = PROT_READ | PROT_WRITE;
    int rx = PROT_READ | PROT_EXEC;
    unsigned char *code = mmap(NULL, 8192, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(code != MAP_FAILED, "allocate JIT pages");
    unsigned char function[] = {0xb8, 7, 0, 0, 0, 0xc3}; // mov eax,7; ret
    memcpy(code, function, sizeof(function));
    memcpy(code + 4096, function, sizeof(function));
    require(!mprotect(code, 8192, rx), "publish JIT pages");
    for (int value = 8; value <= 10; ++value) {
        require(!mprotect(code, 4096, rw), "reopen JIT page");
        code[1] = value;
        require(!mprotect(code, 4096, rx), "republish JIT page");
        require(((int (*)(void))code)() == value && ((int (*)(void))(code + 4096))() == 7,
                "updated JIT code and untouched neighbour");
    }
    require(!munmap(code, 8192), "release JIT pages");
    require(!clock_gettime(CLOCK_MONOTONIC_RAW, &after) &&
            (after.tv_sec > before.tv_sec ||
             (after.tv_sec == before.tv_sec && after.tv_nsec >= before.tv_nsec)), "raw time advanced");
}

static void *map_code(void)
{
    int fd = open("exec-code.bin", O_RDONLY);
    require(fd >= 0, "open code fixture");
    int rx = PROT_READ | PROT_EXEC;
    void *code = mmap(NULL, Code_size, rx, MAP_PRIVATE, fd, 4096);
    require(code != MAP_FAILED && ((int (*)(void))code)() == getpid(), "mapped getpid");
    require(!mprotect(code, Code_size, PROT_READ) && !mprotect(code, Code_size, rx)
            && ((int (*)(void))code)() == getpid(), "restore execute permission");

    // 同じ長さでも別のoffsetにあるコードと、書換え前のファイル本体を混同しない。
    void *other = mmap(NULL, Code_size, rx, MAP_PRIVATE, fd, 0);
    require(other != MAP_FAILED && ((int (*)(void))other)() == 42, "different code offset");
    require(!munmap(other, Code_size), "unmap other code");
    unsigned char raw[2];
    require(pread(fd, raw, 2, 4096 + 64 + 5) == 2 && raw[0] == 0x0f && raw[1] == 0x05,
            "unmodified syscall in file");
    require(!close(fd), "close code fixture");
    return code;
}

int main(int argc, char **argv)
{
    char const *program = argc == 2 && !strcmp(argv[1], "native") ? argv[0] : "/bin/exec-probe";
    if (argc == 3 && !strcmp(argv[1], "parallel-exec")) {
        require(getpid() == atoi(argv[2]) && syscall(SYS_gettid) == getpid() && tls_value == 7,
                "process identity after threaded exec");
        return 27;
    }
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
        require(!munmap(map_code(), Code_size), "release remapped code after exec");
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
    check_jit();
    puts("PASS: Private JIT pages can be edited and republished.");
    check_concurrent_children();
    check_child_lifetime();
    check_remote_proc();
    check_signal_routes();
    check_threaded_exec(program);
    check_page_permissions();
    void *reserved = mmap(NULL, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    require(reserved != MAP_FAILED && !madvise(reserved, 4096, MADV_DONTNEED)
            && !munmap(reserved, 4096), "discard uncommitted reservation");
    unsigned char *decommit = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    require(decommit != MAP_FAILED, "map anonymous page");
    *decommit = 42;
    require(!mprotect(decommit, 4096, PROT_NONE) && !madvise(decommit, 4096, MADV_DONTNEED)
            && !mprotect(decommit, 4096, PROT_READ) && !*decommit && !munmap(decommit, 4096),
            "discard inaccessible anonymous page");
    check_file_faults();
    struct rlimit data;
    require(!syscall(SYS_getrlimit, RLIMIT_DATA, &data) && data.rlim_cur <= data.rlim_max,
            "data segment limit");
    struct timespec cpu;
    require(!syscall(SYS_clock_gettime, CLOCK_THREAD_CPUTIME_ID, &cpu)
            && cpu.tv_sec >= 0 && cpu.tv_nsec >= 0 && cpu.tv_nsec < 1000000000,
            "thread CPU time");
    check_clock_filter();
    check_job_membership();
    check_pending_stop();
    check_fd_exhaustion();
    check_descriptor_limits();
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
    void *code = map_code();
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
    require(((int (*)(void))code)() == getpid() && !munmap(code, Code_size), "parent code after exec");
    char byte;
    require(tls_value == 99 && fcntl(7, F_GETFD) == FD_CLOEXEC && (fcntl(fd, F_GETFL) & O_NONBLOCK)
            && read(fd, &byte, 1) == 1 && byte == 'i',
            "parent image and fd table remained private, file offset remained shared");
    require(close(fd) == 0 && close(7) == 0, "close inherited fds");
    puts("PASS: Fork, repeated exec, wait, argv/envp, TLS, signal state, shared fds, and CLOEXEC.");
    return 0;
}
