#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MiB = 1024 * 1024, Page = 4096 };
static int limited;

static void require(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "FAIL: quota %s (errno=%d)\n", what, errno);
        _exit(1);
    }
}

static unsigned char *allocate(size_t size)
{
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(p != MAP_FAILED, "mmap");
    return p;
}

static void release(void *p, size_t size)
{
    require(!munmap(p, size), "munmap");
}

// ホストでは同じ要求を実行し、64 MiB の枠を設定したゲストだけ拒否を検査する。
static void expect_limit(size_t size)
{
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (limited)
        require(p == MAP_FAILED && errno == ENOMEM, "shared limit");
    else {
        require(p != MAP_FAILED, "host mmap");
        release(p, size);
    }
}

static void check_protected_discard(void)
{
    unsigned char *page = allocate(Page);
    page[0] = 37;
    require(!mprotect(page, Page, PROT_READ), "read only");
    require(!madvise(page, Page, MADV_DONTNEED), "discard read only");
    require(page[0] == 0, "read after discard");
    release(page, Page);

    page = allocate(Page);
    page[0] = 17;
    require(!mprotect(page, Page, PROT_NONE), "no access");
    require(!madvise(page, Page, MADV_DONTNEED), "discard protected");
    require(!mprotect(page, Page, PROT_READ), "restore access");
    require(page[0] == 0, "read after restore");
    release(page, Page);
}

// 容量変更に失敗しても元の内容は残り、同じ割当元から再び確保できる。
static void check_resize_rollback(void)
{
    int fd = memfd_create("quota", 0);
    require(fd >= 0 && write(fd, "x", 1) == 1, "create memfd");
    if (limited) {
        for (int i = 0; i < 3; ++i)
            require(ftruncate(fd, 72 * MiB) < 0 && errno == ENOMEM, "reject oversized memfd");
        require(lseek(fd, 0, SEEK_END) == 1, "size after failed resize");
    }
    require(!ftruncate(fd, 2 * MiB), "resize within quota");
    char bytes[2];
    require(pread(fd, bytes, 2, 0) == 2 && bytes[0] == 'x' && !bytes[1], "contents after resize");
    require(!close(fd), "close memfd");
}

static void check_order(void)
{
    unsigned char *small = allocate(8 * MiB);
    unsigned char *large = allocate(36 * MiB);
    release(small, 8 * MiB);
    release(large, 36 * MiB);

    large = allocate(36 * MiB);
    void *leases[3];
    for (int i = 0; i < 3; ++i)
        leases[i] = allocate(8 * MiB);
    expect_limit(8 * MiB);
    for (int i = 0; i < 3; ++i)
        release(leases[i], 8 * MiB);
    release(large, 36 * MiB);
}

static pid_t spawn(void)
{
    pid_t pid = syscall(SYS_fork);
    require(pid >= 0, "fork");
    return pid;
}

static void reap(pid_t pid)
{
    int status;
    require(waitpid(pid, &status, 0) == pid && status == 0, "waitpid");
}

// 子は私有写像をすべて残して終了する。waitpid 直後に同じ枠を使えることと、
// 共有ページが子の Task の破棄に巻き込まれないことを繰り返し確認する。
// Keep the parent alive across all failures and reuse the same grant. A
// leaked writer prevents EOF, and a leaked reservation blocks the next mmap.
static void check_killed_owner(void)
{
    unsigned char *private = allocate(Page);
    *private = 0x51;
    for (int round = 0; round < 6; ++round) {
        int ready[2], pair[2];
        require(!pipe(ready) && !socketpair(AF_UNIX, SOCK_STREAM, 0, pair), "kill channels");
        pid_t pid = spawn();
        if (!pid) {
            require(!close(ready[0]) && !close(pair[0]), "child endpoints");
            *private = 0x72;
            volatile unsigned char *owned = allocate(40 * MiB);
            for (size_t i = 0; i < 40 * MiB; i += Page) owned[i] = 0x37;
            int alias = dup(ready[1]);
            require(alias >= 0 && write(alias, "R", 1) == 1, "child ready");
            for (;;) pause();
        }
        require(!close(ready[1]) && !close(pair[1]), "parent endpoints");
        char byte;
        require(read(ready[0], &byte, 1) == 1 && byte == 'R', "wait for ownership");
        expect_limit(32 * MiB);
        require(!kill(pid, SIGKILL), "kill owner");
        int status;
        require(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) &&
                WTERMSIG(status) == SIGKILL, "reap killed owner");
        require(*private == 0x51, "parent CoW survived");
        int readers[] = {ready[0], pair[0]};
        for (int i = 0; i < 2; ++i) {
            struct pollfd watch = {.fd = readers[i], .events = POLLIN};
            require(poll(&watch, 1, 2000) == 1 && read(watch.fd, &byte, 1) == 0,
                    "dead owner EOF");
            require(!close(watch.fd), "close survivor");
        }
        unsigned char *again = allocate(44 * MiB);
        for (size_t i = 0; i < 44 * MiB; i += Page) {
            require(again[i] == 0, "clean pages after kill");
            again[i] = 0x19;
        }
        release(again, 44 * MiB);
    }
    release(private, Page);
    puts("PASS: killed owner, EOF, CoW and quota reuse.");
}

static void check_task_exit(void)
{
    unsigned char *shared = mmap(NULL, Page, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    require(shared != MAP_FAILED, "shared page");
    for (int round = 1; round <= 8; ++round) {
        pid_t pid = spawn();
        if (!pid) {
            unsigned char *large = allocate(36 * MiB);
            for (size_t i = 0; i < 36 * MiB; i += Page)
                large[i] = round;
            for (int i = 0; i < 32; ++i) {
                unsigned char *small = allocate(256 * 1024);
                require(!small[0], "clean pooled page");
                small[0] = round;
            }
            shared[0] = round;
            _exit(0);
        }
        reap(pid);
        require(shared[0] == round, "shared page after exit");
        release(allocate(60 * MiB), 60 * MiB);
    }
    release(shared, Page);
}

static void notify(int fd)
{
    require(write(fd, "!", 1) == 1, "notify");
}

static void receive(int fd)
{
    char ch;
    require(read(fd, &ch, 1) == 1 && ch == '!', "receive");
}

static void check_shared_charge(void)
{
    int gate[2], ack[2];
    require(!pipe(gate) && !pipe(ack), "pipes");
    size_t size = MiB / 4;
    unsigned char *a = allocate(size);
    unsigned char *b = allocate(size);
    b[0] = 37;
    pid_t pid = spawn();
    if (!pid) {
        close(gate[1]);
        close(ack[0]);
        release(a, size);
        notify(ack[1]);
        receive(gate[0]);
        require(b[0] == 37, "private write");
        release(b, size);
        notify(ack[1]);
        receive(gate[0]);
        _exit(0);
    }
    close(gate[0]);
    close(ack[1]);
    b[0] = 52;
    release(a, size);
    release(b, size);
    receive(ack[0]);
    // 子が最後の写像を外した時点で、子の終了を待たずに予約を再利用できる。
    expect_limit(63 * MiB);
    notify(gate[1]);
    receive(ack[0]);
    release(allocate(63 * MiB), 63 * MiB);
    notify(gate[1]);
    reap(pid);
    close(ack[0]);
    close(gate[1]);
}

static void check_parent_exit(int populate)
{
    int gate[2], ack[2];
    require(!pipe(gate) && !pipe(ack), "orphan pipes");
    size_t size = 36 * MiB;
    pid_t pid = spawn();
    if (!pid) {
        close(gate[1]);
        close(ack[0]);
        unsigned char *data = allocate(size);
        if (populate)
            for (size_t i = 0; i < size; i += Page)
                data[i] = 63;
        data[0] = 19;
        require(!madvise(data, Page, MADV_DONTNEED) && !data[0], "discard");
        data[0] = 11;
        if (spawn()) {
            data[0] = 29;
            _exit(0);
        }
        receive(gate[0]);
        if (limited) require(getppid() == 1, "adopted Task parent");
        require(data[0] == 11, "parent exited");
        for (size_t i = Page; i < size; i += Page)
            require(data[i] == (populate ? 63 : 0), "fork contents");
        release(data + Page, Page);
        data[size / 2] = 123;
        release(data, size);
        notify(ack[1]);
        _exit(0);
    }
    close(gate[0]);
    close(ack[1]);
    reap(pid);
    expect_limit(size);
    notify(gate[1]);
    receive(ack[0]);
    release(allocate(size), size);
    if (limited) {
        int status;
        require(waitpid(-1, &status, 0) > 0 && !status, "reap adopted Task");
    }
    close(ack[0]);
    close(gate[1]);
}

struct orphan_args {
    int ready, gate;
    pid_t parent;
    int zombie;
};

static int orphan_worker(void *arg)
{
    struct orphan_args *a = arg;
    require(getppid() == a->parent, "original shared VM parent");
    notify(a->ready);
    receive(a->gate);
    require(getppid() == (a->zombie ? a->parent : 1), "shared VM parent at exit");
    return 37;
}

// 共有 VM の子が親の終了後も残る場合と、未回収のまま引き継がれる場合を調べる。
static void check_local_adoption(int zombie)
{
    int ready[2], gate[2], status;
    require(!pipe(ready) && !pipe(gate), "adoption pipes");
    pid_t parent = spawn();
    if (!parent) {
        unsigned char *stack = allocate(16384);
        static struct orphan_args args;
        args = (struct orphan_args){ready[1], gate[0], getpid(), zombie};
        pid_t child = clone(orphan_worker, stack + 16384, CLONE_VM | SIGCHLD, &args);
        require(child > 0, "clone adopted process");
        receive(ready[0]);
        require(write(ready[1], &child, sizeof(child)) == sizeof(child), "send adopted PID");
        if (zombie) {
            notify(gate[1]);
            siginfo_t info = {0};
            require(!waitid(P_PID, child, &info, WEXITED | WNOWAIT)
                    && info.si_pid == child && info.si_status == 37, "unreaped shared VM child");
        }
        _exit(0);
    }
    reap(parent);
    pid_t child;
    require(read(ready[0], &child, sizeof(child)) == sizeof(child), "read adopted PID");
    char path[64], status_text[512] = {0};
    snprintf(path, sizeof(path), "/proc/%d/status", child);
    int fd = open(path, O_RDONLY);
    require(fd >= 0 && read(fd, status_text, sizeof(status_text) - 1) > 0 && !close(fd),
            "read adopted process snapshot");
    require(strstr(status_text, "\nPPid:\t1\n") && strstr(status_text, zombie ? "State:\tZ" : "State:\tR"),
            "adopted PPid and state");
    if (!zombie) {
        require(!setpgid(child, child) && getpgid(child) == child, "set adopted process group");
        notify(gate[1]);
    }
    require(waitpid(zombie ? child : -child, &status, 0) == child && WIFEXITED(status)
            && WEXITSTATUS(status) == 37, "adopted shared VM exit");
    require(waitpid(-1, &status, WNOHANG) < 0 && errno == ECHILD, "one adopted child");
    close(ready[0]);
    close(ready[1]);
    close(gate[0]);
    close(gate[1]);
}

int main(int argc, char **argv)
{
    limited = argc == 2 && !strcmp(argv[1], "limited");
    check_resize_rollback();
    check_order();
    check_shared_charge();
    check_parent_exit(0);
    check_parent_exit(1);
    if (limited) {
        check_local_adoption(0);
        check_local_adoption(1);
    }
    check_protected_discard();
    check_task_exit();
    check_killed_owner();
    puts(limited ? "PASS: Shared mmap reservations and fork under 64 MiB."
                 : "PASS: Native mmap and fork reference.");
    return 0;
}
