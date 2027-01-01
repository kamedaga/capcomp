#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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
    close(ack[0]);
    close(gate[1]);
}

int main(int argc, char **argv)
{
    limited = argc == 2 && !strcmp(argv[1], "limited");
    check_order();
    check_shared_charge();
    check_parent_exit(0);
    check_parent_exit(1);
    check_protected_discard();
    check_task_exit();
    puts(limited ? "PASS: Shared mmap reservations and fork under 64 MiB."
                 : "PASS: Native mmap and fork reference.");
    return 0;
}
