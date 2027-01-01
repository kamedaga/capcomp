#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <poll.h>
#include <sys/un.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <elf.h>

extern void _start(void);
extern Elf64_Dyn _DYNAMIC[];
extern int capcomp_library_probe(int);
extern long capcomp_library_getpid(void);
static _Thread_local int main_tls = 7;
static int ready;
static int *volatile relocated_ready = &ready;
__attribute__((constructor)) static void initialize(void) { ready = 1; }
static void require(int ok, char const *step)
{
    if (!ok) { fprintf(stderr, "FAIL: dynamic hello %s (errno=%d)\n", step, errno); _exit(1); }
}

static uintptr_t check_auxv(void)
{
    uintptr_t phdr_address = getauxval(AT_PHDR);
    size_t count = getauxval(AT_PHNUM);
    require(getauxval(AT_PHENT) == sizeof(Elf64_Phdr) && count > 0 && count <= 64 && phdr_address,
            "main program headers");
    Elf64_Phdr const *phdr = (void const *)phdr_address;
    uintptr_t bias = 0;
    int found = 0;
    size_t alignment = 4096;
    for (size_t i = 0; i < count; ++i) {
        if (phdr[i].p_type == PT_DYNAMIC) {
            bias = (uintptr_t)_DYNAMIC - phdr[i].p_vaddr;
            found = 1;
        }
        if (phdr[i].p_type == PT_LOAD && phdr[i].p_align > alignment) alignment = phdr[i].p_align;
    }
    require(found && bias % alignment == 0 && relocated_ready == &ready && *relocated_ready == 1,
            "load bias, alignment, and main relocation");
    require(getauxval(AT_ENTRY) == (uintptr_t)&_start, "relocated main entry");
    int header_found = 0;
    for (size_t i = 0; i < count; ++i)
        if (phdr[i].p_type == PT_LOAD && phdr[i].p_offset == 0) {
            Elf64_Ehdr const *header = (void const *)(bias + phdr[i].p_vaddr);
            require(!memcmp(header->e_ident, ELFMAG, SELFMAG)
                    && (uintptr_t)header + header->e_phoff == phdr_address
                    && bias + header->e_entry == getauxval(AT_ENTRY), "relocated main ELF headers");
            require(header->e_type == ET_EXEC ? bias == 0 : header->e_type == ET_DYN && bias != 0,
                    "main ELF type and load bias");
            header_found = 1;
        }
    require(header_found, "mapped main ELF header");
    Elf64_Ehdr const *interpreter = (void const *)getauxval(AT_BASE);
    require(interpreter && !memcmp(interpreter->e_ident, ELFMAG, SELFMAG)
            && interpreter->e_type == ET_DYN, "interpreter auxv base");
    return bias;
}

// ライブラリの先頭を飛ばして写像し、close後に末尾から初めて参照する。
static void check_file_faults(void)
{
    enum { Page = 4096, Limit = 512 * 1024 };
    int fd = open("/lib/libc.so", O_RDONLY);
    struct stat st;
    require(fd >= 0 && !fstat(fd, &st) && st.st_size > 2 * Page, "open ROM for demand paging");
    size_t len = st.st_size - Page < Limit ? (size_t)st.st_size - Page : Limit;
    unsigned char first, last;
    require(pread(fd, &first, 1, Page) == 1 && pread(fd, &last, 1, Page + len - 1) == 1,
            "read reference bytes");
    unsigned char *shared = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, Page);
    unsigned char *copy = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, Page);
    require(shared != MAP_FAILED && copy != MAP_FAILED && !close(fd), "map offset and close");
    size_t tail = (len - 1) & ~(size_t)(Page - 1);
    require(!mprotect(copy + tail, Page, PROT_READ | PROT_WRITE), "split before first write");
    copy[len - 1] = last ^ 1;
    require(shared[len - 1] == last && copy[len - 1] != last, "private first write after close");
    require(copy[0] == first && shared[0] == first, "first read of unchanged prefix");
    require(!munmap(shared, len) && !munmap(copy, len), "unmap split file");
}

// アーカイブ内の名前を親と子で別々に解決する。継承FDだけでは検査できない。
static void check_archive(void)
{
    int fd = open("/public.txt", O_RDONLY);
    char text[8];
    require(fd >= 0 && read(fd, text, sizeof(text)) == sizeof(text)
            && !memcmp(text, "public!\n", sizeof(text)) && !close(fd), "read archive member");
    require(open("/secret.txt", O_RDONLY) == -1 && errno == ENOENT, "unpublished member");
}

// 同じROMを直接RWで開く場合と、後でRからRWへ変更する場合を比較する。
static void check_file_cow(void)
{
    enum { Page = 4096 };
    int fd = open("/lib/libc.so", O_RDONLY);
    struct stat st;
    require(fd >= 0 && !fstat(fd, &st) && st.st_size > 2 * Page, "stat private file");
    size_t len = st.st_size - Page;
    unsigned char *direct = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, Page);
    unsigned char *later = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, Page);
    unsigned char first, last;
    require(direct != MAP_FAILED && later != MAP_FAILED
            && pread(fd, &first, 1, Page) == 1 && pread(fd, &last, 1, st.st_size - 1) == 1,
            "map private file twice");
    require(!mprotect(later, len, PROT_READ | PROT_WRITE), "make private ROM writable");
    require(direct[len - 1] == last && later[len - 1] == last, "retain partial last page");
    if (len % Page)
        require(!direct[len] && !later[len], "zero file tail");
    direct[0] = first ^ 1;
    later[len - 1] = last ^ 1;
    require(later[0] == first && direct[len - 1] == last, "independent private views");
    unsigned char original;
    require(pread(fd, &original, 1, Page) == 1 && original == first
            && pread(fd, &original, 1, st.st_size - 1) == 1 && original == last
            && !close(fd), "private writes leave file intact");
    check_archive();
    pid_t pid = fork();
    require(pid >= 0, "fork private file");
    if (!pid) {
        check_archive();
        require(direct[0] == (first ^ 1) && later[len - 1] == (last ^ 1), "inherit private writes");
        direct[0] = first;
        later[0] = first ^ 2;
        require(direct[0] != later[0], "child copies remain independent");
        _exit(0);
    }
    int status;
    require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status)
            && direct[0] == (first ^ 1) && later[0] == first, "child writes stay private");
    require(!munmap(direct, len) && !munmap(later, len), "release private files");
    puts("PASS: Private ROM mappings, protection changes, file tail and fork.");
}

// 別の割当てを残して同じslabの空き区間を使い直す。小さい割当てと
// 疎なDataspaceの両方で、前の内容が匿名写像に残らないことを確認する。
static void check_anonymous_reuse(size_t size)
{
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    unsigned char *keep = mmap(NULL, size, PROT_READ | PROT_WRITE, flags, -1, 0);
    require(keep != MAP_FAILED, "allocate adjacent mapping");
    keep[size - 1] = 0x5a;
    for (unsigned pass = 0; pass < 2; ++pass) {
        unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, flags, -1, 0);
        require(p != MAP_FAILED, "allocate anonymous pages");
        for (size_t i = 0; i < size; ++i)
            require(p[i] == 0, "anonymous pages start clear");
        memset(p, 0xa5, size);
        require(!munmap(p, size) && keep[size - 1] == 0x5a, "preserve adjacent mapping");
    }
    require(!munmap(keep, size), "release adjacent mapping");
}

static void check_image_reservations(uintptr_t main_bias)
{
    size_t size = 32 * 1024;
    unsigned char *memory = mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(memory != MAP_FAILED, "allocation around ELF reservations");
    uintptr_t bases[] = {main_bias, getauxval(AT_BASE)};
    Elf64_Ehdr const *interpreter = (void const *)bases[1];
    Elf64_Phdr const *tables[] = {(void const *)getauxval(AT_PHDR),
                                 (void const *)(bases[1] + interpreter->e_phoff)};
    size_t counts[] = {getauxval(AT_PHNUM), interpreter->e_phnum};
    for (unsigned image = 0; image < 2; ++image) {
        uintptr_t first = UINTPTR_MAX, last = 0;
        for (size_t i = 0; i < counts[image]; ++i) {
            Elf64_Phdr const *p = &tables[image][i];
            if (p->p_type != PT_LOAD) continue;
            uintptr_t begin = (bases[image] + p->p_vaddr) & ~(uintptr_t)4095;
            uintptr_t end = (bases[image] + p->p_vaddr + p->p_memsz + 4095) & ~(uintptr_t)4095;
            if (begin < first) first = begin;
            if (end > last) last = end;
        }
        // 大きいalignmentで生じるimage内部の穴も、一般のmmapに再利用させない。
        require((uintptr_t)memory + size <= first || (uintptr_t)memory >= last, "mmap avoided ELF footprint");
    }
    memory[0] = 0x5a; memory[size - 1] = 0x6b;
    require(memory[0] == 0x5a && munmap(memory, size) == 0, "release allocation around ELF images");
}

enum {
    Futex_wait = 0, Futex_wake = 1, Futex_compare_requeue = 4,
    Futex_wait_bitset = 9, Futex_wake_bitset = 10, Futex_private = 128
};

static void wait_shared_word(uint32_t *word)
{
    struct timespec timeout = {.tv_sec = 5};
    require(syscall(SYS_futex, word, Futex_wait, 0, &timeout, 0, 0) == 0,
            "wait on shared mapping");
}

static void wake_shared_word(uint32_t *word)
{
    // 相手が登録する前に起床した場合は再試行し、実際にTaskをまたいで一人起こす。
    for (unsigned i = 0; i < 100000; ++i) {
        long count = syscall(SYS_futex, word, Futex_wake, 1, 0, 0, 0);
        require(count >= 0, "wake shared mapping");
        if (count == 1)
            return;
        syscall(SYS_sched_yield);
    }
    require(0, "shared waiter never registered");
}

static void move_shared_waiter(uint32_t *word, uint32_t *destination)
{
    for (unsigned i = 0; i < 100000; ++i) {
        long count = syscall(SYS_futex, word, Futex_compare_requeue, 0, 1, destination, 0);
        require(count >= 0, "requeue shared mapping");
        if (count == 1)
            return;
        syscall(SYS_sched_yield);
    }
    require(0, "shared requeue waiter never registered");
}

static void requeue_shared_word(uint32_t *word, uint32_t *destination)
{
    move_shared_waiter(word, destination);
    require(syscall(SYS_futex, destination, Futex_wake_bitset, 1, 0, 0, 2) == 0
            && syscall(SYS_futex, destination, Futex_wake_bitset, 1, 0, 0, 1) == 1,
            "shared bitset wake after requeue");
}

static volatile sig_atomic_t caught_signal;
static void handle_signal(int signal) { caught_signal = signal; }

static void send_descriptor(int socket, int fd)
{
    char byte = 'F';
    struct iovec vector = {&byte, 1};
    union { struct cmsghdr alignment; char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
                             .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    require(sendmsg(socket, &message, 0) == 1, "SCM_RIGHTS send");
}

static int receive_descriptor(int socket)
{
    char byte;
    struct iovec vector = {&byte, 1};
    union { struct cmsghdr alignment; char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
                             .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    require(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1 && byte == 'F', "SCM_RIGHTS receive");
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    require(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS
            && header->cmsg_len == CMSG_LEN(sizeof(int)) && !(message.msg_flags & ~MSG_CMSG_CLOEXEC), "SCM_RIGHTS header");
    int fd;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    require(fcntl(fd, F_GETFD) == FD_CLOEXEC, "SCM_RIGHTS CLOEXEC");
    return fd;
}

// A child inherits one pipe and receives another after fork. Keep an unrelated
// writer alive while the child exits with a registered shared futex waiter.
static void check_object_lifetime(void)
{
    int pair[2], inherited[2], transferred[2], independent[2], status;
    uint32_t *words = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    require(words != MAP_FAILED && !pipe(inherited) && !pipe(independent)
            && !socketpair(AF_UNIX, SOCK_STREAM, 0, pair), "prepare shared object lifetime");
    pid_t child = fork();
    require(child >= 0, "fork object owner");
    if (!child) {
        close(pair[0]);
        close(inherited[0]);
        require(write(pair[1], "!", 1) == 1, "ready to receive endpoints");
        int writer = receive_descriptor(pair[1]);
        // Reuse the just-closed reader slot on the same pipe for a new writer in the parent.
        close(independent[0]);
        send_descriptor(pair[1], independent[1]);
        close(independent[1]);
        int alias = dup(writer);
        require(alias >= 0 && !close(writer) && write(alias, "p", 1) == 1, "duplicated transferred pipe");
        require(write(inherited[1], "i", 1) == 1, "write inherited pipe");
        wait_shared_word(words);
        _exit(99);
    }
    close(pair[1]);
    close(inherited[1]);
    char c;
    require(read(pair[0], &c, 1) == 1 && c == '!' && !pipe(transferred), "create late pipe");
    send_descriptor(pair[0], transferred[1]);
    close(transferred[1]);
    int returned = receive_descriptor(pair[0]);
    close(independent[1]);
    require(read(transferred[0], &c, 1) == 1 && c == 'p' && read(inherited[0], &c, 1) == 1 && c == 'i',
            "both pipe writers live");
    move_shared_waiter(words, words + 1);
    require(!kill(child, SIGKILL) && waitpid(child, &status, 0) == child
            && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "terminate waiting owner");
    require(syscall(SYS_futex, words + 1, Futex_wake, 1, 0, 0, 0) == 0, "no stale shared waiter");
    require(!read(transferred[0], &c, 1) && !read(inherited[0], &c, 1) && !read(pair[0], &c, 1),
            "last owner releases transferred and inherited endpoints");
    require(write(returned, "a", 1) == 1 && read(independent[0], &c, 1) == 1 && c == 'a',
            "unrelated writer survives teardown");
    close(independent[0]);
    close(returned);
    close(inherited[0]);
    close(transferred[0]);
    close(pair[0]);
    require(!munmap(words, 4096), "release shared waiter page");
    puts("PASS: Object lifetime across fork, SCM_RIGHTS and task exit.");
}

static void check_packet_pairs(void)
{
    int types[] = {SOCK_DGRAM, SOCK_SEQPACKET};
    for (unsigned i = 0; i < 2; ++i) {
        int pair[2];
        char byte;
        require(socketpair(AF_UNIX, types[i] | SOCK_NONBLOCK, 0, pair) == 0, "packet socketpair");
        require(send(pair[0], "abc", 3, 0) == 3 && send(pair[0], "d", 1, 0) == 1, "packet sends");
        require(recv(pair[1], &byte, 1, MSG_TRUNC) == 3 && byte == 'a', "packet truncation");
        require(read(pair[1], &byte, 1) == 1 && byte == 'd', "preserve packet boundary");
        require(send(pair[0], "", 0, 0) == 0 && recv(pair[1], &byte, 1, 0) == 0, "zero-length packet");
        require(recv(pair[1], &byte, 1, 0) == -1 && errno == EAGAIN, "empty packet queue");

        for (int j = 0; j < 120; ++j) {
            char id = j;
            require(send(pair[0], &id, 1, 0) == 1, "queue multiple packets");
        }
        for (int j = 0; j < 120; ++j)
            require(recv(pair[1], &byte, 1, 0) == 1 && byte == j, "packet order");

        int value = 1;
        socklen_t length = sizeof(value);
        require(!setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &value, length), "enable packet credentials");
        require(!getsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &value, &length) && !value, "peer option unchanged");
        require(!getsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &value, &length) && value, "read packet option");
        require(write(pair[0], "C", 1) == 1, "send credential packet");
        struct ucred sender;
        union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(sender))]; } control = {0};
        struct iovec vector = {&byte, 1};
        struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
                                 .msg_control = control.data, .msg_controllen = sizeof(control.data)};
        require(recvmsg(pair[1], &message, 0) == 1 && byte == 'C', "receive credential packet");
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        require(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS
                && header->cmsg_len == CMSG_LEN(sizeof(sender)), "credential header");
        memcpy(&sender, CMSG_DATA(header), sizeof(sender));
        require(sender.pid == getpid() && sender.uid == getuid() && sender.gid == getgid(), "packet sender");
        require(close(pair[0]) == 0 && close(pair[1]) == 0, "close packet pair");
    }
}

static void check_rights_batch(int socket, int sending, int file)
{
    enum { Count = 253, First = 128 }; // Linux SCM_MAX_FD
    char byte = 'B';
    int numbers[Count];
    struct iovec vector = {&byte, 1};
    union { struct cmsghdr alignment; char data[CMSG_SPACE(First * sizeof(int))
                                                 + CMSG_SPACE((Count - First) * sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
                             .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (sending) {
        for (int i = 0; i < Count; ++i) numbers[i] = file;
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(First * sizeof(int));
        memcpy(CMSG_DATA(header), numbers, First * sizeof(int));
        header = CMSG_NXTHDR(&message, header);
        require(header != NULL, "second rights header");
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN((Count - First) * sizeof(int));
        memcpy(CMSG_DATA(header), numbers + First, (Count - First) * sizeof(int));
        require(sendmsg(socket, &message, 0) == 1, "large rights send");
        return;
    }
    require(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1 && byte == 'B'
            && header->cmsg_len == CMSG_LEN(sizeof(numbers)) && !(message.msg_flags & MSG_CTRUNC),
            "large rights receive");
    memcpy(numbers, CMSG_DATA(header), sizeof(numbers));
    for (int i = 0; i < Count; ++i) {
        require(fcntl(numbers[i], F_GETFD) == FD_CLOEXEC, "large rights close-on-exec");
        require(pread(numbers[i], &byte, 1, 0) == 1 && !close(numbers[i]), "large rights readable");
    }
}

static void check_named_sockets(int sync, int server, int file)
{
    int types[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM};
    for (unsigned i = 0; i < 3; ++i) {
        struct sockaddr_un address = {.sun_family = AF_UNIX};
        snprintf(address.sun_path + 1, sizeof(address.sun_path) - 1, "capcomp-%d-%u", server ? getppid() : getpid(), i);
        socklen_t length = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(address.sun_path + 1);
        int fd = socket(AF_UNIX, types[i], 0);
        require(fd >= 0, "create named socket");
        int ep = epoll_create1(EPOLL_CLOEXEC);
        struct epoll_event interest = {.events = EPOLLIN | EPOLLET, .data.u64 = 123}, ready;
        require(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &interest) == 0, "watch named socket");
        char byte;
        if (server) {
            require(bind(fd, (struct sockaddr *)&address, length) == 0, "bind Unix name");
            if (types[i] != SOCK_DGRAM)
                require(listen(fd, 4) == 0, "listen Unix socket");
            require(write(sync, "N", 1) == 1, "named socket ready");
            require(epoll_wait(ep, &ready, 1, 2000) == 1 && ready.data.u64 == 123
                    && (ready.events & EPOLLIN), "named socket readiness");
            if (types[i] == SOCK_DGRAM) {
                struct sockaddr_un source;
                socklen_t source_length = sizeof(source);
                require(recvfrom(fd, &byte, 1, 0, (struct sockaddr *)&source, &source_length) == 1 && byte == 'Q', "named datagram receive");
                require(sendto(fd, "AB", 2, 0, (struct sockaddr *)&source, source_length) == 2, "named datagram reply");
                char large[8192] = {'L'};
                require(sendto(fd, large, sizeof(large), 0, (struct sockaddr *)&source, source_length) == sizeof(large), "large datagram");
                require(connect(fd, (struct sockaddr *)&source, source_length) == 0, "connect datagram reply");
                send_descriptor(fd, file);
                check_rights_batch(fd, 1, file);
            } else {
                int accepted = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
                require(accepted >= 0 && fcntl(accepted, F_GETFD) == FD_CLOEXEC, "accept named socket");
                require(read(accepted, &byte, 1) == 1 && byte == 'Q', "named connection receive");
                require(write(accepted, "A", 1) == 1, "named connection reply");
                if (types[i] == SOCK_SEQPACKET)
                    send_descriptor(accepted, file);
                require(close(accepted) == 0, "close named connection");
            }
        } else {
            require(read(sync, &byte, 1) == 1 && byte == 'N', "wait named socket");
            if (types[i] == SOCK_DGRAM) {
                struct sockaddr_un local = {.sun_family = AF_UNIX};
                snprintf(local.sun_path + 1, sizeof(local.sun_path) - 1, "capcomp-client-%d", getpid());
                socklen_t local_length = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(local.sun_path + 1);
                require(bind(fd, (struct sockaddr *)&local, local_length) == 0, "bind datagram client");
            }
            require(connect(fd, (struct sockaddr *)&address, length) == 0, "connect Unix name");
            require(send(fd, "Q", 1, 0) == 1, "named socket send");
            require(epoll_wait(ep, &ready, 1, 2000) == 1 && ready.data.u64 == 123
                    && (ready.events & EPOLLIN), "connected socket readiness");
            require(recv(fd, &byte, 1, MSG_TRUNC) == (types[i] == SOCK_DGRAM ? 2 : 1) && byte == 'A', "named socket reply");
            if (types[i] == SOCK_DGRAM)
                require(recv(fd, &byte, 1, MSG_TRUNC) == 8192 && byte == 'L', "large datagram truncation");
            if (types[i] != SOCK_STREAM)
                require(close(receive_descriptor(fd)) == 0, "packet socket descriptor transfer");
            if (types[i] == SOCK_DGRAM) check_rights_batch(fd, 0, file);
        }
        require(close(fd) == 0 && close(ep) == 0, "close named socket");
    }
}

enum { Memfd_length = 3 * 4096 + 1 };

static void check_memfd_length(int fd)
{
    struct stat status;
    char byte;
    require(fstat(fd, &status) == 0 && status.st_size == Memfd_length
            && lseek(fd, 0, SEEK_END) == Memfd_length
            && pread(fd, &byte, 1, Memfd_length) == 0, "memfd capacity is not file length");
    require(pread(fd, &byte, 1, Memfd_length - 1) == 1 && byte == 'T',
            "memfd retained last byte");
}

static int make_memfd(void)
{
    int fd = syscall(SYS_memfd_create, "capcomp-shared", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    require(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC, "memfd create");
    require(write(fd, "Z", 1) == 1 && ftruncate(fd, 8192) == 0, "memfd resize");
    require(pwrite(fd, "X", 1, 4096) == 1 && ftruncate(fd, 4096) == 0
            && ftruncate(fd, 8192) == 0, "memfd truncate and regrow");
    char byte = 1;
    struct stat status;
    require(pread(fd, &byte, 1, 4096) == 1 && byte == 0
            && fstat(fd, &status) == 0 && status.st_size == 8192, "memfd zero growth and size");
    // Grow one page at a time, leaving spare storage beyond the last visible page.
    require(pwrite(fd, "A", 1, 8192) == 1 && pwrite(fd, "TX", 2, Memfd_length - 1) == 2,
            "memfd incremental growth");
    require(ftruncate(fd, Memfd_length) == 0 && pwrite(fd, "B", 1, 4 * 4096) == 1
            && pread(fd, &byte, 1, Memfd_length) == 1 && byte == 0
            && pread(fd, &byte, 1, 4 * 4096 - 1) == 1 && byte == 0,
            "memfd zeroed gap after truncate");
    require(ftruncate(fd, 8193) == 0 && pwrite(fd, "T", 1, Memfd_length - 1) == 1
            && pread(fd, &byte, 1, 8192) == 1 && byte == 'A',
            "memfd preserved prefix after shrink and sparse growth");
    check_memfd_length(fd);
    require(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0
            && fcntl(fd, F_GET_SEALS) == (F_SEAL_SHRINK | F_SEAL_GROW), "memfd seals");
    require(ftruncate(fd, 4096) == -1 && errno == EPERM, "memfd shrink seal");
    require(pwrite(fd, "Y", 1, Memfd_length) == -1 && errno == EPERM, "memfd growth seal inside capacity");
    return fd;
}

static uint32_t *map_memfd(int fd, int flags)
{
    uint32_t *memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE, flags, fd, 4096);
    require(memory != MAP_FAILED, "memfd offset mapping");
    return memory;
}

static void check_eventfd(void)
{
    int fd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
    eventfd_t value;
    require(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC
            && fcntl(fd, F_GETFL) == (O_RDWR | O_NONBLOCK), "create eventfd");
    require(eventfd_read(fd, &value) == 0 && value == 1
            && eventfd_read(fd, &value) == 0 && value == 1, "eventfd semaphore mode");
    require(eventfd_read(fd, &value) < 0 && errno == EAGAIN, "empty eventfd");
    require(close(fd) == 0, "close semaphore eventfd");
    fd = eventfd(0, EFD_NONBLOCK);
    require(fd >= 0 && eventfd_write(fd, UINT64_MAX - 1) == 0, "eventfd maximum count");
    struct pollfd poll_fd = {fd, POLLIN | POLLOUT, 0};
    require(poll(&poll_fd, 1, 0) == 1 && poll_fd.revents == POLLIN, "full eventfd readiness");
    require(eventfd_write(fd, 1) < 0 && errno == EAGAIN, "eventfd overflow wait");
    require(eventfd_write(fd, UINT64_MAX) < 0 && errno == EINVAL, "invalid eventfd value");
    require(eventfd_read(fd, &value) == 0 && value == UINT64_MAX - 1, "eventfd drain");
    require(poll(&poll_fd, 1, 0) == 1 && poll_fd.revents == POLLOUT, "empty eventfd readiness");
    uint64_t increments[2] = {2, 3};
    struct iovec writes[] = {{&increments[0], 8}, {&increments[1], 8}};
    struct iovec reads[] = {{&value, 4}, {(unsigned char *)&value + 4, 4}};
    require(writev(fd, writes, 2) == 16 && readv(fd, reads, 2) == 8 && value == 5, "eventfd vector IO");
    require(write(fd, &value, 0) == -1 && errno == EINVAL
            && read(fd, &value, 4) == -1 && errno == EINVAL, "eventfd size validation");
    require(close(fd) == 0, "close eventfd");
}

static void check_epoll_modes(void)
{
    int fd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event interest = {.events = EPOLLIN | EPOLLET, .data.u64 = 31}, ready;
    eventfd_t value;
    require(fd >= 0 && ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 1 && ready.data.u64 == 31, "initial epoll edge");
    require(eventfd_read(fd, &value) == 0 && value == 1
            && epoll_wait(ep, &ready, 1, 0) == 0, "partial read does not retrigger edge");
    require(eventfd_write(fd, 1) == 0 && epoll_wait(ep, &ready, 1, 0) == 1
            && epoll_wait(ep, &ready, 1, 0) == 0, "new write triggers edge");
    interest.events = EPOLLIN | EPOLLONESHOT;
    require(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 1 && eventfd_write(fd, 1) == 0
            && epoll_wait(ep, &ready, 1, 0) == 0, "epoll oneshot disabled");
    require(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 1, "epoll oneshot rearm");
    struct sigaction action = {.sa_handler = handle_signal}, old_action;
    sigset_t blocked, old_mask, temporary, restored;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    sigemptyset(&temporary);
    require(sigaction(SIGUSR1, &action, &old_action) == 0
            && sigprocmask(SIG_BLOCK, &blocked, &old_mask) == 0 && raise(SIGUSR1) == 0,
            "queue masked signal");
    require(epoll_pwait(ep, &ready, 1, 2000, &temporary) == -1 && errno == EINTR
            && caught_signal == SIGUSR1 && sigprocmask(SIG_SETMASK, NULL, &restored) == 0
            && sigismember(&restored, SIGUSR1), "epoll_pwait mask and interruption");
    require(sigprocmask(SIG_SETMASK, &old_mask, NULL) == 0
            && sigaction(SIGUSR1, &old_action, NULL) == 0 && close(ep) == 0 && close(fd) == 0,
            "restore signal state");
    caught_signal = 0;
}

int main(int argc, char **argv)
{
    int native = argc == 2 && !strcmp(argv[1], "native");
    uintptr_t main_bias = check_auxv();
    require(ready && main_tls == 7, "constructors and TLS templates");
    require(capcomp_library_probe(19) == 11, "library TLS template");
    require(capcomp_library_getpid() == getpid(), "raw syscall in shared library");
    if (!native) {
        uid_t real, effective, saved;
        require(getresuid(&real, &effective, &saved) == 0 && real == getuid()
                && effective == geteuid() && saved == effective && effective != 0, "guest UID state");
        require(setresuid(-1, effective, -1) == 0, "preserve guest IDs");
        require(setresuid(-1, 0, -1) == -1 && errno == EPERM, "reject unprivileged UID change");
        uid_t r, e, s;
        require(getresuid(&r, &e, &s) == 0 && r == real && e == effective && s == saved,
                "failed setresuid preserves all IDs");
        check_image_reservations(main_bias);
        check_file_faults();
        check_file_cow();
        require(open("/rom/capcomp-runtime", O_RDONLY) == -1 && errno == ENOENT, "no startup ROM fallback");
        require(open("/lib/../rom/capcomp-runtime", O_RDONLY) == -1 && errno == EACCES, "parent traversal rejected");
        int fd = openat(-1, "//lib/./libcapcomp-example.so", O_RDONLY);
        require(fd >= 0, "absolute path ignores directory fd");
        char magic[4];
        require(read(fd, magic, sizeof(magic)) == 4 && !memcmp(magic, ELFMAG, 4), "published library path");
        unsigned char *mapped = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
        require(mapped != MAP_FAILED && !memcmp(mapped, ELFMAG, 4), "read-only shared file mapping");
        require(mprotect(mapped, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES, "shared ROM stays read-only");
        require(close(fd) == 0 && !memcmp(mapped, ELFMAG, 4) && munmap(mapped, 4096) == 0, "file mapping survives close");
    }
    check_anonymous_reuse(16 * 1024);
    check_anonymous_reuse(132 * 1024);
    // 物理quotaを超える仮想予約をforkで引き継ぎ、必要になったページだけを確保する。
    size_t large_size = 8ULL * 1024 * 1024 * 1024;
    unsigned char *large = mmap(NULL, large_size, PROT_NONE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    require(large != MAP_FAILED, "large virtual reservation");
    unsigned char *last = large + large_size - 4096;
    unsigned char *previous = last - 4096;
    require(mprotect(previous, 8192, PROT_READ | PROT_WRITE) == 0 && last[0] == 0, "commit reserved pages");
    previous[0] = 17;
    last[0] = 42;
    uint32_t *shared = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    require(shared != MAP_FAILED && shared[0] == 0, "shared anonymous mapping");
    uint32_t *gates = shared + 4096 / sizeof(*shared);
    require(syscall(SYS_futex, gates, Futex_wait, 1, 0, 0, 0) == -1 && errno == EAGAIN,
            "shared futex value comparison");
    struct timespec timeout = {.tv_nsec = 1000000};
    require(syscall(SYS_futex, gates, Futex_wait, 0, &timeout, 0, 0) == -1 && errno == ETIMEDOUT,
            "shared futex timeout");
    int inherited_memfd = make_memfd();
    uint32_t *mem = map_memfd(inherited_memfd, MAP_SHARED);
    uint32_t *alias = map_memfd(inherited_memfd, MAP_SHARED);
    uint32_t *private = map_memfd(inherited_memfd, MAP_PRIVATE);
    private[1] = 91;
    require(mem[1] == 0, "memfd private copy");
    check_packet_pairs();
    check_eventfd();
    check_epoll_modes();
    int unbound = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    require(unbound >= 0, "unbound socket before fork");
    int inherited_event = eventfd(0, 0);
    require(inherited_event >= 0, "eventfd before fork");
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "Unix socketpair");
    if (!native) {
        // 既存の動作を変えない ALLOW 一命令のフィルタで fork 時の状態継承を確認する。
        struct instruction { uint16_t code; uint8_t yes, no; uint32_t value; };
        struct instruction allow = {0x06, 0, 0, 0x7fff0000};
        struct { unsigned short count; struct instruction *data; } program = {1, &allow};
        require(prctl(PR_SET_SECCOMP, 2, &program, 0L, 0L) == 0, "install filter before fork");
    }
    // 新しいmain/interpreter配置も既存forkで複製し、guest TLSや再配置済みDSOを壊さない。
    require(prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) == 0, "disable dumps before fork");
    require(prctl(PR_SET_DUMPABLE, 2L, 0L, 0L, 0L) == -1 && errno == EINVAL,
            "reject invalid dumpable value");
    pid_t child = fork();
    require(child >= 0, "fork dynamic process");
    int type = 0;
    socklen_t type_length = sizeof(type);
    require(getsockopt(unbound, SOL_SOCKET, SO_TYPE, &type, &type_length) == 0 && type == SOCK_DGRAM
            && (fcntl(unbound, F_GETFL) & O_NONBLOCK) && close(unbound) == 0, "unbound socket across fork");
    if (!child) {
        if (!native)
            require(prctl(PR_GET_SECCOMP, 0L, 0L, 0L, 0L) == 2, "child retained filter");
        require(prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) == 0, "child inherited dumpable");
        require(prctl(PR_SET_DUMPABLE, 1L, 0L, 0L, 0L) == 0
                && prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) == 1, "enable child dumps");
        check_memfd_length(inherited_memfd);
        uint32_t *new_mapping = map_memfd(inherited_memfd, MAP_SHARED);
        require(close(inherited_memfd) == 0, "child memfd close");
        new_mapping[1] = 73;
        require(mem[1] == 73 && munmap(new_mapping, 4096) == 0, "fork shares file and mapping identity");
        wait_shared_word(mem);
        require(previous[0] == 17, "parent write stayed private");
        require(private[1] == 91, "child inherited the private file page");
        private[1] = 93;
        require(mem[1] == 73 && munmap(private, 4096) == 0, "child private write left memfd intact");
        require(munmap(mem, 4096) == 0 && munmap(alias, 4096) == 0, "child unmap memfd");
        require(close(sockets[0]) == 0, "child socket endpoint");
        eventfd_t value;
        require(eventfd_read(inherited_event, &value) == 0 && value == 7, "fork eventfd receive");
        require(eventfd_write(inherited_event, 9) == 0 && fcntl(inherited_event, F_SETFL, O_NONBLOCK) == 0
                && close(inherited_event) == 0 && write(sockets[1], "R", 1) == 1, "fork eventfd reply");
        int fd = receive_descriptor(sockets[1]);
        int pipe_fd = receive_descriptor(sockets[1]);
        int ep = epoll_create1(EPOLL_CLOEXEC);
        struct epoll_event interest = {.events = EPOLLIN, .data.u64 = 42}, ready;
        require(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, pipe_fd, &interest) == 0
                && epoll_wait(ep, &ready, 1, 0) == 0, "epoll empty pipe");
        require(write(sockets[1], "W", 1) == 1 && epoll_wait(ep, &ready, 1, 2000) == 1
                && ready.data.u64 == 42 && (ready.events & EPOLLIN), "epoll remote pipe");
        require(close(ep) == 0, "close pipe epoll");
        char byte;
        require(read(pipe_fd, &byte, 1) == 1 && byte == 'P', "received pipe endpoint");
        struct pollfd poll_fd = {pipe_fd, POLLIN, 0};
        require(write(sockets[1], "L", 1) == 1 && poll(&poll_fd, 1, 2000) == 1
                && poll_fd.revents == POLLIN && read(pipe_fd, &byte, 1) == 1 && byte == 'L',
                "poll remote pipe");
        require(write(sockets[1], "B", 1) == 1 && read(pipe_fd, &byte, 1) == 1 && byte == 'B'
                && read(pipe_fd, &byte, 1) == 0 && close(pipe_fd) == 0, "blocking remote pipe and EOF");
        require(read(sockets[1], &byte, 1) == 1 && byte == 'C', "sender closed descriptor");
        require(read(fd, &byte, 1) == 1 && byte == 'E', "received file data and position");
        send_descriptor(sockets[1], fd);
        int transferred = receive_descriptor(sockets[1]);
        check_memfd_length(transferred);
        uint32_t *received = map_memfd(transferred, MAP_SHARED);
        require(close(transferred) == 0, "close received memfd");
        received[1] = 97;
        require(write(sockets[1], "M", 1) == 1 && munmap(received, 4096) == 0, "modify transferred shared file");
        int sealed = receive_descriptor(sockets[1]);
        unsigned char *sealed_map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, sealed, 0);
        require(sealed_map != MAP_FAILED && sealed_map[0] == 'Z'
                && mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, sealed, 0) == MAP_FAILED
                && errno == EPERM, "read-only sealed memfd transfer");
        require(close(sealed) == 0 && munmap(sealed_map, 4096) == 0, "close sealed file mapping");
        int transferred_event = receive_descriptor(sockets[1]);
        usleep(20000);
        require(eventfd_write(transferred_event, 11) == 0, "SCM_RIGHTS eventfd counter");
        send_descriptor(sockets[1], transferred_event);
        require(close(transferred_event) == 0, "close received eventfd");
        check_named_sockets(sockets[1], 1, fd);
        require(close(fd) == 0, "close child file");
        require(close(sockets[1]) == 0, "close child socket");
        check_auxv();
        require(main_tls == 7, "child dynamic TLS");
        require(capcomp_library_probe(23) == 19, "child library TLS");
        require(capcomp_library_getpid() == getpid(), "child shared-library syscall");
        require(last[0] == 42 && mprotect(large, 4096, PROT_READ | PROT_WRITE) == 0
                && large[0] == 0, "child inherited large reservation");
        last[0] = 99;
        __atomic_store_n(shared, 123, __ATOMIC_RELEASE);
        requeue_shared_word(gates, gates + 2);
        wait_shared_word(gates + 1);
        require(__atomic_load_n(shared, __ATOMIC_ACQUIRE) == 123, "child mapping survives parent unmap");
        require(syscall(SYS_futex, gates + 5, Futex_wait, 0, &timeout, 0, 0) == -1
                && errno == ETIMEDOUT, "cross-task futex timeout");
        struct sigaction action = {.sa_handler = handle_signal};
        sigemptyset(&action.sa_mask);
        require(sigaction(SIGUSR1, &action, NULL) == 0, "install futex interrupt handler");
        struct timespec signal_timeout = {.tv_sec = 5};
        require(syscall(SYS_futex, gates + 3, Futex_wait, 0, &signal_timeout, 0, 0) == -1
                && errno == EINTR && caught_signal == SIGUSR1, "interrupt cross-task futex");
        main_tls = 17;
        _exit(0);
    }
    // 同じ実体の別ページに親から先に書き、子からの書込みと両方向の分離を確かめる。
    previous[0] = 31;
    private[1] = 92;
    wake_shared_word(alias);
    require(fcntl(inherited_memfd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) == 0, "seal future writes");
    require(pwrite(inherited_memfd, "X", 1, 4096) == -1 && errno == EPERM
            && mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, inherited_memfd, 4096) == MAP_FAILED
            && errno == EPERM, "reject new memfd writes");
    alias[2] = 81;
    require(mem[2] == 81, "existing writable view survives future-write seal");
    require(mem[1] == 73 && close(inherited_memfd) == 0 && munmap(mem, 4096) == 0
            && alias[1] == 73 && munmap(alias, 4096) == 0, "cross-task memfd futex and lifetime");
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event interest = {.events = EPOLLIN, .data.u64 = 17}, ready;
    require(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, sockets[0], &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 0, "epoll empty socket");
    require(close(sockets[1]) == 0 && eventfd_write(inherited_event, 7) == 0, "parent eventfd wake");
    require(epoll_wait(ep, &ready, 1, 2000) == 1 && ready.data.u64 == 17
            && (ready.events & EPOLLIN), "epoll remote socket");
    require(epoll_wait(ep, &ready, 1, 0) == 1 && ready.data.u64 == 17, "epoll level triggered");
    require(epoll_ctl(ep, EPOLL_CTL_DEL, sockets[0], NULL) == 0, "epoll remove socket");
    char byte;
    require(read(sockets[0], &byte, 1) == 1 && byte == 'R', "child socket ready");
    require(private[1] == 92 && munmap(private, 4096) == 0, "child write stayed private");
    eventfd_t value;
    require(fcntl(inherited_event, F_GETFL) == (O_RDWR | O_NONBLOCK)
            && eventfd_read(inherited_event, &value) == 0 && value == 9 && close(inherited_event) == 0,
            "fork eventfd shared counter and flags");
    char const *path = "/lib/libcapcomp-example.so";
    int sent = open(native ? "/proc/self/exe" : path, O_RDONLY);
    require(sent >= 0 && lseek(sent, 1, SEEK_SET) == 1, "open file after fork");
    send_descriptor(sockets[0], sent);
    int pipe_fds[2];
    require(pipe(pipe_fds) == 0, "create pipe after fork");
    send_descriptor(sockets[0], pipe_fds[0]);
    require(read(sockets[0], &byte, 1) == 1 && byte == 'W', "pipe watcher registered");
    usleep(20000);
    require(close(pipe_fds[0]) == 0 && write(pipe_fds[1], "P", 1) == 1, "transfer pipe endpoint");
    require(read(sockets[0], &byte, 1) == 1 && byte == 'L', "poll pipe waiter");
    usleep(20000);
    require(write(pipe_fds[1], "L", 1) == 1 && read(sockets[0], &byte, 1) == 1 && byte == 'B',
            "blocking pipe waiter");
    usleep(20000);
    require(write(pipe_fds[1], "B", 1) == 1 && close(pipe_fds[1]) == 0, "pipe EOF");
    require(close(sent) == 0 && write(sockets[0], "C", 1) == 1, "close sent descriptor");
    int returned = receive_descriptor(sockets[0]);
    require(read(returned, &byte, 1) == 1 && byte == 'L', "shared file position on return");
    int exported = make_memfd();
    uint32_t *exported_map = map_memfd(exported, MAP_SHARED);
    send_descriptor(sockets[0], exported);
    require(close(exported) == 0, "close exported memfd");
    require(read(sockets[0], &byte, 1) == 1 && byte == 'M' && exported_map[1] == 97
            && msync(exported_map, 4096, MS_SYNC) == 0 && munmap(exported_map, 4096) == 0, "SCM_RIGHTS shares memfd pages");
    int sealed = make_memfd();
    require(fcntl(sealed, F_ADD_SEALS, F_SEAL_WRITE) == 0, "seal file before sharing");
    send_descriptor(sockets[0], sealed);
    require(close(sealed) == 0, "close sealed memfd sender");
    puts("PASS: Memfd file-backed shared mappings, futex, and SCM_RIGHTS.");
    int sent_event = eventfd(0, EFD_CLOEXEC);
    require(sent_event >= 0, "eventfd after fork");
    interest.events = EPOLLIN | EPOLLET;
    interest.data.u64 = 99;
    require(epoll_ctl(ep, EPOLL_CTL_ADD, sent_event, &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 0, "epoll empty eventfd");
    send_descriptor(sockets[0], sent_event);
    struct pollfd poll_ep = {ep, POLLIN, 0};
    require(poll(&poll_ep, 1, 2000) == 1 && poll_ep.revents == POLLIN
            && epoll_wait(ep, &ready, 1, 0) == 1 && ready.data.u64 == 99
            && ready.events == EPOLLIN && epoll_wait(ep, &ready, 1, 0) == 0, "epoll remote eventfd edge");
    interest.events = EPOLLOUT;
    require(epoll_ctl(ep, EPOLL_CTL_MOD, sent_event, &interest) == 0
            && epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == EPOLLOUT, "epoll modify interest");
    require(close(ep) == 0, "close eventfd epoll");
    require(close(sent_event) == 0, "close sent eventfd");
    int returned_event = receive_descriptor(sockets[0]);
    require(eventfd_read(returned_event, &value) == 0 && value == 11 && close(returned_event) == 0,
            "SCM_RIGHTS eventfd survives sender close");
    puts("PASS: Eventfd counters, readiness, fork, and SCM_RIGHTS.");
    puts("PASS: Epoll level-triggered notifications across native tasks.");
    puts("PASS: Epoll edge, oneshot, signal mask, poll and blocking pipe.");
    check_named_sockets(sockets[0], 0, returned);
    require(close(returned) == 0, "close returned file");
    require(read(sockets[0], &byte, 1) == 0 && close(sockets[0]) == 0, "socket EOF");
    puts("PASS: Named Unix sockets and packet boundaries.");
    puts("PASS: Unix socketpair and SCM_RIGHTS across native tasks.");
    struct timespec deadline;
    require(clock_gettime(CLOCK_MONOTONIC, &deadline) == 0, "shared wait deadline");
    deadline.tv_sec += 5;
    require(syscall(SYS_futex, gates, Futex_wait_bitset, 0, &deadline, 0, 1) == 0,
            "shared bitset wait across requeue");
    require(__atomic_load_n(shared, __ATOMIC_ACQUIRE) == 123, "fork shares anonymous memory");
    require(munmap(shared, 4096) == 0, "parent partial shared unmap");
    require(syscall(SYS_futex, gates + 1, Futex_wake | Futex_private, 1, 0, 0, 0) == 0,
            "private futex does not wake another process");
    wake_shared_word(gates + 1);
    move_shared_waiter(gates + 3, gates + 4);
    require(kill(child, SIGUSR1) == 0, "signal shared waiter");
    require(munmap(gates, 4096) == 0, "release shared mapping");
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "reap dynamic child");
    require(prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) == 0, "parent dumpable unchanged");
    require(main_tls == 7, "parent TLS remained private");
    require(capcomp_library_probe(29) == 19, "parent library TLS remained private");
    require(previous[0] == 31 && last[0] == 42 && mprotect(last, 4096, PROT_NONE) == 0
            && mprotect(last, 4096, PROT_READ) == 0 && last[0] == 42
            && munmap(large, large_size) == 0, "preserve and release reservation");
    check_object_lifetime();
    puts("Hello World! (dynamic musl -> interpreter -> zpoline -> L4Re)");
    puts("PASS: Dynamic musl auxv, relocation, constructors, TLS, shared-library syscall, and fork.");
    return 0;
}
