#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/wait.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <signal.h>

#define CHECK(x) do { if (!(x)) { printf("pool failure at %d errno=%d\n", __LINE__,errno); exit(1); } } while(0)
enum { Page = 4096, Pages = 16384, Bytes = Pages * Page };
static uint64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}
static void bench(void)
{
    volatile char *p = mmap(NULL, Bytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    uint64_t t = now();
    for (unsigned i = 0; i < Pages; ++i) p[i * Page] = 9;
    uint64_t elapsed = now() - t;
    printf("pool cold ns=%lu\n",(unsigned long)elapsed);
    CHECK(!mprotect((void *)p, Bytes, PROT_NONE));
    CHECK(!mprotect((void *)p, Bytes, PROT_READ|PROT_WRITE));
    t = now();
    for (unsigned i = 0; i < Pages; ++i) CHECK(p[i * Page] == 9);
    printf("pool remap ns=%lu\n",(unsigned long)(now()-t));
    CHECK(!madvise((void *)(p + Page), Page, MADV_DONTNEED));
    CHECK(p[Page] == 0 && p[0] == 9 && p[2*Page] == 9);
    CHECK(!munmap((void *)p, Bytes));
}
static void wait_ok(pid_t pid)
{
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
}
static inline uint64_t cycles(void)
{
    unsigned lo, hi;
    __asm__ volatile("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

static void measure_cow(void)
{
    enum { N = 4096, Length = N * Page };
    volatile unsigned char *p = mmap(NULL, Length, PROT_READ|PROT_WRITE,
                                     MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    for (unsigned i = 0; i < N; ++i) p[i * Page] = 17;
    int pipefd[2];
    CHECK(pipe(pipefd) == 0);
    uint64_t start = cycles();
    pid_t child = fork();
    uint64_t elapsed = cycles() - start;
    CHECK(child >= 0);
    if (!child) {
        close(pipefd[0]);
        uint64_t a = cycles();
        for (unsigned i = 0; i < N/2; ++i) CHECK(p[i * Page] == 17);
        uint64_t b = cycles();
        for (unsigned i = 0; i < N/2; ++i) p[i * Page] = 41;
        uint64_t c = cycles();
        for (unsigned i = N/2; i < N; ++i) p[i * Page] = 41;
        uint64_t d = cycles();
        for (unsigned i = 0; i < N; ++i) CHECK(p[i * Page] == 41);
        uint64_t results[] = {b-a, c-b, d-c};
        CHECK(write(pipefd[1], results, sizeof(results)) == sizeof(results));
        _exit(0);
    }
    close(pipefd[1]);
    uint64_t results[3];
    CHECK(read(pipefd[0], results, sizeof(results)) == sizeof(results));
    wait_ok(child);
    close(pipefd[0]);
    for (unsigned i = 0; i < N; ++i) CHECK(p[i * Page] == 17);
    printf("pool cycles fork=%lu read=%lu warm=%lu cold=%lu\n",
           (unsigned long)elapsed, (unsigned long)results[0],
           (unsigned long)results[1], (unsigned long)results[2]);
    CHECK(munmap((void *)p, Length) == 0);
}

static void inheritance(void)
{
    const size_t len = 4 * 1024 * 1024;
    volatile int *p = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    for (unsigned i = 0; i < len/sizeof(*p); i += Page/sizeof(*p)) p[i] = i + 5;
    CHECK(!madvise((char *)p + Page, Page, MADV_DONTFORK));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        unsigned char vec;
        CHECK(mincore((char *)p + Page, Page, &vec) == -1 && errno == ENOMEM);
        CHECK(*p == 5);
        *p = 77;
        CHECK(!madvise((char *)p + Page*2, Page, MADV_DONTNEED));
        pid_t grandchild = fork();
        CHECK(grandchild >= 0);
        if (!grandchild) {
            CHECK(*p == 77 && !p[2048] && p[3072] == 3077);
            *p = 23;
            p[3072] = 27;
            CHECK(*p == 23 && p[3072] == 27);
            _exit(0);
        }
        wait_ok(grandchild);
        CHECK(*p == 77 && !p[2048] && p[3072] == 3077);
        _exit(0);
    }
    *p = 99;
    wait_ok(pid);
    CHECK(*p == 99 && p[2048] == 2053 && p[3072] == 3077);
    CHECK(!munmap((void *)p, len));
    puts("pool inheritance passed");
}
enum { Workers = 6 };
static pthread_barrier_t ready;
static volatile unsigned char *shared_range;
static void *writer(void *arg)
{
    size_t lane = (uintptr_t)arg;
    pthread_barrier_wait(&ready);
    // Different bytes of the same page are faulted concurrently.
    for (size_t i = 0; i < 1024; ++i)
        shared_range[i * Page + lane] = lane + 1;
    return NULL;
}
static void concurrent_faults(void)
{
    shared_range = mmap(NULL, 1024*Page, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
    CHECK(shared_range != MAP_FAILED);
    CHECK(!pthread_barrier_init(&ready, NULL, Workers));
    pthread_t workers[Workers];
    for (uintptr_t i = 0; i < Workers; ++i)
        CHECK(!pthread_create(&workers[i], NULL, writer, (void *)i));
    for (size_t i = 0; i < Workers; ++i) CHECK(!pthread_join(workers[i], NULL));
    for (size_t i = 0; i < 1024; ++i)
        for (size_t j = 0; j < Workers; ++j) CHECK(shared_range[i * Page + j] == j + 1);
    CHECK(!pthread_barrier_destroy(&ready));
    CHECK(!munmap((void *)(shared_range + Page), Page));
    CHECK(shared_range[0] == 1 && shared_range[Page*2] == 1);
    CHECK(!munmap((void *)shared_range, 1024*Page));
}

static void residency(void)
{
    unsigned char vec[3];
    volatile char *p = mmap(NULL, 3*Page, PROT_READ|PROT_WRITE,
                            MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    p[Page] = 37;
    CHECK(!mincore((void *)p, 3*Page, vec));
    CHECK(!(vec[0] & 1) && (vec[1] & 1) && !(vec[2] & 1));
    CHECK(!mlock((void *)p, 3*Page));
    CHECK(!mincore((void *)p, 3*Page, vec));
    CHECK(vec[0] & vec[1] & vec[2] & 1);
    CHECK(!munlock((void *)p, 3*Page));
    CHECK(!madvise((void *)(p + Page), Page, MADV_DONTNEED));
    CHECK(!mincore((void *)p, 3*Page, vec));
    CHECK(!(vec[1] & 1) && !p[Page]);
    CHECK(!munmap((void *)p, 3*Page));
    puts("pool residency passed");
}

static void interrupted_child(void)
{
    int fd[2];
    CHECK(!pipe(fd));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        volatile char *p = mmap(NULL, Bytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        CHECK(p != MAP_FAILED);
        for (unsigned i = 0; i < Pages; ++i) p[i*Page] = 7;
        CHECK(write(fd[1], "R", 1) == 1);
        for (;;) pause();
    }
    char c;
    close(fd[1]);
    CHECK(read(fd[0], &c, 1) == 1);
    close(fd[0]);
    CHECK(kill(pid, SIGKILL) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("pool start");
    for (int i = 0; i < 3; i++) bench();
    for (int i = 0; i < 5; ++i) measure_cow();
    concurrent_faults();
    inheritance();
    for (int i = 0; i < 4; ++i) interrupted_child();
    puts("pool teardown passed");
    if (argc != 2 || strcmp(argv[1], "baseline")) residency();
    puts("pool passed");
    return 0;
}
