// QEMU -smp 4 uses APIC IDs 0..3. Observe the executing CPU, independently
// of the proxy's bookkeeping. CPU 0 and 2 must never be selected.
#include <l4/re/env>
#include <l4/sys/scheduler>
#include <l4/util/util.h>
#include <pthread-l4.h>
#include <atomic>
#include <cstdio>
#include <cstring>

namespace {
constexpr unsigned Source = 1U << 1;
constexpr unsigned Destination = 1U << 3;
std::atomic<bool> stop{false};

struct Worker {
    pthread_t id{};
    std::atomic<unsigned> seen{0};
};

void *run(void *arg)
{
    auto &worker = *static_cast<Worker *>(arg);
    unsigned seen = 0;
    while (!stop.load(std::memory_order_relaxed)) {
        unsigned a = 1, b, c = 0, d;
        asm volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
        unsigned cpu = b >> 24;
        unsigned bit = cpu < 4 ? 1U << cpu : 1U << 4;
        if (!(seen & bit)) {
            seen |= bit;
            worker.seen.store(seen);
        }
        for (unsigned i = 0; i < 256; ++i) asm volatile("pause");
    }
    return nullptr;
}
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    const bool balance = !std::strcmp(argv[1], "migration");
    Worker pinned, flexible;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return 1;
    attr.affinity = l4_sched_cpu_set(0, 0, Source);
    if (pthread_create(&pinned.id, &attr, run, &pinned)
        || pthread_create(&flexible.id, &attr, run, &flexible)) return 2;
    pthread_attr_destroy(&attr);
    l4_sleep(400);
    if (pinned.seen != Source || flexible.seen != Source) return 3;

    // Expanding the allowed set preserves the current CPU. The only reason
    // to leave it is a subsequent balancing decision.
    auto param = l4_sched_param(2, 1000);
    param.affinity = l4_sched_cpu_set(0, 0, Source | Destination);
    auto thread = L4::Cap<L4::Thread>(pthread_l4_cap(flexible.id));
    if (l4_error(L4Re::Env::env()->scheduler()->run_thread(thread, param))) return 4;
    const unsigned attempts = balance ? 300 : 80;
    for (unsigned i = 0; i < attempts && flexible.seen == Source; ++i) l4_sleep(10);
    stop.store(true);
    if (pthread_join(pinned.id, nullptr) || pthread_join(flexible.id, nullptr)) return 5;
    std::printf("%s masks pinned=%x flexible=%x\n", argv[1], pinned.seen.load(), flexible.seen.load());
    const unsigned expected = balance ? Source | Destination : Source;
    return pinned.seen == Source && flexible.seen == expected ? 0 : 6;
}
