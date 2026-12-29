#include "policy.h"
#include <cassert>

using namespace Scheduler;

int main()
{
    // Sparse CPU numbering, a non-zero offset and L4's all-CPU shorthand.
    constexpr Mask online = bit(0) | bit(2) | bit(4) | bit(5);
    assert(expand(online, 0, 255, 1) == online);
    assert(expand(online, 2, 0, 5) == (bit(2) | bit(4)));
    assert(expand(online, 2, 1, 2) == (bit(4) | bit(5)));
    assert(!expand(online, 0, 0, bit(3)));
    assert(!expand(online, Max_cpus, 0, 1));

    Usage runtime;
    unsigned percent = 0;
    assert(!runtime.sample(400, 100, percent)); // partial interval
    assert(runtime.sample(447, 100, percent) && percent == 47);
    runtime.reset();
    assert(!runtime.sample(600, 100, percent)); // missed reading / new CPU
    assert(runtime.sample(700, 100, percent) && percent == 100);
    assert(!runtime.sample(10, 100, percent)); // counter reset
    assert(runtime.sample(15, 100, percent) && percent == 5);
    runtime.migrated();
    unsigned counter = 15;
    for (unsigned elapsed = 0; elapsed < 500'000; elapsed += Sample_us) {
        if (elapsed == Sample_us) runtime.reset(); // never shorten a cooldown
        counter += Sample_us / 2;
        assert(!runtime.sample(counter, Sample_us, percent));
    }
    assert(runtime.sample(counter + 45, 100, percent) && percent == 45);

    Policy burst;
    burst.load[0] = 100;
    Mask destinations = 0;
    for (unsigned i = 0; i < 6; ++i) {
        unsigned cpu = burst.choose(0x3f);
        assert(cpu < 6);
        assert(burst.choose(0x3f) == cpu); // No successful registration yet.
        burst.assigned(cpu);
        destinations |= bit(cpu);
    }
    assert(destinations == 0x3f);

    Policy p;
    assert(p.choose(0) == Max_cpus);
    assert(p.choose(0, 0) == Max_cpus);
    assert(p.choose(bit(5)) == 5);
    p.assigned(5);
    p.load[0] = 95;
    assert(p.choose(online, 0) == 0); // Retain the current CPU even at high load.
    assert(p.choose(online, 1) == 2); // The new mask excludes the old CPU.
    assert(p.choose(online) == 2);
    p.assigned(2);
    assert(p.choose(online) == 4);
    p.load[2] = 90;
    p.load[4] = 15;
    p.load[5] = 70;
    assert(!p.candidate(0, bit(0), 30).gain);
    assert(!p.candidate(0, online, 1).gain);
    assert(!p.candidate(0, online, 94).gain);
    assert(!p.candidate(0, bit(0) | bit(5), 15).gain);
    auto best = p.candidate(0, online, 40);
    assert(best.cpu == 4 && best.gain == 40);

    // Exhaustively check that a proposed move stays inside the allowed
    // set and reduces the predicted peak even with a non-idle destination.
    for (unsigned a = 0; a <= 100; ++a)
        for (unsigned b = 0; b <= 100; ++b)
            for (unsigned u = 0; u <= 100; ++u) {
                p.load[0] = a;
                p.load[5] = b;
                auto m = p.candidate(0, bit(0) | bit(5), u);
                if (!m.gain) continue;
                assert(m.cpu == 5 && u <= a);
                assert(std::max(a - u, b + u) + m.gain == a);
            }
}
