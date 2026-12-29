#pragma once
#include <algorithm>

namespace Scheduler {
using Mask = unsigned long;
constexpr unsigned Sample_us = 50'000;
constexpr unsigned Cooldown_samples = (500'000 + Sample_us - 1) / Sample_us;
constexpr unsigned Max_cpus = sizeof(Mask) * 8;
constexpr Mask bit(unsigned cpu) { return 1UL << cpu; }

inline Mask expand(Mask online, unsigned offset, unsigned granularity, Mask map)
{
    Mask result = 0;
    for (unsigned c = offset; c < Max_cpus; ++c) {
        unsigned i = granularity >= 6 ? 0 : (c - offset) >> granularity;
        if (map & bit(i)) result |= online & bit(c);
    }
    return result;
}

// CPU idle time and thread runtime are cumulative. A missing sample
// invalidates the next delta, which would otherwise cover multiple periods.
struct Usage {
    unsigned long long previous = 0;
    unsigned skip = 1;

    void reset() { skip = std::max(skip, 1U); }
    void migrated() { skip = Cooldown_samples; }

    bool sample(unsigned long long value, unsigned long long period, unsigned &percent)
    {
        auto before = previous;
        previous = value;
        if (skip) {
            --skip;
            return false;
        }
        if (!period || value < before) return false;
        auto delta = value - before;
        percent = delta >= period ? 100 : unsigned(delta * 100 / period);
        return true;
    }
};

// All loads are percentages of one CPU in the most recent sampling period.
struct Policy {
    unsigned load[Max_cpus]{};
    unsigned pending[Max_cpus]{};
    unsigned cursor = 0;

    unsigned choose(Mask allowed, unsigned current = Max_cpus) const
    {
        // Updating a time slice must not trigger another placement.
        if (current < Max_cpus && (allowed & bit(current))) return current;
        unsigned best = Max_cpus, score = ~0U;
        for (unsigned i = 0; i < Max_cpus; ++i) {
            unsigned c = (cursor + i) % Max_cpus;
            if (!(allowed & bit(c))) continue;
            // First spread a burst across all allowed CPUs. A full interval
            // of past load may already be over when a new worker starts.
            unsigned cost = pending[c] * 101 + load[c];
            if (cost < score) {
                score = cost;
                best = c;
            }
        }
        return best;
    }

    // Only successful new assignments consume a turn.
    void assigned(unsigned cpu)
    {
        ++pending[cpu];
        cursor = (cpu + 1) % Max_cpus;
    }

    struct Move {
        unsigned cpu = 0;
        unsigned gain = 0;
    };

    Move candidate(unsigned from, Mask allowed, unsigned usage) const
    {
        Move best;
        if (load[from] < 65 || usage < 5) return best;
        for (unsigned c = 0; c < Max_cpus; ++c) {
            if (!(allowed & bit(c)) || load[c] + 30 > load[from]) continue;
            unsigned gap = load[from] - load[c];
            // A lone busy worker simply moves the bottleneck to another CPU.
            if (usage >= gap) continue;
            unsigned gain = std::min(usage, gap - usage);
            if (gain > best.gain) best = {c, gain};
        }
        return best;
    }
};
}
