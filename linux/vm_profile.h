#pragma once

#include <cstdint>

namespace Capcomp {
// 同一Address_spaceの更新は直列。syscall全体と内訳は重複する。単位はTSC tick。
struct Vm_profile {
    struct Sample { uint64_t calls = 0, ticks = 0; };
    Sample mmap, mprotect, munmap, prepare, detach, attach, commit;
    Sample rm_attach, eager_map, direct_map, direct_unmap, write_revoke;
};

class Vm_timer {
#ifdef CAPCOMP_VM_PROFILE
    Vm_profile::Sample &sample;
    static uint64_t now()
    {
        uint32_t lo, hi;
        asm volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
        return (uint64_t(hi) << 32) | lo;
    }
    uint64_t start = now();
public:
    explicit Vm_timer(Vm_profile::Sample &sample) : sample(sample) {}
    ~Vm_timer()
    {
        sample.ticks += now() - start;
        ++sample.calls;
    }
#else
public:
    explicit Vm_timer(Vm_profile::Sample &) {}
#endif
};
}
