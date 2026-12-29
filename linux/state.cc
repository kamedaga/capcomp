#include "guest.h"

namespace Capcomp {
void Syscall_counters::add(Syscall_counters const &other)
{
    calls += other.calls;
    writes += other.writes;
    cached_getpids += other.cached_getpids;
    cached_gettids += other.cached_gettids;
    clones += other.clones;
    waits += other.waits;
    waitids += other.waitids;
    futexes += other.futexes;
    signals += other.signals;
    opens += other.opens;
    reads += other.reads;
    closes += other.closes;
    mmaps += other.mmaps;
    munmaps += other.munmaps;
    mmap_reuses += other.mmap_reuses;
    mmap_evictions += other.mmap_evictions;
    stats += other.stats;
    seeks += other.seeks;
    preads += other.preads;
    readvs += other.readvs;
    legacy_opens += other.legacy_opens;
    mprotects += other.mprotects;
    arch_prctls += other.arch_prctls;
    tid_sets += other.tid_sets;
    writevs += other.writevs;
    ioctls += other.ioctls;
}

Guest::Guest()
{
    auto process = std::make_shared<Process_state>();
    process->address_space = std::make_shared<Address_space>();
    process->filesystem = std::make_shared<Fs_context>();
    // 64 KiBの入口スタックを起動側のCスタックに積まない。
    main_thread = std::make_unique<Thread_state>(process, process->pid);
}
}
