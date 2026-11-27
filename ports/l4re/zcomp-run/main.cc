#include "runtime.h"
#include "task.h"
#include "capabilities.h"
#include "bootstrap.h"
#include "linux/lifecycle.h"
#include "linux/temporary.h"
#include "linux/terminal.h"
#include <l4/re/env>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace {
using namespace Zcomp;

struct Options {
    int guest_index = 1;
    uintptr_t placement_min = Mmap_start;
    bool audit = false;
    bool immutable_files = false;
};

Options parse_options(int argc, char **argv)
{
    Options options;
    while (options.guest_index < argc) {
        char const *option = argv[options.guest_index];
        if (!std::strcmp(option, "--audit-caps")) {
            options.audit = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--immutable-files")) {
            options.immutable_files = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--load-min")) {
            if (options.guest_index + 1 >= argc)
                fail("Expected an address after --load-min");
            char *end;
            errno = 0;
            auto value = std::strtoull(argv[options.guest_index + 1], &end, 0);
            if (errno || !argv[options.guest_index + 1][0] || *end
                || value < Mmap_start || value >= Mmap_end || (value & (Page_size - 1)))
                fail("The load minimum must be a page-aligned address inside the guest arena");
            options.placement_min = value;
            options.guest_index += 2;
        } else {
            break;
        }
    }
    if (argc <= options.guest_index)
        fail("Usage: zcomp-run [--audit-caps] [--immutable-files] [--load-min <address>] <Linux ELF path> [args...]");
    return options;
}

void initialize_runtime(Thread_state &thread, Options const &options)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    // 補助変数はこの関数内で解放し、実行中のファイル所有者をfd表に揃える。
    auto output = std::make_shared<File_object>();
    output->kind = File_object::Kind::Console;
    // 対象とランタイムは同じ非信頼taskであり、この変数を隠すことが隔離ではない。
    // 権限の上限は、Nedがtaskへ渡したcapabilityとサービス側の検査が決める。
    output->console = L4Re::Env::env()->get_cap<L4::Vcon>("linux_stdout");
    process.filesystem->root->capability = L4Re::Env::env()->get_cap<L4Re::Namespace>("linux_files");
    process.filesystem->root->immutable = options.immutable_files;
    space.memory = L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_memory");
    runtime_lock();
    initialize_terminal(thread);
    runtime_unlock();
    bool terminal = L4Re::Env::env()->get_cap<void>("linux_tty").is_valid();
    output->terminal = terminal;
    process.filesystem->temporary = open_temporary_files();
    if (options.audit) {
        describe_initial_capabilities();
        // 型が既知のruntime ABIだけを渡す。不明な名前付きcapへallocatorのIPCを送らない。
        describe_memory_allocators({{"mem_alloc", L4Re::Env::env()->mem_alloc()},
                                    {"linux_memory", space.memory},
                                    {"linux_process", L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_process")}});
    }
    auto description = std::make_shared<File_description>();
    description->object = output;
    description->flags = O_WRONLY;
    process.files->entries[1].description = description;
    process.files->entries[2].description = description;
    auto input = L4Re::Env::env()->get_cap<L4::Vcon>("linux_stdin");
    {
        // 出力fdと同様に標準入力のslotは保つ。権限未付与時のreadはEACCESで拒否する。
        auto file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Input;
        file->terminal = terminal;
        file->console = input;
        auto fd = std::make_shared<File_description>();
        fd->object = std::move(file);
        process.files->entries[0].description = std::move(fd);
    }
}

void report_exit(Process_state const &process)
{
    long status = process.exit_status;
    auto const &counters = process.counters;
    std::printf("[zcomp-run] Guest exited: status=%ld calls=%llu writes=%llu\n", status,
                static_cast<unsigned long long>(counters.calls),
                static_cast<unsigned long long>(counters.writes));
    std::printf("[zcomp-run] Fast calls: getpid_cached=%llu\n",
                static_cast<unsigned long long>(counters.cached_getpids));
    std::printf("[zcomp-run] Resource calls: openat=%llu read=%llu close=%llu mmap=%llu munmap=%llu\n",
                static_cast<unsigned long long>(counters.opens),
                static_cast<unsigned long long>(counters.reads),
                static_cast<unsigned long long>(counters.closes),
                static_cast<unsigned long long>(counters.mmaps),
                static_cast<unsigned long long>(counters.munmaps));
    std::printf("[zcomp-run] Memory reuse: hits=%llu evictions=%llu\n",
                static_cast<unsigned long long>(counters.mmap_reuses),
                static_cast<unsigned long long>(counters.mmap_evictions));
    std::printf("[zcomp-run] Libc calls: arch_prctl=%llu set_tid_address=%llu writev=%llu ioctl=%llu\n",
                static_cast<unsigned long long>(counters.arch_prctls),
                static_cast<unsigned long long>(counters.tid_sets),
                static_cast<unsigned long long>(counters.writevs),
                static_cast<unsigned long long>(counters.ioctls));
    std::printf("[zcomp-run] File calls: fstat=%llu lseek=%llu pread64=%llu readv=%llu open=%llu\n",
                static_cast<unsigned long long>(counters.stats),
                static_cast<unsigned long long>(counters.seeks),
                static_cast<unsigned long long>(counters.preads),
                static_cast<unsigned long long>(counters.readvs),
                static_cast<unsigned long long>(counters.legacy_opens));
    std::printf("[zcomp-run] Protection calls: mprotect=%llu\n",
                static_cast<unsigned long long>(counters.mprotects));
    std::printf("[zcomp-run] Process calls: clone=%llu wait4=%llu\n",
                static_cast<unsigned long long>(counters.clones),
                static_cast<unsigned long long>(counters.waits));
    std::printf("[zcomp-run] Lifecycle calls: waitid=%llu futex=%llu signals=%llu\n",
                static_cast<unsigned long long>(counters.waitids),
                static_cast<unsigned long long>(counters.futexes),
                static_cast<unsigned long long>(counters.signals));
}
}

int main(int argc, char **argv)
{
    using namespace Zcomp;
    if (argc == 2 && !std::strcmp(argv[1], "--fork-child"))
        return restore_fork_child();

    Options options = parse_options(argc, argv);
    Runtime runtime;
    auto &thread = *runtime.main_thread;
    auto &process = *thread.process;
    auto &space = *process.address_space;
    initialize_runtime(thread, options);

    std::printf("[zcomp-run] Phase 1: Runtime ready; output=%s\n",
                process.files->get(1)->object->console.is_valid() ? "available" : "unavailable");
    load_elf(thread, argv[options.guest_index], options.placement_min);
    std::puts("[zcomp-run] Phase 2: Linux ELF loaded and scanned");
    long stack = prepare_stack(space, argc - options.guest_index, argv + options.guest_index);
    if (stack < 0)
        fail("Cannot prepare the initial stack", stack);
    if (long error = prepare_trampoline(space); error < 0)
        fail("Cannot prepare the trampoline", error);
    std::puts("[zcomp-run] Phase 3: Initial stack and trampoline ready");
    for (auto &region : space.regions)
        region->publish();
    // ELFの内容はprivateな写像へ配置済み。起動ROMをゲストの実行中まで保持しない。
    drop_startup_capability("rom", options.audit);
    std::puts("[zcomp-run] Phase 4: Entering Linux ELF");
    runtime_lock();
    register_thread(thread);
    runtime_unlock();
    bind_execution(thread.execution);
    std::printf("[zcomp-run] TLS: method=%s fallback=kernel-api threads=1\n",
                thread.execution.guest_fs_selector ? "gdt-selectors" : "kernel-api");
    zcomp_enter(&thread.execution, space.entry(), stack);
    unbind_execution();
    if (thread.next_image)
        run_exec_images(thread);
    finish_runtime();
    report_exit(process);
    // ゲストは自身のtaskを壊せる。正常復帰は互換性の確認であり、隔離の証明ではない。
    return process.exit_status;
}
