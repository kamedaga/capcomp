#include "resources.h"
#include "../include/capcomp.h"
#include "syscalls/socket_namespace.h"
#include "guest.h"
#include "task.h"
#include "capabilities.h"
#include "bootstrap.h"
#include "syscalls/lifecycle.h"
#include "syscalls/temporary.h"
#include "extension.h"
#include "syscalls/terminal.h"
#include <l4/re/env>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace {
using namespace Capcomp;

struct Options {
    int guest_index = 1;
    char *guest_path = nullptr;
    std::vector<std::string> environment;
    uintptr_t placement_min = Mmap_start;
    size_t stack_size = 0;
    bool audit = false;
    bool immutable_files = false;
    size_t file_cache_bytes = 0;
    bool jit_cache = false;
    bool block_suspend = false;
};

Options parse_options(int argc, char **argv)
{
    Options options;
    while (options.guest_index < argc) {
        char const *option = argv[options.guest_index];
        if (!std::strcmp(option, "--audit-caps")) {
            options.audit = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--quiet-startup")) {
            verbose_startup = false;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--immutable-files")) {
            options.immutable_files = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--file-cache-mib")) {
            if (options.guest_index + 1 >= argc)
                fail("Expected file cache size in MiB");
            char *end;
            errno = 0;
            auto mib = std::strtoul(argv[options.guest_index + 1], &end, 10);
            if (errno || *end || !mib || mib > (SIZE_MAX >> 20))
                fail("Invalid file cache size");
            options.file_cache_bytes = mib << 20;
            options.guest_index += 2;
        } else if (!std::strcmp(option, "--block-suspend")) {
            options.block_suspend = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--jit-cache")) {
            options.jit_cache = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--ibtpoline")) {
            use_ibtpoline = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--guest-gs")) {
            switch_guest_gs = true;
            ++options.guest_index;
        } else if (!std::strcmp(option, "--stack-size")) {
            if (options.guest_index + 1 >= argc)
                fail("Expected stack size in bytes");
            char *end;
            options.stack_size = std::strtoul(argv[options.guest_index + 1], &end, 0);
            if (*end || options.stack_size < Stack_size || options.stack_size > Mmap_end - Mmap_start
                || options.stack_size % Page_size)
                fail("Invalid stack size");
            options.guest_index += 2;
        } else if (!std::strcmp(option, "--env")) {
            if (options.guest_index + 1 >= argc || !std::strchr(argv[options.guest_index + 1], '='))
                fail("Expected NAME=value after --env");
            options.environment.emplace_back(argv[options.guest_index + 1]);
            options.guest_index += 2;
        } else if (!std::strcmp(option, "--guest-path")) {
            if (options.guest_index + 1 >= argc || argv[options.guest_index + 1][0] != '/')
                fail("Expected an absolute path after --guest-path");
            options.guest_path = argv[options.guest_index + 1];
            options.guest_index += 2;
        } else if (!std::strcmp(option, "--load-min")) {
            if (options.guest_index + 1 >= argc)
                fail("Expected an address after --load-min");
            char *end;
            errno = 0;
            auto value = std::strtoull(argv[options.guest_index + 1], &end, 0);
            if (errno || !argv[options.guest_index + 1][0] || *end
                || value < Lowest_mmap_start || value >= Mmap_end || (value & (Page_size - 1)))
                fail("The load minimum must be a page-aligned address inside the guest arena");
            options.placement_min = value;
            options.guest_index += 2;
        } else {
            int remaining = argc - options.guest_index;
            int used = module_option(remaining, argv + options.guest_index, verbose_startup);
            if (!used) break;
            if (used < 0 || used > remaining) fail("Invalid module option");
            options.guest_index += used;
        }
    }
    if (options.file_cache_bytes && !options.immutable_files)
        fail("--file-cache-mib requires --immutable-files");
    if (use_ibtpoline && !switch_guest_gs)
        fail("--ibtpoline requires --guest-gs");
    if (argc <= options.guest_index)
        fail("Usage: capcomp-runtime [--audit-caps] [--quiet-startup] [--immutable-files [--file-cache-mib N]] [--guest-gs] [--ibtpoline] [--jit-cache] [--block-suspend] [--stack-size bytes] [--env NAME=value] [--load-min <address>] [--guest-path <path>] <Linux ELF path> [args...]");
    return options;
}

void initialize_guest(Thread_state &thread, Options const &options)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    // 補助変数はこの関数内で解放し、実行中のファイル所有者をfd表に揃える。
    auto output = std::make_shared<File_object>();
    output->kind = File_object::Kind::Console;
    // 対象とランタイムは同じ非信頼taskであり、この変数を隠すことが隔離ではない。
    // 権限の上限は、起動時にTaskへ渡したCapabilityとサービス側の検査が決める。
    output->console = L4Re::Env::env()->get_cap<L4::Vcon>("linux_stdout");
    process.filesystem->root->capability = L4Re::Env::env()->get_cap<L4Re::Namespace>("linux_files");
    process.filesystem->root->immutable = options.immutable_files;
    if (options.file_cache_bytes)
        process.filesystem->root->cache_bytes = options.file_cache_bytes;
    space.memory = resource_caps().guest;
    lock_state();
    initialize_terminal(thread);
    unlock_state();
    bool terminal = L4Re::Env::env()->get_cap<void>("linux_tty").is_valid();
    output->terminal = terminal;
    process.filesystem->temporary = open_temporary_files();
    if (options.audit) {
        describe_initial_capabilities();
        // 型が既知のruntime ABIだけを渡す。不明な名前付きcapへallocatorのIPCを送らない。
        describe_memory_allocators({{"mem_alloc", resource_caps().startup},
                                    {"linux_memory", space.memory},
                                    {"linux_process", resource_caps().process}});
    }
    auto description = std::make_shared<File_description>();
    description->object = output;
    description->flags = O_WRONLY;
    process.files->replace(1, description, false);
    process.files->replace(2, description, false);
    auto input = L4Re::Env::env()->get_cap<L4::Vcon>("linux_stdin");
    {
        // 出力fdと同様に標準入力のslotは保つ。権限未付与時のreadはEACCESで拒否する。
        auto file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Input;
        file->terminal = terminal;
        file->console = input;
        auto fd = std::make_shared<File_description>();
        fd->object = std::move(file);
        process.files->replace(0, std::move(fd), false);
    }
}

void report_exit(Process_state const &process, long status)
{
    auto const &counters = process.retired_counters;
#ifdef CAPCOMP_VM_PROFILE
    auto const &vm = process.address_space->vm_profile;
    auto report = [](char const *name, Vm_profile::Sample const &sample) {
        std::printf("[linux-comp] VM %s calls=%llu ticks=%llu\n", name,
                    (unsigned long long)sample.calls, (unsigned long long)sample.ticks);
    };
    report("mmap", vm.mmap);
    report("mprotect", vm.mprotect);
    report("munmap", vm.munmap);
    report("prepare", vm.prepare);
    report("detach", vm.detach);
    report("attach", vm.attach);
    report("rm_attach", vm.rm_attach);
    report("eager_map", vm.eager_map);
    report("direct_map", vm.direct_map);
    report("direct_unmap", vm.direct_unmap);
    report("write_revoke", vm.write_revoke);
    report("commit", vm.commit);
#endif
    std::printf("[linux-comp] Guest exited: status=%ld calls=%llu writes=%llu\n", status,
                static_cast<unsigned long long>(counters.calls),
                static_cast<unsigned long long>(counters.writes));
    std::printf("[linux-comp] Fast calls: getpid_cached=%llu gettid_cached=%llu\n",
                static_cast<unsigned long long>(counters.cached_getpids),
                static_cast<unsigned long long>(counters.cached_gettids));
    std::printf("[linux-comp] Resource calls: openat=%llu read=%llu close=%llu mmap=%llu munmap=%llu\n",
                static_cast<unsigned long long>(counters.opens),
                static_cast<unsigned long long>(counters.reads),
                static_cast<unsigned long long>(counters.closes),
                static_cast<unsigned long long>(counters.mmaps),
                static_cast<unsigned long long>(counters.munmaps));
    std::printf("[linux-comp] Memory reuse: hits=%llu evictions=%llu\n",
                static_cast<unsigned long long>(counters.mmap_reuses),
                static_cast<unsigned long long>(counters.mmap_evictions));
    std::printf("[linux-comp] Libc calls: arch_prctl=%llu set_tid_address=%llu writev=%llu ioctl=%llu\n",
                static_cast<unsigned long long>(counters.arch_prctls),
                static_cast<unsigned long long>(counters.tid_sets),
                static_cast<unsigned long long>(counters.writevs),
                static_cast<unsigned long long>(counters.ioctls));
    std::printf("[linux-comp] File calls: fstat=%llu lseek=%llu pread64=%llu readv=%llu open=%llu\n",
                static_cast<unsigned long long>(counters.stats),
                static_cast<unsigned long long>(counters.seeks),
                static_cast<unsigned long long>(counters.preads),
                static_cast<unsigned long long>(counters.readvs),
                static_cast<unsigned long long>(counters.legacy_opens));
    std::printf("[linux-comp] Protection calls: mprotect=%llu\n",
                static_cast<unsigned long long>(counters.mprotects));
    std::printf("[linux-comp] Process calls: clone=%llu wait4=%llu\n",
                static_cast<unsigned long long>(counters.clones),
                static_cast<unsigned long long>(counters.waits));
    std::printf("[linux-comp] Lifecycle calls: waitid=%llu futex=%llu signals=%llu\n",
                static_cast<unsigned long long>(counters.waitids),
                static_cast<unsigned long long>(counters.futexes),
                static_cast<unsigned long long>(counters.signals));
}
}

extern "C" int capcomp_main(int argc, char **argv)
{
    using namespace Capcomp;
    initialize_scheduling();
    if (argc == 2 && !std::strcmp(argv[1], "--fork-child"))
        return restore_fork_child();

    Options options = parse_options(argc, argv);
    Guest guest;
    auto &thread = *guest.main_thread;
    auto &process = *thread.process;
    auto &space = *process.address_space;
    initialize_guest(thread, options);
    init_page_pool();
    setup_guest(thread, &options.environment);
    if (options.block_suspend)
        thread.suspend = {true, true, false};
    if (verbose_startup)
        std::printf("[linux-comp] Phase 1: Guest ready, output=%s\n",
                    (process.files->get(1)->object->terminal || process.files->get(1)->object->console.is_valid())
                        ? "available" : "unavailable");
    auto module = argv[options.guest_index];
    // ROM内のモジュール名と、Linuxから見える実行ファイル名は独立に指定できる。
    if (options.guest_path)
        argv[options.guest_index] = options.guest_path;
    if (!set_executable(space, argv[options.guest_index]))
        fail("Guest path is too long");
    if (options.placement_min < Mmap_start)
        space.set_mmap_start(options.placement_min);
    space.jit_cache = options.jit_cache;
    load_elf(thread, module, options.placement_min);
    if (verbose_startup)
        std::puts("[linux-comp] Phase 2: Linux ELF loaded and scanned");
    reset_comm(thread);
    long stack = prepare_stack(space, process.identity, argc - options.guest_index, argv + options.guest_index, options.environment, true, options.stack_size);
    if (stack < 0)
        fail("Cannot prepare the initial stack", stack);
    if (long error = prepare_trampoline(space); error < 0)
        fail("Cannot prepare the trampoline", error);
    if (verbose_startup)
        std::puts("[linux-comp] Phase 3: Initial stack and trampoline ready");
    for (auto &region : space.regions)
        region->publish();
    // ELFの内容はprivateな写像へ配置済み。起動ROMをゲストの実行中まで保持しない。
    drop_startup_capability("rom", options.audit);
    if (verbose_startup)
        std::puts("[linux-comp] Phase 4: Entering Linux ELF");
    lock_state();
    register_thread(thread);
    unlock_state();
    if (switch_guest_gs)
        install_fault_handler();
    bind_execution(thread.execution);
    if (verbose_startup)
        std::printf("[linux-comp] TLS: method=%s fallback=kernel-api threads=1\n",
                    thread.execution.guest_fs_selector ? "gdt-selectors" : "kernel-api");
    capcomp_enter(&thread.execution, space.entry(), stack);
    unbind_execution(thread.execution);
    if (thread.next_image)
        run_exec_images(thread);
    finish_runtime();
    // The top-level launcher receives a single exit code. Child waitpid
    // uses the separate signal field in the process lifecycle protocol.
    int status = process.termination_signal ? 128 + process.termination_signal : process.exit_status;
    report_exit(process, status);
    // ゲストは自身のtaskを壊せる。正常復帰は互換性の確認であり、隔離の証明ではない。
    return status;
}

extern "C" {
void *__dso_handle = &__dso_handle;
}
