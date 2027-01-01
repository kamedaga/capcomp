#include "../../include/capcomp.h"
#include "../task.h"
#include "../bootstrap.h"
#include "lifecycle.h"
#include "fork_snapshot.h"
#include "archive.h"
#include "temporary.h"
#include "control.h"
#include <l4/re/env>
#include <l4/re/protocols.h>
#include <l4/sys/ipc.h>
#include <l4/sys/utcb.h>
#include <l4/sys/vcon.h>
#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace Capcomp {
void log_fork(char const *format, ...)
{
    // printfの分割IPCで親子の行が混ざると試験ログを照合できないため、一回の送信にまとめる。
    char line[128];
    static_assert(sizeof(line) <= L4_VCON_WRITE_SIZE, "診断行は一回のVcon送信に収めます。");
    va_list arguments;
    va_start(arguments, format);
    int length = std::vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    if (length > 0)
        l4_vcon_write(L4Re::Env::env()->log().cap(), line,
                      size_t(length) < sizeof(line) ? size_t(length) : sizeof(line) - 1);
}

namespace {
constexpr uint64_t Clone_vm = 0x100;
constexpr uint64_t Clone_vfork = 0x4000;
constexpr uint64_t Clone_settls = 0x80000;
constexpr uint64_t Clone_parent_settid = 0x100000;
constexpr uint64_t Clone_child_cleartid = 0x200000;
constexpr uint64_t Clone_child_settid = 0x1000000;
constexpr uint64_t Exit_signal_mask = 255;
constexpr uint64_t Signal_child = 17;
constexpr uint64_t Fork_syscall = 57;
constexpr uint64_t Vfork_syscall = 58;

long native_error(long error, char const *stage = "snapshot")
{
    log_fork("[capcomp-fork] operation=create stage=%s native_error=%ld\n", stage, error);
    if (error == -EOPNOTSUPP || error == -ENAMETOOLONG) return error;
    if (error == -L4_EPERM || error == -L4_EACCESS)
        return -EACCES;
    if (error == -L4_ENOMEM || error == -L4_ENOSPC)
        return -ENOMEM;
    return -EIO;
}

long inherit_named_capabilities(Native_task &child, Task_setup const &setup)
{
    long result;
    for (auto cap = L4Re::Env::env()->initial_caps(); cap && cap->flags != ~0UL; ++cap) {
        // 新しい管理用gateが増えても、明示したデータと通常のI/O以外は子に配らない。
        static constexpr Guest_setup::Inherited_cap defaults[] = {
            {"linux_memory", L4_CAP_FPAGE_RS}, {"linux_commit", L4_CAP_FPAGE_RS},
            {"linux_process", L4_CAP_FPAGE_RS},
            {"rtc", L4_CAP_FPAGE_R}, {"linux_files", L4_CAP_FPAGE_R}, {"linux_archive", L4_CAP_FPAGE_R},
            {"linux_stdout", L4_CAP_FPAGE_R}, {"linux_stdin", L4_CAP_FPAGE_RW},
            {"linux_tty", L4_CAP_FPAGE_RW}, {"linux_tmp", L4_CAP_FPAGE_RW},
            {"linux_dirs", L4_CAP_FPAGE_RW}, {"linux_net_admin", L4_CAP_FPAGE_RW},
            {"linux_sockets", L4_CAP_FPAGE_RWS}, {"capcomp_binary", L4_CAP_FPAGE_R},
        };
        L4_cap_fpage_rights rights{};
        if (setup.inherit_named) {
            rights = inherited_rights(cap->name);
            for (auto const &entry : defaults)
                if (!std::strcmp(cap->name, entry.name)) rights = entry.rights;
        }
        for (auto name : Module_caps)
            if (!std::strcmp(cap->name, name)) rights = L4_CAP_FPAGE_R;
        if (!rights) continue;
        if (std::any_of(child.named_caps.begin(), child.named_caps.end(),
                        [&](auto const &entry) { return !std::strcmp(entry.name, cap->name); })) continue;
        // 起動時に破棄したcapを再び配らない。名前の除外リストではなく、実際のslotを確認する。
        auto inherited = L4::Cap<void>(cap->cap);
        if (!inherited.is_valid())
            continue;
        result = l4_error(L4Re::Env::env()->task()->cap_valid(inherited));
        if (result < 0)
            return native_error(result);
        if (!result)
            continue;
        result = child.add_named(cap->name, inherited, rights);
        if (result < 0)
            return native_error(result);
    }
    return 0;
}

}

static long start_child(std::shared_ptr<Process_state> const &parent, std::shared_ptr<Child_task> const &child,
                        unsigned timeout)
{
    auto &children = parent->children;
    children.push_back(child);
    register_child(parent, child);
    long result = child->native->start();
    timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout;
    if (result >= 0) {
        while (!child->ready && !child->exited) {
            if (wait_state_change_until(deadline) == ETIMEDOUT) {
                result = -L4_EIO;
                break;
            }
        }
    }
    if (result < 0 || !child->ready) {
        unregister_child(child);
        children.erase(std::remove(children.begin(), children.end(), child), children.end());
        parent->child_events.notify();
        return result < 0 ? native_error(result, "bootstrap") : -EIO;
    }
    return 0;
}

long clone_process(Thread_state &thread, Registers const &r, std::unique_ptr<Task_provider> provider)
{
    ++thread.counters.clones;
    uint64_t flags = r.rax == Fork_syscall || r.rax == Vfork_syscall ? Signal_child : r.rdi;
    bool vfork = r.rax == Vfork_syscall || (flags & Clone_vfork);
    if ((flags & Clone_vm) && !vfork)
        return clone_shared(thread, r);
    if (r.rax != Vfork_syscall && vfork && !(flags & Clone_vm))
        return -EOPNOTSUPP;
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    uintptr_t stack = r.rax == Fork_syscall || r.rax == Vfork_syscall ? 0 : r.rsi;
    uint64_t supported = Exit_signal_mask | Clone_settls | Clone_parent_settid | Clone_child_cleartid | Clone_child_settid;
    if (vfork)
        supported |= Clone_vm | Clone_vfork;
    if ((flags & Exit_signal_mask) != 0 && (flags & Exit_signal_mask) != Signal_child)
        return -EOPNOTSUPP;
    if (flags & ~supported)
        return -EOPNOTSUPP;
    auto &process = *thread.process;
    auto &space = *process.address_space;
    auto memory = L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_process");
    if (!memory.is_valid())
        return -EACCES;
    auto receiver = child_receiver();
    if (!receiver.is_valid())
        return -EAGAIN;
    if (space.execution_threads > 1 && (vfork || space.execution_threads != process.threads.size()))
        return -EOPNOTSUPP;
    long allocation_error;
    uint32_t pid = allocate_tid(process, &allocation_error);
    if (!pid)
        return allocation_error;
    auto child = std::make_shared<Child_task>();
    child->pid = pid;
    child->vfork = vfork;
    long registration = add_process_record(process, pid, pid);
    if (registration < 0)
        return registration;
    child->group = process_record(process, pid).group;
    child->clone_child = !(flags & Exit_signal_mask);
    child->native = std::make_unique<Native_task>(pid, process.family, std::move(provider));
    auto &native = *child->native;
    Task_setup setup;
    long result;
    {
        State_release unlock;
        result = native.create(memory, receiver, setup);
    }
    if (result < 0)
        return native_error(result, "objects");
    // 他Threadが写像やFD表を変更できたため、全員が止まってから入力を検査する。
    if (space.execution_threads > 1 && (vfork || space.execution_threads != process.threads.size()))
        return -EOPNOTSUPP;
    if (!wait_for_fork_peers(thread))
        return -EAGAIN;
    if (stack && (stack < 8 || !space.writable(stack - 8, 8)))
        return -EFAULT;
    if ((flags & Clone_parent_settid) && !space.writable(r.rdx, sizeof(int)))
        return -EFAULT;
    if ((flags & Clone_child_settid) && !space.writable(r.r10, sizeof(int)))
        return -EFAULT;
    if ((flags & Clone_settls) && r.r8 >= 0x0000800000000000ULL)
        return -EPERM;
    bool new_budget = std::any_of(native.named_caps.begin(), native.named_caps.end(),
                                  [](auto const &cap) { return !std::strcmp(cap.name, "linux_pool"); });
    result = fork_pool(space, native, !new_budget, vfork);
    if (result < 0) return native_error(result, "page-pool");
    auto image = std::make_unique<Local_dataspace>();
    // 名前のない写像にも固定長のパス領域を予約すると、forkごとに大きな空きが生じる。
    size_t capacity = space.mappings.spans.size();
    size_t names = thread.filesystem->root->file_names.size() + 2 * thread.filesystem->binds.size();
    const auto &entries = thread.files->entries();
    for (auto const &entry : entries)
        // copy_filesはモジュールが提供するディレクトリにもパスを保存する。
        if (entry.description && entry.description->object->kind == File_object::Kind::Directory)
            names += 1 + entry.description->object->directory_entries.size();
    if (capacity > Max_mappings || names > Max_snapshot_names)
        return -ENOMEM;
    // dup2で高い番号を使っていても、子に渡すのは開いているfdの分だけ。
    size_t fds = std::count_if(entries.begin(), entries.end(),
                               [](auto const &entry) { return bool(entry.description); });
    size_t instructions = thread.filter ? thread.filter->size() : 0;
    size_t bytes = Fork_snapshot::bytes(capacity, names, fds, instructions);
    size_t pool_pages = 0;
    for (auto const &span : space.mappings.spans)
        if (vfork || !span.dont_fork) {
            bytes += span.label.size();
            if (span.backing->local)
                pool_pages += page_records(*span.backing->local, span.offset, span.size, nullptr);
        }
    bytes += pool_pages * sizeof(Page_record);
    result = image->allocate((bytes + Page_size - 1) & ~(Page_size - 1), memory);
    if (result < 0)
        return native_error(result);
    auto &snapshot = *new (image->data) Fork_snapshot{};
    snapshot.capacity = capacity;
    snapshot.fd_limit = thread.files->limit;
    snapshot.fd_count = fds;
    snapshot.name_count = names;
    snapshot.filter_count = instructions;
    if (thread.filter)
        std::memcpy(snapshot.filter_data(), thread.filter->data(), instructions * sizeof(Filter_instruction));
    snapshot.vfork = vfork;
    snapshot.settings = setup.settings;
    snapshot.identity = process.identity;
    std::memcpy(snapshot.nice_limit, process.nice_limit, sizeof(snapshot.nice_limit));
    // 子は上限だけを引き継ぎ、各写像のmlockは引き継がない。
    std::memcpy(snapshot.memlock, process.memlock, sizeof(snapshot.memlock));
    if (setup.inherit_suspend) snapshot.suspend = thread.suspend;
    snapshot.pid = child->pid;
    snapshot.parent_pid = process.pid;
    snapshot.guest_rsp = stack ? stack - 8 : thread.execution.guest_rsp;
    snapshot.mmap_start = process.address_space->mmap_area.address;
    snapshot.switch_gs = switch_guest_gs;
    snapshot.ibtpoline = use_ibtpoline;
    snapshot.verbose_startup = verbose_startup;
    snapshot.jit_cache = space.jit_cache;
    snapshot.private_barrier = space.private_barrier;
    snapshot.guest_gs = thread.execution.guest_gs;
    snapshot.guest_fs = flags & Clone_settls ? r.r8 : thread.execution.guest_fs;
    snapshot.set_child_tid = flags & Clone_child_settid ? r.r10 : 0;
    snapshot.clear_child_tid = flags & Clone_child_cleartid ? r.r10 : 0;
    snapshot.signal_mask = thread.signal_mask;
    snapshot.signal_stack = thread.signal_stack;
    snapshot.signal_stack_size = thread.signal_stack_size;
    snapshot.umask = thread.filesystem->umask;
    snapshot.immutable_files = thread.filesystem->root->immutable;
    snapshot.file_cache_bytes = thread.filesystem->root->cache_bytes;
    snapshot.signal_actions = *process.signal_actions;
    snapshot.registers = r;
    snapshot.registers.rax = 0;
    uintptr_t return_ip = *reinterpret_cast<uint64_t *>(thread.execution.guest_rsp);
    snapshot.registers.rcx = return_ip;
    snapshot.registers.r11 = r.flags;
    snapshot.info = space.info;
    snapshot.comm = thread.comm;
    snapshot.nice = thread.scheduling_policy.child_nice(thread.nice);
    snapshot.scheduling_policy = thread.scheduling_policy.child();
    snapshot.no_new_privs = thread.no_new_privs;
    snapshot.timer_slack = thread.timer_slack;
    snapshot.scheduling_group = thread.scheduling_group;
    snapshot.main_elf = space.main_elf;
    snapshot.interpreter = space.interpreter;
    if (space.elf_areas.size() > Max_elf_areas)
        return -ENOMEM;
    for (auto const &area : space.elf_areas)
        snapshot.areas[snapshot.area_count++] = {area->address, area->size};
    copy_guest_fx(snapshot.fx, thread.execution, r);
    for (auto const &region : space.regions) {
        // 子の標準allocatorはlinux_processに変わる。祖先の標準allocatorで作った
        // Regionを別のquotaにまたがって共有しない。
        result = copy_region(native, *region, !process.fork_child, snapshot);
        if (result < 0)
            return native_error(result, "loaded-region");
    }
    Copied_backings copied;
    result = copy_mappings(space, native, snapshot, copied);
    if (result < 0)
        return native_error(result, "mmap-backing");
    // 名前空間を継承する fork では共有できないディレクトリを拒否する。
    // 新しい名前空間なら、開いているファイルの転送可否だけを copy_files で検査する。
    auto const &tmp = thread.filesystem->temporary;
    if (setup.inherit_named && tmp && tmp->private_directory()) return -EOPNOTSUPP;
    result = copy_files(thread, native, snapshot, copied);
    if (result < 0)
        return native_error(result, "files");
    result = native.add_named("capcomp_snapshot", image->cap.get(), L4_CAP_FPAGE_R);
    if (result < 0)
        return native_error(result);
    result = native.add_named("capcomp_family", process.family->ids.cap.get(), L4_CAP_FPAGE_RWS);
    if (result < 0)
        return native_error(result);
    result = inherit_named_capabilities(native, setup);
    if (result < 0)
        return result;
    if (snapshot.immutable_files) {
        snapshot.archive_index = share_archive_index(native);
        if (std::any_of(copied.begin(), copied.end(), [](auto b) { return b->code_inode != 0; }))
            snapshot.same_files = same_file_namespace(native);
    }
    size_t cow_bytes = snapshot.cow_bytes, eager_bytes = snapshot.eager_bytes;
    result = image->detach();
    if (result < 0)
        return native_error(result);
    native.storage.push_back(std::move(image));
    // snapshotは確定済み。子のELF配置・環境・stackの構築に親の実行を待たせない。
    {
        State_release unlock;
        result = native.prepare_start(memory);
    }
    if (result < 0)
        return native_error(result, "prepare-start");
    control_checkpoint(thread);
    if (process.group_exiting)
        return -EAGAIN;
    result = start_child(thread.process, child, setup.ready_timeout_seconds);
    if (result < 0) return result;
    // 子の起動に失敗した場合、親だけが使う予約は引き続き再利用できる。
    for (auto backing : copied)
        if (backing->reservation)
            backing->reservation->inherited = true;
    if (flags & Clone_parent_settid)
        Guest_access(space).store(r.rdx, child->pid);
    auto method = vfork ? "vfork-shared" : pool_pages ? "pool+moe-cow" : "moe-cow";
    log_fork("[capcomp-fork] parent=%u child=%u method=%s cow_bytes=%zu eager_bytes=%zu pool_pages=%zu\n",
             process.pid, child->pid, method, cow_bytes, eager_bytes, pool_pages);
    if (vfork) {
        // 親のnative stackで待つ間、子だけが共有guest stackを使う。exec完了か終了まで復帰しない。
        while (!child->vfork_done && !child->exited)
            wait_state_change();
        // callqが積んだslotは子に再利用され得る。親の元のレジスタと復帰位置をここで戻す。
        std::memcpy(reinterpret_cast<void *>(thread.execution.guest_rsp), &return_ip, sizeof(return_ip));
    }
    return child->pid;
}

int restore_fork_child()
{
    auto env = L4Re::Env::env();
    Local_dataspace image;
    long result = l4_error(env->task()->map(env->task(), env->get_cap<L4Re::Dataspace>("capcomp_snapshot").fpage(L4_CAP_FPAGE_R), image.cap.get().snd_base()));
    if (result < 0)
        fail("Cannot receive the fork snapshot", result);
    L4Re::Dataspace::Stats stats{};
    if (image.cap->info(&stats) < 0 || stats.size < sizeof(Fork_snapshot))
        fail("Invalid fork snapshot size");
    result = image.attach((stats.size + Page_size - 1) & ~(Page_size - 1), L4Re::Rm::F::R);
    if (result < 0)
        fail("Cannot map the fork snapshot", result);
    auto const &snapshot = *reinterpret_cast<Fork_snapshot const *>(image.data);
    if (snapshot.magic != Snapshot_magic || snapshot.region_count > Max_snapshot_regions || snapshot.area_count > Max_elf_areas
        || snapshot.filter_count > Max_filter_instructions
        || snapshot.capacity > Max_mappings || snapshot.mapping_count > snapshot.capacity
        || !snapshot.fd_limit || snapshot.fd_limit > Max_fds || snapshot.fd_count > snapshot.fd_limit
        || snapshot.backing_count > snapshot.capacity + snapshot.fd_count
        || snapshot.name_count > Max_snapshot_names || snapshot.directory_names > snapshot.name_count
        || snapshot.bind_count > (snapshot.name_count - snapshot.directory_names) / 2 || snapshot.pid < 2
        || Fork_snapshot::bytes(snapshot.capacity, snapshot.name_count, snapshot.fd_count, snapshot.filter_count) > stats.size
        || snapshot.pid >= (Page_size / sizeof(uint32_t) - 1) * 32
        || snapshot.parent_pid >= (Page_size / sizeof(uint32_t) - 1) * 32)
        fail("Invalid fork snapshot metadata");
    Guest guest;
    auto &thread = *guest.main_thread;
    auto &process = *thread.process;
    auto &space = *process.address_space;
    process.identity = snapshot.identity;
    std::memcpy(process.nice_limit, snapshot.nice_limit, sizeof(process.nice_limit));
    std::memcpy(process.memlock, snapshot.memlock, sizeof(process.memlock));
    thread.suspend = snapshot.suspend;
    if (snapshot.filter_count) {
        auto filter = std::make_shared<Syscall_filter>(snapshot.filter_count);
        std::memcpy(filter->data(), snapshot.filter_data(), snapshot.filter_count * sizeof(Filter_instruction));
        thread.filter = std::move(filter);
    }
    process.fork_child = true;
    process.pid = snapshot.pid;
    thread.tid = snapshot.pid;
    process.parent_pid = snapshot.parent_pid;
    process.vfork_active = snapshot.vfork;
    thread.signal_mask = snapshot.signal_mask;
    thread.signal_stack = snapshot.signal_stack;
    thread.signal_stack_size = snapshot.signal_stack_size;
    thread.filesystem->umask = snapshot.umask;
    *process.signal_actions = snapshot.signal_actions;
    thread.clear_child_tid = snapshot.clear_child_tid;
    space.info = snapshot.info;
    space.info.executable[sizeof(space.info.executable) - 1] = 0;
    thread.comm = snapshot.comm;
    thread.nice = snapshot.nice;
    thread.scheduling_policy = snapshot.scheduling_policy;
    thread.no_new_privs = snapshot.no_new_privs;
    thread.timer_slack = snapshot.timer_slack;
    thread.scheduling_group = snapshot.scheduling_group;
    thread.comm.back() = 0;
    space.main_elf = snapshot.main_elf;
    space.interpreter = snapshot.interpreter;
    space.memory = env->get_cap<L4Re::Mem_alloc>("linux_memory");
    process.filesystem->root->capability = env->get_cap<L4Re::Namespace>("linux_files");
    // 親の写像やファイルキャッシュは引き継がない。アーカイブ索引だけは同一性を確認済み。
    process.filesystem->root->immutable = snapshot.immutable_files;
    if (snapshot.immutable_files)
        inherit_archive_index(snapshot.archive_index);
    process.filesystem->root->cache_bytes = snapshot.file_cache_bytes;
    for (size_t i = 0; i < snapshot.name_count; ++i)
        if (!std::memchr(snapshot.names()[i], 0, sizeof(snapshot.names()[i])))
            fail("Invalid snapshot file name");
    auto mount_end = snapshot.name_count - snapshot.directory_names;
    auto file_count = mount_end - 2 * snapshot.bind_count;
    for (size_t i = 0; i < file_count; ++i)
        process.filesystem->root->file_names.emplace_back(snapshot.names()[i]);
    process.filesystem->private_mounts = snapshot.private_mounts;
    for (size_t i = file_count; i < mount_end; i += 2)
        process.filesystem->binds.emplace_back(snapshot.names()[i], snapshot.names()[i + 1]);
    process.family = std::make_shared<Process_family>();
    process.family->memory = env->get_cap<L4Re::Mem_alloc>("linux_process");
    if (!process.family->memory.is_valid())
        process.family->memory = env->get_cap<L4Re::Mem_alloc>("linux_memory");
    result = l4_error(env->task()->map(env->task(), env->get_cap<L4Re::Dataspace>("capcomp_family").fpage(L4_CAP_FPAGE_RWS), process.family->ids.cap.get().snd_base()));
    if (result < 0 || process.family->ids.attach(Process_family::Bytes, L4Re::Rm::F::RW) < 0)
        fail("Cannot map family PID state", result);
    process.filesystem->temporary = open_temporary_files();
    if (snapshot.mmap_start < Lowest_mmap_start || snapshot.mmap_start > Mmap_start
        || (snapshot.mmap_start & (Page_size - 1)) || snapshot.guest_gs >= User_address_end
        || (!snapshot.switch_gs && snapshot.guest_gs))
        fail("Invalid child address layout");
    space.set_mmap_start(snapshot.mmap_start);
    switch_guest_gs = snapshot.switch_gs;
    use_ibtpoline = snapshot.ibtpoline;
    verbose_startup = snapshot.verbose_startup;
    space.jit_cache = snapshot.jit_cache;
    space.private_barrier = snapshot.private_barrier;
    if (use_ibtpoline && !switch_guest_gs)
        fail("Invalid IBTpoline snapshot");
    init_page_pool(true);
    bind_pager(thread.execution);
    restore_regions(space, snapshot);
    size_t header = Fork_snapshot::bytes(snapshot.capacity, snapshot.name_count, snapshot.fd_count, snapshot.filter_count);
    auto backings = restore_mappings(space, snapshot, stats.size - header);
    if (snapshot.same_files)
        process.filesystem->root->inherit_code(space);
    // 親からDataspace全体をRWで写像すると、TIDの4バイトのためにCoWが全て解除される。
    // 子の実行を再開する前に、その仮想番地へ直接書き込む。
    if (snapshot.set_child_tid) {
        if (!space.writable(snapshot.set_child_tid, sizeof(process.pid)))
            fail("Invalid child TID address");
        std::memcpy(reinterpret_cast<void *>(snapshot.set_child_tid), &process.pid, sizeof(process.pid));
    }
    publish_file_faults(thread);
    restore_files(process, snapshot, backings);
    setup_guest(thread, nullptr, &snapshot.settings);
    backings.clear();
    if (long error = prepare_trampoline(space); error < 0)
        fail("Cannot prepare the child trampoline", error);
    if (!use_ibtpoline)
        space.regions.back()->publish();
    auto &execution = thread.execution;
    execution.guest_gs = snapshot.guest_gs;
    execution.guest_fs = snapshot.guest_fs;
    execution.guest_rsp = snapshot.guest_rsp;
    if (!space.writable(execution.guest_rsp, sizeof(uint64_t)))
        fail("Invalid child stack");
    std::memcpy(reinterpret_cast<void *>(execution.guest_rsp), &snapshot.registers.rcx, sizeof(uint64_t));
    auto frame = execution.stack + sizeof(execution.stack) - sizeof(Registers);
    std::memcpy(frame, &snapshot.registers, sizeof(Registers));
    std::memcpy(frame - Fx_state_size, snapshot.fx, sizeof(snapshot.fx));
    // 復元後のsnapshotは不要。ローカル写像・複製を先に外し、名前付きの受領capも回収する。
    result = image.detach();
    if (result < 0)
        fail("Cannot detach the fork snapshot", result);
    image.cap.reset();
    drop_startup_capability("capcomp_snapshot");
    auto rom = env->get_cap<void>("rom");
    if (rom.is_valid() && l4_error(env->task()->cap_valid(rom)) != 0)
        fail("The child inherited startup ROM authority");
    log_fork("[capcomp-fork] child=%u fresh-native=yes guest-restored=yes startup-caps=absent\n", process.pid);
    l4_utcb_mr()->mr[0] = 0;
    auto tag = l4_ipc_call(env->parent().cap(), l4_utcb(), l4_msgtag(Fork_ready_protocol, 1, 0, 0), L4_IPC_NEVER);
    if (l4_msgtag_has_error(tag))
        fail("Cannot notify the parent of child startup");
    // 起動元が子のPIDを受け取り、実行許可を通知できるようready応答後に待つ。
    auto start = env->get_cap<L4::Semaphore>("linux_start");
    if (start.is_valid()) {
        auto timeout = l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(10000000));
        long error = l4_error(start->down(timeout));
        if (error < 0) fail("Cannot wait for child startup", error);
        drop_startup_capability("linux_start");
    }
    lock_state();
    register_thread(thread);
    unlock_state();
    bind_execution(execution);
    int status = capcomp_resume(&execution);
    unbind_execution(execution);
    if (thread.next_image)
        status = run_exec_images(thread);
    finish_runtime();
    process.address_space->retire_task();
    status = process.exit_status;
    return status;
}
}
