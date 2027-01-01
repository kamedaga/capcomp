#include "../guest.h"
#include "lifecycle.h"
#include "control.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
constexpr size_t Argument_bytes = 48 * 1024;
constexpr unsigned Max_vector_entries = 256;

long linux_error(long error)
{
    if (error == -L4_ENOMEM || error == -L4_ENOSPC)
        return -ENOMEM;
    if (error == -L4_EPERM || error == -L4_EACCESS)
        return -EACCES;
    return error == -ENOEXEC ? error : -EIO;
}

long copy_string(Address_space const &space, uintptr_t address, std::string &out, size_t &budget)
{
    while (budget) {
        if (!space.readable(address, 1))
            return -EFAULT;
        char c = *reinterpret_cast<char const *>(address++);
        --budget;
        if (!c)
            return 0;
        out += c;
    }
    return -E2BIG;
}

long copy_vector(Address_space const &space, uintptr_t address, std::vector<std::string> &out, size_t &budget)
{
    if (!address)
        return 0;
    for (unsigned i = 0; i < Max_vector_entries; ++i) {
        if (!space.readable(address, 8))
            return -EFAULT;
        uintptr_t pointer;
        std::memcpy(&pointer, reinterpret_cast<void const *>(address), 8);
        address += 8;
        if (!pointer)
            return 0;
        std::string value;
        long error = copy_string(space, pointer, value, budget);
        if (error < 0)
            return error;
        out.push_back(std::move(value));
    }
    return -E2BIG;
}

long stage_elf(Exec_image &next, Loaded_elf &loaded, File_object const &file)
{
    auto &space = *next.space;
    auto const &image = loaded.image;
    size_t size = image.last_page - image.first_page;
    uintptr_t address = image.header.e_type == ET_DYN
        ? space.find_free(space.mmap_area.address, Mmap_end, size, image.alignment, image.first_page) : image.first_page;
    if (!address)
        return -ENOMEM;
    if (address < Stack_address + Stack_size && Stack_address < address + size)
        return -ENOEXEC;
    for (auto const &area : space.elf_areas)
        if (address < area->address + area->size && area->address < address + size)
            return -ENOEXEC;
    loaded.load_bias = address - image.first_page;
    // ここでは配置計画だけを記録し、旧imageが使用中の番地を予約・解除しない。
    space.elf_areas.push_back(std::make_unique<Guest_reservation>(address, size));
    for (size_t i = 0; i < image.count; ++i) {
        auto const &segment = image.segments[i];
        uintptr_t start = loaded.load_bias + segment.p_vaddr;
        uintptr_t page = start & ~(Page_size - 1);
        size_t prefix = start - page;
        if ((segment.p_offset & (Page_size - 1)) != prefix || segment.p_offset < prefix)
            return -ENOEXEC;
        size_t bytes = (prefix + segment.p_memsz + Page_size - 1) & ~(Page_size - 1);
        auto backing = std::make_shared<Memory_backing>();
        long error = backing->create(bytes, space.memory, file.data + segment.p_offset - prefix,
                                     segment.p_filesz ? prefix + segment.p_filesz : 0);
        Guest_mapping mapping{page, bytes, 0, segment.p_flags, backing};
        mapping.label = &loaded == &space.main_elf ? space.info.executable : space.main_elf.image.interpreter;
        mapping.file_base = segment.p_offset - prefix;
        if (error >= 0)
            error = prepare_executable(space, mapping, true);
        if (error < 0)
            return linux_error(error);
        next.mappings.push_back(std::move(mapping));
    }
    return 0;
}

long validate_images(Exec_image &next, File_object const &executable, Fs_context &filesystem,
                     std::shared_ptr<File_object> &interpreter)
{
    auto &main = next.space->main_elf;
    if (capcomp_elf_validate(executable.data, executable.size, &main.image)
        || !main.image.phdr_address)
        return -ENOEXEC;
    if (main.image.interpreter[0]) {
        long error = lookup_file(*filesystem.root, main.image.interpreter, interpreter);
        if (error < 0)
            return error;
        auto &linker = next.space->interpreter;
        if (capcomp_elf_validate(interpreter->data, interpreter->size, &linker.image)
            || linker.image.header.e_type != ET_DYN || linker.image.interpreter[0]
            || !linker.image.dynamic.p_type)
            return -ENOEXEC;
    } else if (main.image.header.e_type == ET_DYN) {
        if (capcomp_elf_validate_static_pie(executable.data, &main.image))
            return -ENOEXEC;
    } else if (main.image.dynamic.p_type)
        return -ENOEXEC;
    return 0;
}

long prepare_image(Exec_image &next, File_object const &executable, File_object const *interpreter,
                   Guest_identity const &identity, std::vector<std::string> &arguments,
                   std::vector<std::string> const &environment)
{
    auto &main = next.space->main_elf;
    long error = 0;
    if (main.image.header.e_type == ET_EXEC)
        error = stage_elf(next, main, executable);
    if (error >= 0 && interpreter)
        error = stage_elf(next, next.space->interpreter, *interpreter);
    if (error >= 0 && main.image.header.e_type == ET_DYN)
        error = stage_elf(next, main, executable);
    if (error < 0)
        return error;
    std::vector<char *> pointers;
    for (auto &value : arguments)
        pointers.push_back(value.data());
    long stack = prepare_stack(*next.space, identity, pointers.size(), pointers.data(), environment, false);
    if (stack < 0)
        return linux_error(stack);
    error = prepare_trampoline(*next.space, false);
    if (error < 0)
        return linux_error(error);
    next.stack = stack;
    return 0;
}

void commit_mappings(Exec_image &next, Address_space &space)
{
    auto areas = std::move(space.elf_areas);
    for (auto const &area : areas)
        if (space.reserve_elf_area(area->address, area->size) < 0)
            fail("Cannot commit exec reservations");
    std::sort(next.mappings.begin(), next.mappings.end(),
              [](auto const &a, auto const &b) { return a.address < b.address; });
    for (auto &mapping : next.mappings) {
        if (attach_mapping(space, mapping) < 0)
            fail("Cannot commit exec mappings");
        space.mappings.spans.push_back(std::move(mapping));
    }
    for (auto &region : space.regions) {
        if (region->reserve() < 0)
            fail("Cannot commit exec stack reservations");
        region->publish();
    }
}

}

long exec_process(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    // CLONE_VMで別のProcessと共有していると、同一Task内で旧番地を再利用できない。
    if (!thread.process->address_space.unique())
        return -EOPNOTSUPP;
    auto next = std::make_shared<Exec_image>();
    next->space->memory = space.memory;
    // Preserve the task's configured guest mapping range across exec, as on fork.
    next->space->set_mmap_start(space.mmap_area.address);
    std::string path;
    size_t budget = Argument_bytes;
    long error = copy_string(space, r.rdi, path, budget);
    if (error < 0)
        return error;
    if (!set_executable(*next->space, path.c_str()))
        return -ENAMETOOLONG;
    std::shared_ptr<File_object> executable;
    // execにも起動ROMへのフォールバックを作らない。公開namespaceのcapabilityが取得範囲を決める。
    error = lookup_file(*thread.filesystem->root, path.c_str(), executable);
    if (error < 0)
        return error;
    if (!space.memory.is_valid())
        return -EACCES;
    std::shared_ptr<File_object> interpreter;
    error = validate_images(*next, *executable, *thread.filesystem, interpreter);
    if (error < 0)
        return error;
    std::vector<std::string> arguments;
    std::vector<std::string> environment;
    error = copy_vector(space, r.rsi, arguments, budget);
    if (error >= 0)
        error = copy_vector(space, r.rdx, environment, budget);
    if (error < 0)
        return error;
    if (arguments.empty())
        arguments.emplace_back("");
    // 名前解決と引数コピーは旧imageの下で完了。未公開のELFとstackだけをロック外で構築する。
    auto identity = thread.process->identity;
    {
        State_release unlock;
        error = prepare_image(*next, *executable, interpreter.get(), identity, arguments, environment);
    }
    if (error < 0)
        return error;
    control_checkpoint(thread);
    if (thread.process->group_exiting)
        return -EINTR;
    if (!thread.process->address_space.unique())
        return -EOPNOTSUPP;
    auto const &current = thread.process->identity;
    if (identity.uid.real != current.uid.real || identity.uid.effective != current.uid.effective
        || identity.gid.real != current.gid.real || identity.gid.effective != current.gid.effective)
        return -EAGAIN;
    retire_exec_peers(thread);
    // 検査・実体の確保・書換えが完了してから、native stack上でのcommitを要求する。
    thread.next_image = std::move(next);
    std::printf("[capcomp-exec] pid=%u path=%s prepared=yes\n", thread.process->pid, path.c_str());
    return 0;
}

int run_exec_images(Thread_state &thread)
{
    while (thread.next_image) {
        lock_state();
        auto next = std::move(thread.next_image);
        // 今実行中のshim入口stackを上書きしない。capcomp_finishでnative mainへ戻ってから交換する。
        thread.process->address_space.reset();
        thread.process->address_space = std::move(next->space);
        auto &space = *thread.process->address_space;
        commit_mappings(*next, space);
        reset_comm(thread);
        if (!thread.files.unique())
            thread.files = std::make_shared<Fd_table>(*thread.files);
        thread.process->files = thread.files;
        thread.process->filesystem = thread.filesystem;
        record_exec(*thread.process);
        thread.process->identity.keep_caps = false;
        thread.process->identity.dumpable = true;
        thread.files->close_on_exec();
        thread.process->signal_actions = std::make_shared<Signal_actions>(*thread.process->signal_actions);
        for (auto &action : thread.process->signal_actions->entries)
            if (action.handler > 1)
                action = {};
        thread.signal_frames.clear();
        thread.restore_signal_mask = false;
        thread.retiring_stack.reset();
        thread.signal_stack = 0;
        thread.signal_stack_size = 0;
        thread.clear_child_tid = 0;
        thread.execution.guest_gs = 0;
        thread.execution.guest_fs = 0;
        space.execution_threads = 1;
        publish_file_faults(thread);
        release_vfork(*thread.process);
        bind_execution(thread.execution);
        thread.phase = Thread_phase::Guest;
        thread.refresh_id_cache();
        unlock_state();
        capcomp_enter(&thread.execution, space.entry(), next->stack);
        unbind_execution(thread.execution);
    }
    return thread.process->exit_status;
}
}
