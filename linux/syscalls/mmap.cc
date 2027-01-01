#include "lifecycle.h"
#include "futex.h"
#include "memfd.h"
#include <l4/re/env>
#include "drm.h"
#include "../elf_image.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>

namespace Capcomp {
namespace {
constexpr uint64_t Linux_madv_dontneed = 4;
constexpr uint64_t Linux_madv_dontfork = 10;
constexpr uint64_t Linux_madv_dofork = 11;
constexpr uint64_t Fixed_noreplace = 0x100000;
constexpr uint64_t Stack_mapping = 0x20000;
constexpr uint64_t Deny_write = 0x800;
constexpr uint64_t Executable_file = 0x1000;
constexpr uint64_t No_reserve = 0x4000;

bool rounded_size(uint64_t length, size_t &size)
{
    if (!length || length > UINT64_MAX - Page_size + 1)
        return false;
    size = (length + Page_size - 1) & ~(Page_size - 1);
    return true;
}

bool protection(uint64_t prot, unsigned &flags)
{
    if (prot & ~uint64_t(PROT_READ | PROT_WRITE | PROT_EXEC)
        || ((prot & PROT_WRITE) && (prot & PROT_EXEC)))
        return false;
    // amd64ではW/Xのページも読める。ポインタ検査もnativeの実効保護に合わせる。
    flags = prot ? PF_R : 0;
    if (prot & PROT_WRITE)
        flags |= PF_W;
    if (prot & PROT_EXEC)
        flags |= PF_X;
    return true;
}

long linux_error(long result)
{
    if (result == -L4_ENOMEM || result == -L4_ENOSPC)
        return -ENOMEM;
    if (result == -ENOEXEC)
        return -ENOEXEC;
    if (result == -L4_EPERM || result == -L4_EACCESS)
        return -EACCES;
    return -EIO;
}

// 通常の共有コードは書き換えられない。明示したVMの空のmemfdだけ、
// 子に継承しない書込み用の別写像と対になるRX写像を許す。
// 後から生成された命令のsyscallはzpolineの走査対象にはならない。
bool empty_code_cache(Address_space const &space, File_object const &file, size_t offset, size_t size)
{
    auto const &backing = file.shared_backing;
    if (!space.jit_cache || !backing || !backing->memfd)
        return false;
    auto length = memfd_size(*backing);
    if (offset > length || size > length - offset
        || (__atomic_load_n(&memfd_header(*backing).seals, __ATOMIC_ACQUIRE) & Seal_exec))
        return false;
    for (auto const &span : space.mappings.spans)
        if (span.backing == backing && span.dont_fork && (span.flags & PF_W)
            && span.offset == offset && span.size == size)
            return std::all_of(file.data + offset, file.data + offset + size,
                               [](unsigned char byte) { return byte == 0; });
    return false;
}

long choose_address(Address_space &space, uintptr_t requested, size_t size,
                    uint64_t options, uintptr_t &address)
{
    if (options & (MAP_FIXED | Fixed_noreplace)) {
        if (requested & (Page_size - 1))
            return -EINVAL;
        if (!space.managed_range(requested, size))
            return -EACCES;
        address = requested;
        if (options & Fixed_noreplace) {
            auto i = space.mappings.first_overlap(address);
            auto const &spans = space.mappings.spans;
            if (i < spans.size() && spans[i].address < address + size)
                return -EEXIST;
        }
        return 0;
    }
    uintptr_t hint = requested & ~(Page_size - 1);
    if (space.upper32.contains(hint, size) && space.upper32.reserve() >= 0) {
        address = space.find_free(hint, space.upper32.address + space.upper32.size, size);
        if (address)
            return 0;
    }
    if (space.large_mmap_area.contains(hint, size)) {
        address = space.find_free(hint, Mmap_large_end, size);
        if (address)
            return 0;
    }
    address = space.mmap_area.contains(hint, size) ? space.find_free(hint, Mmap_end, size) : 0;
    if (!address)
        address = space.find_free(space.mmap_area.address, Mmap_end, size);
    // ARTは低位のhintに対して4 GiB以上の写像が返ると、空き領域をページごとに再探索する。
    if (!address && hint && hint < space.upper32.address && size <= space.upper32.size
        && space.upper32.reserve() >= 0)
        address = space.find_free(space.upper32.address, space.upper32.address + space.upper32.size, size);
    if (!address)
        address = space.find_free(Mmap_large_start, Mmap_large_end, size);
    return address ? 0 : -ENOMEM;
}
}

long Map_request::revalidate(Address_space &space)
{
    if (space.mappings.revision == revision) return 0;
    long error = choose_address(space, hint, size, options, address);
    if (error < 0) return error;
    return space.arena(address, size).reserve() < 0 ? -ENOMEM : 0;
}

long map_memory(Thread_state &thread, Registers const &r)
{
    // vfork中のページ内容は共有するが、別RMへの写像変更の伝播はまだ実装しない。
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
    Vm_timer timer(space.vm_profile.mmap);
    size_t size;
    unsigned flags;
    if (!rounded_size(r.rsi, size))
        return -EINVAL;
    if (size > Mmap_large_end - Mmap_large_start)
        return -ENOMEM;
    if (!protection(r.rdx, flags))
        return -EOPNOTSUPP;
    // NORESERVEは予約のヒントとして受理する。実体の確保は従来どおりallocatorのquotaに従う。
    constexpr uint64_t Supported = MAP_PRIVATE | MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED | Fixed_noreplace
                                 | Stack_mapping | Deny_write | Executable_file | No_reserve;
    auto type = r.r10 & 0x0f;
    if ((type != MAP_PRIVATE && type != MAP_SHARED) || (r.r10 & ~Supported))
        return -EOPNOTSUPP;
    bool shared = type == MAP_SHARED;
    bool fixed = r.r10 & (MAP_FIXED | Fixed_noreplace);
    bool anonymous = r.r10 & MAP_ANONYMOUS;
    if (shared && anonymous && (flags & PF_X))
        return -EOPNOTSUPP;
    if ((r.r9 & (Page_size - 1)) || r.r9 > INT64_MAX || (anonymous && r.r9))
        return -EINVAL;
    uintptr_t address;
    // 低位2 GiBはJITのdisp32用に残す。小さなスタック予約は4 GiB未満に置き、
    // 同じ領域のTLSをGDTで切り替える。明示された番地や大きな予約は移動しない。
    constexpr size_t Stack_reservation_limit = 8 * 1024 * 1024;
    uintptr_t hint = r.rdi;
    if (!hint && !fixed) {
        if (switch_guest_gs && anonymous && !shared && size <= Stack_reservation_limit
            && (!flags || (r.r10 & Stack_mapping)))
            hint = space.upper32.address;
        else if (space.jit_cache || (!flags && switch_guest_gs))
            hint = Mmap_large_start;
    }
    auto revision = space.mappings.revision;
    long result = choose_address(space, hint, size, r.r10, address);
    if (result < 0)
        return result;
    if (!anonymous) {
        auto file = thread.files->share(uint32_t(r.r8));
        if (file && file->object->ops) {
            Map_request request{address, hint, size, r.r10, r.r9, revision, flags, file->flags, fixed, shared};
            return file->object->ops->map(thread, request);
        }
        if (file && file->object->kind == File_object::Kind::Drm) {
            if ((flags & PF_W) && (file->flags & O_ACCMODE) == O_RDONLY)
                return -EACCES;
            if (!shared || fixed || (flags & PF_X))
                return -EINVAL;
            auto backing = drm_mapping(*file->object, r.r9, size);
            if (!backing)
                return -EINVAL;
            result = space.arena(address, size).reserve();
            if (result < 0)
                return linux_error(result);
            Guest_mapping mapping{address, size, 0, flags, std::move(backing)};
            result = change_mappings(space, address, size, space.mappings.replace(address, size, &mapping), false);
            return result < 0 ? linux_error(result) : long(address);
        }
    }
    if ((!shared || anonymous) && !space.memory.is_valid())
        return -EACCES;
    std::shared_ptr<File_object> immutable_source;
    unsigned char const *source = nullptr;
    size_t copied = 0;
    size_t physical = size;
    std::string path;
    std::shared_ptr<Memory_backing> shared_backing;
    bool private_rom = false;
    if (!anonymous) {
        auto fd = thread.files->get(static_cast<uint32_t>(r.r8));
        if (fd && (fd->flags & Linux_o_path))
            return -EBADF;
        if (fd && fd->object->kind == File_object::Kind::Eventfd)
            return -ENODEV;
        if (!fd || (fd->object->kind != File_object::Kind::Regular && fd->object->kind != File_object::Kind::Memfd))
            return -EBADF;
        auto &file = *fd->object;
        auto &names = thread.filesystem->root->file_names;
        if (file.kind == File_object::Kind::Memfd && ((fd->flags & O_ACCMODE) == O_WRONLY
            || (shared && (flags & PF_W) && (fd->flags & O_ACCMODE) != O_RDWR)))
            return -EACCES;
        if (file.ram_attrs)
            path = "/" + file.path;
        if (file.named_file && file.inode && file.inode <= names.size())
            path = "/" + names[file.inode - 1];
        bool memfd = file.kind == File_object::Kind::Memfd;
        size_t file_size = memfd ? memfd_size(*file.shared_backing) : file.size;
        size_t rounded_file = (file_size + Page_size - 1) & ~(Page_size - 1);
        if (shared) {
            if ((flags & PF_X) && (!memfd || !empty_code_cache(space, file, r.r9, size)))
                return -EOPNOTSUPP;
            if ((flags & PF_W) && (!memfd || !memfd_writable(*file.shared_backing)))
                return memfd ? -EPERM : -EACCES;
            result = memfd ? file.shared_backing->shared_futex->prepare() : shared_rom_backing(file, space.memory);
            if (result < 0)
                return linux_error(result);
            shared_backing = file.shared_backing;
            if (shared_backing->delegated_file)
                shared_backing->size = rounded_file;
            if (r.r9 > SIZE_MAX - size)
                return -EOVERFLOW;
        } else if (!memfd && !(flags & (PF_W | PF_X)) && thread.filesystem->root->immutable
                   && !file.ram_attrs && size >= Page_size
                   && r.r9 < file_size && size <= rounded_file - size_t(r.r9)) {
            // 読み取り専用の不変ファイルMAP_PRIVATEはROMを共有し、書込み/実行への変更時にだけ複製する。
            result = shared_rom_backing(file, space.memory);
            if (result < 0)
                return linux_error(result);
            shared_backing = file.shared_backing;
            private_rom = true;
        } else {
            if (r.r9 < file_size) {
                copied = std::min(size, file_size - size_t(r.r9));
                source = file.data + r.r9;
                // closeやFDの再利用後も、コピー元の不変ROMを保持する。
                if (!memfd && !file.ram_attrs && thread.filesystem->root->immutable)
                    immutable_source = fd->object;
            }
            physical = (copied + Page_size - 1) & ~(Page_size - 1);
        }
    }
    result = space.arena(address, size).reserve();
    if (result < 0)
        return linux_error(result);
    bool immutable_code = (flags & PF_X) && immutable_source && immutable_source->local_immutable
        && copied == size;
    if (immutable_code)
        shared_backing = thread.filesystem->root->find_code(immutable_source->inode, r.r9, size);
    if (shared_backing) {
        // 準備済みコードの実体はファイルの対象区間だけを含む。
        Guest_mapping mapping{address, size, immutable_code ? 0 : size_t(r.r9), flags, std::move(shared_backing)};
        mapping.file_base = immutable_code ? r.r9 : 0;
        mapping.prepared = flags & PF_X;
        mapping.private_rom = private_rom;
        mapping.label = std::move(path);
        result = change_mappings(space, address, size, space.mappings.replace(address, size, &mapping), fixed);
        if (result < 0)
            return linux_error(result);
        if (mapping.backing->memfd)
            publish_memfd(*mapping.backing);
        publish_file_faults(thread);
        return static_cast<long>(address);
    }
    bool reused = false;
    auto backing = std::make_shared<Memory_backing>();
    backing->file = !anonymous;
    // 共有実体や可変ファイルは状態ロック下で扱う。未公開のprivate実体は
    // 確保・初期化・命令走査が終わるまで他スレッドから参照できない。
    bool parallel = space.execution_threads > 1 && !shared && (anonymous || immutable_source);
    bool file_cow = immutable_source
        && backing->try_file_cow(space.memory, immutable_source->dataspace.get(), r.r9, copied, parallel);
    if (!file_cow && (shared || !anonymous || flags))
        result = backing->create(physical, space.memory, source, copied,
                                 shared ? nullptr : &space.memory_pool, &reused, parallel);
    if (result == -L4_ENOMEM || result == -L4_ENOSPC) {
        // 使用中のslabには触らず、失敗したleaseと完全に未使用の実体だけ回収する。
        backing.reset();
        reused = false;
        if (space.memory_pool.reclaim()) {
            ++thread.counters.mmap_evictions;
            backing = std::make_shared<Memory_backing>();
            backing->file = !anonymous;
            result = backing->create(physical, space.memory, source, copied,
                                     shared || !anonymous ? nullptr : &space.memory_pool,
                                     nullptr, parallel);
        }
    }
    if (result >= 0 && shared) {
        // slab全体のcapを共有すると、関係のない匿名ページまで他Taskへ公開してしまう。
        backing->externally_shared = true;
        backing->shared_futex = std::make_shared<Shared_futex>();
        result = backing->shared_futex->page.allocate(Page_size, space.memory);
        if (result >= 0) backing->shared_futex->owner_id = backing->shared_futex->allocate_owner();
    }
    // 専用の1ページは分割されず、forkまでは実体を取り消す所有者もいない。
    bool allocated = result >= 0;
    if (allocated && anonymous && !shared && !backing->local && flags && !(flags & PF_X) && size == Page_size)
        backing->direct_page = true;
    Guest_mapping mapping{address, size, 0, flags, std::move(backing)};
    mapping.label = std::move(path);
    mapping.file_base = anonymous ? 0 : r.r9;
    if (result >= 0 && (flags & PF_X)) {
        size_t start = immutable_source && source
            ? capcomp_elf_code_start(source, immutable_source->size - r.r9, size) : 0;
        result = prepare_executable(space, mapping, true, parallel, start);
        // slabのcapを渡すと同居する別の領域も見える。専用の実体に限る。
        if (result >= 0 && immutable_code && !mapping.backing->slab) {
            mapping.backing->read_only = true;
            mapping.backing->code_inode = immutable_source->inode;
        }
    }
    if (result >= 0 && space.mappings.revision != revision) {
        // 空き番地もMAP_FIXED_NOREPLACEも、最後のロック再取得後に確定する。
        long error = choose_address(space, hint, size, r.r10, address);
        if (error < 0)
            return error;
        result = space.arena(address, size).reserve();
        mapping.address = address;
    }
    if (result >= 0)
        result = change_mappings(space, address, size,
                                 space.mappings.replace(address, size, &mapping), fixed);
    if (result < 0) {
        L4Re::Mem_alloc::Stats stats{};
        if (space.memory.is_valid()) space.memory->info(stats);
        std::printf("[capcomp-memory] operation=mmap size=%zu native_error=%ld allocated=%d used=%lu quota=%lu spans=%zu\n",
                    size, result, allocated, (unsigned long)stats.quota_used, (unsigned long)stats.quota, space.mappings.spans.size());
        return linux_error(result);
    }
    if (reused)
        ++thread.counters.mmap_reuses;
    publish_file_faults(thread);
    return static_cast<long>(address);
}

static size_t locked_bytes(Address_space const &space, std::vector<Guest_mapping> const &spans)
{
    size_t total = 0;
    for (auto const &region : space.regions)
        total += std::count(region->locked_pages.begin(), region->locked_pages.end(), true) * Page_size;
    for (auto const &span : spans)
        if (span.locked)
            total += span.size;
    return total;
}

long remap_memory(Thread_state &thread, Registers const &r)
{
    // Bionicは更新済みのCFI shadowを同じ長さのまま所定の番地に移す。
    constexpr unsigned May_move = 1, Fixed = 2;
    if (thread.process->vfork_active || (r.r10 != May_move && r.r10 != (May_move | Fixed)))
        return -EOPNOTSUPP;
    size_t size, requested;
    uintptr_t src = r.rdi, dst = r.r8;
    bool resize = r.r10 == May_move;
    if ((src & (Page_size - 1)) || !rounded_size(r.rsi, size) || !rounded_size(r.rdx, requested)
        || (!resize && ((dst & (Page_size - 1)) || size != requested)))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    if (resize) {
        if (requested <= size)
            return -EOPNOTSUPP;
        long result = choose_address(space, 0, requested, 0, dst);
        if (result < 0)
            return result;
    }
    if (!space.arena(src, size).contains(src, size) || !space.arena(dst, requested).contains(dst, requested))
        return -EACCES;
    if (src < dst + size && dst < src + size)
        return -EINVAL;
    auto &layout = space.mappings;
    auto it = std::find_if(layout.spans.begin(), layout.spans.end(), [&](auto const &span) {
        return span.address <= src && src + size <= span.end();
    });
    if (it == layout.spans.end() || it->backing->file || it->backing->externally_shared
        || it->backing->read_only || it->prepared)
        return -EOPNOTSUPP;
    auto moved = it->slice(src, src + size);
    moved.address = dst;
    // Bionicの終了処理表は拡張時に移動できる匿名写像。旧内容をコピーし、増分はゼロにする。
    if (resize) {
        if (!(moved.flags & PF_R) || moved.mapped_size() != size)
            return -EOPNOTSUPP;
        if (moved.locked && locked_bytes(space, layout.spans) + (requested - size) > thread.process->memlock[0])
            return -EAGAIN;
        moved.backing = std::make_shared<Memory_backing>();
        moved.size = requested;
        moved.offset = 0;
        long result = moved.backing->create(requested, space.memory, reinterpret_cast<unsigned char *>(src), size);
        if (result < 0)
            return linux_error(result);
    }
    auto &reservation = space.arena(dst, requested);
    long result = reservation.reserve();
    if (result < 0)
        return linux_error(result);
    // 先に移動先を確保し、元の解除に失敗した場合は置換前の写像へ戻す。
    auto original = layout.spans;
    result = change_mappings(space, dst, requested, layout.replace(dst, requested, &moved));
    if (result < 0)
        return linux_error(result);
    result = change_mappings(space, src, size, layout.replace(src, size));
    if (result < 0) {
        if (change_mappings(space, dst, requested, {0, layout.spans.size(), std::move(original)}) < 0)
            fail("Cannot roll back mremap");
        return linux_error(result);
    }
    publish_file_faults(thread);
    return dst;
}

long memory_residency(Address_space const &space, Guest_access const &access, Registers const &r)
{
    if (r.rdi % Page_size)
        return -EINVAL;
    if (!r.rsi)
        return 0;
    size_t size;
    if (!rounded_size(r.rsi, size) || size > UINTPTR_MAX - r.rdi || !space.mappings.covers(r.rdi, size))
        return -ENOMEM;
    auto vec = static_cast<unsigned char *>(access.output(r.rdx, size / Page_size));
    if (!vec)
        return -EFAULT;
    // ローカルプールでは予約と物理ページの割り当てを区別する。
    auto const &spans = space.mappings.spans;
    for (size_t i = space.mappings.first_overlap(r.rdi); i < spans.size() && spans[i].address < r.rdi + size; ++i) {
        auto const &span = spans[i];
        uintptr_t end = std::min(span.end(), uintptr_t(r.rdi + size));
        for (auto pos = std::max(span.address, uintptr_t(r.rdi)); pos < end; pos += Page_size)
            vec[(pos - r.rdi) / Page_size] = pos - span.address < span.mapped_size()
                && (!span.backing->local || span.backing->local->resident(span.offset + pos - span.address));
    }
    return 0;
}

long lock_memory(Thread_state &thread, Registers const &r, bool lock)
{
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    if (!r.rsi)
        return 0;
    uintptr_t start = r.rdi & ~(Page_size - 1);
    size_t offset = r.rdi - start, size;
    if (r.rsi > SIZE_MAX - offset || !rounded_size(r.rsi + offset, size))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    auto &layout = space.mappings;
    // 初期スタックと静的ELFはmmap表の外にある。forkで継承しないロックだけを別に記録する。
    for (auto &region : space.regions) {
        if (!region->address || start < region->address || size > region->size
            || start - region->address > region->size - size)
            continue;
        auto &pages = region->locked_pages;
        if (pages.empty()) {
            if (!lock)
                return 0;
            pages.resize(region->size / Page_size);
        }
        auto first = pages.begin() + (start - region->address) / Page_size;
        auto last = first + size / Page_size;
        if (lock) {
            size_t added = std::count(first, last, false) * Page_size;
            if (locked_bytes(space, layout.spans) + added > thread.process->memlock[0])
                return thread.process->memlock[0] ? -ENOMEM : -EPERM;
        }
        std::fill(first, last, lock);
        return 0;
    }
    // 穴や実体のない予約を除き、ロックは仮想ページ単位で一度だけ数える。
    if (!layout.covers(start, size, 0, true))
        return -ENOMEM;
    auto edit = layout.modify(start, size, [lock](auto &span) { span.locked = lock; });
    Mapping_write write(space.mapping_lock);
    if (!layout.prepare(edit))
        return -ENOMEM;
    if (lock) {
        auto total = locked_bytes(space, layout.spans);
        for (size_t i = edit.first; i < edit.last; ++i)
            if (layout.spans[i].locked)
                total -= layout.spans[i].size;
        for (auto const &span : edit.next)
            if (span.locked)
                total += span.size;
        if (total > thread.process->memlock[0])
            return thread.process->memlock[0] ? -ENOMEM : -EPERM;
        // Moeはスワップしない。遅延確保する写像はロック時に実体化する。
        for (auto const &span : edit.next) {
            auto first = std::max(span.address, start);
            auto last = std::min(span.end(), start + size);
            if (span.backing->local && first < last &&
                !populate_local_pages(first, last - first, span.flags))
                return -ENOMEM;
        }
    }
    layout.commit(edit);
    return 0;
}

long advise_memory(Thread_state &thread, Registers const &r)
{
    if (r.rdi % Page_size || r.rsi > SIZE_MAX - Page_size + 1)
        return -EINVAL;
    bool inheritance = r.rdx == Linux_madv_dontfork || r.rdx == Linux_madv_dofork;
    if (!inheritance && r.rdx > Linux_madv_dontneed)
        return -EOPNOTSUPP;
    if (!r.rsi)
        return 0;
    auto &layout = thread.process->address_space->mappings;
    size_t size = (r.rsi + Page_size - 1) & ~(Page_size - 1);
    if (size > UINTPTR_MAX - r.rdi || !layout.covers(r.rdi, size))
        return -ENOMEM;
    Mapping_write write(thread.process->address_space->mapping_lock);
    if (inheritance) {
        // 継承属性はDataspaceではなく区間に付く。同じ実体の別の写像には影響させない。
        auto spans = layout.modify(r.rdi, size, [&](auto &span) {
            span.dont_fork = r.rdx == Linux_madv_dontfork;
        });
        if (!layout.prepare(spans))
            return -ENOMEM;
        layout.commit(spans);
        return 0;
    }
    // NORMALからWILLNEEDまでは先読みのヒント。ARTのGCはDONTNEED後のゼロ初期化を前提にする。
    if (r.rdx != Linux_madv_dontneed)
        return 0;
    for (auto const &span : layout.spans) {
        if (span.end() <= r.rdi || span.address >= r.rdi + size)
            continue;
        if (span.locked)
            return -EINVAL;
        if (span.backing->file || span.backing->externally_shared || (span.flags & PF_X))
            return -EOPNOTSUPP;
    }
    // 疎な領域をmemsetすると、捨てるためだけに未使用ページまで確保する。
    // 書込み可能な直接写像だけは、現在の1ページをその場でゼロにする。
    for (auto const &span : layout.spans) {
        uintptr_t first = std::max(span.address, r.rdi);
        uintptr_t last = std::min(span.end(), r.rdi + size);
        if (first >= last)
            continue;
        auto const &backing = *span.backing;
        // PROT_NONE の予約だけで実体がない区間には破棄するページがない。
        if (!backing.size) continue;
        if (backing.local) {
            backing.local->discard(span.offset + first - span.address, last - first);
            continue;
        }
        if (backing.direct_page && (span.flags & PF_W)) {
            std::memset(reinterpret_cast<void *>(first), 0, last - first);
            continue;
        }
        if (backing.direct_page) {
            long error = register_direct_page(*thread.process->address_space, span);
            if (error < 0)
                return linux_error(error);
        }
        size_t offset = backing.pool_offset + span.offset + (first - span.address);
        long result = backing.dataspace()->clear(offset, last - first);
        if (result < 0)
            return linux_error(result);
    }
    return 0;
}

long sync_memory(Thread_state &thread, Registers const &r)
{
    if ((r.rdi & (Page_size - 1)) || r.rdx & ~uint64_t(MS_ASYNC | MS_INVALIDATE | MS_SYNC)
        || ((r.rdx & MS_ASYNC) && (r.rdx & MS_SYNC)))
        return -EINVAL;
    if (!r.rsi)
        return 0;
    size_t size;
    if (!rounded_size(r.rsi, size))
        return -ENOMEM;
    auto &space = *thread.process->address_space;
    if (!space.mappings.covers(r.rdi, size))
        return -ENOMEM;
    if (r.rdx & MS_SYNC) {
        std::vector<std::shared_ptr<File_mapping>> views;
        auto &layout = space.mappings;
        for (size_t i = layout.first_overlap(r.rdi); i < layout.spans.size(); ++i) {
            auto const &span = layout.spans[i];
            if (span.address >= r.rdi + size) break;
            if (auto &file = span.backing->mapped_file)
                views.push_back(file);
        }
        if (views.empty()) return 0;
        State_release release;
        for (auto const &file : views)
            if (long error = file->sync()) return error;
    }
    return 0;
}

static long protect_range(Thread_state &thread, Registers const &r, size_t size, unsigned flags, bool parallel)
{
    auto &space = *thread.process->address_space;
    if (!space.managed_range(r.rdi, size) || !space.mappings.covers(r.rdi, size))
        return -ENOMEM;
    auto &layout = space.mappings;
    auto revision = layout.revision;
    auto edit = layout.modify(r.rdi, size, [flags](auto &span) { span.flags = flags; });
    bool changed = false;
    for (size_t i = edit.first; i < edit.last; ++i)
        changed |= layout.spans[i].flags != flags;
    for (auto &span : edit.next) {
        if (span.end() <= r.rdi || span.address >= r.rdi + size)
            continue;
        // JIT の RX → RW は匿名 private 写像に限る。別の実体に切り替え、
        // 実行中のページを直接書き換えず、次の RX 遷移で全体を再走査する。
        if ((flags & PF_W) && span.prepared) {
            auto const &backing = *span.backing;
            if (backing.file || backing.read_only || backing.shared_futex || backing.memfd ||
                backing.mapped_file || backing.externally_shared)
                return -EOPNOTSUPP;
            long result = copy_private_mapping(space, span, false);
            if (result < 0)
                return linux_error(result);
            span.prepared = false;
        }
        if ((flags & PF_X) && (span.backing->shared_futex || (span.backing->read_only && !span.private_rom && !span.prepared)))
            return -EOPNOTSUPP;
        if ((flags & PF_W) && span.backing->memfd) {
            if (!memfd_writable(*span.backing))
                return -EPERM;
            // 後続の匿名区間を準備中に同じプロセスがsealを追加しないようにする。
            parallel = false;
        }
        if ((flags & PF_W) && span.backing->read_only && !span.private_rom)
            return -EACCES;
        if (span.private_rom && (flags & PF_W)) {
            long result = copy_private_mapping(space, span, parallel);
            if (result < 0)
                return linux_error(result);
        }
        if (flags && !span.backing->file && !span.backing->size) {
            auto backing = std::make_shared<Memory_backing>();
            long result = backing->create(span.size, space.memory, nullptr, 0, &space.memory_pool, nullptr, parallel);
            if (result < 0)
                return linux_error(result);
            span.backing = std::move(backing);
            span.offset = 0;
        }
        long result = prepare_executable(space, span, false, parallel && span.private_rom);
        if (result < 0)
            return linux_error(result);
        if (span.private_rom && (flags & PF_X))
            span.private_rom = false;
        if (layout.revision != revision)
            return -EAGAIN;
    }
    if (!changed)
        return 0;
    long result = change_mappings(space, r.rdi, size, std::move(edit));
    if (result < 0)
        return linux_error(result);
    publish_file_faults(thread);
    return 0;
}

long protect_memory(Thread_state &thread, Registers const &r)
{
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
    Vm_timer timer(space.vm_profile.mprotect);
    size_t size;
    unsigned flags;
    if (r.rdi & (Page_size - 1))
        return -EINVAL;
    if (!r.rsi)
        return 0;
    if (!rounded_size(r.rsi, size))
        return -EINVAL;
    if (!protection(r.rdx, flags))
        return -EOPNOTSUPP;
    // 別スレッドが準備中に写像や継承属性を変えた場合、古い添字で公開しない。
    // 再試行は状態ロック内で完結させ、変更が続いても進行を保証する。
    long result = protect_range(thread, r, size, flags, space.execution_threads > 1);
    return result == -EAGAIN ? protect_range(thread, r, size, flags, false) : result;
}

long unmap_memory(Thread_state &thread, Registers const &r)
{
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
    Vm_timer timer(space.vm_profile.munmap);
    size_t size;
    if ((r.rdi & (Page_size - 1)) || !rounded_size(r.rsi, size) || r.rdi > UINT64_MAX - size)
        return -EINVAL;
    if (!space.managed_range(r.rdi, size))
        return -EACCES;
    for (auto const &region : space.regions)
        if (r.rdi < region->address + region->size && region->address < r.rdi + size)
            return -EACCES;
    // 範囲外は部分成功させず拒否する。guest arena内の穴への解除はLinux同様に成功する。
    // Bionicのdetach済みスレッドは自分のスタックをmunmapし、直後にexitする。
    // zpolineでは両方のcallが戻り番地を積むので、そのページだけexitまで保持する。
    uintptr_t page = thread.execution.guest_rsp & ~(Page_size - 1);
    Guest_mapping keep{};
    if (!thread.exited() && page >= r.rdi && page < r.rdi + size) {
        if (!thread.retiring_stack.expired())
            return -EBUSY;
        auto i = space.mappings.first_overlap(page);
        auto const &spans = space.mappings.spans;
        if (i < spans.size() && spans[i].address <= page)
            keep = spans[i].slice(page, page + Page_size);
    }
    auto next = space.mappings.replace(r.rdi, size, keep.backing ? &keep : nullptr);
    long result = change_mappings(space, r.rdi, size, std::move(next));
    if (result >= 0 && keep.backing) {
        thread.retiring_stack_page = page;
        thread.retiring_stack = keep.backing;
    }
    if (result < 0)
        return linux_error(result);
    publish_file_faults(thread);
    return 0;
}
}
