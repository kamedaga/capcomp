#include "lifecycle.h"
#include "futex.h"
#include "memfd.h"
#include "drm.h"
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
        if (options & Fixed_noreplace)
            for (auto const &span : space.mappings.spans)
                if (address < span.end() && span.address < address + size)
                    return -EEXIST;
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

long map_memory(Thread_state &thread, Registers const &r)
{
    // vfork中のページ内容は共有するが、別RMへの写像変更の伝播はまだ実装しない。
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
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
    // x86-64のARTはJITデータの絶対番地を符号拡張するdisp32で参照する。
    // 番地指定のない写像は高位に寄せ、低位の連続領域を残す。
    uintptr_t hint = !r.rdi && !fixed && (space.jit_cache || (!flags && switch_guest_gs))
                     ? Mmap_large_start : r.rdi;
    long result = choose_address(space, hint, size, r.r10, address);
    if (result < 0)
        return result;
    if (!anonymous) {
        auto file = thread.files->get(uint32_t(r.r8));
        if (file && file->object->ops)
            return file->object->ops->map(thread, address, size, flags, fixed, r.r9);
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
    unsigned char const *source = nullptr;
    size_t copied = 0;
    size_t physical = size;
    std::string path;
    std::shared_ptr<Memory_backing> shared_backing;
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
        if (file.ram_attrs) {
            if ((fd->flags & 3) == O_WRONLY || (shared && (flags & PF_W) && (fd->flags & 3) != O_RDWR))
                return -EACCES;
            path = "/" + file.path;
        }
        if (file.named_file && file.inode && file.inode <= names.size())
            path = "/" + names[file.inode - 1];
        bool memfd = file.kind == File_object::Kind::Memfd;
        size_t file_size = memfd ? memfd_size(*file.shared_backing) : file.size;
        if (shared) {
            if ((flags & PF_X) && (!memfd || !empty_code_cache(space, file, r.r9, size)))
                return -EOPNOTSUPP;
            if ((flags & PF_W) && (!memfd || !memfd_writable(*file.shared_backing)))
                return memfd ? -EPERM : -EACCES;
            result = memfd ? file.shared_backing->shared_futex->prepare(Memfd_waiters) : shared_rom_backing(file, space.memory);
            if (result < 0)
                return linux_error(result);
            shared_backing = file.shared_backing;
            if (r.r9 > SIZE_MAX - size)
                return -EOVERFLOW;
        } else {
            if (r.r9 < file_size) {
                copied = std::min(size, file_size - size_t(r.r9));
                source = file.data + r.r9;
            }
            physical = (copied + Page_size - 1) & ~(Page_size - 1);
        }
    }
    result = space.arena(address, size).reserve();
    if (result < 0)
        return linux_error(result);
    if (shared_backing) {
        // fdと同じ実体を参照する。close後もmappingがcapを保持する。
        Guest_mapping mapping{address, size, size_t(r.r9), flags, std::move(shared_backing)};
        mapping.prepared = flags & PF_X;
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
    // PROT_NONEの匿名予約は内容を持たない。アクセス可能になった区間だけ実体を確保する。
    if (shared || !(anonymous && !flags))
        result = backing->create(physical, space.memory, source, copied,
                                 shared ? nullptr : &space.memory_pool, &reused);
    if (result == -L4_ENOMEM || result == -L4_ENOSPC) {
        // 使用中のslabには触らず、失敗したleaseと完全に未使用の実体だけ回収する。
        backing.reset();
        reused = false;
        if (space.memory_pool.reclaim()) {
            ++thread.process->counters.mmap_evictions;
            backing = std::make_shared<Memory_backing>();
            backing->file = !anonymous;
            result = backing->create(physical, space.memory, source, copied);
        }
    }
    if (result >= 0 && shared) {
        // slab全体のcapを共有すると、関係のない匿名ページまで他Taskへ公開してしまう。
        backing->externally_shared = true;
        backing->shared_futex = std::make_shared<Shared_futex>();
        result = backing->shared_futex->page.allocate(Page_size, space.memory);
    }
    bool allocated = result >= 0;
    Guest_mapping mapping{address, size, 0, flags, std::move(backing)};
    mapping.label = std::move(path);
    mapping.file_base = anonymous ? 0 : r.r9;
    if (result >= 0)
        result = prepare_executable(space, mapping, true);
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
        ++thread.process->counters.mmap_reuses;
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
        if (change_mappings(space, dst, requested, std::move(original)) < 0)
            fail("Cannot roll back mremap");
        return linux_error(result);
    }
    publish_file_faults(thread);
    return dst;
}

long memory_residency(Thread_state &thread, Registers const &r)
{
    if (r.rdi % Page_size)
        return -EINVAL;
    if (!r.rsi)
        return 0;
    auto &space = *thread.process->address_space;
    size_t size;
    if (!rounded_size(r.rsi, size) || size > UINTPTR_MAX - r.rdi || !space.mappings.covers(r.rdi, size))
        return -ENOMEM;
    if (!space.writable(r.rdx, size / Page_size))
        return -EFAULT;
    // Dataspaceの実体は先に確保済み。未実体化の予約とファイル末尾以降は区別する。
    auto vec = reinterpret_cast<unsigned char *>(r.rdx);
    for (auto const &span : space.mappings.spans) {
        uintptr_t end = std::min(span.end(), uintptr_t(r.rdi + size));
        for (auto pos = std::max(span.address, uintptr_t(r.rdi)); pos < end; pos += Page_size)
            vec[(pos - r.rdi) / Page_size] = pos - span.address < span.mapped_size();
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
    // この構成のMoeはスワップせず、mmap時にページを確保する。
    // 穴や実体のない予約を除き、ロックは仮想ページ単位で一度だけ数える。
    if (!layout.covers(start, size, 0, true))
        return -ENOMEM;
    auto next = layout.modify(start, size, [lock](auto &span) { span.locked = lock; });
    layout.coalesce(next);
    if (next.size() > Max_mappings)
        return -ENOMEM;
    if (lock && locked_bytes(space, next) > thread.process->memlock[0])
        return thread.process->memlock[0] ? -ENOMEM : -EPERM;
    layout.commit(next);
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
    if (inheritance) {
        // 継承属性はDataspaceではなく区間に付く。同じ実体の別の写像には影響させない。
        auto spans = layout.modify(r.rdi, size, [&](auto &span) {
            span.dont_fork = r.rdx == Linux_madv_dontfork;
        });
        layout.coalesce(spans);
        if (spans.size() > Max_mappings)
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
        if (span.backing->file || span.backing->externally_shared || !(span.flags & PF_W))
            return -EOPNOTSUPP;
    }
    // CoWのページをゼロで上書きすると、捨てるためだけに親の枠から複製してしまう。
    // 子のDataspaceから該当ページを外し、次のアクセスでゼロページを得る。
    for (auto const &span : layout.spans) {
        uintptr_t first = std::max(span.address, r.rdi);
        uintptr_t last = std::min(span.end(), r.rdi + size);
        if (first >= last)
            continue;
        auto const &backing = *span.backing;
        if (backing.cow) {
            size_t offset = backing.pool_offset + span.offset + (first - span.address);
            long result = backing.dataspace()->clear(offset, last - first);
            if (result < 0)
                return linux_error(result);
        } else
            std::memset(reinterpret_cast<void *>(first), 0, last - first);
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
    // Dataspaceの共有内容は即時に可視で、ROMとmemfdには書戻し先のblock deviceがない。
    return 0;
}

long protect_memory(Thread_state &thread, Registers const &r)
{
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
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
    if (!space.managed_range(r.rdi, size) || !space.mappings.covers(r.rdi, size))
        return -ENOMEM;
    auto next = space.mappings.protect(r.rdi, size, flags);
    for (auto &span : next) {
        if (span.end() <= r.rdi || span.address >= r.rdi + size)
            continue;
        // 実行済みコードの再書換えはJIT用の同期が必要。黙って不完全な再走査をしない。
        if ((flags & PF_W) && span.prepared)
            return -EOPNOTSUPP;
        if ((flags & PF_X) && (span.backing->shared_futex || span.backing->read_only))
            return -EOPNOTSUPP;
        if ((flags & PF_W) && span.backing->memfd && !memfd_writable(*span.backing))
            return -EPERM;
        if ((flags & PF_W) && span.backing->read_only)
            return -EACCES;
        if (flags && !span.backing->file && !span.backing->size) {
            auto backing = std::make_shared<Memory_backing>();
            long result = backing->create(span.size, space.memory, nullptr, 0, &space.memory_pool);
            if (result < 0)
                return linux_error(result);
            span.backing = std::move(backing);
            span.offset = 0;
        }
        long result = prepare_executable(space, span, false);
        if (result < 0)
            return linux_error(result);
    }
    long result = change_mappings(space, r.rdi, size, std::move(next));
    if (result < 0)
        return linux_error(result);
    publish_file_faults(thread);
    return 0;
}

long unmap_memory(Thread_state &thread, Registers const &r)
{
    if (thread.process->vfork_active)
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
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
    if (!thread.exited && page >= r.rdi && page < r.rdi + size) {
        if (!thread.retiring_stack.expired())
            return -EBUSY;
        for (auto const &span : space.mappings.spans)
            if (span.address <= page && page < span.end())
                keep = span.slice(page, page + Page_size);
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
