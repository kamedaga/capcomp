#include "fork_snapshot.h"
#include "futex.h"
#include "memfd.h"
#include <l4/re/env>
#include <algorithm>
#include <cstring>

namespace Capcomp {
// Moeの非連続Dataspace同士ならcopy_inが親の書込み権を取り消し、
// 書込み時にだけページを分離する。最後の解放も同じquotaに戻るよう元のallocatorを使う。
static long clone_private(Native_task &child, L4::Cap<L4Re::Mem_alloc> memory,
                   L4::Cap<L4Re::Dataspace> source, size_t offset, size_t size,
                   bool cow, l4_cap_idx_t &slot)
{
    Local_dataspace copy;
    if (!copy.cap.is_valid())
        return -L4_ENOMEM;
    long result;
    if (cow) {
        result = memory->alloc(size, copy.cap.get());
        if (result >= 0)
            result = copy.cap->copy_in(0, source, offset, size);
    } else {
        // 再forkでallocatorが異なる固定Regionは、quotaをまたいでページを共有しない。
        Local_dataspace view;
        auto task = L4Re::Env::env()->task();
        result = l4_error(task->map(task, source.fpage(L4_CAP_FPAGE_R), view.cap.get().snd_base()));
        if (result >= 0)
            result = view.attach(size, L4Re::Rm::F::R, offset);
        if (result >= 0)
            result = copy.allocate(size, memory);
        if (result >= 0) {
            std::memcpy(copy.data, view.data, size);
            result = copy.detach();
        }
    }
    if (result < 0)
        return result;
    // 子に専用のcapを配置した後、親のslotを次の複製に再利用する。
    return child.add_cap(copy.cap.get(), L4_CAP_FPAGE_RWS, &slot);
}

long copy_region(Native_task &child, Region const &region, bool cow, Fork_snapshot &snapshot)
{
    // 0ページは子のnative入口を指す新しいtrampolineで作る。
    if (!region.address)
        return 0;
    if (snapshot.region_count == Max_snapshot_regions)
        return -ENOMEM;
    l4_cap_idx_t slot;
    long result = snapshot.vfork
        ? child.add_cap(region.dataspace(), L4_CAP_FPAGE_RWS, &slot)
        : clone_private(child, L4Re::Env::env()->mem_alloc(), region.dataspace(), 0, region.size, cow, slot);
    if (result < 0)
        return result;
    if (!snapshot.vfork)
        (cow ? snapshot.cow_bytes : snapshot.eager_bytes) += region.size;
    snapshot.regions[snapshot.region_count++] = {region.address, region.size, 0, region.elf_flags, -1, slot};
    return 0;
}

long export_shared_backing(Memory_backing &backing, Native_task &child, Backing_record &record, bool inherit_mapping)
{
    if (backing.memfd) {
        long result = publish_memfd(backing);
        if (result < 0)
            return result;
    }
    backing.externally_shared = true;
    bool read_only = backing.memfd ? memfd_export_read_only(backing, inherit_mapping) : backing.read_only;
    l4_cap_idx_t data_slot = L4_INVALID_CAP, futex_slot = L4_INVALID_CAP;
    if (backing.size || backing.memfd) {
        long result = child.add_cap(backing.dataspace(), read_only ? L4_CAP_FPAGE_R : L4_CAP_FPAGE_RWS, &data_slot);
        if (result < 0)
            return result;
    }
    size_t slots = 0;
    if (backing.shared_futex) {
        auto &futex = *backing.shared_futex;
        long result = futex.prepare(backing.memfd ? Memfd_waiters : Shared_futex::Max_waiters);
        if (result < 0)
            return result;
        slots = futex.slots;
        result = child.add_cap(futex.page.cap.get(), L4_CAP_FPAGE_RWS, &futex_slot);
        if (result < 0)
            return result;
        // 待機表の直後にslot順で通知capを配置する。
        for (size_t i = 0; i < slots; ++i) {
            l4_cap_idx_t notification;
            result = child.add_cap(futex.semaphores[i].get(), L4_CAP_FPAGE_RWS, &notification);
            if (result < 0)
                return result;
        }
    }
    record = {data_slot, backing.size, backing.pool_offset, backing.file, read_only,
              backing.memfd, futex_slot, slots};
    if (backing.change_notification.is_valid())
        return child.add_cap(backing.change_notification.get(), L4_CAP_FPAGE_RS, &record.notification);
    return 0;
}

// 継承用の実体は子ごとに一度だけ詰める。通常のmmap用プールより広く取り、
// 大きな写像もまとめる。copy_inは使用区間だけをCoWで継承する。
constexpr size_t Fork_slab_bytes = 64 * 1024 * 1024;

long copy_mappings(Address_space const &space, Native_task &child,
                   Fork_snapshot &snapshot, Copied_backings &copied)
{
    // 複数のプロセスを同時に動かしても、細かな写像ごとにMoeのgateを消費しない。
    // 子専用のslabに継承対象だけを詰め直し、親の未使用部分やDONTFORK領域は渡さない。
    L4Re::Util::Unique_cap<L4Re::Dataspace> slab;
    size_t used = Fork_slab_bytes;
    l4_cap_idx_t slab_slot = L4_INVALID_CAP;
    auto labels = snapshot.labels();
    for (auto const &span : space.mappings.spans) {
        // vforkは親とアドレス空間を共有するのでDONTFORKの区間も必要。
        if (span.dont_fork && !snapshot.vfork)
            continue;
        if (snapshot.mapping_count == snapshot.capacity)
            return -L4_ENOMEM;
        size_t index = 0;
        while (index < copied.size() && copied[index] != span.backing.get())
            ++index;
        if (index == copied.size()) {
            // 分割区間ごとにコピーするとoffsetと実体の共有関係が失われる。実体ごとに一度だけ複製する。
            auto &backing = *span.backing;
            if (snapshot.vfork || backing.shared_futex || backing.read_only || backing.memfd) {
                long result = export_shared_backing(*span.backing, child, snapshot.backings()[index]);
                if (result < 0)
                    return result;
            } else {
                l4_cap_idx_t slot = L4_INVALID_CAP;
                bool pooled = backing.size && backing.size <= Fork_slab_bytes / 2;
                size_t offset = 0;
                if (pooled) {
                    if (backing.size > Fork_slab_bytes - used) {
                        slab = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
                        if (!slab.is_valid())
                            return -L4_ENOMEM;
                        long error = space.memory->alloc(Fork_slab_bytes, slab.get());
                        if (error >= 0)
                            error = child.add_cap(slab.get(), L4_CAP_FPAGE_RWS, &slab_slot);
                        if (error < 0)
                            return error;
                        used = 0;
                    }
                    slot = slab_slot;
                    offset = used;
                    long error = slab->copy_in(offset, backing.dataspace(), backing.pool_offset, backing.size);
                    if (error < 0)
                        return error;
                    used += backing.size;
                } else if (backing.size) {
                    long error = clone_private(child, space.memory, backing.dataspace(),
                                               backing.pool_offset, backing.size, true, slot);
                    if (error < 0)
                        return error;
                }
                backing.cow = backing.size != 0;
                snapshot.cow_bytes += backing.size;
                snapshot.backings()[index] = {slot, backing.size, offset, backing.file, false, false, L4_INVALID_CAP, 0, pooled};
            }
            copied.push_back(&backing);
        }
        if (span.label.size() > 256)
            return -L4_EINVAL;
        snapshot.mappings()[snapshot.mapping_count++] = {span.address, span.size, span.offset, index,
            span.flags, span.prepared, span.dont_fork, uint16_t(span.label.size()), span.file_base};
        std::memcpy(labels, span.label.data(), span.label.size());
        labels += span.label.size();
    }
    snapshot.backing_count = copied.size();
    return 0;
}

void restore_regions(Address_space &space, Fork_snapshot const &snapshot)
{
    long result;
    for (size_t i = 0; i < snapshot.region_count; ++i) {
        auto const &record = snapshot.regions[i];
        if (!record.address || !record.size || (record.address & (Page_size - 1))
            || (record.size & (Page_size - 1)) || record.address > UINTPTR_MAX - record.size
            || record.mapping != -1 || record.visible_offset
            || (record.flags & ~(PF_R | PF_W | PF_X))
            || ((record.flags & PF_W) && (record.flags & PF_X)))
            fail("Invalid snapshot region");
        auto region = std::make_unique<Region>(record.address, record.size, record.flags);
        result = region->import(L4::Cap<L4Re::Dataspace>(record.dataspace));
        if (result < 0)
            fail("Cannot restore a guest region", result);
        space.regions.push_back(std::move(region));
    }
}

Restored_backings restore_mappings(Address_space &space, Fork_snapshot const &snapshot, size_t remaining)
{
    auto labels = snapshot.labels();
    Restored_backings backings;
    std::shared_ptr<Memory_slab> slab;
    for (size_t i = 0; i < snapshot.backing_count; ++i) {
        auto const &record = snapshot.backings()[i];
        if ((record.size & (Page_size - 1)) || (record.offset & (Page_size - 1))
            || record.offset > SIZE_MAX - record.size || record.size > Mmap_large_end - Mmap_large_start)
            fail("Invalid snapshot backing");
        std::shared_ptr<Memory_backing> backing;
        if (record.memfd) {
            if (!record.file || record.offset || record.futex_slots != Memfd_waiters)
                fail("Invalid memfd snapshot");
            std::array<L4Re::Util::Unique_cap<L4::Semaphore>, Memfd_waiters> semaphores;
            for (size_t i = 0; i < semaphores.size(); ++i)
                semaphores[i] = L4Re::Util::Unique_cap<L4::Semaphore>(
                    L4::Cap<L4::Semaphore>(record.shared_futex + (i + 1) * L4_CAP_OFFSET));
            backing = import_memfd(L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(record.dataspace)),
                L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(record.shared_futex)), std::move(semaphores));
            if (!backing || backing->size != record.size || backing->read_only != record.read_only)
                fail("Cannot restore memfd backing");
        } else {
            backing = std::make_shared<Memory_backing>();
            backing->size = record.size;
            backing->file = record.file;
            backing->read_only = record.read_only;
            if (L4::Cap<L4::Semaphore>(record.notification).is_valid())
                backing->change_notification = L4Re::Util::Unique_cap<L4::Semaphore>(
                    L4::Cap<L4::Semaphore>(record.notification));
            backing->pool_offset = record.offset;
            backing->externally_shared = snapshot.vfork || record.read_only;
            if (record.pooled) {
                if (!slab || slab->cap.get().cap() != record.dataspace) {
                    slab = std::make_shared<Memory_slab>();
                    slab->cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(record.dataspace));
                }
                // 継承後は空いた区間を再利用しないので、連続性の検査だけでよい。
                if (!record.size || record.offset != slab->size || record.size > Fork_slab_bytes - slab->size)
                    fail("Invalid inherited slab range");
                slab->size += record.size;
                backing->slab = slab;
            } else if (record.size)
                backing->cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(record.dataspace));
            if (L4::Cap<L4Re::Dataspace>(record.shared_futex).is_valid()) {
                if (!record.size || record.file || record.offset || record.futex_slots != Shared_futex::Max_waiters)
                    fail("Invalid shared snapshot backing");
                backing->externally_shared = true;
                backing->shared_futex = std::make_shared<Shared_futex>();
                backing->shared_futex->page.cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(
                    L4::Cap<L4Re::Dataspace>(record.shared_futex));
                if (backing->shared_futex->page.attach(Page_size, L4Re::Rm::F::RW) < 0)
                    fail("Cannot restore shared futex state");
                for (size_t slot = 0; slot < record.futex_slots; ++slot)
                    backing->shared_futex->semaphores[slot] = L4Re::Util::Unique_cap<L4::Semaphore>(
                        L4::Cap<L4::Semaphore>(record.shared_futex + (slot + 1) * L4_CAP_OFFSET));
            }
        }
        backing->cow = !backing->externally_shared && backing->size;
        backings.push_back(std::move(backing));
    }
    if (snapshot.mapping_count && space.mmap_area.reserve() < 0)
        fail("Cannot reserve the child mmap arena");
    for (size_t i = 0; i < snapshot.area_count; ++i) {
        auto const &record = snapshot.areas[i];
        // 親の選んだ実際の番地を再現する。子で再配置すると再配置済みポインタやTLSを壊す。
        if (space.reserve_elf_area(record.address, record.size) < 0)
            fail("Cannot restore an ELF reservation");
    }
    uintptr_t previous = 0;
    for (size_t i = 0; i < snapshot.mapping_count; ++i) {
        auto const &record = snapshot.mappings()[i];
        if (!record.size || record.address < previous || !space.managed_range(record.address, record.size)
            || record.offset > SIZE_MAX - record.size
            || ((record.address | record.size | record.offset) & (Page_size - 1))
            || record.backing >= backings.size() || (record.flags & ~(PF_R | PF_W | PF_X))
            || ((record.flags & PF_W) && (record.flags & PF_X))
            || ((record.flags & PF_X) && !record.prepared))
            fail("Invalid snapshot mapping");
        auto backing = backings[record.backing];
        if (!backing->file && (backing->size || record.flags)
            && record.offset + record.size > backing->size)
            fail("Invalid snapshot mapping offset");
        if (space.arena(record.address, record.size).reserve() < 0)
            fail("Cannot reserve the child mmap arena");
        Guest_mapping mapping{record.address, record.size, record.offset, record.flags, backing, record.prepared};
        if (record.label_size > 256 || record.label_size > remaining)
            fail("Invalid mapping name length");
        mapping.dont_fork = record.dont_fork;
        mapping.label.assign(labels, record.label_size);
        mapping.file_base = record.file_base;
        labels += record.label_size;
        remaining -= record.label_size;
        if (long error = attach_mapping(mapping); error < 0) {
            log_fork("[capcomp-fork] map=%zu address=%#lx bytes=%zu offset=%zu flags=%u label=%s\n",
                     i, record.address, record.size, record.offset, record.flags, mapping.label.c_str());
            fail("Cannot restore a guest mapping", error);
        }
        previous = mapping.end();
        space.mappings.spans.push_back(std::move(mapping));
    }
    return backings;
}
}
