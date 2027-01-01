#include "fork_snapshot.h"
#include "../../include/rm_batch.h"
#include <l4/sys/meta>
#include "../extension.h"
#include "futex.h"
#include "memfd.h"
#include <l4/re/env>
#include <algorithm>
#include <cstring>
#include <unordered_map>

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
    auto view = backing.mapped_file;
    auto protocol = view ? view->shared_protocol() : 0;
    if (protocol) {
        // Transfer a new reference to the mapping, even if the FD was closed
        // before fork. The child acquires its dataspace directly from the FS.
        auto cap = L4Re::Util::make_unique_cap<void>();
        if (!cap.is_valid()) return -ENOMEM;
        long result = view->clone_view(cap.get().cap());
        if (result < 0) return result;
        data_slot = child.next_cap;
        child.next_cap += L4_CAP_OFFSET;
        result = l4_error(child.task->map(L4Re::Env::env()->task(), cap.get().fpage(L4_CAP_FPAGE_RS),
                          L4::Cap<void>(data_slot).snd_base(L4_MAP_ITEM_GRANT)));
        if (result < 0) return result;
    } else if (backing.size || backing.memfd) {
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
    record.mapping_protocol = protocol;
    record.code_inode = backing.code_inode;
    if (backing.change_notification.is_valid())
        return child.add_cap(backing.change_notification.get(), L4_CAP_FPAGE_RS, &record.notification);
    return 0;
}

// 継承用の実体は子ごとに一度だけ詰める。通常のmmap用プールより広く取り、
// 大きな写像もまとめる。copy_inは使用区間だけをCoWで継承する。
constexpr size_t Fork_slab_bytes = 64 * 1024 * 1024;

long copy_mappings(Address_space &space, Native_task &child,
                   Fork_snapshot &snapshot, Copied_backings &copied)
{
    // 複数のプロセスを同時に動かしても、細かな写像ごとにMoeのgateを消費しない。
    // 子専用のslabに継承対象だけを詰め直し、親の未使用部分やDONTFORK領域は渡さない。
    L4Re::Util::Unique_cap<L4Re::Dataspace> slab;
    size_t used = Fork_slab_bytes;
    l4_cap_idx_t slab_slot = L4_INVALID_CAP;
    std::unordered_map<Memory_backing const *, size_t> copied_index;
    std::vector<Memory_backing *> pooled_backings;
    std::vector<size_t> span_pooled_slot(space.mappings.spans.size(), SIZE_MAX);
    auto labels = snapshot.labels();
    for (size_t s = 0; s < space.mappings.spans.size(); ++s) {
        auto const &span = space.mappings.spans[s];
        // vforkは親とアドレス空間を共有するのでDONTFORKの区間も必要。
        if (span.dont_fork && !snapshot.vfork)
            continue;
        if (span.backing->direct_page) {
            long result = register_direct_page(space, span);
            if (result < 0)
                return result;
        }
        if (snapshot.mapping_count == snapshot.capacity)
            return -L4_ENOMEM;
        auto found = copied_index.find(span.backing.get());
        size_t index = 0;
        bool is_pooled = false;
        if (found == copied_index.end()) {
            // 分割区間ごとにコピーするとoffsetと実体の共有関係が失われる。実体ごとに一度だけ複製する。
            auto &backing = *span.backing;
            if (backing.local) {
                index = copied.size();
                auto &record = snapshot.backings()[index];
                record = {L4_INVALID_CAP, backing.size, 0, false, false, false, L4_INVALID_CAP, 0};
                record.local = true;
                copied_index.emplace(&backing, index);
                copied.push_back(&backing);
            } else if (snapshot.vfork || backing.shared_futex || backing.read_only || backing.memfd ||
                (backing.mapped_file && backing.mapped_file->shared_protocol())) {
                index = copied.size();
                long result = export_shared_backing(*span.backing, child, snapshot.backings()[index]);
                if (result < 0)
                    return result;
                copied_index.emplace(&backing, index);
                copied.push_back(&backing);
            } else if (backing.size && backing.size <= Fork_slab_bytes / 2) {
                // 親の同一slab上で連続する継承対象区間を後で1回のcopy_inにまとめる。
                // restore_mappings() の連続性検査に合わせ、backing indexはソート後に採番する。
                size_t p_idx = pooled_backings.size();
                pooled_backings.push_back(&backing);
                copied_index.emplace(&backing, p_idx | (size_t(1) << 63));
                span_pooled_slot[snapshot.mapping_count] = p_idx;
                is_pooled = true;
            } else {
                index = copied.size();
                l4_cap_idx_t slot = L4_INVALID_CAP;
                if (backing.size) {
                    long error = clone_private(child, space.memory, backing.dataspace(),
                                               backing.pool_offset, backing.size, true, slot);
                    if (error < 0)
                        return error;
                }
                backing.cow = backing.size != 0;
                snapshot.cow_bytes += backing.size;
                snapshot.backings()[index] = {slot, backing.size, 0, backing.file, false, false, L4_INVALID_CAP, 0, false};
                copied_index.emplace(&backing, index);
                copied.push_back(&backing);
            }
        } else if (found->second & (size_t(1) << 63)) {
            span_pooled_slot[snapshot.mapping_count] = found->second & ~(size_t(1) << 63);
            is_pooled = true;
        } else {
            index = found->second;
        }
        (void)is_pooled;
        if (span.label.size() > 256)
            return -L4_EINVAL;
        snapshot.mappings()[snapshot.mapping_count++] = {span.address, span.size, span.offset, index,
            span.flags, span.prepared, span.dont_fork, span.private_rom, uint16_t(span.label.size()), span.file_base};
        std::memcpy(labels, span.label.data(), span.label.size());
        labels += span.label.size();
        if (span.backing->local) {
            auto n = page_records(*span.backing->local, span.offset, span.size, labels);
            snapshot.mappings()[snapshot.mapping_count-1].local_count = n;
            snapshot.cow_bytes += n * Page_size;
            labels += n * sizeof(Page_record);
        }
    }
    // 同じ親slab上の連続区間をまとめてcopy_inし、Moe IPC回数を削減する。
    std::vector<size_t> order(pooled_backings.size());
    for (size_t i = 0; i < order.size(); ++i)
        order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        auto ka = pooled_backings[a]->dataspace().cap();
        auto kb = pooled_backings[b]->dataspace().cap();
        if (ka != kb) return ka < kb;
        return pooled_backings[a]->pool_offset < pooled_backings[b]->pool_offset;
    });
    std::vector<size_t> remap(pooled_backings.size());
    for (size_t i = 0; i < order.size();) {
        auto &first = *pooled_backings[order[i]];
        l4_cap_idx_t src_cap = first.dataspace().cap();
        size_t run_start = first.pool_offset;
        size_t run_size = first.size;
        size_t j = i + 1;
        while (j < order.size()) {
            auto &next = *pooled_backings[order[j]];
            if (next.dataspace().cap() != src_cap || next.pool_offset != run_start + run_size)
                break;
            if (run_size + next.size > Fork_slab_bytes / 2)
                break;
            run_size += next.size;
            ++j;
        }
        if (run_size > Fork_slab_bytes - used) {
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
        long error = slab->copy_in(used, first.dataspace(), run_start, run_size);
        if (error < 0)
            return error;
        for (size_t k = i; k < j; ++k) {
            auto &backing = *pooled_backings[order[k]];
            size_t out_idx = copied.size();
            backing.cow = true;
            snapshot.cow_bytes += backing.size;
            snapshot.backings()[out_idx] = {
                slab_slot, backing.size, used + (backing.pool_offset - run_start),
                backing.file, false, false, L4_INVALID_CAP, 0, true};
            remap[order[k]] = out_idx;
            copied.push_back(&backing);
        }
        used += run_size;
        i = j;
    }
    for (size_t m = 0; m < snapshot.mapping_count; ++m)
        if (span_pooled_slot[m] != SIZE_MAX)
            snapshot.mappings()[m].backing = remap[span_pooled_slot[m]];
    std::unordered_map<l4_cap_idx_t, l4_cap_idx_t> reservations;
    for (size_t i = 0; i < copied.size(); ++i) {
        auto const &charge = copied[i]->reservation;
        if (!charge)
            continue;
        auto [entry, fresh] = reservations.try_emplace(charge->token.get().cap());
        if (fresh) {
            long rc = child.add_cap(charge->token.get(), L4_CAP_FPAGE_R, &entry->second);
            if (rc < 0)
                return rc;
        }
        snapshot.backings()[i].reservation = entry->second;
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

static void attach_batch(Rm_batch::Request &request)
{
    if (!request.count)
        return;
    auto memory = L4::Cap<L4Re::Dataspace>(request.slot);
    auto batch = L4::Cap<Rm_batch>(L4Re::Env::env()->rm().cap());
    bool writable = std::any_of(request.regions, request.regions + request.count,
        [](auto const &region) { return region.rights & L4Re::Rm::F::W; });
    long error = batch->attach_many(request,
        L4::Ipc::make_cap(memory, writable ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R));
    if (error < 0)
        fail("Cannot restore a batch of guest mappings", error);
    request.count = 0;
}

// 起動時に渡されたslotは子のcap_allocの範囲外。通常のRAIIで最後の
// munmap時に参照を落とせるよう、子の管理するslotへ移す。
template<class T>
static L4Re::Util::Unique_cap<T> import_slot(l4_cap_idx_t slot)
{
    auto task = L4Re::Env::env()->task();
    auto local = L4Re::Util::make_unique_cap<T>();
    if (!local.is_valid())
        fail("Cannot allocate a slot for an inherited mapping");
    auto src = L4::Cap<T>(slot);
    long rc = l4_error(task->map(task, src.fpage(L4_CAP_FPAGE_RWS),
                                 local.get().snd_base(L4_MAP_ITEM_GRANT)));
    if (rc < 0)
        fail("Cannot receive an inherited mapping", rc);
    return local;
}

Restored_backings restore_mappings(Address_space &space, Fork_snapshot const &snapshot, size_t remaining)
{
    auto labels = snapshot.labels();
    Restored_backings backings;
    backings.reserve(snapshot.backing_count);
    std::unordered_map<l4_cap_idx_t, Reservation> reservations;
    std::shared_ptr<Memory_slab> slab;
    l4_cap_idx_t source_slab = L4_INVALID_CAP;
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
            if (backing && backing->delegated_file && record.size <= backing->memfd_capacity)
                backing->size = record.size; // 転送後に伸縮しても、継承する写像の範囲は親と合わせる。
            if (!backing || backing->size != record.size || backing->read_only != record.read_only)
                fail("Cannot restore memfd backing");
        } else {
            backing = std::make_shared<Memory_backing>();
            backing->size = record.size;
            backing->file = record.file;
            backing->read_only = record.read_only;
            if (snapshot.same_files)
                backing->code_inode = record.code_inode;
            if (L4::Cap<L4::Semaphore>(record.notification).is_valid())
                backing->change_notification = L4Re::Util::Unique_cap<L4::Semaphore>(
                    L4::Cap<L4::Semaphore>(record.notification));
            backing->pool_offset = record.offset;
            backing->externally_shared = snapshot.vfork || record.read_only;
            if (record.local) {
                if (!use_page_pool(record.size) || record.file || record.offset || record.pooled ||
                    record.read_only || record.mapping_protocol || snapshot.vfork)
                    fail("Invalid local page backing");
                backing->local = std::make_unique<Local_pages>(record.size);
            } else if (record.mapping_protocol) {
                if (!record.file || record.pooled || !record.size || record.offset ||
                    restore_mapping(record.mapping_protocol, *backing, record.dataspace) < 0)
                    fail("Cannot restore shared file mapping");
                backing->externally_shared = true;
            } else if (record.pooled) {
                if (!slab || source_slab != record.dataspace) {
                    source_slab = record.dataspace;
                    slab = std::make_shared<Memory_slab>();
                    slab->cap = import_slot<L4Re::Dataspace>(source_slab);
                }
                // 継承後は空いた区間を再利用しないので、連続性の検査だけでよい。
                if (!record.size || record.offset != slab->size || record.size > Fork_slab_bytes - slab->size)
                    fail("Invalid inherited slab range");
                slab->size += record.size;
                backing->slab = slab;
            } else if (record.size) {
                backing->cap = import_slot<L4Re::Dataspace>(record.dataspace);
            }
            if (L4::Cap<L4::Factory>(record.reservation).is_valid()) {
                auto &charge = reservations[record.reservation];
                if (!charge) {
                    charge = std::make_shared<Commit_charge>();
                    charge->token = import_slot<L4::Factory>(record.reservation);
                    charge->inherited = true;
                }
                backing->reservation = charge;
            }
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
    space.mappings.spans.reserve(snapshot.mapping_count);
    // 復元中の領域は重ならない。同じslabの離れた領域を一度のIPCで登録できる。
    auto meta = L4::Cap<L4::Meta>(L4Re::Env::env()->rm().cap());
    bool can_batch = l4_error(meta->supports(Rm_batch::Protocol)) > 0;
    std::unordered_map<l4_cap_idx_t, Rm_batch::Request> batches;
    bool pending = false;
    bool pending_slab = false;
    uintptr_t pending_addr = 0;
    size_t pending_size = 0;
    size_t pending_offset = 0;
    unsigned pending_flags = 0;
    l4_cap_idx_t pending_cap = L4_INVALID_CAP;
    auto flush_pending = [&]() {
        if (!pending)
            return;
        L4Re::Rm::Flags rm_flags = L4Re::Rm::F::In_area | L4Re::Rm::F::No_eager_map;
        if (pending_flags & PF_R) rm_flags |= L4Re::Rm::F::R;
        if (pending_flags & PF_W) rm_flags |= L4Re::Rm::F::W;
        if (pending_flags & PF_X) rm_flags |= L4Re::Rm::F::X;
        pending = false;
        if (can_batch && pending_slab) {
            auto &request = batches[pending_cap];
            request.slot = pending_cap;
            request.regions[request.count++] = {
                pending_addr, pending_size, pending_offset, rm_flags.raw & L4Re::Rm::F::RWX};
            if (request.count == std::size(request.regions))
                attach_batch(request);
            return;
        }
        l4_addr_t addr = pending_addr;
        long error = L4Re::Env::env()->rm()->attach(&addr, pending_size, rm_flags,
            L4::Ipc::make_cap(L4::Cap<L4Re::Dataspace>(pending_cap),
                              pending_flags & PF_W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R),
            pending_offset);
        if (error < 0)
            fail("Cannot restore a coalesced guest mapping", error);
        if (addr != pending_addr)
            fail("The RM changed a fixed guest mapping address");
    };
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
        mapping.private_rom = record.private_rom;
        mapping.label.assign(labels, record.label_size);
        mapping.file_base = record.file_base;
        labels += record.label_size;
        remaining -= record.label_size;
        if (record.local_count) {
            if (!backing->local || record.local_count > remaining / sizeof(Page_record) ||
                !import_pages(*backing->local, record.offset, record.size, labels, record.local_count))
                fail("Invalid inherited page list");
            labels += record.local_count * sizeof(Page_record);
            remaining -= record.local_count * sizeof(Page_record);
        }
        size_t sz = mapping.mapped_size();
        if (mapping.flags && sz) {
            l4_cap_idx_t cap = backing->dataspace().cap();
            size_t off = backing->pool_offset + mapping.offset;
            if (!backing->local && !backing->direct_page && !backing->memfd) {
                if (pending && cap == pending_cap && mapping.flags == pending_flags
                    && mapping.address == pending_addr + pending_size
                    && off == pending_offset + pending_size) {
                    pending_size += sz;
                } else {
                    flush_pending();
                    pending = true;
                    pending_addr = mapping.address;
                    pending_size = sz;
                    pending_offset = off;
                    pending_flags = mapping.flags;
                    pending_cap = cap;
                    pending_slab = bool(backing->slab);
                }
            } else {
                flush_pending();
                if (long error = attach_mapping(space, mapping, true); error < 0) {
                    log_fork("[capcomp-fork] map=%zu address=%#lx bytes=%zu offset=%zu flags=%u label=%s\n",
                             i, record.address, record.size, record.offset, record.flags, mapping.label.c_str());
                    fail("Cannot restore a guest mapping", error);
                }
            }
        }
        previous = mapping.end();
        space.mappings.spans.push_back(std::move(mapping));
    }
    flush_pending();
    for (auto &entry : batches)
        attach_batch(entry.second);
    return backings;
}
}
