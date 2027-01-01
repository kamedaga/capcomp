#include "guest.h"
#include "syscalls/execution.h"
#include <l4/re/env>
#include <algorithm>
#include <cstring>

namespace Capcomp {
namespace {
// 非公開の実体と参照を固定した不変の入力に限る。状態ロックの解放中も
// Thread_phase は Syscall のままなので、fork は公開か破棄が終わるまで待つ。
template<typename Work>
long prepare_pages(bool parallel, Work work)
{
    if (!parallel)
        return work();
    State_release release;
    return work();
}

class Native_view {
public:
    unsigned char *data = nullptr;
    ~Native_view() { close(); }
    long open(L4::Cap<L4Re::Dataspace> cap, size_t offset, size_t size,
              L4Re::Rm::Flags flags, bool read_first = false)
    {
        if (!size)
            return 0;
        long result = L4Re::Env::env()->rm()->attach(&data, size,
            flags | L4Re::Rm::F::Search_addr | L4Re::Rm::F::No_eager_map,
            L4::Ipc::make_cap(cap, flags & L4Re::Rm::F::W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R), offset);
        if (result < 0)
            return result;
        // CoWの走査では読み取りだけ先に写像する。書換え時はRMが該当ページの
        // 書込みフォールトを処理し、公開前にこの一時写像を丸ごと解除する。
        auto rights = read_first ? L4Re::Rm::Flags(L4Re::Rm::F::R) : flags;
        return cap->map_region(offset, L4Re::Dataspace::Flags(rights.raw & L4Re::Rm::F::RWX),
                              reinterpret_cast<uintptr_t>(data), reinterpret_cast<uintptr_t>(data) + size);
    }
    void close()
    {
        // 書込みaliasの解除失敗を無視すると、RXで公開してもW^Xが成立しなくなる。
        if (data && L4Re::Env::env()->rm()->detach(data, nullptr) < 0)
            fail("Cannot detach a temporary memory view");
        data = nullptr;
    }
};

Guest_mapping native_part(Guest_mapping const &span, uintptr_t first, uintptr_t last)
{
    uintptr_t begin = std::max(span.address, first);
    uintptr_t end = std::min(span.address + span.mapped_size(), last);
    return span.slice(begin, std::max(begin, end));
}

long revoke(uintptr_t address, unsigned rights, unsigned order = L4_PAGESHIFT)
{
    return l4_error(L4Re::Env::env()->task()->unmap(
        l4_fpage(address, order, rights), L4_FP_ALL_SPACES));
}

long detach_mapping(Address_space &space, Guest_mapping const &span)
{
    if (!span.flags || !span.size)
        return 0;
    if (span.backing->local) return span.backing->local->detach(span.address, span.size);
    if (span.backing->direct_page) {
        Vm_timer timer(space.vm_profile.direct_unmap);
        return revoke(span.address, L4_FPAGE_RWX);
    }
    long result;
    bool changed = false;
    do {
        // 表では結合済みでもRMには複数regionが残り得る。Detach_againを処理し切ってから成功とする。
        result = L4Re::Env::env()->rm()->detach(span.address, span.size, nullptr);
        if (result < 0 && changed)
            fail("A partial native detach could not be completed", result);
        changed = result >= 0;
    } while (result >= 0 && (result & L4Re::Rm::Detach_again));
    return result;
}

void restore(Address_space &space, std::vector<Guest_mapping> const &detached)
{
    for (auto const &span : detached)
        if (attach_mapping(space, span) < 0)
            fail("Cannot restore a guest mapping after rollback");
}

long reserve_bytes(size_t bytes, Reservation &out)
{
    auto ledger = L4Re::Env::env()->get_cap<L4::Factory>("linux_commit");
    if (!ledger.is_valid())
        return 0;
    auto token = L4Re::Util::make_unique_cap<L4::Factory>();
    if (!token.is_valid())
        return -L4_ENOMEM;
    long rc = l4_error(ledger->create(token.get()) << l4_mword_t(bytes) << "allow=");
    if (rc >= 0) {
        out = std::make_shared<Commit_charge>();
        out->token = std::move(token);
    }
    return rc;
}

long allocate_dataspace(size_t size, L4::Cap<L4Re::Mem_alloc> memory,
                        L4Re::Util::Unique_cap<L4Re::Dataspace> &cap, size_t initial = SIZE_MAX)
{
    cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    if (!cap.is_valid())
        return -L4_ENOMEM;
    long result = memory->alloc(size, cap.get());
    return result < 0 ? result : cap->allocate(0, std::min(size, initial));
}
}

static long reserve_batch(std::weak_ptr<Commit_charge> &current, size_t unit,
                          size_t bytes, Reservation &charge)
{
    // fork前から残っている未配布分は、親のみが後続の写像に使える。
    // 子は予約への参照だけを受け取り、プールを引き継がない。
    auto batch = current.lock();
    if (batch && batch->available >= bytes) {
        batch->available -= bytes;
        charge = std::move(batch);
        return 0;
    }

    if (bytes >= unit)
        return reserve_bytes(bytes, charge);
    long rc = reserve_bytes(unit, charge);
    if (rc == -L4_ENOMEM || rc == -L4_ENOSPC)
        return reserve_bytes(bytes, charge);
    if (rc >= 0 && charge) {
        charge->available = unit - bytes;
        current = charge;
    }
    return rc;
}

long Memory_slab::reserve(size_t bytes, Reservation &charge)
{
    size_t unit = std::min(size, sparse() ? 2 * Small_bytes : Small_bytes);
    return reserve_batch(current, unit, bytes, charge);
}

bool Memory_slab::take(size_t bytes, size_t &offset)
{
    if (!bytes || (bytes & (Page_size - 1)))
        fail("Invalid pooled memory allocation size");
    size_t run = 0;
    size_t pages = bytes / Page_size;
    for (size_t page = 0; page < size / Page_size; ++page) {
        if (_used[page / 64] & (uint64_t(1) << (page % 64)))
            run = 0;
        else if (++run == pages) {
            size_t first = page + 1 - pages;
            for (size_t i = first; i <= page; ++i)
                _used[i / 64] |= uint64_t(1) << (i % 64);
            offset = first * Page_size;
            return true;
        }
    }
    return false;
}

void Memory_slab::release(size_t offset, size_t bytes)
{
    if ((offset | bytes) & (Page_size - 1) || offset > size || bytes > size - offset)
        fail("Invalid pooled memory release");
    for (size_t page = offset / Page_size; page < (offset + bytes) / Page_size; ++page) {
        uint64_t bit = uint64_t(1) << (page % 64);
        if (!(_used[page / 64] & bit))
            fail("Pooled memory was released twice");
        _used[page / 64] &= ~bit;
    }
    if (!empty())
        return;
    if (auto owner = pool.lock()) {
        // 生きたleaseには触らず、空になった実体の保持量だけを直ちに制限する。
        size_t retained = 0;
        for (auto &slab : *owner)
            if (slab && slab->empty()) {
                if (slab->size <= Small_bytes - retained)
                    retained += slab->size;
                else
                    slab.reset();
            }
    }
}

bool Memory_slab::empty() const
{
    return std::all_of(_used.begin(), _used.end(), [](uint64_t bits) { return !bits; });
}

Memory_backing::~Memory_backing()
{
    // fork後の部分解放では別Taskがまだ同じ予約を使っている可能性がある。
    if (reservation && !reservation->inherited)
        reservation->available += size;
    // 継承した実体には再利用用のbitmapがない。最後の参照とともに解放する。
    if (!slab || slab->pool.expired())
        return;
    // 大きなslabは他の写像が残っていても、返した区間だけquotaを戻す。
    // forkで継承した実体とvforkで共有中の実体は対象外。
    if (slab->sparse() && !externally_shared) {
        long result = slab->cap->clear(pool_offset, size);
        if (result < 0) {
            slab->clean_free_pages = false;
            std::fprintf(stderr, "[capcomp-memory] Cannot reclaim pooled pages (error=%ld)\n", result);
        }
    } else
        slab->clean_free_pages = false;
    slab->release(pool_offset, size);
}

Dataspace_pool::~Dataspace_pool()
{
    if (_staging_area && L4Re::Env::env()->rm()->free_area(_staging_area) < 0)
        fail("Cannot release the staging area");
}

// poolを操作するruntimeの排他区間でのみ使う。予約だけを残し、ページは毎回外す。
uintptr_t Dataspace_pool::staging_area()
{
    if (!_staging_area) {
        l4_addr_t address = 0;
        if (L4Re::Env::env()->rm()->reserve_area(&address, Staging_size, L4Re::Rm::F::Search_addr, Staging_order) < 0)
            return 0;
        _staging_area = address;
    }
    return _staging_area;
}

long Dataspace_pool::take(Memory_backing &backing, L4::Cap<L4Re::Mem_alloc> memory, bool &reused,
                          bool parallel)
{
    // DSOの区間やARTのスレッドスタックごとにMoeのgateを消費しない。
    // 1つの実体に少なくとも4件入る範囲を対象にする。
    if (backing.size > Max_allocation)
        return 0;
    // ARTの匿名写像で小さいslabを使い尽くすと、以降のmmapが1件ずつMoeの
    // slotを消費する。大きめの要求は少数の疎なDataspaceにまとめる。
    bool large = backing.size > Memory_slab::Small_bytes / 8;
    for (auto const &slab : *_slabs)
        if (slab && slab->sparse() == large
            && slab->take(backing.size, backing.pool_offset)) {
            backing.slab = slab;
            reused = true;
            if (!large)
                return 0;
            // bitmap上の予約とslab参照を保持済みなので、Moeへのallocate IPC中はロックを外せる。
            auto cap = slab->cap.get();
            size_t off = backing.pool_offset;
            size_t sz = backing.size;
            return prepare_pages(parallel, [&] { return cap->allocate(off, sz); });
        }
    if (std::find(_slabs->begin(), _slabs->end(), nullptr) != _slabs->end()) {
        auto slab = std::make_shared<Memory_slab>();
        slab->size = large ? Memory_slab::Large_bytes : Memory_slab::Small_bytes;
        long result = prepare_pages(parallel, [&] {
            // 小さいslabは全量を先取りする。quota不足で途中まで確保した
            // ページの解放は遅れるため、明らかに足りなければ最初から要求量に絞る。
            if (!large) {
                L4Re::Mem_alloc::Stats stats{};
                if (memory->info(stats) >= 0 && (stats.quota < slab->size
                    || stats.quota_used > stats.quota - slab->size))
                    slab->size = backing.size;
            }
            long error = allocate_dataspace(slab->size, memory, slab->cap, large ? backing.size : slab->size);
            if ((error == -L4_ENOMEM || error == -L4_ENOSPC) && slab->size > backing.size) {
                // 小さいquotaで先取り分だけが失敗原因なら、要求量ちょうどの実体へ縮める。
                slab->cap.reset();
                slab->size = backing.size;
                return allocate_dataspace(slab->size, memory, slab->cap);
            }
            return error;
        });
        if (result < 0)
            return result;
        // 確保中に別スレッドが最後のslotを使っていれば専用実体に戻す。
        auto slot = std::find(_slabs->begin(), _slabs->end(), nullptr);
        if (slot == _slabs->end())
            return 0;
        if (!slab->take(backing.size, backing.pool_offset))
            fail("A new memory slab cannot fit its request");
        slab->pool = _slabs;
        *slot = slab;
        backing.slab = std::move(slab);
        return 0;
    }
    return 0;
}

bool Dataspace_pool::reclaim()
{
    // quota回収で破棄できるのは完全に未使用の実体だけ。部分使用中の実体を無効化しない。
    bool reclaimed = false;
    for (auto &slab : *_slabs)
        if (slab && slab->empty()) {
            slab.reset();
            reclaimed = true;
        }
    return reclaimed;
}

// 未公開の実体専用。MoeはROMからのcopy_inで完全なページを共有し、
// 最終ページの端数だけを新しいゼロ初期化ページにコピーする。
bool Memory_backing::try_file_cow(L4::Cap<L4Re::Mem_alloc> memory,
                                  L4::Cap<L4Re::Dataspace> source, size_t offset,
                                  size_t bytes, bool parallel)
{
    size_t rounded = (bytes + Page_size - 1) & ~(Page_size - 1);
    if (rounded < Large_file_mapping || !source.is_valid())
        return false;
    auto dest = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    if (!dest.is_valid())
        return false;
    long result = prepare_pages(parallel, [&] {
        long error = memory->alloc(rounded, dest.get());
        return error < 0 ? error : dest->copy_in(0, source, offset, bytes);
    });
    // 供給元が別サーバーなどでcopy_inを使えない場合は従来の経路に戻る。
    if (result < 0)
        return false;
    cap = std::move(dest);
    size = rounded;
    file = cow = true;
    return true;
}

long Memory_backing::create(size_t bytes, L4::Cap<L4Re::Mem_alloc> memory,
                            unsigned char const *source, size_t source_size,
                            Dataspace_pool *pool, bool *reused, bool parallel)
{
    size = bytes;
    bool from_pool = false;
    if (reused)
        *reused = false;
    if (!size)
        return 0;
    // linux_pool は匿名の私有写像だけに使う。linux_commit による予約は独立している。
    bool private_anon = pool && !file && !source_size;
    if (private_anon && use_page_pool(size)) {
        long rc = reserve_batch(pool->private_charge, Memory_slab::Small_bytes, size, reservation);
        if (rc < 0) return rc;
        local = std::make_unique<Local_pages>(size);
        return 0;
    }
    if (private_anon && size > Dataspace_pool::Max_allocation) {
        long rc = reserve_bytes(size, reservation);
        if (rc < 0)
            return rc;
        if (reservation) {
            L4Re::Mem_alloc::Stats stats{};
            rc = memory->info(stats);
            if (rc < 0 || stats.quota_used > stats.quota || size > stats.quota - stats.quota_used)
                return rc < 0 ? rc : -L4_ENOMEM;
            cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
            if (!cap.is_valid())
                return -L4_ENOMEM;
            return memory->alloc(size, cap.get());
        }
    }
    // ITASは同じDataspaceの複数区間に1つのcapを使う。小さなDSOの区間を
    // slabにまとめ、ファイルもRM経由でCoWのページフォルトを処理できるようにする。
    if (pool) {
        long result = pool->take(*this, memory, from_pool, parallel);
        if (result < 0)
            return result;
    }
    if (private_anon && size <= Dataspace_pool::Max_allocation) {
        long rc = slab ? slab->reserve(size, reservation) : reserve_bytes(size, reservation);
        if (rc < 0)
            return rc;
    }
    if (slab && !source_size && slab->clean_free_pages) {
        if (reused)
            *reused = from_pool;
        return 0;
    }
    // bitmap予約と参照は保持したまま、未公開のページだけを初期化する。
    // 共有の一時番地は一度に一人だけが使い、競合時には専用のviewを使う。
    auto area = pool && !pool->_staging_busy && size <= Dataspace_pool::Staging_size
        && (slab || source_size) ? pool->staging_area() : 0;
    if (area)
        pool->_staging_busy = true;
    long result = prepare_pages(parallel, [&] { return populate(memory, source, source_size, area); });
    if (area)
        pool->_staging_busy = false;
    if (result >= 0 && reused)
        *reused = from_pool;
    return result;
}

long Memory_backing::populate(L4::Cap<L4Re::Mem_alloc> memory, unsigned char const *source,
                              size_t source_size, uintptr_t area)
{
    if (!slab) {
        // Moe は新規 Dataspace をゼロ初期化する。実ページと quota はここで確保し、
        // コピー元のない領域は一時的な全ページの写像と再ゼロ化を省く。
        long result = allocate_dataspace(size, memory, cap);
        if (result < 0 || !source_size)
            return result;
    }
    Native_view view;
    long result = area ? dataspace()->map_region(pool_offset, L4Re::Dataspace::F::RW, area, area + size)
                       : view.open(dataspace(), pool_offset, size, L4Re::Rm::F::RW);
    if (result >= 0) {
        auto data = area ? reinterpret_cast<unsigned char *>(area) : view.data;
        // ファイル末尾の端数と再利用ページを含め、元の内容をguestへ漏らさない。
        if (source_size)
            std::memcpy(data, source, source_size);
        if (source_size < size)
            std::memset(data + source_size, 0, size - source_size);
    }
    if (area) {
        // map_regionの途中で失敗した場合も、予約内の書込みaliasを残さない。
        unsigned order = L4_PAGESHIFT;
        while ((size_t(1) << order) < size)
            ++order;
        if (revoke(area, L4_FPAGE_RWX, order) < 0)
            fail("Cannot remove a staging alias");
    }
    return result;
}

long Guest_reservation::reserve(Guest_reservation const *parent)
{
    if (reserved)
        return 0;
    if (parent) {
        // 共通arena内のELF予約は論理的に分割する。RMへ重複予約したり、親の予約を解放したりしない。
        if (!parent->reserved || !parent->contains(address, size))
            return -L4_EINVAL;
        reserved = true;
        return 0;
    }
    l4_addr_t wanted = address;
    long result = L4Re::Env::env()->rm()->reserve_area(&wanted, size);
    if (result < 0)
        return result;
    if (wanted != address) {
        L4Re::Env::env()->rm()->free_area(wanted);
        return -L4_EADDRNOTAVAIL;
    }
    reserved = true;
    owns_native_area = true;
    return 0;
}

Guest_reservation::~Guest_reservation()
{
    if (owns_native_area && L4Re::Env::env()->rm()->free_area(address) < 0)
        fail("Cannot release the guest address reservation");
}

// CoWやclearで直接写像が無効になる前に、次のfaultをRMで処理できるようにする。
long register_direct_page(Address_space &space, Guest_mapping const &span)
{
    if (!span.backing->direct_page)
        return 0;
    long result = attach_mapping(space, span, true);
    if (result >= 0)
        span.backing->direct_page = false;
    return result;
}

long attach_mapping(Address_space &space, Guest_mapping const &span, bool for_fork)
{
    size_t size = span.mapped_size();
    if (!span.flags || !size)
        return 0;
    if (span.backing->local)
        return span.backing->local->attach(span.address, span.offset, size, span.flags);
    L4Re::Rm::Flags flags = L4Re::Rm::F::In_area | L4Re::Rm::F::No_eager_map;
    if (span.flags & PF_R)
        flags |= L4Re::Rm::F::R;
    if (span.flags & PF_W)
        flags |= L4Re::Rm::F::W;
    if (span.flags & PF_X)
        flags |= L4Re::Rm::F::X;
    l4_addr_t address = span.address;
    auto cap = span.backing->dataspace();
    size_t offset = span.backing->pool_offset + span.offset;
    auto &profile = space.vm_profile;
    if (span.backing->direct_page && !for_fork) {
        // RMはarenaを予約済み。1ページならmap_regionは単一のIPCで完結する。
        if (size != Page_size || span.offset || (span.flags & PF_X))
            return -L4_EINVAL;
        Vm_timer timer(profile.direct_map);
        auto rights = span.flags & PF_W ? L4Re::Dataspace::F::RW : L4Re::Dataspace::F::R;
        return cap->map_region(offset, rights, address, address + size);
    }
    long result;
    {
        Vm_timer timer(profile.rm_attach);
        result = L4Re::Env::env()->rm()->attach(&address, size, flags,
            L4::Ipc::make_cap(cap, span.flags & PF_W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R), offset);
    }
    if (result < 0)
        return result;
    if (address != span.address)
        fail("The RM changed a fixed guest mapping address");
    // fork前後の先取りはCoWを解除する。memfdの別名写像も必要時だけ供給する。
    if (for_fork || span.backing->cow || span.backing->memfd)
        return 0;
    // 大きなファイル写像はRMに登録した範囲から、参照されたページだけを供給する。
    // MAP_PRIVATEの実体と実行コードの準備はattach前に完了している。
    if (span.backing->file && size >= Large_file_mapping && !(span.flags & PF_X) && !span.locked)
        return 0;
    // 必要なページだけをRMフォールトで供給する。
    return 0;
    Vm_timer timer(profile.eager_map);
    result = cap->map_region(offset, L4Re::Dataspace::Flags(flags.raw & L4Re::Rm::F::RWX),
                             address, address + size);
    if (result < 0 && L4Re::Env::env()->rm()->detach(address, size, nullptr) < 0)
        fail("Cannot remove a failed guest mapping");
    return result;
}

long copy_private_mapping(Address_space &space, Guest_mapping &span, bool parallel)
{
    size_t size = span.mapped_size();
    auto copy = std::make_shared<Memory_backing>();
    if (span.backing->local) {
        long rc = copy->create(size, space.memory);
        if (rc < 0) return rc;
        Native_view target;
        rc = target.open(copy->dataspace(), 0, size, L4Re::Rm::F::RW);
        if (rc < 0) return rc;
        rc = span.backing->local->copy(target.data, span.offset, size);
        if (rc < 0) return rc;
        span.file_base += span.offset;
        span.backing = std::move(copy);
        span.offset = 0;
        return 0;
    }
    auto source_cap = span.backing->dataspace();
    size_t offset = span.backing->pool_offset + span.offset;
    bool file_cow = span.private_rom && (span.flags & (PF_W | PF_X))
        && copy->try_file_cow(space.memory, source_cap, offset, size, parallel);
    if (!file_cow) {
        // mprotectが後で失敗しても、元のRW/Rの内容を変更しないよう準備用コピーへ書換える。
        Native_view source;
        long result = prepare_pages(parallel, [&] {
            return source.open(source_cap, offset, size, L4Re::Rm::F::R);
        });
        if (result < 0)
            return result;
        copy->file = span.backing->file;
        result = copy->create(size, space.memory, source.data, size, &space.memory_pool, nullptr, parallel);
        if (result == -L4_ENOMEM || result == -L4_ENOSPC) {
            // コピー失敗時のleaseも先に返し、元の写像を保持したまま未使用実体だけ回収する。
            copy.reset();
            if (space.memory_pool.reclaim()) {
                copy = std::make_shared<Memory_backing>();
                copy->file = span.backing->file;
                result = copy->create(size, space.memory, source.data, size, nullptr, nullptr, parallel);
            }
        }
        if (result < 0)
            return result;
    }
    // スライスの先頭を新しい実体のoffset 0に置いても、元ファイル上の位置は変えない。
    span.file_base += span.offset;
    span.backing = std::move(copy);
    span.offset = 0;
    span.private_rom = false;
    return 0;
}

long prepare_executable(Address_space &space, Guest_mapping &span, bool unpublished, bool parallel,
                        size_t code_start, Code_policy policy)
{
    if (!(span.flags & PF_X) || span.prepared)
        return 0;
    size_t size = span.mapped_size();
    if (!size) {
        span.prepared = true;
        return 0;
    }
    if (!unpublished || span.backing->local) {
        long result = copy_private_mapping(space, span, parallel);
        if (result < 0)
            return result;
    }
    long result = prepare_pages(parallel, [&]() -> long {
        Native_view target;
        auto access = policy == Code_policy::Verify_only ? L4Re::Rm::F::R : L4Re::Rm::F::RW;
        long result = target.open(span.backing->dataspace(), span.backing->pool_offset + span.offset,
                                  size, access, span.backing->cow);
        if (result < 0) return result;
        if (code_start >= size) return -ENOEXEC;
        return rewrite_syscalls(target.data + code_start, size - code_start, policy);
    });
    if (result >= 0)
        span.prepared = true;
    return result;
}

namespace {
void reclaim_unreferenced_pages(Memory_backing const &backing,
                                std::vector<Guest_mapping> const &current,
                                Guest_mapping const &removed)
{
    size_t cursor = removed.offset;
    size_t end = cursor + removed.size;
    while (cursor < end) {
        size_t covered = cursor;
        size_t next = end;
        for (auto const &kept : current) {
            if (kept.backing.get() != &backing)
                continue;
            size_t first = kept.offset;
            size_t last = first + kept.mapped_size();
            // PROT_NONEも内容を保持する。仮想番地が異なる参照もoffsetで調べる。
            if (first <= cursor && cursor < last)
                covered = std::max(covered, last);
            else if (first > cursor)
                next = std::min(next, first);
        }
        if (covered > cursor) {
            cursor = covered;
            continue;
        }
        // 写像変更の成功後だけ回収し、失敗時の復旧に必要な内容は壊さない。
        if (backing.local) {
            backing.local->discard(cursor, next - cursor);
            cursor = next;
            continue;
        }
        long result = backing.dataspace()->clear(backing.pool_offset + cursor, next - cursor);
        if (result < 0) {
            std::fprintf(stderr, "[capcomp-memory] Cannot reclaim replaced pages (error=%ld)\n", result);
            break;
        }
        cursor = next;
    }
}

void reclaim_replaced_pages(std::vector<Guest_mapping> const &old,
                            std::vector<Guest_mapping> const &current,
                            uintptr_t address, size_t size)
{
    for (auto const &span : old) {
        auto const &backing = span.backing;
        if ((!backing->file && !backing->local) || (backing->slab && !backing->slab->sparse())
            || backing->externally_shared
            || span.end() <= address || span.address >= address + size)
            continue;
        // 全体が消えた実体は通常の寿命管理へ任せ、部分的に残る実体だけを縮める。
        if (std::none_of(current.begin(), current.end(), [&](auto const &kept) {
                return kept.backing == backing;
            }))
            continue;
        auto removed = native_part(span, address, address + size);
        reclaim_unreferenced_pages(*backing, current, removed);
    }
}
}

long change_mappings(Address_space &space, uintptr_t address, size_t size,
                     Mapping_layout<Memory_backing>::Edit edit, bool reclaim_replaced)
{
    Mapping_write write(space.mapping_lock);
    auto &layout = space.mappings;
    auto const &current = layout.spans;
    auto &profile = space.vm_profile;
    uintptr_t end = address + size;
    // ファイル末尾を越す範囲の追加・削除・保護変更だけが親への通知を変える。
    // prepare() が隣接区間を併合する前に、置換前後の両方を検査する。
    auto file_hole = [](Guest_mapping const &span) {
        return span.backing->file && span.flags && span.mapped_size() < span.size;
    };
    if (!space.file_faults_dirty)
        space.file_faults_dirty = std::any_of(current.begin() + edit.first, current.begin() + edit.last, file_hole)
            || std::any_of(edit.next.begin(), edit.next.end(), file_hole);
    // 同じ実体のR↔RWは読取りを途切れさせずに更新できる。
    if (edit.last == edit.first + 1 && edit.next.size() == 1) {
        auto const &old = current[edit.first];
        auto const &next = edit.next.front();
        if (old.backing->direct_page && old.backing == next.backing
            && old.address == next.address && old.flags && next.flags
            && (old.flags ^ next.flags) == PF_W) {
            long result;
            if (next.flags & PF_W)
                result = attach_mapping(space, next);
            else {
                Vm_timer timer(profile.write_revoke);
                result = revoke(old.address, L4_FPAGE_W);
            }
            if (result >= 0)
                layout.commit(edit);
            return result;
        }
    }
    std::vector<Guest_mapping> detached, attached, removed;
    auto overlaps = [address, end](Guest_mapping const &span) {
        return span.address < end && address < span.end() && span.flags;
    };
    {
        Vm_timer timer(profile.prepare);
        if (!layout.prepare(edit))
            return -L4_ENOMEM;
        detached.reserve(edit.last - edit.first);
        attached.reserve(edit.next.size());
        for (size_t i = edit.first; i < edit.last; ++i)
            if ((reclaim_replaced && current[i].backing->file) || current[i].backing->local)
                removed.push_back(current[i]);
    }
    for (size_t i = edit.first; i < edit.last; ++i) {
        auto const &span = current[i];
        if (!overlaps(span))
            continue;
        auto part = native_part(span, address, end);
        if (!part.size)
            continue;
        Vm_timer timer(profile.detach);
        long result = detach_mapping(space, part);
        if (result < 0) {
            restore(space, detached);
            return result;
        }
        detached.push_back(std::move(part));
    }
    for (auto const &span : edit.next) {
        if (!overlaps(span))
            continue;
        auto part = native_part(span, address, end);
        if (!part.size)
            continue;
        Vm_timer timer(profile.attach);
        long result = attach_mapping(space, part);
        if (result < 0) {
            for (auto const &made : attached)
                if (detach_mapping(space, made) < 0)
                    fail("Cannot undo a guest mapping update");
            restore(space, detached);
            return result;
        }
        attached.push_back(std::move(part));
    }
    Vm_timer timer(profile.commit);
    layout.commit(edit);
    if (!removed.empty())
        reclaim_replaced_pages(removed, current, address, size);
    return 0;
}

Address_space::~Address_space()
{
    release_mappings();
}

// fork 子の全スレッドと子孫が停止した後は、親が Task と専用 RM を破棄する。
// アリーナを再利用しないので、区間ごとの detach と slab の再利用処理は不要。
// 各 backing のデストラクタは通し、外部 FS の共有写像などは通常どおり閉じる。
void Address_space::retire_task()
{
    mmap_area.owns_native_area = false;
    upper32.owns_native_area = false;
    large_mmap_area.owns_native_area = false;
    for (auto &area : elf_areas)
        area->owns_native_area = false;
    memory_pool.retire();
    for (auto const &span : mappings.spans)
        if (span.backing->local && detach_mapping(*this, span) < 0)
            fail("Cannot retire pool mapping");
    mappings.spans.clear();
}

void Address_space::release_mappings()
{
    // 実体capの解放や予約解除より先に、native pagerに残る写像を取り除く。
    for (auto const &span : mappings.spans) {
        auto part = span.slice(span.address, span.address + span.mapped_size());
        if (detach_mapping(*this, part) < 0)
            fail("Cannot detach a guest mapping during teardown");
    }
    mappings.spans.clear();
}

bool Address_space::managed_range(uintptr_t address, size_t size) const
{
    if (mmap_area.contains(address, size) || upper32.contains(address, size) || large_mmap_area.contains(address, size))
        return true;
    for (auto const &area : elf_areas)
        if (area->contains(address, size))
            return true;
    return false;
}

uintptr_t Address_space::find_free(uintptr_t first, uintptr_t limit, size_t size,
                                  size_t alignment, uintptr_t bias_origin) const
{
    for (;;) {
        auto candidate = mappings.find_free(first, limit, size, alignment, bias_origin);
        if (!candidate)
            return 0;
        uintptr_t next = limit;
        bool occupied = false;
        // セグメントの間に穴があってもELF全体の予約を守り、別のmmapを紛れ込ませない。
        for (auto const &area : elf_areas)
            if (candidate < area->address + area->size && area->address < candidate + size) {
                next = std::min(next, area->address + area->size);
                occupied = true;
            }
        if (!occupied)
            return candidate;
        first = next;
    }
}

long Address_space::reserve_elf_area(uintptr_t address, size_t size)
{
    if (!size || address < Page_size || address >= User_address_end || size > User_address_end - address
        || ((address | size) & (Page_size - 1)) || elf_areas.size() >= 2)
        return -L4_EINVAL;
    uintptr_t end = address + size;
    if (address < Stack_address + Stack_size && Stack_address < end)
        return -L4_EADDRNOTAVAIL;
    for (auto const &area : elf_areas)
        if (address < area->address + area->size && area->address < end)
            return -L4_EADDRNOTAVAIL;
    bool in_arena = mmap_area.contains(address, size);
    if (!in_arena && address < Mmap_end && mmap_area.address < end)
        return -L4_EADDRNOTAVAIL;
    if (address < Mmap_large_end && Mmap_large_start < end)
        return -L4_EADDRNOTAVAIL;
    auto area = std::make_unique<Guest_reservation>(address, size);
    long result = in_arena ? mmap_area.reserve() : 0;
    if (result >= 0)
        result = area->reserve(in_arena ? &mmap_area : nullptr);
    if (result >= 0)
        elf_areas.push_back(std::move(area));
    return result;
}
}
