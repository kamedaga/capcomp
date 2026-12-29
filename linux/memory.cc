#include "guest.h"
#include <l4/re/env>
#include <l4/re/mem_alloc>
#include <l4/re/util/cap_alloc>
#include <l4/sys/task>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace Capcomp {
[[noreturn]] void fail(char const *message, long error)
{
    std::fprintf(stderr, "[linux-comp] Error: %s (error=%ld)\n", message, error);
    std::exit(1);
}

Region::Region(uintptr_t address, size_t size, unsigned elf_flags)
: address(address), size(size), elf_flags(elf_flags) {}

void Region::create()
{
    long result = try_create(L4Re::Env::env()->mem_alloc());
    if (result < 0)
        fail("Cannot prepare the memory region", result);
}

long Region::reserve()
{
    // ITASの管理範囲外にある0番地だけは、publishで自taskへ直接マップする。
    if (address == 0 || _reserved)
        return 0;

    // 既存のランタイムやUTCBを上書きしないよう、指定番地の予約成立を確認する。
    auto rm = L4Re::Env::env()->rm();
    l4_addr_t wanted = address;
    long result = rm->reserve_area(&wanted, size);
    if (result < 0 || wanted != address) {
        if (result >= 0)
            rm->free_area(wanted);
        return result < 0 ? result : -L4_EADDRNOTAVAIL;
    }
    _reserved = true;
    return 0;
}

long Region::try_create(L4::Cap<L4Re::Mem_alloc> allocator, bool reserve_address)
{
    auto env = L4Re::Env::env();
    long result = reserve_address ? reserve() : 0;
    if (result < 0)
        return result;
    if (!_dataspace.is_valid()) {
        _dataspace = L4Re::Util::cap_alloc.alloc<L4Re::Dataspace>();
        if (!_dataspace.is_valid())
            return -L4_ENOMEM;
        result = allocator->alloc(size, _dataspace);
        if (result < 0)
            return result;
        // Dataspaceは遅延確保され得る。quota不足を後のページフォールトでなくここで返す。
        result = _dataspace->allocate(0, size);
        if (result < 0)
            return result;
    }
    result = env->rm()->attach(&alias, size,
        L4Re::Rm::F::Search_addr | L4Re::Rm::F::RW | L4Re::Rm::F::No_eager_map,
        L4::Ipc::make_cap(_dataspace, L4_CAP_FPAGE_RW));
    if (result < 0)
        return result;
    // この版のRm::attachはeager mappingのエラーを返さないため、写像を別途検査する。
    result = _dataspace->map_region(0, L4Re::Dataspace::F::RW,
        reinterpret_cast<uintptr_t>(alias), reinterpret_cast<uintptr_t>(alias) + size);
    if (result < 0)
        return result;
    // ファイルに初期値を持たないBSSと、ページ端の未使用部分まで必ずゼロにする。
    std::memset(alias, 0, size);
    return 0;
}

void Region::publish()
{
    long result = try_publish();
    if (result < 0)
        fail("Cannot publish the memory region", result);
}

long Region::try_publish()
{
    auto rm = L4Re::Env::env()->rm();
    long result = rm->detach(alias, nullptr);
    if (result < 0)
        return result;
    alias = nullptr;
    if (address == 0) {
        // 書き込みaliasを消した後、RXの供給元だけを残してW^Xを守る。
        result = rm->attach(&alias, size,
            L4Re::Rm::F::Search_addr | L4Re::Rm::F::RX | L4Re::Rm::F::No_eager_map,
            _dataspace);
        if (result < 0)
            return result;
        result = _dataspace->map_region(0, L4Re::Dataspace::F::RX,
            reinterpret_cast<uintptr_t>(alias), reinterpret_cast<uintptr_t>(alias) + size);
        if (result < 0)
            return result;
        auto task = L4Re::Env::env()->task();
        result = l4_error(task->map(task,
            l4_fpage(reinterpret_cast<l4_addr_t>(alias), L4_PAGESHIFT, L4_FPAGE_RX),
            0));
        if (result < 0)
            return result;
        // mapの成功タグだけでは既存マップとの衝突を検出できないため、実内容も確認する。
        if (!capcomp_check_trampoline(syscall_entry()))
            return -L4_EIO;
        _attached = true;
        return 0;
    }
    return attach_visible();
}

long Region::attach_visible(bool lazy)
{
    // PROT_NONEは予約とDataspaceだけを保持する。pagerに読めるregionを残すと保護を迂回してしまう。
    if (!elf_flags)
        return 0;
    L4Re::Rm::Flags flags = L4Re::Rm::F::In_area | L4Re::Rm::F::No_eager_map;
    if (elf_flags & PF_R)
        flags |= L4Re::Rm::F::R;
    if (elf_flags & PF_W)
        flags |= L4Re::Rm::F::W;
    if (elf_flags & PF_X)
        flags |= L4Re::Rm::F::X;
    l4_addr_t wanted = address;
    auto cap_rights = elf_flags & PF_W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R;
    long result = L4Re::Env::env()->rm()->attach(&wanted, size,
        flags, L4::Ipc::make_cap(_dataspace, cap_rights), 0);
    if (result < 0 || wanted != address)
        return result < 0 ? result : -L4_EADDRNOTAVAIL;
    _attached = true;
    if (lazy)
        return 0;
    auto protection = L4Re::Dataspace::Flags(flags.raw & L4Re::Rm::F::RWX);
    return _dataspace->map_region(0, protection, address, address + size);
}

Region::~Region()
{
    auto rm = L4Re::Env::env()->rm();
    // 0番地の直接マップも、この供給元の解除で派生マッピングとして取り消される。
    if (alias)
        rm->detach(alias, nullptr);
    if (_attached && address != 0)
        rm->detach(address, nullptr);
    if (_reserved)
        rm->free_area(address);
    if (_dataspace.is_valid())
        L4Re::Util::cap_alloc.free(_dataspace, L4Re::This_task, L4_FP_ALL_SPACES);
}

long Region::import(L4::Cap<L4Re::Dataspace> dataspace)
{
    if (!address || !dataspace.is_valid())
        return -L4_EINVAL;
    l4_addr_t wanted = address;
    long result = L4Re::Env::env()->rm()->reserve_area(&wanted, size);
    if (result < 0 || wanted != address) {
        if (result >= 0)
            L4Re::Env::env()->rm()->free_area(wanted);
        return result < 0 ? result : -L4_EADDRNOTAVAIL;
    }
    _reserved = true;
    _dataspace = dataspace;
    return attach_visible(true);
}

Guest_access::Guest_access(Address_space const &space, Mode mode)
: space(space), short_copy(mode == Mode::Short_copy)
{
    auto &lock = space.mapping_lock;
    pthread_mutex_lock(&lock.mutex);
    if (short_copy)
        return;
    ++lock.readers;
    pthread_mutex_unlock(&lock.mutex);
}

Guest_access::~Guest_access()
{
    auto &lock = space.mapping_lock;
    if (!short_copy) {
        pthread_mutex_lock(&lock.mutex);
        if (!--lock.readers)
            pthread_cond_signal(&lock.idle);
    }
    pthread_mutex_unlock(&lock.mutex);
}

void const *Guest_access::input(uintptr_t address, size_t size) const
{
    return space.readable(address, size) ? reinterpret_cast<void const *>(address) : nullptr;
}

void *Guest_access::output(uintptr_t address, size_t size) const
{
    return space.writable(address, size) ? reinterpret_cast<void *>(address) : nullptr;
}

bool Address_space::readable(uintptr_t address, size_t size) const
{
    return accessible(address, size, PF_R);
}

bool Address_space::writable(uintptr_t address, size_t size) const
{
    return accessible(address, size, PF_W);
}

bool Address_space::accessible(uintptr_t address, size_t size, unsigned flags) const
{
    // ポインタ検査はLinuxのEFAULT用であり、同一task内部のセキュリティ境界ではない。
    auto contains = [&](auto const &region) {
        if (!region || region->address == 0 || (region->elf_flags & flags) != flags
            || address < region->address)
            return false;
        size_t offset = address - region->address;
        return offset <= region->size && size <= region->size - offset;
    };
    for (auto const &region : regions)
        if (contains(region))
            return true;
    return mappings.covers(address, size, flags, true);
}

}
