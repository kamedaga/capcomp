#include "resources.h"
#include "guest.h"
#include "local_dataspace.h"
#include <l4/re/env>
#include <l4/sys/task>
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace Capcomp {
Resource_caps const &resource_caps()
{
    auto env = L4Re::Env::env();
    static Resource_caps const caps{
        env->mem_alloc(), env->get_cap<L4Re::Mem_alloc>("linux_memory"),
        env->get_cap<L4Re::Mem_alloc>("linux_process"), env->factory(),
        env->get_cap<L4::Factory>("linux_commit"), env->get_cap<void>("linux_pool")
    };
    return caps;
}

L4Re::Util::Unique_cap<void> take_inherited(l4_cap_idx_t slot, bool gate_server)
{
    L4::Cap<void> source(slot);
    if (!source.is_valid())
        return {};
    auto local = L4Re::Util::make_unique_cap<void>();
    if (!local.is_valid())
        fail("Cannot allocate a slot for an inherited capability");
    auto task = L4Re::Env::env()->task();
    auto target = local.get().snd_base(L4_MAP_ITEM_GRANT);
    if (gate_server)
        target |= L4_FPAGE_C_IPCGATE_SVR;
    long rc = l4_error(task->map(task, source.fpage(L4_CAP_FPAGE_RWS), target));
    if (rc < 0)
        fail("Cannot receive an inherited capability", rc);
    return local;
}

long allocate_into(Owned_dataspace &slot, L4::Cap<L4Re::Mem_alloc> memory,
                   size_t size, size_t initial, unsigned continuous_shift)
{
    if (!slot.is_valid())
        return -ENOMEM;
    auto cap = std::move(slot);
    if (!memory.is_valid())
        return -EACCES;
    long rc = continuous_shift
        ? memory->alloc(size, cap.get(), L4Re::Mem_alloc::Continuous, continuous_shift)
        : memory->alloc(size, cap.get());
    if (rc >= 0 && initial)
        rc = cap->allocate(0, std::min(size, initial));
    if (rc >= 0)
        slot = std::move(cap);
    return rc;
}

long allocate_dataspace(size_t size, L4::Cap<L4Re::Mem_alloc> memory,
                        Owned_dataspace &out, size_t initial)
{
    auto cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    long rc = allocate_into(cap, memory, size, initial);
    if (rc >= 0)
        out = std::move(cap);
    return rc;
}

Local_dataspace::~Local_dataspace() { detach(); }

long Local_dataspace::copy_cap(L4::Cap<L4Re::Dataspace> source, L4_cap_fpage_rights rights)
{
    if (data) return -EBUSY;
    if (!source.is_valid()) return -EACCES;
    if (!cap.is_valid()) return -ENOMEM;
    auto task = L4Re::Env::env()->task();
    return l4_error(task->map(task, source.fpage(rights), cap.get().snd_base()));
}

long Local_dataspace::attach_impl(size_t bytes, L4Re::Rm::Flags flags, size_t offset, bool eager)
{
    if (data) return -EBUSY;
    if (!cap.is_valid()) return -ENOMEM;
    // 疎な共有表は低位ゲスト領域と 1 TiB のローカルページプールを避ける。
    auto address = reinterpret_cast<unsigned char *>(eager ? 0 : (2UL << 40));
    auto rm = L4Re::Env::env()->rm();
    auto rights = flags & L4Re::Rm::F::W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R;
    long rc = rm->attach(&address, bytes,
        flags | L4Re::Rm::F::Search_addr | L4Re::Rm::F::No_eager_map,
        L4::Ipc::make_cap(cap.get(), rights), offset);
    if (rc < 0)
        return rc;
    auto base = reinterpret_cast<uintptr_t>(address);
    if (eager)
        rc = cap->map_region(offset, L4Re::Dataspace::Flags(flags.raw & L4Re::Rm::F::RWX),
                         base, base + bytes);
    if (rc < 0) {
        if (rm->detach(address, nullptr) < 0)
            fail("Cannot roll back local dataspace mapping");
        return rc;
    }
    data = address;
    size = bytes;
    return 0;
}

long Local_dataspace::allocate_sparse(size_t bytes, size_t initial, L4::Cap<L4Re::Mem_alloc> allocator)
{
    if (data) return -EBUSY;
    long rc = allocate_into(cap, allocator, bytes, initial);
    if (rc >= 0) rc = attach_sparse(bytes, L4Re::Rm::F::RW);
    if (rc < 0) cap.reset();
    return rc;
}

long Local_dataspace::allocate(size_t bytes, L4::Cap<L4Re::Mem_alloc> allocator)
{
    if (data) return -EBUSY;
    if (!cap.is_valid())
        cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    long rc = allocate_into(cap, allocator, bytes, bytes);
    if (rc >= 0)
        rc = attach(bytes, L4Re::Rm::F::RW);
    if (rc < 0) {
        cap.reset();
        return rc;
    }
    std::memset(data, 0, bytes);
    return 0;
}

long Local_dataspace::detach()
{
    if (!data)
        return 0;
    long rc = L4Re::Env::env()->rm()->detach(data, nullptr);
    if (rc >= 0)
        data = nullptr;
    return rc;
}
}
