#pragma once
#include <l4/re/dataspace>
#include <l4/re/mem_alloc>
#include <l4/re/rm>
#include <l4/re/util/unique_cap>

namespace Capcomp {
struct Local_dataspace {
    ~Local_dataspace();
    L4Re::Util::Unique_cap<L4Re::Dataspace> cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    unsigned char *data = nullptr;
    size_t size = 0;
    long copy_cap(L4::Cap<L4Re::Dataspace> source, L4_cap_fpage_rights rights);
    long allocate_sparse(size_t bytes, size_t initial, L4::Cap<L4Re::Mem_alloc> allocator);
    long allocate(size_t bytes, L4::Cap<L4Re::Mem_alloc> allocator);
    long attach_sparse(size_t bytes, L4Re::Rm::Flags flags) { return attach_impl(bytes, flags, 0, false); }
    long attach(size_t bytes, L4Re::Rm::Flags flags, size_t offset = 0) { return attach_impl(bytes, flags, offset, true); }
    long detach();
private:
    long attach_impl(size_t bytes, L4Re::Rm::Flags flags, size_t offset, bool eager);
};
}
