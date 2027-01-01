#pragma once
#include <l4/re/dataspace>
#include <l4/sys/cxx/ipc_iface>

// Optional RM protocol for a new address space. All ranges belong to one
// dataspace and are fixed in an existing reservation. On any failure the
// caller discards the child, including any prefix the RM already attached.
namespace Capcomp {
struct Rm_batch : L4::Kobject_t<Rm_batch, L4::Kobject, 0x6c42> {
    struct Region {
        l4_addr_t address;
        unsigned long size;
        unsigned long offset;
        unsigned long rights;
    };
    struct Request {
        l4_cap_idx_t slot;
        unsigned long count;
        // 63 words on amd64, including opcode, count, slot and one capability.
        Region regions[14];
    };
    L4_INLINE_RPC(l4_ret_t, attach_many, (Request const &request, L4::Ipc::Cap<L4Re::Dataspace> memory));
    using Rpcs = L4::Typeid::Rpcs<attach_many_t>;
};
}
