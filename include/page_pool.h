#pragma once
#include <l4/sys/ipc.h>
#include <l4/sys/task.h>
#include <cstdint>

namespace Capcomp::Pool {
constexpr unsigned Order = 20;
constexpr unsigned Bytes = 1u << Order;
constexpr unsigned Count = Bytes / L4_PAGESIZE;
// フレーム番号の上位 2 bit は CoW と未写像の状態に使う。
constexpr unsigned Window_order = 30 + L4_PAGESHIFT;
constexpr unsigned Chunk_range = 1U << (Window_order - Order);
constexpr long Protocol = 0x414d;
enum Operation : unsigned long { Account, Open, Clone, Bind, Take, Share, Fetch, Drop };
struct Mask {
    uint64_t bits[4]{};
    bool has(unsigned i) const { return bits[i / 64] & (1ULL << (i % 64)); }
    void set(unsigned i) { bits[i / 64] |= 1ULL << (i % 64); }
    bool empty() const { return !(bits[0] | bits[1] | bits[2] | bits[3]); }
    bool contains(Mask const &other) const
    {
        for (unsigned i = 0; i < 4; ++i)
            if (other.bits[i] & ~bits[i]) return false;
        return true;
    }
    void subtract(Mask const &other)
    {
        for (unsigned i = 0; i < 4; ++i) bits[i] &= ~other.bits[i];
    }
};

// Only the launcher has the issuer gate. A guest cannot provide arbitrary
// allocator endpoints to a server which holds other guests' mappings.
inline long send_cap(l4_cap_idx_t gate, Operation op, l4_cap_idx_t src,
                     l4_cap_idx_t dst = L4_INVALID_CAP)
{
    auto u = l4_utcb();
    auto mr = l4_utcb_mr_u(u)->mr;
    mr[0] = op;
    mr[1] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
    mr[2] = l4_obj_fpage(src, 0, L4_CAP_FPAGE_RS).raw;
    auto br = l4_utcb_br_u(u);
    br->bdr = 0;
    br->br[0] = dst == L4_INVALID_CAP ? 0 : dst | L4_RCV_ITEM_SINGLE_CAP;
    br->br[1] = 0;
    auto t = l4_ipc_call(gate, u, l4_msgtag(Protocol, 1, 1, 0), L4_IPC_NEVER);
    if (l4_error(t) < 0) return l4_error(t);
    return dst == L4_INVALID_CAP || l4_msgtag_items(t) == 1 ? 0 : -L4_EIO;
}
}
