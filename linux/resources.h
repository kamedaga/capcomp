#pragma once
#include <l4/re/mem_alloc>
#include <l4/re/util/unique_cap>
#include <l4/sys/factory>
#include <cstdint>

namespace Capcomp {
// この Task の Env から借りる。fork 先では子に配布された Env を引き直す。
struct Resource_caps {
    L4::Cap<L4Re::Mem_alloc> startup, guest, process;
    L4::Cap<L4::Factory> kernel, commit;
    L4::Cap<void> pool;
};

Resource_caps const &resource_caps();

using Owned_dataspace = L4Re::Util::Unique_cap<L4Re::Dataspace>;

// 受信枠を呼出側が既に持つ場合。失敗時はその枠を解放する。
long allocate_into(Owned_dataspace &slot, L4::Cap<L4Re::Mem_alloc> memory,
                   size_t size, size_t initial, unsigned continuous_shift = 0);

// initial は事前に実体化するバイト数。CoW と遅延割当てでは 0 を渡す。
long allocate_dataspace(size_t size, L4::Cap<L4Re::Mem_alloc> memory,
                        Owned_dataspace &out, size_t initial = SIZE_MAX);

// fork で渡された無名の起動スロットは cap_alloc の管理外。
// GRANT で管理下へ一度だけ移す。Env の借用や IPC 受信枠には使わない。
L4Re::Util::Unique_cap<void> take_inherited(l4_cap_idx_t slot, bool gate_server);

template<class T>
L4Re::Util::Unique_cap<T> import_slot(l4_cap_idx_t slot, bool gate_server = false)
{
    auto cap = take_inherited(slot, gate_server);
    return L4Re::Util::Unique_cap<T>(L4::Cap<T>(cap.release().cap()));
}
}
