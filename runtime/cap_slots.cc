#include <l4/crtn/initpriorities.h>
#include <l4/re/env>
#include <l4/re/util/cap_alloc>
#include <l4/re/util/debug>
#include <algorithm>
#include <utility>

// 複数モジュールの IPC 受信枠と継承した FD の参照を同じ Task で保持する。
// 他の L4Re プログラムの設定には影響しない。
namespace L4Re::Util {
namespace {
constexpr unsigned Slots = std::max<unsigned>(8192, CONFIG_L4RE_CAP_DFL_ALLOCATOR_MAX);
#define CAP_INIT __attribute__((init_priority(INIT_PRIO_L4RE_UTIL_CAP_ALLOC)))
_Cap_alloc::Storage<Slots> CAP_INIT storage;
Dbg CAP_INIT debug{0xffUL, "Cap_alloc", 0};

// 初期Capabilityの直後から確保し、後続のライブラリと範囲が重ならないようにする。
template<typename T>
T reserve(T &first, unsigned count)
{
    return std::exchange(first, first + count);
}
}

_Cap_alloc CAP_INIT cap_alloc(Slots, &storage, reserve(l4re_env()->first_free_cap, Slots), &debug);
Def_reply_cap_alloc CAP_INIT reply_cap_alloc(reserve(l4re_env()->first_free_reply_cap, Def_reply_cap_alloc::Capacity));
#undef CAP_INIT
}

namespace L4Re {
Cap_alloc *virt_cap_alloc = &Util::cap_alloc;
}
