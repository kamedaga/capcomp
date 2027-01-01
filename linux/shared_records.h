#pragma once

#include "local_dataspace.h"
#include "../include/process_ids.h"

namespace Capcomp {
// State に続く領域をページ単位で実体化する。参照を移動させず、
// 親と子が異なる仮想番地に同じ Dataspace を写像できる。
template<class State, class T, size_t Payload = 0>
struct Shared_records : Local_dataspace {
    static constexpr size_t Offset = (sizeof(State) + alignof(T) - 1) & ~(alignof(T) - 1);
    static constexpr size_t Payload_offset = (Offset + sizeof(T) * Id_limit + L4_PAGESIZE - 1)
                                    & ~(L4_PAGESIZE - 1);

    // 所有者表の後ろに疎なデータ領域を置く。別 Task でも同じオフセットを使う。
    static constexpr size_t Bytes = Payload_offset + Payload;
    unsigned char *payload() const { return data + Payload_offset; }

    long create(L4::Cap<L4Re::Mem_alloc> memory)
    {
        return allocate_sparse(Bytes, Offset + 2 * sizeof(T), memory);
    }

    long attach_records() { return attach_sparse(Bytes, L4Re::Rm::F::RW); }
    T *begin() const { return reinterpret_cast<T *>(data + Offset); }
    size_t count() const
    {
        auto n = __atomic_load_n(&reinterpret_cast<State *>(data)->extent, __ATOMIC_ACQUIRE);
        return n < Id_limit ? n : Id_limit;
    }
    T *end() const { return begin() + count(); }
    T &operator[](size_t i) const { return begin()[i]; }

    long extend(size_t n)
    {
        if (n >= Id_limit) return -L4_ENOMEM;
        size_t first = Offset + n * sizeof(T);
        if (n >= 2 && (first - 1) / L4_PAGESIZE != (first + sizeof(T) - 1) / L4_PAGESIZE) {
            long rc = cap->allocate(first, sizeof(T));
            if (rc < 0) return rc;
        }
        auto expected = uint32_t(n);
        __atomic_compare_exchange_n(&reinterpret_cast<State *>(data)->extent, &expected,
                                    uint32_t(n + 1), false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        return 0;
    }
};
}
