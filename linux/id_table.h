#pragma once
#include "../include/process_ids.h"
#include <cstddef>
#include <cerrno>

namespace Capcomp {
// Dataspace は仮想範囲だけを確保する。書き手がページを確保してから
// ビットを公開し、未使用 ID の検索で読み手がページを消費するのを防ぐ。
template<typename T>
struct Id_table {
    static constexpr size_t Page = 4096;
    static_assert(Page % sizeof(T) == 0);
    static constexpr size_t Per_page = Page / sizeof(T);
    static constexpr size_t Pages = Id_limit / Per_page;
    uint64_t present[Pages / 64];
    static constexpr size_t Header = (Pages / 8 + Page - 1) & ~(Page - 1);
    static constexpr size_t Bytes = Header + Pages * Page;

    T const *find(uint32_t id) const
    {
        if (!id || id >= Id_limit) return nullptr;
        size_t page = id / Per_page;
        if (!(__atomic_load_n(&present[page / 64], __ATOMIC_ACQUIRE) & (1ULL << (page % 64))))
            return nullptr;
        return reinterpret_cast<T const *>(reinterpret_cast<unsigned char const *>(this) + Header) + id;
    }

    template<class Dataspace>
    long ensure(uint32_t id, Dataspace ds, size_t offset = 0)
    {
        if (!id || id >= Id_limit) return -EINVAL;
        if (find(id)) return 0;
        size_t page = id / Per_page;
        long error = ds->allocate(offset + Header + page * Page, Page);
        if (error < 0) return error;
        __atomic_fetch_or(&present[page / 64], 1ULL << (page % 64), __ATOMIC_RELEASE);
        return 0;
    }

    T &at(uint32_t id) { return *const_cast<T *>(find(id)); }
};
}
