#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "read_mostly.h"
#include <mutex>
#include <type_traits>

namespace Capcomp {
struct Address_space;

// 写像の変更手順と、ゲスト番地を参照できる期間を別々に保護する。
// 準備中は既存の写像を読み出せる。RM とレイアウトを更新する区間でだけ読み手を待つ。
class Mapping_lock {
    friend class Mapping_write;
    // Files 内で番地を参照したまま Process を取得する処理がある。
    // Process を持つ別の読み手を、待機中の書き手の後ろに並べてはならない。
    Read_mostly_lock gate{Read_mostly_lock::Readers::Interdependent};
public:
    std::mutex transaction;

    Mapping_lock() = default;
    Mapping_lock(Mapping_lock const &) = delete;
    Mapping_lock &operator=(Mapping_lock const &) = delete;
    void pin() { gate.lock_shared(); }
    void unpin() { gate.unlock_shared(); }
};

class Mapping_write {
    Mapping_lock &lock;
public:
    explicit Mapping_write(Mapping_lock &lock) : lock(lock) { lock.gate.lock(); }
    Mapping_write(Mapping_write const &) = delete;
    ~Mapping_write() { lock.gate.unlock(); }
};

// ポインタの有効期間はこのスコープ内のみ。待機やIPCで状態ロックを解放する前に破棄し、復帰時に取り直す。
class Guest_access {
    Address_space const &space;
public:
    explicit Guest_access(Address_space const &space);
    ~Guest_access();
    Guest_access(Guest_access const &) = delete;
    void const *input(uintptr_t address, size_t size) const;
    void *output(uintptr_t address, size_t size) const;
    bool copy_in(void *dest, uintptr_t src, size_t size) const
    {
        if (!size) return true;
        auto data = input(src, size);
        if (!data) return false;
        std::memcpy(dest, data, size);
        return true;
    }
    bool copy_out(uintptr_t dest, void const *src, size_t size) const
    {
        if (!size) return true;
        auto data = output(dest, size);
        if (!data) return false;
        std::memcpy(data, src, size);
        return true;
    }
    template<typename T> bool load(uintptr_t address, T &value) const
    {
        static_assert(std::is_trivially_copyable_v<T>);
        return copy_in(&value, address, sizeof(value));
    }
    template<typename T> bool store(uintptr_t address, T const &value) const
    {
        static_assert(std::is_trivially_copyable_v<T>);
        return copy_out(address, &value, sizeof(value));
    }
};
}
