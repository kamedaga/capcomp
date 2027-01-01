#pragma once
#include <cstdint>

namespace Capcomp {
// 共有実体の競合を、Task の Files / Process ロックの無期限待機にしない。
// 取得できない場合は呼出し元が操作を再試行するか、回収を延期する。
template<typename Word>
class Shared_object_lock {
    Word *held = nullptr;
public:
    Shared_object_lock() = default;
    Shared_object_lock(Word &word, Word owner) { acquire(word, owner); }
    Shared_object_lock(Shared_object_lock const &) = delete;
    Shared_object_lock &operator=(Shared_object_lock const &) = delete;
    ~Shared_object_lock()
    {
        if (held) __atomic_store_n(held, Word(0), __ATOMIC_RELEASE);
    }
    bool acquire(Word &word, Word owner)
    {
        if (!owner || held) return false;
        for (unsigned attempt = 0; attempt < 256; ++attempt) {
            Word free = 0;
            if (__atomic_compare_exchange_n(&word, &free, owner, false,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                held = &word;
                return true;
            }
            asm volatile("pause");
        }
        return false;
    }
    explicit operator bool() const { return held != nullptr; }
};
}
