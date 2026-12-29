#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <type_traits>

namespace Capcomp {
struct Address_space;

// ロック順は Files → Process → Address_space。ゲストのバイト列自体の排他はゲスト側の責任。
// 状態ロックを解放した読み手は、再取得前に必ずGuest_accessを破棄する。
// 書き手は両ロックを保持する。状態ロックを経由しない短いコピーはmutex内で完結する。
class Mapping_lock {
    friend class Mapping_write;
    friend class Guest_access;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
    unsigned readers = 0;
public:
    Mapping_lock() = default;
    Mapping_lock(Mapping_lock const &) = delete;
    Mapping_lock &operator=(Mapping_lock const &) = delete;
    ~Mapping_lock()
    {
        pthread_cond_destroy(&idle);
        pthread_mutex_destroy(&mutex);
    }
};

class Mapping_write {
    Mapping_lock &lock;
public:
    explicit Mapping_write(Mapping_lock &lock) : lock(lock)
    {
        pthread_mutex_lock(&lock.mutex);
        while (lock.readers)
            pthread_cond_wait(&lock.idle, &lock.mutex);
    }
    Mapping_write(Mapping_write const &) = delete;
    ~Mapping_write() { pthread_mutex_unlock(&lock.mutex); }
};

// ポインタの有効期間はこのスコープ内のみ。待機やIPCで状態ロックを解放する前に破棄し、復帰時に取り直す。
class Guest_access {
    Address_space const &space;
    bool short_copy;
public:
    // 単発の短いコピーでは、読み手の登録と解除を挟まず写像ロックを保持する。
    // この間は状態ロックの取得、再入、待機、外部へのIPCを行わない。
    enum class Mode { Shared, Short_copy };
    explicit Guest_access(Address_space const &space, Mode mode = Mode::Shared);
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
