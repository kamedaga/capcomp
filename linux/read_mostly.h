#pragma once

#include <pthread.h>

namespace Capcomp {
// 読み手が同じキャッシュラインを書き換え続けないよう、共有取得を分散する。
// 区画は待機列数やスレッド数の上限ではない。書き手は全区画を取得する。
class Read_mostly_lock {
    struct Slot {
        pthread_rwlock_t lock;
        char padding[64 - sizeof(pthread_rwlock_t)];
    };
    Slot slots[8];
    pthread_rwlock_t &local();
public:
    enum class Readers { Independent, Interdependent };
    explicit Read_mostly_lock(Readers readers = Readers::Independent);
    Read_mostly_lock(Read_mostly_lock const &) = delete;
    ~Read_mostly_lock();
    void lock_shared();
    void unlock_shared();
    void lock();
    void unlock();
};
}
