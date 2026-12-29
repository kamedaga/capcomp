#pragma once

#include <cstdint>
#include <ctime>
#include <pthread.h>

namespace Capcomp {
struct Thread_state;
struct Ipc_wait;

// 条件を保護するロック下で確認し、Processを保持して待機と通知を同期する。
// 通常の起床先は対象の待機列に限り、signal・停止・終了は別途割り込ませる。
class Wait_queue {
    Ipc_wait *receivers = nullptr;
    pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
public:
    Wait_queue() = default;
    Wait_queue(Wait_queue const &) = delete;
    Wait_queue &operator=(Wait_queue const &) = delete;
    ~Wait_queue() { pthread_cond_destroy(&changed); }
    int wait(Thread_state &thread, timespec const *deadline = nullptr, uint64_t signals = 0);
    // open wait中のIRQは同じ待機列と、対象スレッドの割込みだけで起こす。
    void wait_ipc(Thread_state &thread, uintptr_t irq, void (*receive)(void *), void *arg);
    void notify();
    void notify_thread(uint32_t tid);
};
}
