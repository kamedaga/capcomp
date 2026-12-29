#pragma once

#include "../task.h"
#include "wait_queue.h"
#include <l4/sys/semaphore>

namespace Capcomp {
struct Shared_futex {
    static constexpr size_t Max_waiters = 32;
    struct Waiter {
        size_t offset;
        uint32_t owner;
        uint32_t bits;
        uint32_t notifier;
        bool awakened;
    };
    struct State {
        uint32_t locked;
        Waiter waiters[Max_waiters];
    };
    static_assert(sizeof(State) <= Page_size, "共有待機表は1ページに収める");

    Wait_queue local;
    Local_dataspace page;
    // forkで別Taskに公開する時点で、待機slotごとの通知先を作る。
    std::array<L4Re::Util::Unique_cap<L4::Semaphore>, Max_waiters> semaphores;
    State &state() { return *reinterpret_cast<State *>(page.data); }
    bool ready() const { return semaphores[0].is_valid(); }
    size_t slots = Max_waiters;
    // 独立したTask間の通信ではfamily PIDの代わりに接続内の端点番号を使う。
    uint32_t owner_id = 0;
    long prepare(size_t count = Max_waiters);
};

// Processロック保持中に、signal・停止・終了で中断すべきnative待機を通知する。
void notify_shared_futex_interrupts();
long wait_semaphore(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore, l4_timeout_t timeout);
long wait_native_notification(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore);
long wait_shared_event(Thread_state &thread, Shared_futex &futex, uint32_t *sequence, uint32_t expected,
                       timespec const *deadline = nullptr);
void wake_shared_event(Process_family const *family, Shared_futex &futex);
}
