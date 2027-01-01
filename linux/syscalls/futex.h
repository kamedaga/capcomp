#pragma once

#include "../task.h"
#include "../shared_directory.h"
#include "wait_queue.h"
#include <l4/sys/semaphore>
#include <atomic>
#include <mutex>

namespace Capcomp {
// 待機先の番地は REQUEUE で変わる。待機者と一緒に移動できる通知先を持つ。
class Futex_wait {
    std::mutex mutex;
    pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
    bool awakened = false;
public:
    Futex_wait() = default;
    Futex_wait(Futex_wait const &) = delete;
    ~Futex_wait() { pthread_cond_destroy(&changed); }
    int wait(Thread_state &thread, timespec const *deadline);
    // 通常の起床と起床済み判定は対象の bucket を保持して行う。
    bool woken() const { return awakened; }
    void wake();
    void interrupt();
};

// IPC で渡すのは最初の通知先と、この共有実体だけの名前空間。
using Futex_caps = std::array<L4Re::Util::Unique_cap<void>, 2>;
constexpr size_t Futex_cap_count = std::tuple_size_v<Futex_caps>;

struct Shared_futex {
    struct Waiter {
        size_t offset;
        uint32_t owner;
        uint32_t bits;
        uint32_t notifier;
        bool awakened;
    };
    struct State {
        uint32_t locked;
        uint32_t next_owner;
        uint32_t extent;
        Waiter first;
    };

    Wait_queue local;
    Local_dataspace page;
    Futex_caps notifications;
    State &state() { return *reinterpret_cast<State *>(page.data); }
    bool ready() const { return notifications[1].is_valid(); }
    L4::Cap<L4::Semaphore> first() const { return L4::cap_cast<L4::Semaphore>(notifications[0].get()); }
    L4::Cap<L4Re::Namespace> directory() const { return L4::cap_cast<L4Re::Namespace>(notifications[1].get()); }

    // 待機表のページと通知先を必要時だけ取得する。共有領域にはローカルの
    // ポインタや Capability 番号を置かない。
    Shared_pages<Waiter> pages;
    std::vector<L4Re::Util::Unique_cap<L4::Semaphore>> signals;
    long map_waiters(size_t count, bool create);
    Waiter &waiter(size_t slot);
    long notification(size_t slot, bool create, L4::Cap<L4::Semaphore> &out);
    // 所有者は待機表内の番号。ソケットだけは同じ接続の端点番号を使用する。
    uint32_t owner_id = 0;
    bool wake_pending = false;
    uint32_t allocate_owner();
    bool retire(uint32_t owner);
    long prepare();
};

// Processロック保持中に、signal・停止・終了で中断すべきnative待機を通知する。
void notify_futex_interrupts();
long wait_semaphore(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore, l4_timeout_t timeout);
long wait_native_notification(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore);
long wait_local_event(Thread_state &thread, uint32_t *sequence, uint32_t expected,
                      std::atomic<bool> const &published);
void wake_local_event(uint32_t *sequence);
long wait_shared_event(Thread_state &thread, std::shared_ptr<Shared_futex> const &shared, uint32_t *sequence, uint32_t expected,
                       timespec const *deadline = nullptr);
void wake_shared_event(std::shared_ptr<Shared_futex> const &shared);
}
