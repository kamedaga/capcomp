#pragma once

#include "../task.h"
#include <l4/sys/irq>
#include <atomic>

namespace Capcomp {
struct Epoll_watch;
class Wait_queue;
constexpr size_t Readiness_observers = 4;
using Readiness_caps = std::array<L4Re::Util::Unique_cap<L4::Irq>, Readiness_observers>;

// 共有実体ごとに、通知を受け取るTaskがslotを確保する。ポインタやcap selectorは共有しない。
struct Readiness_state {
    uint32_t observers[Readiness_observers];
    uint32_t pending[Readiness_observers];
};

class Readiness_source {
public:
    ~Readiness_source();
    void attach(Readiness_state &state) { shared = &state; }
    void attach(L4::Cap<L4::Irq> irq, uint32_t *pending = nullptr)
    {
        device = irq;
        device_pending = pending;
    }
    long prepare();
    void restore(Readiness_state &state, Readiness_caps received);
    long subscribe(std::shared_ptr<Epoll_watch> const &watch);
    void unsubscribe(Epoll_watch const *watch);
    long acquire_waiter(Wait_queue *queue);
    void release_waiter(Wait_queue *queue);
    void wake_pollers();
    void notify(uint32_t events = UINT32_MAX);
    void received();
    Readiness_caps const &capabilities() const { return irqs; }
private:
    Readiness_state *shared = nullptr;
    L4::Cap<L4::Irq> device;
    uint32_t *device_pending = nullptr;
    L4::Cap<L4::Irq> bound;
    Readiness_caps irqs;
    std::vector<std::weak_ptr<Epoll_watch>> watches;
    std::vector<Wait_queue *> pollers;
    size_t waiters = 0;
    // 監視者のいないローカルデバイスは通知時に Files を必要としない。
    std::atomic<bool> observed{false};
    size_t slot = Readiness_observers;
    uint64_t label = 0;
    bool published() const { return irqs[0].is_valid(); }
    long bind();
    long bind_irq(L4::Cap<L4::Irq> irq);
    void unbind();
    void queue_local(uint32_t events);
};

// 一時的な待機もepollと同じIRQ登録を共用する。
class Readiness_wait {
public:
    explicit Readiness_wait(Readiness_source &source, Wait_queue *queue = nullptr)
    : source(source), queue(queue) {}
    ~Readiness_wait() { if (active) source.release_waiter(queue); }
    Readiness_wait(Readiness_wait const &) = delete;
    Readiness_wait &operator=(Readiness_wait const &) = delete;
    long start();
    bool active = false;
private:
    Readiness_source &source;
    Wait_queue *queue;
};

constexpr uint32_t Ready_read = 1 | 0x40;
constexpr uint32_t Ready_write = 4 | 0x100;
constexpr uint32_t Ready_closed = 8 | 16 | 0x2000;

// 読取り専用のデバイス一覧は起動時に確定。明示的な監視解除はIN_IGNOREDを返す。
struct Directory_watch {
    Readiness_source readiness;
    std::vector<std::string> paths;
    std::vector<int> removed;
};
Readiness_source *readiness_source(File_description &file);
unsigned readiness_events(File_description &file);
unsigned poll_readiness(File_description &file, std::shared_ptr<File_ops> &busy);
long export_readiness(Readiness_source &source, Native_task &child, l4_cap_idx_t &first);
Readiness_caps import_readiness(l4_cap_idx_t first);
void finish_readiness_receiver();
}
