#pragma once

#include "futex.h"
#include "pipe.h"

namespace Capcomp {
constexpr size_t Eventfd_waiters = 8;
constexpr size_t Eventfd_caps = 1 + Eventfd_waiters + Readiness_observers;

// eventfd専用のDataspaceに値・状態flag・待機表をまとめる。
struct Event_fd {
    struct Counter {
        uint64_t magic;
        uint64_t value;
        uint32_t sequence;
        uint32_t flags;
        uint32_t next_owner;
        uint32_t semaphore_mode;
        Readiness_state readiness;
    };
    Shared_futex event;
    Readiness_source readiness;
    Counter &counter();
    void notify(uint32_t events = UINT32_MAX);
    long publish();
};

long create_eventfd(Thread_state &thread, Registers const &r);
long transfer_eventfd(Thread_state &thread, File_description &file, Io_vector const *vectors,
                      size_t count, size_t total, bool write);
unsigned eventfd_events(File_description &file);
long snapshot_eventfd(Event_fd &event, Native_task &child, l4_cap_idx_t &slot);
std::shared_ptr<Event_fd> import_eventfd(L4Re::Util::Unique_cap<L4Re::Dataspace> page,
                          std::array<L4Re::Util::Unique_cap<L4::Semaphore>, Eventfd_waiters> semaphores, Readiness_caps irqs);
}
