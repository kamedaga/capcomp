#pragma once
#include "identity.h"
#include "../id_table.h"
#include <array>
#include <cstddef>
#include "../../include/process_ids.h"

namespace Capcomp {
struct Job_record {
    enum {
        Running = 1,
        Stopped = 2,
    };
    uint32_t pid = 0;
    uint32_t group = 0;
    uint32_t session = 0;
    uint32_t state = Running;
    uint32_t stop_signal = 0;
    uint64_t stops = 0;
    uint64_t continues = 0;
};

// Task 内のポインタや capability は含めない。view は Process_index が確定した状態の写し。
struct Process_snapshot {
    Job_record job{};
    Process_view view{};
    uint64_t owner_instance = 0;
    Ids uid{}, gid{};
    std::array<char, 16> comm{};
};

// 起点 Task の state lock 下でのみ書く。子には capcomp_events を R で渡す。
struct Family_events {
    struct alignas(128) Slot {
        uint32_t sequence = 0;
        uint64_t notifications = 0;
        Process_snapshot value{};
        void publish(Process_snapshot const &info);
        Process_snapshot snapshot() const;
    };
    using Table = Id_table<Slot>;
    // 0 は端末なし。上位から SID、PGID、通知世代、poll 用の読み取り可否。
    uint64_t terminal_event = 0;
    uint64_t terminal() const { return __atomic_load_n(&terminal_event, __ATOMIC_ACQUIRE); }

    bool terminal_readable() const { return terminal() & 1; }
    void publish_terminal(uint32_t session, uint32_t foreground, bool readable, bool wake)
    {
        uint64_t generation = ((terminal() & ~1ULL) + (wake ? 2 : 0)) & ((1ULL << 20) - 1);
        uint64_t event = (uint64_t(session) << 42) | (uint64_t(foreground) << 20) | generation | readable;
        __atomic_store_n(&terminal_event, event, __ATOMIC_RELEASE);
    }
    int foreground(uint32_t session) const
    {
        auto event = terminal();
        return session && session == (event >> 42) ? int((event >> 20) & (Id_limit - 1)) : -1;
    }

    alignas(Table::Page) Table table;
    Process_snapshot process(uint32_t pid) const;
    Process_view lookup(uint32_t id) const;
    Job_record read(uint32_t pid) const { return process(pid).job; }
    uint64_t generation(uint32_t pid) const
    {
        auto slot = table.find(pid);
        return slot ? __atomic_load_n(&slot->notifications, __ATOMIC_ACQUIRE) : 0;
    }
};
}
