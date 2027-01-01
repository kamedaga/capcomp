#pragma once
#include "process_snapshot.h"
#include <l4/re/util/unique_cap>
#include <l4/sys/ipc_gate>
#include <map>

namespace Capcomp {
struct Process_state;
class Process_index;
struct Thread_state;
struct Registers;

// 新しい L4 Task にだけ発行する Android の権限。Linux の fork は親の範囲を継承する。
enum class Signal_grant : uint32_t { Inherit, Application, Manager };

struct Signal_endpoint {
    L4::Cap<L4::Ipc_gate> gate;
    L4Re::Util::Unique_cap<L4::Ipc_gate> received;
};

class Signal_routes {
    struct Route {
        L4Re::Util::Unique_del_cap<L4::Ipc_gate> gate;
        uint32_t creator = 0;
        uint64_t creator_instance = 0, scope = 0;
        bool manager = false;
        Ids uid{};
        Process_snapshot info{};
        void publish() const { slot->publish(info); }
        Family_events::Slot *slot = nullptr;
        // (宛先 TID, signal) ごとに最初の送信元を保持。TID 0 はプロセス宛。
        struct Source { uint32_t pid, uid; int32_t code; };
        std::map<uint64_t, Source> pending;
        bool permits(Route const &to, unsigned signal) const;
    };
    std::map<uint32_t, Route> routes;
    uint64_t next_instance = 1;
    Family_events *events = nullptr;
    Route *reserve(uint32_t pid);
    long dispatch(Process_index const &index, uint32_t sender, l4_umword_t const *in,
                  l4_umword_t *out, L4::Cap<L4::Ipc_gate> &grant);
    long deliver(Process_index const &index, Route const *source, int32_t target, unsigned signal,
                 uint32_t tid, uint32_t group, uint32_t session);
public:
    static constexpr uintptr_t Label = 1UL << 29;
    void initialize(Family_events &page, Process_state const &root, Job_record const &job);
    void publish_job(Job_record const &job);
    bool reserved_by(uint32_t pid, uint32_t parent) const;
    void publish_view(uint32_t pid, Process_view view);
    void add_thread(uint32_t tid, uint32_t pid);
    void revoke(uint32_t pid);
    void remove(uint32_t pid);
    void drop_thread(uint32_t tid);
    void terminal(Process_index const &index, unsigned signal, uint32_t group, uint32_t session);
    void reply(Process_index const &index, uint32_t sender, l4_msgtag_t tag, l4_umword_t const *words);
    static long call(Process_state const &sender, unsigned op, uint64_t a = 0, uint64_t b = 0,
                     uint64_t c = 0, Signal_endpoint *endpoint = nullptr, l4_umword_t *reply = nullptr,
                     std::array<char, 16> const *comm = nullptr);
};

long grant_signals(Thread_state &parent, uint32_t pid, Signal_endpoint &endpoint,
                   bool new_task, Signal_grant grant = Signal_grant::Inherit, uint32_t uid = 0);
void cancel_signals(Process_state &parent, uint32_t pid);
void publish_identity(Process_state &process, bool group);
void publish_comm(Thread_state const &thread);
uint64_t receive_signals(Process_state &process);
}
