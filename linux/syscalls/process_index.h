#pragma once
#include "signal_route.h"
#include "../../include/id_allocator.h"
#include "job_control.h"
#include "../local_dataspace.h"
#include <l4/sys/thread>
#include <l4/sys/ipc_gate>
#include <map>
#include <memory>

namespace Capcomp {
struct Child_task;
struct Native_task;

// 既存の child_receiver が子孫の状態変更を受け取る。表は起点 Task の私有メモリ。
// 直接の子と養子は Child_task を参照し、別 Task の親からは表示用の情報だけを受ける。
class Process_index {
    struct Entry {
        uint32_t branch;
        Process_view view;
        std::weak_ptr<Child_task> child;
        Process_view read() const;
    };
    // 同じ L4 Task の CLONE_VM では窓口を共有する。別 Task には Owner を作らない。
    struct Owner {
        Id_allocator ids;
        // 生成中の予約と native Task の寿命は wait の記録から独立している。
        std::map<uint32_t, uint32_t> reservations, tasks;
        std::map<uint32_t, Entry> entries;
        Signal_routes signals;
        Job_control jobs;
    };
    Local_dataspace publication;
    std::unique_ptr<Owner> local;
    L4::Cap<L4::Ipc_gate> gate;
    enum Operation : unsigned { Start = 1, Exit, Reap, Add_thread, Drop_thread, Allocate_id, Release_id };
    long reserve(uint32_t branch, Id_kind kind, uint32_t requested);
    bool update(uint32_t branch, Operation op, uint32_t id, uint32_t parent);
    void report(Operation op, uint32_t id, uint32_t parent = 0);
    void call(Operation op, uint32_t id, uint32_t parent) const;
public:
    static constexpr uintptr_t Label = 1UL << 28;
    long start_root(Process_state const &process);
    long attach_reader();
    long grant_reader(Native_task &child, L4::Cap<L4::Thread> receiver) const;
    Family_events const &events() const { return *reinterpret_cast<Family_events const *>(publication.data); }
    bool is_root() const { return bool(local); }
    Signal_routes &signals() { return local->signals; }
    Job_control &jobs() { return local->jobs; }
    long allocate_id(Id_kind kind, uint32_t requested = 0);
    void release_id(uint32_t id) { report(Release_id, id); }
    void start(std::shared_ptr<Child_task> const &child);
    bool adopt(std::shared_ptr<Child_task> const &child);
    void exit(uint32_t pid);
    void reap(uint32_t pid);
    void add_thread(uint32_t id, uint32_t pid) { report(Add_thread, id, pid); }
    void drop_thread(uint32_t id) { report(Drop_thread, id); }
    void drop_branch(uint32_t pid);
    Process_view lookup(uint32_t id) const;
    void reply(uint32_t branch, l4_msgtag_t tag, l4_umword_t const *words);
};
}
