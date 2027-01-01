#pragma once

#include "entry_context.h"
#include "syscalls/wait_queue.h"
#include "fd_table.h"
#include "syscalls/identity.h"
#include <map>
#include "syscalls/seccomp.h"
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace Capcomp {
struct Address_space;
struct Fs_context;
struct Shared_pipe;
class Process_index;
struct Signal_endpoint;
struct Signal_source {
    uint32_t pid, uid;
    int32_t code;
};
struct Exec_image;
struct Child_task;
struct Native_task;
struct Signal_action {
    uint64_t handler = 0;
    uint64_t flags = 0;
    uint64_t restorer = 0;
    uint64_t mask = 0;
};
struct Signal_actions {
    std::array<Signal_action, 65> entries{};
};
struct Child_info {
    int32_t signo = 0;
    int32_t error = 0;
    int32_t code = 0;
    int32_t padding = 0;
    uint32_t pid = 0;
    uint32_t uid = 0;
    int32_t status = 0;
    int32_t padding2 = 0;
    uint64_t user_time = 0;
    uint64_t system_time = 0;
    unsigned char unused[80]{};
};
static_assert(sizeof(Child_info) == 128, "Linux x86-64のsiginfo配置と一致する必要があります。");

struct Syscall_counters {
    uint64_t calls = 0;
    uint64_t writes = 0;
    uint64_t cached_getpids = 0, cached_gettids = 0;
    uint64_t clones = 0;
    uint64_t waits = 0;
    uint64_t waitids = 0;
    uint64_t futexes = 0;
    uint64_t signals = 0;
    uint64_t opens = 0;
    uint64_t reads = 0;
    uint64_t closes = 0;
    uint64_t mmaps = 0;
    uint64_t munmaps = 0;
    uint64_t mmap_reuses = 0;
    uint64_t mmap_evictions = 0;
    uint64_t stats = 0;
    uint64_t seeks = 0;
    uint64_t preads = 0;
    uint64_t readvs = 0;
    uint64_t legacy_opens = 0;
    uint64_t mprotects = 0;
    uint64_t arch_prctls = 0;
    uint64_t tid_sets = 0;
    uint64_t writevs = 0;
    uint64_t ioctls = 0;

    void add(Syscall_counters const &other);
};

// Linuxのプロセス（thread group）。ジョブ制御のprocess groupとは別の単位。
// files/filesystemは起動時の既定参照。実行中のsyscallはThread_stateの参照を使う。
// VM・fd表・FSの共有指定を一つのboolへまとめない。
struct Process_state {
    uint64_t memlock[2] = {1ULL << 30, 1ULL << 30};
    unsigned nofile_hard = Nr_open;
    uint64_t nice_limit[2] = {};
    bool allow_realtime = false;
    Guest_identity identity;
    bool fork_child = false;
    uint32_t pid = 1;
    uint32_t external_parent_pid = 0; // プロセス表の起点だけに設定する。
    std::shared_ptr<Address_space> address_space;
    std::shared_ptr<Fd_table> files = std::make_shared<Fd_table>();
    std::shared_ptr<Fs_context> filesystem;
    // exit_thread が終了したスレッドの統計だけを一度ずつ加算する。
    Syscall_counters retired_counters;
    std::shared_ptr<Process_index> process_index;
    std::vector<std::shared_ptr<Child_task>> children;
    Wait_queue child_events;
    std::shared_ptr<Signal_actions> signal_actions = std::make_shared<Signal_actions>();
    std::vector<struct Thread_state *> threads;
    // Optional policy update, called under the state locks by the control thread.
    void (*sync_scheduling)(Thread_state &) = nullptr;
    std::shared_ptr<Signal_endpoint> signal_endpoint;
    uint64_t observed_terminal = 0;
    uint64_t observed_signal_generation = 0;
    bool stop_reported = false;
    uint64_t pending_signals = 0;
    std::map<unsigned, Signal_source> signal_sources;
    Child_info child_info;
    // CLONE_VM の子は親の終了後も転送先を保持する。Child_task から親への参照は弱参照。
    std::shared_ptr<Child_task> parent_record;
    bool group_exiting = false;
    bool stopped = false;
    bool fork_waiting = false;
    bool vfork_active = false;
    unsigned stop_signal = 0;
    int group_status = 0;
    int exit_status = 0;
    int termination_signal = 0;
    bool exited = false;
};

// Linux CAP_BLOCK_SUSPENDはEPOLLWAKEUP用のゲスト属性。L4の電源管理権限は持たない。
struct Suspend_cap {
    bool effective = false, permitted = false, inheritable = false;
};

// Task内の実行制御用。他スレッドからの観測はFilesとProcessの両方を保持する。
// Syscallにはロックを一時解放して行う処理も含む。Waitingは復帰前に必ず
// control_checkpointを通る待機、Parkedはその安全点で停止中の状態。
enum class Thread_phase { Guest, Syscall, Waiting, Parked, Exited };

// syscallの上書きはゲスト起動前に登録され、以降は不変。
inline bool override_getpid, override_gettid;

struct Scheduling_policy {
    static constexpr int Reset_on_fork = 0x40000000;
    int policy = 0, priority = 0;
    Scheduling_policy child() const { return policy & Reset_on_fork ? Scheduling_policy{} : *this; }
    int child_nice(int nice) const { return (policy & Reset_on_fork) && nice < 0 ? 0 : nice; }
};

struct Thread_state {
    Suspend_cap suspend;
    std::shared_ptr<Syscall_filter const> filter;
    explicit Thread_state(std::shared_ptr<Process_state> owner, uint32_t id = 1)
    : process(std::move(owner)), files(process->files), filesystem(process->filesystem), tid(id)
    {
        execution.thread = this;
    }
    // execution.threadが自分を指すため、オブジェクトを移動して参照を無効化しない。
    Thread_state(Thread_state const &) = delete;
    Thread_state &operator=(Thread_state const &) = delete;
    std::shared_ptr<Process_state> process;
    // CLONE_THREADでもFILES/FS共有は別指定なので、group所属だけで共有を強制しない。
    std::shared_ptr<Fd_table> files;
    std::shared_ptr<Fs_context> filesystem;
    uint32_t tid;
    int nice = 0;
    Scheduling_policy scheduling_policy;
    bool no_new_privs = false;
    uint64_t timer_slack = 50000;
    uint64_t scheduling_revision = 0;
    uint32_t scheduling_group = 0; // Opaque to the Linux layer.
    int inherited_nice = 19;
    static constexpr unsigned Default_quantum_us = 3000;
    unsigned scheduled_quantum_us = Default_quantum_us;
    std::array<char, 16> comm{};
    // native IPCやTLSの途中では破棄しない。停止用IPと、その前の復帰先をスレッド別に保持する。
    uintptr_t native_thread = 0;
    uintptr_t parked_ip = 0;
    // 別の CPU が Files や Process の下で終了を調べる間にも、本人は入口を通過できる。
    std::atomic<Thread_phase> phase{Thread_phase::Guest};
    bool exited() const { return phase == Thread_phase::Exited; }
    std::pair<std::string, std::string> creation_xattr;
    uintptr_t clear_child_tid = 0;
    uintptr_t retiring_stack_page = 0;
    std::weak_ptr<struct Memory_backing> retiring_stack;
    uint64_t signal_mask = 0;
    uintptr_t signal_stack = 0;
    size_t signal_stack_size = 0;
    uint64_t pending_signals = 0;
    std::map<unsigned, Signal_source> signal_sources;
    std::vector<uintptr_t> signal_frames;
    bool restore_signal_mask = false;
    uint64_t saved_signal_mask = 0;
    Syscall_counters counters;
    int exit_status = 0;
    Execution_context execution;
    std::shared_ptr<Exec_image> next_image;

    // 時刻取得でも停止要求や保留中のsignalがあれば通常入口に戻す。
    bool time_entry_enabled = false;

    void refresh_id_cache()
    {
        // pendingがmasked/defaultでも保守的に通常経路へ戻す。配送条件の二重実装を避ける。
        // 呼出元は起動前か状態ロック内。別Threadの入口による読出しとはatomicに同期する。
        bool running = !exited() && !process->group_exiting && !process->stopped
            && !process->fork_waiting && !process->pending_signals && !pending_signals;
        __atomic_store_n(&time_entry_enabled, running, __ATOMIC_RELEASE);
        bool can_use_cache = running && !filter;
        uintptr_t pid = can_use_cache && !override_getpid ? process->pid : 0;
        uintptr_t id = can_use_cache && !override_gettid ? tid : 0;
        __atomic_store_n(&execution.anchor[8], id, __ATOMIC_RELEASE);
        __atomic_store_n(&execution.anchor[4], pid, __ATOMIC_RELEASE);
    }

    void collect_cached_calls()
    {
        // 入口アセンブリが所有する値は、このスレッド自身が回収する。
        counters.calls += execution.anchor[5] + execution.anchor[9];
        counters.cached_gettids += execution.anchor[9];
        execution.anchor[9] = 0;
        counters.cached_getpids += execution.anchor[5];
        execution.anchor[5] = 0;
    }
};
}
