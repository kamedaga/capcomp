#pragma once

#include "guest.h"
#include "local_dataspace.h"
#include "shared_object_lock.h"
#include "extension.h"
#include "syscalls/process_index.h"
#include <l4/re/util/unique_cap>
#include <l4/sys/factory>
#include <l4/sys/thread>
#include <l4/sys/ipc_gate>

namespace Capcomp {
// ローカルの一時写像とCapabilityの寿命をまとめ、失敗経路でも回収する。
bool same_object(L4::Cap<void> first, L4::Cap<void> second);

struct Shared_offset {
    struct Value {
        uint32_t locked;
        uint32_t flags;
        size_t offset;
    };
    Local_dataspace page;
    Value &value() { return *reinterpret_cast<Value *>(page.data); }
};
// fd表が別でもopen file descriptionの位置は共有する。readv全体を一つの更新にする。
class Position_lock {
    std::unique_lock<std::mutex> local;
    Shared_object_lock<uint32_t> shared;
    bool acquired = false;
public:
    explicit Position_lock(File_description &file, Thread_state *thread = nullptr);
    explicit operator bool() const { return acquired; }
};
// fork中だけ必要な初期配置。外部の作成元には子の監視・終了状態を渡さない。
struct Task_setup {
    Module_settings settings = module_settings();
    std::vector<l4re_env_cap_entry_t> installed;
    // 外部で初期配置を確定した場合、親からは実行モジュールだけを補う。
    bool inherit_named = true;
    unsigned ready_timeout_seconds = 5;
    bool inherit_suspend = true;
    Signal_grant signal_grant = Signal_grant::Inherit;
    uint32_t signal_uid = 0;
};

struct Task_provider {
    virtual ~Task_provider() = default;
    virtual long create(uint32_t pid, L4::Cap<L4::Task> slot, Task_setup &setup) = 0;
};

struct Shared_pipe;
struct Shared_futex;
struct Socket_pair;

// 監視元だけが子に渡したオブジェクトを記録する。fd 自体の参照は保持しない。
struct Task_resources {
    struct Pipe_end { std::shared_ptr<Shared_pipe> pipe; uint64_t token; };
    struct Socket_owner { std::shared_ptr<Socket_pair> socket; uint32_t owner; };
    struct Futex_owner { std::shared_ptr<Shared_futex> futex; uint32_t owner; };
    std::vector<Pipe_end> pipes;
    std::vector<Socket_owner> sockets;
    std::vector<Futex_owner> futexes;
    void track_pipe(std::shared_ptr<Shared_pipe> const &pipe, uint64_t token);
    void retire();
};

// 別 Task へ fork したときだけ確保し、native 側の停止時点で破棄する。
struct Native_task {
    explicit Native_task(uint32_t pid, std::shared_ptr<Process_index> process_index,
                         std::unique_ptr<Task_provider> provider)
    : pid(pid), process_index(std::move(process_index)), provider(std::move(provider)) {}
    ~Native_task();
    uint32_t const pid;
    std::shared_ptr<Process_index> process_index;
    std::unique_ptr<Task_provider> provider;
    l4_cap_idx_t next_cap = 0x20000;
    L4Re::Util::Unique_del_cap<L4::Task> task;
    L4Re::Util::Unique_del_cap<L4::Thread> thread;
    L4Re::Util::Unique_del_cap<L4Re::Rm> rm;
    L4Re::Util::Unique_del_cap<L4::Ipc_gate> parent, index_gate;
    Signal_endpoint signal_endpoint;
    std::vector<std::unique_ptr<Local_dataspace>> storage;
    std::vector<l4re_env_cap_entry_t> named_caps;
    // capの供給元は保持するが、Linuxの開いた端点として数えてEOFを妨げてはいけない。
    struct Inherited_file {
        std::shared_ptr<File_object> object;
        std::shared_ptr<Shared_offset> offset;
    };
    std::vector<Inherited_file> inherited_files;
    std::shared_ptr<Task_resources> resources = std::make_shared<Task_resources>();
    long create(L4::Cap<L4Re::Mem_alloc> memory, L4::Cap<L4::Thread> receiver, Task_setup &setup);
    long map_cap(L4::Cap<void> source, l4_cap_idx_t destination, L4_cap_fpage_rights rights);
    enum Transfer { Map, Grant, Gate_server };
    long add_cap(L4::Cap<void> source, L4_cap_fpage_rights rights, l4_cap_idx_t *destination,
                 Transfer transfer = Map);
    long add_named(char const *name, L4::Cap<void> source, L4_cap_fpage_rights rights);
    long prepare_start(L4::Cap<L4Re::Mem_alloc> memory);
    long start();
private:
    uintptr_t entry = 0, initial_sp = 0;
};

// wait が回収する Linux の子プロセス記録。共有 VM の子と養子は native を所有しない。
struct Child_task {
    ~Child_task();
    void stop();
    std::unique_ptr<Native_task> native;
    uint32_t pid = 0;
    enum Phase { Starting, Running, Zombie, Reaped, Failed } phase = Starting;
    bool ready() const { return phase != Starting && phase != Failed; }
    bool exited() const { return phase == Zombie || phase == Reaped; }
    // Linux の親と native Task の監視元は、孤児の引き継ぎ後には一致しない。
    std::weak_ptr<Process_state> parent;
    bool adopted = false;
    uint32_t forwarded_by = 0;
    uint32_t parent_pid() const;

    bool clone_child = false;
    bool vfork = false;
    bool vfork_done = false;
    int status = 0;
    int termination_signal = 0;
    uint64_t seen_stops = 0;
    uint64_t seen_continues = 0;
    uint64_t notified_stops = 0;
    uint64_t notified_continues = 0;
    uint32_t group = 1;
    // 未処理のfile EOF faultをSIGSEGVと区別するための、子から更新される互換性用情報。
    std::vector<File_fault_range> file_faults;
};

constexpr long Fork_ready_protocol = 0x5a43;
constexpr long Guest_exit_protocol = 0x5a44;
constexpr long Adopt_protocol = 0x5a45;
constexpr long Forward_exit_protocol = 0x5a46;
constexpr long File_fault_protocol = 0x5a47;
constexpr long Vfork_done_protocol = 0x5a48;
long clone_process(Thread_state &thread, Registers const &registers, std::unique_ptr<Task_provider> provider = {});
long wait_child(Thread_state &thread, Registers const &registers);
int restore_fork_child();
}
