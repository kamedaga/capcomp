#pragma once

#include "guest.h"
#include "extension.h"
#include "syscalls/control_state.h"
#include <l4/re/util/unique_cap>
#include <l4/sys/factory>
#include <l4/sys/thread>
#include <l4/sys/ipc_gate>

namespace Capcomp {
// ローカルの一時写像とCapabilityの寿命をまとめ、失敗経路でも回収する。
bool same_object(L4::Cap<void> first, L4::Cap<void> second);

struct Local_dataspace {
    ~Local_dataspace();
    L4Re::Util::Unique_cap<L4Re::Dataspace> cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    unsigned char *data = nullptr;
    size_t size = 0;
    long allocate(size_t bytes, L4::Cap<L4Re::Mem_alloc> allocator);
    long attach(size_t bytes, L4Re::Rm::Flags flags, size_t offset = 0);
    long detach();
};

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
    std::lock_guard<std::mutex> local;
    Shared_offset *shared;
public:
    explicit Position_lock(File_description &file)
    : local(file.position_mutex), shared(file.shared_offset.get())
    {
        if (shared)
            while (__atomic_exchange_n(&shared->value().locked, 1, __ATOMIC_ACQUIRE))
                asm volatile("pause");
    }
    ~Position_lock() { if (shared) __atomic_store_n(&shared->value().locked, 0, __ATOMIC_RELEASE); }
};
struct Process_family {
    // 先頭2ページはguest終了とnative Task停止のbitmap。後続は家族内の制御状態。
    static constexpr size_t Bytes = 2 * Page_size + ((sizeof(Family_control) + Page_size - 1) & ~(Page_size - 1));
    Local_dataspace ids;
    uint32_t observed_terminal = 0, observed_death = 0;
    L4::Cap<L4Re::Mem_alloc> memory;
    // The allocator never reuses IDs. The first bitmap tracks guest exit,
    // independently of native Task teardown on the second page.
    bool active_id(uint32_t id)
    {
        auto words = reinterpret_cast<uint32_t *>(ids.data);
        return id >= control().processes[0].pid && id < __atomic_load_n(words, __ATOMIC_ACQUIRE)
            && !(__atomic_load_n(words + 1 + id / 32, __ATOMIC_ACQUIRE) & (1u << (id % 32)));
    }
    void retire_id(uint32_t id)
    {
        auto bits = reinterpret_cast<uint32_t *>(ids.data) + 1;
        __atomic_fetch_or(bits + id / 32, 1u << (id % 32), __ATOMIC_RELEASE);
    }
    bool task_dead(uint32_t pid) const;
    void mark_task_dead(uint32_t pid);
    Family_control &control() { return *reinterpret_cast<Family_control *>(ids.data + 2 * Page_size); }
};

// fork中だけ必要な初期配置。外部の作成元には子の監視・終了状態を渡さない。
struct Task_setup {
    Module_settings settings = module_settings();
    std::vector<l4re_env_cap_entry_t> installed;
    // 外部で初期配置を確定した場合、親からは実行モジュールだけを補う。
    bool inherit_named = true;
    unsigned ready_timeout_seconds = 5;
    bool inherit_suspend = true;
};

struct Task_provider {
    virtual ~Task_provider() = default;
    virtual long create(uint32_t pid, L4::Cap<L4::Task> slot, Task_setup &setup) = 0;
};

// 別 Task へ fork したときだけ確保し、native 側の停止時点で破棄する。
struct Native_task {
    explicit Native_task(uint32_t pid, std::shared_ptr<Process_family> family,
                         std::unique_ptr<Task_provider> provider)
    : pid(pid), family(std::move(family)), provider(std::move(provider)) {}
    ~Native_task();
    uint32_t const pid;
    std::shared_ptr<Process_family> family;
    std::unique_ptr<Task_provider> provider;
    l4_cap_idx_t next_cap = 0x20000;
    L4Re::Util::Unique_del_cap<L4::Task> task;
    L4Re::Util::Unique_del_cap<L4::Thread> thread;
    L4Re::Util::Unique_del_cap<L4Re::Rm> rm;
    L4Re::Util::Unique_del_cap<L4::Ipc_gate> parent;
    std::vector<std::unique_ptr<Local_dataspace>> storage;
    std::vector<l4re_env_cap_entry_t> named_caps;
    // capの供給元は保持するが、Linuxの開いた端点として数えてEOFを妨げてはいけない。
    struct Inherited_file {
        std::shared_ptr<File_object> object;
        std::shared_ptr<Shared_offset> offset;
    };
    std::vector<Inherited_file> inherited_files;
    long create(L4::Cap<L4Re::Mem_alloc> memory, L4::Cap<L4::Thread> receiver, Task_setup &setup);
    long map_cap(L4::Cap<void> source, l4_cap_idx_t destination, L4_cap_fpage_rights rights);
    long add_cap(L4::Cap<void> source, L4_cap_fpage_rights rights, l4_cap_idx_t *destination);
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
    bool ready = false;
    bool exited = false;
    bool clone_child = false;
    bool vfork = false;
    bool vfork_done = false;
    bool indirect = false;
    std::weak_ptr<Process_state> local_process;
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
