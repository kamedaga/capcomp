#pragma once

#include "elf_image.h"
#include "local_pages.h"
#include "syscalls/syscalls.h"
#include "state.h"
#include "device.h"
#include "mapping_layout.h"
#include "guest_access.h"
#include "vm_profile.h"
#include <l4/re/dataspace>
#include <l4/re/rm>
#include <l4/re/mem_alloc>
#include <l4/re/namespace>
#include <l4/re/util/unique_cap>
#include <l4/sys/vcon>
#include <l4/sys/semaphore>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace Capcomp {

constexpr size_t Page_size = 4096;
// 小さなファイル写像まで個別のDataspaceにすると、動的リンク時にRMのcap枠を使い切る。
constexpr size_t Large_file_mapping = 512 * 1024;
constexpr size_t Stack_size = 128 * 1024;
constexpr uintptr_t Stack_address = 0x70000000;
constexpr unsigned Syscall_limit = CAPCOMP_IBT_COUNT;
constexpr uintptr_t Mmap_start = 0x60000000;
constexpr uintptr_t Lowest_mmap_start = 0x30000000;
constexpr uintptr_t Mmap_end = 0x68000000;
// 大きな仮想予約は低位TLS領域から分離する。
constexpr uintptr_t Mmap_large_start = 0x1000000000ULL;
// 16 GiB 境界への配置で一時的に倍の範囲を予約しても、既存の写像と共存できるようにする。
constexpr uintptr_t Mmap_large_end = Mmap_large_start + (256ULL << 30);
constexpr uintptr_t User_address_end = 0x0000800000000000;

// 初期ELF・スタック・trampolineのロード用。実行中のmmapは下の予約・実体・区間で管理する。
// aliasは準備中だけ書込み可能にし、実行前に外してW^Xを保つ。
class Region {
public:
    Region(uintptr_t address, size_t size, unsigned elf_flags);
    ~Region();
    Region(Region const &) = delete;
    Region &operator=(Region const &) = delete;
    void create();
    void publish();
    long reserve();
    long try_create(L4::Cap<L4Re::Mem_alloc> allocator, bool reserve_address = true);
    long try_publish();
    L4::Cap<L4Re::Dataspace> dataspace() const { return _dataspace.get(); }
    long import(L4Re::Util::Unique_cap<L4Re::Dataspace> dataspace);
    uintptr_t address;
    size_t size;
    unsigned elf_flags;
    std::vector<bool> locked_pages;
    unsigned char *alias = nullptr;
private:
    long attach_visible(bool lazy = false);
    L4Re::Util::Unique_cap<L4Re::Dataspace> _dataspace;
    bool _reserved = false;
    bool _attached = false;
};

// fdまたはnamespaceのcacheが実体を参照している間は、写像とCapabilityを保持する。
// ディレクトリの列挙結果はopenごとに分け、属性は同じinodeで共有する。
struct Ram_attributes {
    uint32_t mode = 0;
    uint32_t uid = UINT32_MAX, gid = UINT32_MAX;
    std::map<std::string, std::string> xattrs;
};

struct File_object {
    enum class Kind {
        Regular,
        Console,
        Input,
        Pipe_read,
        Pipe_write,
        Temporary,
        Socket,
        Memfd,
        Eventfd,
        Epoll,
        Drm, Evdev,
        Timer, Inotify,
        Directory, Random, Null, Timer_slack,
        Detached, External,
    };
    ~File_object();
    File_object() = default;
    File_object(File_object const &) = delete;
    File_object &operator=(File_object const &) = delete;
    Kind kind = Kind::Regular;
    uint64_t modify_time = 0;
    std::vector<std::string> directory_entries;
    uint8_t entry_type = 8; // DT_REG
    bool terminal = false;
    bool named_file = false;
    // 子に渡されたfdは、子の公開namespaceで開いたとは限らない。
    bool local_immutable = false;
    // ディレクトリの相対参照と、unlink 後も開いている RAM ファイルの名前。
    std::string path;
    std::shared_ptr<Ram_attributes> ram_attrs;
    L4Re::Util::Unique_cap<L4Re::Dataspace> dataspace;
    L4::Cap<L4::Vcon> console;
    L4Re::Util::Unique_cap<L4::Vcon> owned_console;
    void own_console(L4Re::Util::Unique_cap<L4::Vcon> cap)
    {
        owned_console = std::move(cap);
        console = owned_console.get();
    }
    unsigned char *data = nullptr;
    size_t size = 0;
    uint64_t inode = 0;
    std::shared_ptr<struct Memory_backing> shared_backing;
    std::shared_ptr<struct Event_fd> eventfd;
    std::shared_ptr<struct Netlink> netlink;
    std::shared_ptr<struct Epoll_set> epoll;
    struct Evdev *evdev = nullptr;
    std::shared_ptr<struct Drm_file> drm;
    std::shared_ptr<File_ops> ops;
    std::shared_ptr<struct Timer_fd> timer;
    std::shared_ptr<struct Directory_watch> inotify;
    std::shared_ptr<Shared_pipe> pipe;
    std::shared_ptr<struct Socket_pair> socket;
    std::shared_ptr<struct Unix_socket> unix_socket;
    unsigned socket_side = 0;
    std::shared_ptr<struct Temporary_storage> temporary;
    size_t temporary_index = 0;
};

struct Registers {
    uint64_t rax;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t r10;
    uint64_t r8;
    uint64_t r9;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rcx;
    uint64_t r11;
    uint64_t flags;
};
static_assert(sizeof(Registers) == CAPCOMP_REGISTERS_SIZE, "アセンブリの保存フレームと一致する必要があります。");
static_assert(offsetof(Registers, rcx) == 104, "RCXの復元位置と一致する必要があります。");
static_assert(offsetof(Registers, flags) == 120, "フラグの復元位置と一致する必要があります。");

// clone・fork・シグナルフレームには常に完全なFXSAVE64形式を渡す。
void copy_guest_fx(void *destination, Execution_context const &execution, Registers const &r);

struct Commit_charge {
    L4Re::Util::Unique_cap<L4::Factory> token;
    size_t available = 0;
    bool inherited = false;
};
using Reservation = std::shared_ptr<Commit_charge>;
struct Memory_slab;
using Memory_slabs = std::array<std::shared_ptr<Memory_slab>, 64>;
struct Memory_slab {
    // 予約を所有するのは各写像。空のslabを保持してもquotaを消費しない。
    std::weak_ptr<Commit_charge> current;
    long reserve(size_t bytes, Reservation &charge);
    static constexpr size_t Small_bytes = 1024 * 1024;
    // 大きなprivate写像には、必要なページだけを確保する。
    static constexpr size_t Large_bytes = 32 * Small_bytes;
    size_t size = 0;
    L4Re::Util::Unique_cap<L4Re::Dataspace> cap;
    // pool破棄後もleaseが実体を保持できるよう、poolへの参照は所有しない。
    std::weak_ptr<Memory_slabs> pool;
    // forkで子に渡した実体は通常のpoolに入らず、ページの寿命も子が管理する。
    bool sparse() const { return size > Small_bytes && !pool.expired(); }
    // 全ての空きページが新規か、clear済みの場合だけ再ゼロ化を省略できる。
    bool clean_free_pages = true;
    bool take(size_t bytes, size_t &offset);
    void release(size_t offset, size_t bytes);
    bool empty() const;
private:
    // ページ単位の固定bitmapなら、解放経路で管理用メモリを追加確保せずに済む。
    std::array<uint64_t, Large_bytes / Page_size / 64> _used{};
};

class Dataspace_pool;
struct Shared_futex;
struct Memory_backing {
    std::unique_ptr<Local_pages> local;
    ~Memory_backing();
    Reservation reservation;
    size_t size = 0;
    bool file = false;
    bool read_only = false;
    // 不変ファイルから直接準備した実行コードだけに付ける。0は再利用不可。
    uint64_t code_inode = 0;
    bool memfd = false;
    bool memfd_published = false;
    bool delegated_file = false;
    std::shared_ptr<File_mapping> mapped_file;
    // memfd の確保容量。size は mmap や fork に見せる論理長のページ丸め。
    size_t memfd_capacity = 0;
    // vforkへ渡した実体は、別Taskの写像をこの管理表だけでは把握できない。
    bool externally_shared = false;
    bool cow = false;
    // 未共有の匿名1ページだけは予約済みarenaへ直接mapする。fork前にRMへ移す。
    bool direct_page = false;
    // MAP_SHAREDの実体と待機表は同じ範囲のTaskへ委譲する。
    std::shared_ptr<Shared_futex> shared_futex;
    L4Re::Util::Unique_cap<L4::Semaphore> change_notification;
    L4Re::Util::Unique_cap<L4Re::Dataspace> cap;
    // 部分munmap後も、残った区間がある間は割当全体を保持する。生きたページを再利用しない。
    std::shared_ptr<Memory_slab> slab;
    size_t pool_offset = 0;
    L4::Cap<L4Re::Dataspace> dataspace() const { return slab ? slab->cap.get() : cap.get(); }
    bool try_file_cow(L4::Cap<L4Re::Mem_alloc> memory, L4::Cap<L4Re::Dataspace> source,
                      size_t offset, size_t bytes, bool parallel);
    long create(size_t bytes, L4::Cap<L4Re::Mem_alloc> memory,
                unsigned char const *source = nullptr, size_t source_size = 0,
                Dataspace_pool *pool = nullptr, bool *reused = nullptr,
                bool parallel = false);
private:
    long populate(L4::Cap<L4Re::Mem_alloc> memory, unsigned char const *source,
                  size_t source_size, uintptr_t area);
};
using Guest_mapping = Mapping_span<Memory_backing>;

class Dataspace_pool {
public:
    Dataspace_pool() = default;
    Dataspace_pool(Dataspace_pool const &) = delete;
    Dataspace_pool &operator=(Dataspace_pool const &) = delete;
    ~Dataspace_pool();
    static constexpr size_t Max_allocation = Memory_slab::Large_bytes / 4;
    // 空のslabの保持は1 MiBまで。使用中の実体はallocatorのquota内で増やせる。
    long take(Memory_backing &backing, L4::Cap<L4Re::Mem_alloc> memory, bool &reused,
              bool parallel = false);
    std::weak_ptr<Commit_charge> private_charge;
    bool reclaim();
    void retire() { _slabs.reset(); }
private:
    friend struct Memory_backing;
    static constexpr unsigned Staging_order = L4_PAGESHIFT + 5;
    static constexpr size_t Staging_size = size_t(1) << Staging_order;
    uintptr_t staging_area();
    uintptr_t _staging_area = 0;
    bool _staging_busy = false;
    std::shared_ptr<Memory_slabs> _slabs = std::make_shared<Memory_slabs>();
};

// LinuxのPROT_NONE写像とは別のnative予約。穴もguest allocatorが再利用できるよう全体を保持する。
struct Guest_reservation {
    Guest_reservation(uintptr_t start = Mmap_start, size_t length = Mmap_end - Mmap_start)
        : address(start), size(length) {}
    ~Guest_reservation();
    uintptr_t address;
    size_t size;
    bool reserved = false;
    bool owns_native_area = false;
    long reserve(Guest_reservation const *parent = nullptr);
    bool contains(uintptr_t start, size_t length) const
    {
        return start >= address && start - address <= size && length <= size - (start - address);
    }
};

struct Loaded_elf {
    capcomp_elf_image image{};
    uintptr_t load_bias = 0;
    uintptr_t entry() const { return load_bias + image.header.e_entry; }
    uintptr_t phdr() const { return load_bias + image.phdr_address; }
};

// forkでは文字列本体を含むゲストスタックも同じ番地に複製する。
struct Guest_image_info {
    char executable[256]{};
    size_t stack_limit = Stack_size;
    uintptr_t initial_sp = 0;
    uintptr_t arguments = 0;
    size_t argument_bytes = 0;
};

struct Address_space {
    Guest_image_info info;
    size_t execution_threads = 0;
    Loaded_elf main_elf;
    Loaded_elf interpreter;
    std::vector<std::unique_ptr<Region>> regions;
    ~Address_space();
    void release_mappings();
    void retire_task();
    // 低位に広い連続領域を必要とするVMだけ、ELF配置前に予約の下限を下げる。
    void set_mmap_start(uintptr_t start)
    {
        mmap_area.address = start;
        mmap_area.size = Mmap_end - start;
    }
    bool private_barrier = false;
    bool jit_cache = false;
    Guest_reservation mmap_area;
    // nativeのUTCBとスタックより上で、32bitポインタに収まる番地ヒントを受ける。
    Guest_reservation upper32{0xc0000000, 0x40000000};
    Guest_reservation large_mmap_area{Mmap_large_start, Mmap_large_end - Mmap_large_start};
    Guest_reservation &arena(uintptr_t address, size_t size)
    {
        if (upper32.contains(address, size))
            return upper32;
        return large_mmap_area.contains(address, size) ? large_mmap_area : mmap_area;
    }
    std::vector<std::unique_ptr<Guest_reservation>> elf_areas;
    mutable Mapping_lock mapping_lock;
    Vm_profile vm_profile;
    Mapping_layout<Memory_backing> mappings;
    L4::Cap<L4Re::Mem_alloc> memory;
    // 匿名領域と小さいprivateファイル写像でslabを共用する。写像の更新には両ロックが必要。
    Dataspace_pool memory_pool;
    // fork/exec直後は表全体を確認し、以後はファイル末尾を含む編集だけ再確認する。
    bool file_faults_dirty = true;
    std::vector<File_fault_range> reported_file_faults;
    bool readable(uintptr_t address, size_t size) const;
    bool writable(uintptr_t address, size_t size) const;
    bool accessible(uintptr_t address, size_t size, unsigned flags) const;
    bool managed_range(uintptr_t address, size_t size) const;
    uintptr_t find_free(uintptr_t first, uintptr_t limit, size_t size,
                        size_t alignment = 1, uintptr_t bias_origin = 0) const;
    long reserve_elf_area(uintptr_t address, size_t size);
    uintptr_t entry() const { return interpreter.image.count ? interpreter.entry() : main_elf.entry(); }
};

long register_direct_page(Address_space &space, Guest_mapping const &mapping);
long attach_mapping(Address_space &space, Guest_mapping const &mapping, bool for_fork = false);
long change_mappings(Address_space &space, uintptr_t address, size_t size, Mapping_layout<Memory_backing>::Edit edit,
                     bool reclaim_replaced = false);
long copy_private_mapping(Address_space &space, Guest_mapping &mapping, bool parallel);
enum class Code_policy { Rewrite, Verify_only };
long prepare_executable(Address_space &space, Guest_mapping &mapping, bool unpublished, bool parallel = false,
                        size_t code_start = 0, Code_policy policy = Code_policy::Rewrite);
long rewrite_ibt(unsigned char *code, std::vector<size_t> const &sites);
inline bool verbose_startup = true;
long rewrite_syscalls(unsigned char *code, size_t size, Code_policy policy = Code_policy::Rewrite);

struct File_namespace {
    std::string privileged_xattr;
    L4::Cap<L4Re::Namespace> capability;
    // FS状態を複製しても同じ公開namespaceの仮想inode割当を分岐させない。
    std::vector<std::string> file_names;
    // 不変な公開ファイルのstatは本体を解放しても再利用する。異なる公開範囲の子には複製しない。
    struct Metadata {
        size_t size;
        uint64_t modify_time;
        uint32_t mode;
        // キャッシュを出た後も、別のfdが開いている間は再展開を省く。
        std::weak_ptr<File_object> live;
    };
    std::vector<Metadata> metadata;
    // R権限は不変性を意味しない。公開元が名前・内容の固定を約束した場合だけ再利用する。
    bool immutable = false;
    static constexpr size_t Cache_entries = 64;
    static constexpr size_t Small_file_bytes = 1024 * 1024;
    size_t cache_bytes = Small_file_bytes;
    std::shared_ptr<File_object> cached(std::string const &name) const;
    void remember(std::string const &name, std::shared_ptr<File_object> const &file);
    void inherit_code(Address_space const &space);
    std::shared_ptr<Memory_backing> find_code(uint64_t inode, size_t offset, size_t size) const;
    bool clear_cache();
    void retire_cache();
private:
    struct Cache_entry {
        std::string name;
        std::shared_ptr<File_object> file;
        std::shared_ptr<Memory_backing> code;
        size_t offset = 0;
    };
    void insert_cache(Cache_entry entry);
    // fd数とは別に保持する参照なので、件数とページ単位の写像容量を両方制限する。
    std::array<Cache_entry, Cache_entries> _cache{};
    size_t _cached_bytes = 0;
    size_t _next = 0;
};

struct Fs_context {
    std::shared_ptr<File_namespace> root = std::make_shared<File_namespace>();
    std::shared_ptr<struct Temporary_directory> temporary;
    std::shared_ptr<struct Ram_files> ram;
    uint32_t umask = 0022;
    std::string cwd;
    bool private_mounts = false;
    std::vector<std::pair<std::string, std::string>> binds; // target, source
};

// 起動・所有のための束。syscallはこの束でなく、呼び出したThread_stateを受け取る。
struct Guest {
    Guest();
    std::unique_ptr<Thread_state> main_thread;
};

// execの準備中はguestの番地へ写像しない。失敗時に旧プログラムへ戻れるよう実体だけを所有する。
struct Exec_image {
    std::shared_ptr<Address_space> space = std::make_shared<Address_space>();
    std::vector<Guest_mapping> mappings;
    uintptr_t stack = 0;
};

[[noreturn]] void fail(char const *message, long error = 0);
long lookup_file(File_namespace &root, char const *path, std::shared_ptr<File_object> &file);
void load_elf(Thread_state &thread, char const *path, uintptr_t placement_min = Mmap_start);
bool set_executable(Address_space &space, char const *path);
void reset_comm(Thread_state &thread);
long prepare_stack(Address_space &space, Guest_identity const &ids, int argc, char **argv,
                   std::vector<std::string> const &environment = {}, bool reserve_address = true, size_t stack_size = 0);
long prepare_trampoline(Address_space &space, bool reserve_address = true);
long exec_process(Thread_state &thread, Registers const &registers);
int run_exec_images(Thread_state &thread);

extern "C" long capcomp_enter(Execution_context *context, uintptr_t entry, uintptr_t stack);
extern "C" long capcomp_resume(Execution_context *context);
extern "C" void capcomp_entry();
extern "C" void capcomp_gs_entry();
extern "C" void capcomp_gs_async_entry();
extern "C" void capcomp_gs_abort();
inline uintptr_t syscall_entry()
{
    return reinterpret_cast<uintptr_t>(switch_guest_gs ? capcomp_gs_entry : capcomp_entry);
}
extern "C" int capcomp_check_trampoline(uintptr_t entry);
extern "C" [[noreturn]] void capcomp_finish(long status, Execution_context *context);
// 入口でlibcを呼ぶ前に使うため、この関数はTLS非依存のL4 IPCだけで実装する。
extern "C" long capcomp_set_fs(Execution_context *context, bool native);
void install_fault_handler();
void bind_child_fault_handler(Execution_context &context);
void bind_execution(Execution_context &context);
void unbind_execution(Execution_context &context);
}
