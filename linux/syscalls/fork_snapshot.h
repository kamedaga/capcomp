#pragma once

#include "../task.h"
#include "socket_namespace.h"

namespace Capcomp {
constexpr uint64_t Snapshot_magic = 0x5a434f4d50464f5a;
struct Region_record {
    uintptr_t address;
    size_t size;
    size_t visible_offset;
    unsigned flags;
    int mapping;
    l4_cap_idx_t dataspace;
};
struct Fd_record {
    unsigned fd;
    bool close_on_exec;
    bool terminal;
    bool named_file;
    File_object::Kind kind;
    l4_cap_idx_t object;
    l4_cap_idx_t position;
    size_t size;
    uint64_t inode;
    uint32_t flags;
    int32_t alias = -1;
    unsigned module = ~0u;
    uint32_t file_protocol = 0;
    size_t directory = 0, entries = 0;
    uint8_t entry_type = 0;
    Socket_snapshot socket{};
    struct Unix_endpoint {
        char local[Unix_path_bytes]{}, peer[Unix_path_bytes]{};
        uint8_t local_size = 0, peer_size = 0;
        uint32_t peer_pid = 0;
        bool passcred = false;
        uint32_t send_buffer, receive_buffer;
        uint64_t send_timeout = 0, receive_timeout = 0;
    } endpoint;
    unsigned socket_side = 0;
    uint64_t pipe_owner = 0;
    uint32_t event_owner = 0;
    size_t backing = SIZE_MAX;
};
struct Backing_record {
    l4_cap_idx_t dataspace;
    size_t size;
    size_t offset;
    bool file;
    bool read_only;
    bool memfd;
    l4_cap_idx_t shared_futex;
    size_t futex_slots;
    bool pooled = false;
    l4_cap_idx_t notification = L4_INVALID_CAP;
    uint32_t mapping_protocol = 0;
    l4_cap_idx_t reservation = L4_INVALID_CAP;
    uint64_t code_inode = 0;
    bool local = false;
    uint32_t futex_owner = 0;
};
struct Mapping_record {
    uintptr_t address;
    size_t size;
    size_t offset;
    size_t backing;
    unsigned flags;
    bool prepared;
    bool dont_fork;
    bool private_rom;
    size_t label_size;
    size_t file_base;
    uint32_t local_count = 0;
};
struct Area_record {
    uintptr_t address;
    size_t size;
};
// ポインタやC++オブジェクトは転送しない。固定幅の値と子側のcap selectorだけを記録する。
struct Snapshot_layout {
    size_t area_count = 0, region_capacity = 0;
    size_t capacity = 0, fd_count = 0, filter_count = 0;
    size_t name_count = 0, name_bytes = 0;
    size_t bytes() const;
};

struct Fork_snapshot : Snapshot_layout {
    Guest_identity identity;
    Module_settings settings;
    uint64_t nice_limit[2];
    uint64_t memlock[2];
    Suspend_cap suspend;
    uint64_t magic = Snapshot_magic;
    uint32_t pid;
    unsigned id_provider;
    uintptr_t guest_rsp;
    uintptr_t guest_fs;
    uintptr_t guest_gs;
    uintptr_t mmap_start;
    bool switch_gs;
    bool ibtpoline;
    bool verbose_startup;
    bool jit_cache;
    bool private_barrier;
    uintptr_t set_child_tid;
    uintptr_t clear_child_tid;
    uint64_t signal_mask;
    uintptr_t signal_stack;
    size_t signal_stack_size;
    uint32_t umask;
    size_t file_cache_bytes;
    bool immutable_files;
    bool same_files = false;
    l4_cap_idx_t archive_index = L4_INVALID_CAP;
    bool vfork;
    Signal_actions signal_actions;
    Registers registers;
    alignas(16) unsigned char fx[Fx_state_size];
    Guest_image_info info;
    int nice;
    Scheduling_policy scheduling_policy;
    uint32_t scheduling_group;
    bool no_new_privs;
    uint64_t timer_slack;
    std::array<char, 16> comm;
    Loaded_elf main_elf;
    Loaded_elf interpreter;
    size_t cow_bytes = 0;
    size_t eager_bytes = 0;
    size_t region_count = 0;
    size_t bind_count = 0;
    size_t directory_names = 0;
    bool private_mounts = false;
    size_t backing_count = 0;
    size_t mapping_count = 0;
    unsigned fd_limit, fd_hard;

    // 大規模なプロセスの数千区間分を小さなforkにも課さない。子では別番地にattachされるため
    // 可変長の表はヘッダ直後に並べ、件数から先頭を求め直す。
    Area_record *areas() { return reinterpret_cast<Area_record *>(this + 1); }
    Region_record *regions() { return reinterpret_cast<Region_record *>(areas() + area_count); }
    Fd_record *files() { return reinterpret_cast<Fd_record *>(regions() + region_capacity); }
    Backing_record *backings() { return reinterpret_cast<Backing_record *>(files() + fd_count); }
    Mapping_record *mappings() { return reinterpret_cast<Mapping_record *>(backings() + capacity + fd_count); }
    size_t *offsets() { return reinterpret_cast<size_t *>(mappings() + capacity); }
    char *filter_data() { return reinterpret_cast<char *>(offsets() + name_count); }
    char *strings() { return filter_data() + filter_count * sizeof(Filter_instruction); }
    char *labels() { return strings() + name_bytes; }

    auto areas() const { return reinterpret_cast<Area_record const *>(this + 1); }
    auto regions() const { return reinterpret_cast<Region_record const *>(areas() + area_count); }
    auto files() const { return reinterpret_cast<Fd_record const *>(regions() + region_capacity); }
    auto backings() const { return reinterpret_cast<Backing_record const *>(files() + fd_count); }
    auto mappings() const { return reinterpret_cast<Mapping_record const *>(backings() + capacity + fd_count); }
    auto offsets() const { return reinterpret_cast<size_t const *>(mappings() + capacity); }
    auto filter_data() const { return reinterpret_cast<char const *>(offsets() + name_count); }
    auto strings() const { return filter_data() + filter_count * sizeof(Filter_instruction); }
    auto name(size_t i) const { return strings() + offsets()[i]; }
    auto labels() const { return strings() + name_bytes; }
};

inline size_t Snapshot_layout::bytes() const
{
    size_t size = sizeof(Fork_snapshot);
    auto append = [&](size_t count, size_t stride) {
        size_t extra;
        return !__builtin_mul_overflow(count, stride, &extra)
            && !__builtin_add_overflow(size, extra, &size);
    };
    if (!append(fd_count, sizeof(Fd_record) + sizeof(Backing_record))
        || !append(capacity, sizeof(Backing_record) + sizeof(Mapping_record))
        || !append(area_count, sizeof(Area_record)) || !append(region_capacity, sizeof(Region_record))
        || !append(name_count, sizeof(size_t)) || !append(name_bytes, 1)
        || !append(filter_count, sizeof(Filter_instruction)))
        return SIZE_MAX;
    return size;
}

// mmap と FD が同じ実体を指す場合、子でも一つの backing に復元する。
using Copied_backings = std::vector<Memory_backing const *>;
using Restored_backings = std::vector<std::shared_ptr<Memory_backing>>;
void log_fork(char const *format, ...);
long copy_region(Native_task &, Region const &, bool cow, Fork_snapshot &);
long export_shared_backing(Memory_backing &, Native_task &, Backing_record &, bool inherit_mapping = true);
long copy_mappings(Address_space &, Native_task &, Fork_snapshot &, Copied_backings &, size_t remaining);
long copy_files(Thread_state &, Native_task &, Fork_snapshot &, Copied_backings &, L4::Cap<L4Re::Mem_alloc>);
void restore_regions(Address_space &, Fork_snapshot const &);
Restored_backings restore_mappings(Address_space &, Fork_snapshot const &, size_t remaining);
void restore_files(Process_state &, Fork_snapshot const &, Restored_backings const &);
}
