#pragma once

#include <cstddef>
#include <string>
#include <cstdint>

namespace Capcomp {
// ホストlibcのstruct statを流用すると、L4Re側のABI変更でゲストのバッファを壊し得る。
// Linux x86-64のsyscall ABIを固定し、ネイティブのメタデータ構造とは切り離す。
struct Linux_stat {
    uint64_t device;
    uint64_t inode;
    uint64_t links;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t padding;
    uint64_t rdevice;
    int64_t size;
    int64_t block_size;
    int64_t blocks;
    uint64_t access_time;
    uint64_t access_nsec;
    uint64_t modify_time;
    uint64_t modify_nsec;
    uint64_t change_time;
    uint64_t change_nsec;
    int64_t unused[3];
};
static_assert(sizeof(Linux_stat) == 144, "Linux x86-64のstatは144バイトです。");
static_assert(offsetof(Linux_stat, mode) == 24 && offsetof(Linux_stat, size) == 48
              && offsetof(Linux_stat, access_time) == 72,
              "Linux x86-64のstatフィールド配置と一致する必要があります。");

struct Thread_state;
struct File_description;
struct Registers;

struct Linux_statfs {
    uint64_t type, block_size, blocks, blocks_free, blocks_available;
    uint64_t files, files_free;
    int32_t fsid[2];
    uint64_t name_length, fragment_size, flags, spare[4];
};
static_assert(sizeof(Linux_statfs) == 120, "Linux x86-64のstatfsは120バイトです。");


// Linux ABIの入口をまとめ、起動処理やRegionの実装にsyscall固有の宣言を混在させない。
struct Address_space;
class Guest_access;
long guest_path(Address_space const &, uint64_t, char (&)[256], bool allow_empty = false);
long path_at(Thread_state const &thread, int32_t dirfd, uint64_t address, std::string &name, bool follow = true, uint32_t *bind_index = nullptr);
long read_directory(Thread_state &thread, Registers const &r);
long read_link(Thread_state &thread, Registers const &r);
long process_control(Thread_state &thread, Registers const &r);
long file_xattr(Thread_state &thread, Registers const &r);
long prepare_path_change(Thread_state &, Registers const &, std::string &);
long change_named_path(Thread_state &, Registers const &, std::string const &);
long change_path(Thread_state &thread, Registers const &registers);
long prepare_open(Thread_state &thread, Registers &args, std::string &name, uint32_t *bind_index = nullptr);
long open_path(Thread_state &, Registers const &, std::string name, uint32_t bind_index = 0);
long open_file(Thread_state &thread, Registers const &registers);
long read_file(Thread_state &thread, Registers const &registers);
long write_file(Thread_state &thread, Registers const &registers);
long pread_file(Thread_state &thread, Registers const &registers);
long seek_file(Thread_state &thread, Registers const &registers);
long stat_file(Thread_state &thread, Registers const &registers);
long stat_path(Thread_state &thread, Registers const &registers);
long stat_at(Thread_state &thread, Registers const &registers);
long access_at(Thread_state &thread, Registers const &registers);
long inotify_call(Thread_state &thread, Registers const &r);
long statfs_file(Thread_state &thread, Registers const &registers);
long access_file(Thread_state &thread, Registers const &registers);
long read_vector(Thread_state &thread, Registers const &registers);
long close_file(Thread_state &thread, uint64_t fd);
long control_fd(Thread_state &thread, Registers const &registers);
long remap_memory(Thread_state &thread, Registers const &registers);
long map_memory(Thread_state &thread, Registers const &registers);
long unmap_memory(Thread_state &thread, Registers const &registers);
long memory_residency(Address_space const &space, Guest_access const &access, Registers const &r);
long lock_memory(Thread_state &thread, Registers const &r, bool lock);
long advise_memory(Thread_state &thread, Registers const &r);
long sync_memory(Thread_state &thread, Registers const &registers);
long protect_memory(Thread_state &thread, Registers const &registers);
long arch_prctl(Thread_state &thread, Registers const &registers);
long dispatch_syscall(Registers &registers, Thread_state &thread);
extern "C" long capcomp_l4_dispatch(Registers *registers, Thread_state *thread);
extern "C" long capcomp_l4_async(Registers *registers, Thread_state *thread);
}
