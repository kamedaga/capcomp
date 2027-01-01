#pragma once

#include "futex.h"
#include "pipe.h"

namespace Capcomp {
constexpr size_t Memfd_waiters = 8;
constexpr size_t Memfd_caps = 2 + Memfd_waiters;
constexpr uint32_t Seal_seal = 1, Seal_shrink = 2, Seal_grow = 4, Seal_write = 8,
                   Seal_future_write = 16, Seal_exec = 32;

// 待機表と同じ専用Dataspaceに置く。別Taskでもファイル長とsealを共有する。
struct Memfd_header {
    uint64_t magic;
    uint64_t length;
    uint64_t inode;
    uint32_t seals;
    uint32_t published;
    uint32_t next_owner;
    uint64_t shared_capacity = 0;
    char name[250]{};
};
Memfd_header &memfd_header(Memory_backing const &backing);
size_t memfd_size(Memory_backing const &backing);
bool memfd_writable(Memory_backing const &backing);
bool memfd_export_read_only(Memory_backing const &backing, bool inherit_mapping);
long prepare_ram_transfer(File_object &file, L4::Cap<L4Re::Mem_alloc> memory);
long publish_memfd(Memory_backing &backing);
long make_ram_file(Address_space &space, char const *name, size_t length, uint32_t seals, std::shared_ptr<File_object> &file);
long reset_ram_file(Thread_state &thread, File_object &file);
long create_memfd(Thread_state &thread, Registers const &r);
long truncate_memfd(Thread_state &thread, Registers const &r);
long transfer_memfd(Thread_state &thread, File_description &file, Io_vector const *vectors,
                    size_t count, size_t total, bool write, size_t *position = nullptr);
long memfd_seal(File_description &file, uint64_t operation, uint64_t value);
long restore_memfd_view(File_object &file, std::shared_ptr<Memory_backing> backing);
std::shared_ptr<Memory_backing> import_memfd(L4Re::Util::Unique_cap<L4Re::Dataspace> data,
                  L4Re::Util::Unique_cap<L4Re::Dataspace> control,
                  std::array<L4Re::Util::Unique_cap<L4::Semaphore>, Memfd_waiters> semaphores);
long shared_rom_backing(File_object &file, L4::Cap<L4Re::Mem_alloc> memory);
}
