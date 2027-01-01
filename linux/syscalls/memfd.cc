#include "memfd.h"
#include "lifecycle.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr uint64_t Magic = 0x5a434f4d504d4644ULL;
constexpr size_t Header_offset = (sizeof(Shared_futex::State) + alignof(Memfd_header) - 1)
                               & ~(alignof(Memfd_header) - 1);
static_assert(Header_offset + sizeof(Memfd_header) <= Page_size, "memfdの管理情報は1ページに収める");
constexpr unsigned Mfd_cloexec = 1, Mfd_allow_sealing = 2, Mfd_noexec_seal = 8, Mfd_exec = 16;
constexpr uint64_t F_add_seals = 1033, F_get_seals = 1034;
uint64_t next_inode = 1;
std::vector<std::weak_ptr<Memory_backing>> memfds;

size_t rounded(size_t size) { return (size + Page_size - 1) & ~(Page_size - 1); }
size_t capacity(size_t size) { return std::max(Page_size, rounded(size)); }

long memory_error(long result)
{
    if (result == -L4_EPERM || result == -L4_EACCESS)
        return -EACCES;
    return -ENOMEM;
}

long attach_view(L4::Cap<L4Re::Dataspace> cap, size_t bytes, unsigned char *&data, bool writable)
{
    auto flags = writable ? L4Re::Rm::F::RW : L4Re::Rm::F::R;
    long result = L4Re::Env::env()->rm()->attach(&data, bytes,
        flags | L4Re::Rm::F::Search_addr | L4Re::Rm::F::No_eager_map,
        L4::Ipc::make_cap(cap, writable ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R),
        0, bytes >= L4_SUPERPAGESIZE ? L4_SUPERPAGESHIFT : L4_PAGESHIFT);
    if (result < 0) {
        data = nullptr;
        return result;
    }
    result = cap->map_region(0, writable ? L4Re::Dataspace::F::RW : L4Re::Dataspace::F::R,
                            reinterpret_cast<uintptr_t>(data), reinterpret_cast<uintptr_t>(data) + bytes);
    if (result < 0) {
        L4Re::Env::env()->rm()->detach(data, nullptr);
        data = nullptr;
    }
    return result;
}

void register_backing(std::shared_ptr<Memory_backing> const &backing)
{
    memfds.erase(std::remove_if(memfds.begin(), memfds.end(), [](auto const &entry) { return entry.expired(); }), memfds.end());
    memfds.push_back(backing);
}

long data_cap_writable(L4::Cap<L4Re::Dataspace> cap)
{
    auto task = L4Re::Env::env()->task();
    auto reduced = L4Re::Util::make_unique_cap<void>();
    if (!reduced.is_valid())
        return -L4_ENOMEM;
    long result = l4_error(task->map(task, cap.fpage(L4_CAP_FPAGE_RS), reduced.get().snd_base()));
    if (result < 0)
        return result;
    result = l4_error(task->cap_equal(cap, reduced.get()));
    return result < 0 ? result : !result;
}

long assign_owner(Memory_backing &backing)
{
    // 独立に起動したTaskのLinux PIDは衝突する。memfd内だけで一意な待機者の番号を発行する。
    uint32_t owner = __atomic_add_fetch(&memfd_header(backing).next_owner, 1, __ATOMIC_RELAXED);
    if (!owner)
        return -EOVERFLOW;
    backing.shared_futex->owner_id = owner;
    return 0;
}

long replace_storage(File_object &file, L4::Cap<L4Re::Mem_alloc> memory,
                     size_t bytes, size_t preserve)
{
    Memory_backing replacement;
    // 大きな新規領域ではスーパーページを試し、連続領域が取れなければ通常の割当てに戻す。
    if (!preserve && bytes >= L4_SUPERPAGESIZE) {
        replacement.cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
        if (replacement.cap.is_valid()
            && memory->alloc(bytes, replacement.cap.get(),
                             L4Re::Mem_alloc::Continuous, L4_SUPERPAGESHIFT) < 0)
            replacement.cap.reset();
    }
    if (!replacement.cap.is_valid()) {
        long result = replacement.create(bytes, memory);
        if (result < 0)
            return memory_error(result);
    }
    unsigned char *data = nullptr;
    long result = attach_view(replacement.dataspace(), bytes, data, true);
    if (result < 0)
        return memory_error(result);
    // Moe の新規領域はゼロ初期化済み。常用する写像へ直接コピーし、成功後に旧実体を外す。
    if (preserve)
        std::memcpy(data, file.data, preserve);
    if (L4Re::Env::env()->rm()->detach(file.data, nullptr) < 0)
        fail("Cannot detach old memfd view");
    file.data = data;
    file.shared_backing->cap = std::move(replacement.cap);
    file.shared_backing->memfd_capacity = bytes;
    return 0;
}

long resize(File_object &file, size_t size, L4::Cap<L4Re::Mem_alloc> memory, bool from_write = false)
{
    auto &backing = *file.shared_backing;
    auto &header = memfd_header(backing);
    size_t old_size = memfd_size(backing);
    if (size == old_size)
        return 0;
    if (size > SIZE_MAX - Page_size + 1 || size > Mmap_large_end - Mmap_large_start)
        return -EFBIG;
    uint32_t seals = __atomic_load_n(&header.seals, __ATOMIC_ACQUIRE);
    if ((size < old_size && (seals & Seal_shrink)) || (size > old_size && (seals & Seal_grow)))
        return -EPERM;
    // Dataspaceの容量変更APIがない。共有済みのcapを差し替えると他Taskの写像と乖離する。
    if (backing.memfd_published) {
        if (!backing.delegated_file) return -EOPNOTSUPP;
        if (backing.read_only) return -EPERM;
        if (size > backing.memfd_capacity) return -EFBIG;
        if (size < old_size)
            std::memset(file.data + size, 0, old_size - size);
        __atomic_store_n(&header.length, size, __ATOMIC_RELEASE);
        return 0;
    }
    size_t required = capacity(size);
    if (required > backing.memfd_capacity || required < capacity(old_size)) {
        if (!memory.is_valid())
            return -EACCES;
        size_t bytes = required;
        // 小刻みな追記は約 1.5 倍ずつ確保する。ftruncate や縮小時は必要なページ数に戻す。
        if (from_write && old_size) {
            size_t reserve = backing.memfd_capacity + rounded(backing.memfd_capacity / 2);
            bytes = std::max(required, std::min(reserve, Mmap_large_end - Mmap_large_start));
        }
        size_t preserve = std::min(old_size, size);
        long result = replace_storage(file, memory, bytes, preserve);
        // 先取り分だけがクォータを超える場合でも書き込めるようにする。
        if (result == -ENOMEM && bytes > required)
            result = replace_storage(file, memory, required, preserve);
        if (result < 0)
            return result;
    } else if (size < old_size) {
        // 同じページ内の切り詰めでも、再拡張時に旧データを見せない。
        std::memset(file.data + size, 0, old_size - size);
    }
    backing.size = rounded(size);
    __atomic_store_n(&header.length, size, __ATOMIC_RELEASE);
    return 0;
}
}

Memfd_header &memfd_header(Memory_backing const &backing)
{
    return *reinterpret_cast<Memfd_header *>(backing.shared_futex->page.data + Header_offset);
}

size_t memfd_size(Memory_backing const &backing)
{
    size_t limit = backing.delegated_file ? backing.memfd_capacity : backing.size;
    return std::min<uint64_t>(limit, __atomic_load_n(&memfd_header(backing).length, __ATOMIC_ACQUIRE));
}

bool memfd_writable(Memory_backing const &backing)
{
    return !memfd_export_read_only(backing, false);
}

bool memfd_export_read_only(Memory_backing const &backing, bool inherit_mapping)
{
    // FUTURE_WRITEは既存のmappingを維持する。新規に渡すfdの実体にはWを付けない。
    uint32_t mask = Seal_write | (inherit_mapping ? 0 : Seal_future_write);
    return backing.read_only || (__atomic_load_n(&memfd_header(backing).seals, __ATOMIC_ACQUIRE) & mask);
}

// 空の出力ファイルも転送後に伸ばせるよう、初回の委譲前に実体を確保する。
// 名前表・属性は送らず、このファイルだけを共有する。通常のmemfdには適用しない。
constexpr size_t Shared_file_reserve = 4 * 1024 * 1024;

long prepare_ram_transfer(File_object &file, L4::Cap<L4Re::Mem_alloc> memory)
{
    auto &backing = *file.shared_backing;
    if (backing.memfd_published) return 0;
    if (backing.memfd_capacity < Shared_file_reserve) {
        long result = replace_storage(file, memory, Shared_file_reserve, memfd_size(backing));
        if (result < 0) return result;
    }
    long result = publish_memfd(backing);
    if (result < 0) return result;
    backing.delegated_file = true;
    memfd_header(backing).shared_capacity = backing.memfd_capacity;
    return 0;
}

long publish_memfd(Memory_backing &backing)
{
    long result = backing.shared_futex->prepare(Memfd_waiters);
    if (result < 0)
        return result;
    backing.memfd_published = true;
    __atomic_store_n(&memfd_header(backing).published, 1, __ATOMIC_RELEASE);
    return 0;
}

long make_ram_file(Address_space &space, char const *name, size_t length, uint32_t seals, std::shared_ptr<File_object> &file)
{
    if (length >= 250) return -ENAMETOOLONG;
    if (!space.memory.is_valid())
        return -EACCES;
    auto backing = std::make_shared<Memory_backing>();
    backing->file = backing->memfd = backing->externally_shared = true;
    backing->shared_futex = std::make_shared<Shared_futex>();
    long result = backing->shared_futex->page.allocate(Page_size, space.memory);
    if (result < 0)
        return memory_error(result);
    result = backing->create(Page_size, space.memory);
    if (result < 0)
        return memory_error(result);
    backing->size = 0;
    backing->memfd_capacity = Page_size;
    memfd_header(*backing) = {Magic, 0, (uint64_t(native_pid()) << 32) | next_inode++, seals, 0, 0};
    std::memcpy(memfd_header(*backing).name, name, length);
    if (assign_owner(*backing) < 0)
        return -EOVERFLOW;
    file = std::make_shared<File_object>();
    result = restore_memfd_view(*file, backing);
    if (result < 0)
        return memory_error(result);
    register_backing(backing);
    return 0;
}

long reset_ram_file(Thread_state &thread, File_object &file)
{
    return resize(file, 0, thread.process->address_space->memory);
}

long create_memfd(Thread_state &thread, Registers const &r)
{
    if (r.rsi & ~uint64_t(Mfd_cloexec | Mfd_allow_sealing | Mfd_noexec_seal | Mfd_exec)
        || ((r.rsi & Mfd_noexec_seal) && (r.rsi & Mfd_exec)))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    size_t length = 0;
    for (; length < 250; ++length) {
        if (!space.readable(r.rdi + length, 1))
            return -EFAULT;
        if (!*reinterpret_cast<char const *>(r.rdi + length))
            break;
    }
    if (length == 250)
        return -EINVAL;
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    uint32_t seals = r.rsi & (Mfd_allow_sealing | Mfd_noexec_seal) ? 0 : Seal_seal;
    if (r.rsi & Mfd_noexec_seal)
        seals |= Seal_exec;
    std::shared_ptr<File_object> file;
    long result = make_ram_file(space, reinterpret_cast<char const *>(r.rdi), length, seals, file);
    if (result < 0)
        return result;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = O_RDWR;
    thread.files->replace(fd, std::move(description), bool(r.rsi & Mfd_cloexec));
    return fd;
}

long truncate_memfd(Thread_state &thread, Registers const &r)
{
    auto file = thread.files->get(uint32_t(r.rdi));
    if (!file)
        return -EBADF;
    if (r.rsi > INT64_MAX)
        return -EINVAL;
    if (file->object->kind != File_object::Kind::Memfd)
        return -EOPNOTSUPP;
    if ((file->flags & 3) == O_RDONLY) return -EINVAL;
    return resize(*file->object, r.rsi, thread.process->address_space->memory);
}

long transfer_memfd(Thread_state &thread, File_description &description, Io_vector const *vectors,
                    size_t count, size_t total, bool write, size_t *position)
{
    auto &file = *description.object;
    auto &backing = *file.shared_backing;
    if (!total)
        return 0;
    if ((description.flags & 3) == (write ? O_RDONLY : O_WRONLY) || (description.flags & Linux_o_path))
        return -EBADF;
    if (write && !memfd_writable(backing))
        return -EPERM;
    Position_lock lock(description);
    auto &offset = position ? *position : description.position();
    size_t file_size = memfd_size(backing);
    size_t start = write && (__atomic_load_n(&description.status_flags(), __ATOMIC_RELAXED) & O_APPEND)
        ? file_size : offset;
    if (write) {
        if (start > INT64_MAX || total > uint64_t(INT64_MAX) - start)
            return -EFBIG;
        if (start + total > file_size) {
            long result = resize(file, start + total, thread.process->address_space->memory, true);
            if (result < 0)
                return result;
            file_size = start + total;
        }
    }
    size_t bytes = start < file_size ? std::min(total, file_size - start) : 0;
    size_t copied = 0;
    auto &space = *thread.process->address_space;
    for (size_t i = 0; i < count && copied < bytes; ++i) {
        size_t chunk = std::min<size_t>(vectors[i].size, bytes - copied);
        if (!chunk)
            continue;
        if (!(write ? space.readable(vectors[i].base, chunk) : space.writable(vectors[i].base, chunk)))
            return copied ? static_cast<long>(copied) : -EFAULT;
        auto guest = reinterpret_cast<void *>(vectors[i].base);
        if (write)
            std::memmove(file.data + start + copied, guest, chunk);
        else
            std::memmove(guest, file.data + start + copied, chunk);
        copied += chunk;
        offset = start + copied;
    }
    return copied;
}

long memfd_seal(File_description &file, uint64_t operation, uint64_t value)
{
    auto &backing = *file.object->shared_backing;
    auto &header = memfd_header(backing);
    uint32_t seals = __atomic_load_n(&header.seals, __ATOMIC_ACQUIRE);
    if (operation == F_get_seals)
        return seals;
    if (operation == F_add_seals && (value & Seal_exec))
        return -EOPNOTSUPP;
    if (operation != F_add_seals || value & ~uint64_t(Seal_seal | Seal_shrink | Seal_grow | Seal_write | Seal_future_write))
        return -EINVAL;
    do {
        if (seals & Seal_seal)
            return -EPERM;
        if ((value & Seal_write) && !(seals & Seal_write) && backing.memfd_published)
            return -EBUSY;
    } while (!__atomic_compare_exchange_n(&header.seals, &seals, seals | value, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return 0;
}

long restore_memfd_view(File_object &file, std::shared_ptr<Memory_backing> backing)
{
    size_t bytes = backing->delegated_file ? backing->memfd_capacity : capacity(memfd_size(*backing));
    long result = attach_view(backing->dataspace(), bytes, file.data, !backing->read_only);
    if (result < 0)
        return result;
    file.kind = File_object::Kind::Memfd;
    file.inode = memfd_header(*backing).inode;
    file.shared_backing = std::move(backing);
    return 0;
}

std::shared_ptr<Memory_backing> import_memfd(L4Re::Util::Unique_cap<L4Re::Dataspace> data,
                  L4Re::Util::Unique_cap<L4Re::Dataspace> control,
                  std::array<L4Re::Util::Unique_cap<L4::Semaphore>, Memfd_waiters> semaphores)
{
    long writable = data_cap_writable(data.get());
    if (writable < 0)
        return {};
    for (auto const &entry : memfds) {
        auto existing = entry.lock();
        if (existing && same_object(existing->shared_futex->page.cap.get(), control.get())) {
            if (!same_object(existing->dataspace(), data.get()))
                return {};
            if (existing->read_only == !writable)
                return existing;
        }
    }
    auto backing = std::make_shared<Memory_backing>();
    backing->file = backing->memfd = backing->externally_shared = true;
    backing->cap = std::move(data);
    backing->read_only = !writable;
    backing->shared_futex = std::make_shared<Shared_futex>();
    auto &futex = *backing->shared_futex;
    futex.page.cap = std::move(control);
    if (futex.page.attach(Page_size, L4Re::Rm::F::RW) < 0)
        return {};
    L4Re::Dataspace::Stats stats{};
    auto &header = memfd_header(*backing);
    size_t size = __atomic_load_n(&header.length, __ATOMIC_ACQUIRE);
    if (header.magic != Magic || !header.published || size > SIZE_MAX - Page_size + 1
        || backing->dataspace()->info(&stats) < 0 || capacity(size) > stats.size)
        return {};
    const size_t limit = header.shared_capacity;
    if (limit) {
        if (limit != stats.size || limit > Mmap_large_end - Mmap_large_start || limit % Page_size)
            return {};
        backing->memfd_capacity = limit;
        backing->delegated_file = true;
    }
    backing->size = rounded(size);
    backing->memfd_published = true;
    futex.slots = Memfd_waiters;
    for (size_t i = 0; i < semaphores.size(); ++i)
        futex.semaphores[i] = std::move(semaphores[i]);
    if (assign_owner(*backing) < 0)
        return {};
    register_backing(backing);
    return backing;
}

long shared_rom_backing(File_object &file, L4::Cap<L4Re::Mem_alloc> memory)
{
    if (file.shared_backing)
        return 0;
    auto backing = std::make_shared<Memory_backing>();
    backing->file = backing->externally_shared = backing->read_only = true;
    backing->size = rounded(file.size);
    if (backing->size) {
        // ROMの最後のページがLinuxと同じゼロ埋めであることを確認する。
        if (std::any_of(file.data + file.size, file.data + backing->size, [](unsigned char c) { return c != 0; })) {
            if (!memory.is_valid())
                return -L4_EACCESS;
            long result = backing->create(backing->size, memory, file.data, file.size);
            if (result < 0)
                return result;
        } else {
            auto cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
            if (!cap.is_valid())
                return -L4_ENOMEM;
            auto task = L4Re::Env::env()->task();
            long result = l4_error(task->map(task, file.dataspace.fpage(L4_CAP_FPAGE_R), cap.get().snd_base()));
            if (result < 0)
                return result;
            backing->cap = std::move(cap);
        }
    }
    file.shared_backing = std::move(backing);
    return 0;
}
}
