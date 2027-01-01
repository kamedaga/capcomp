#include "../resources.h"
#include "temporary.h"
#include "control.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
class Storage_lock {
    Temporary_storage::Header &header;
    Shared_object_lock<uint32_t> lock;
public:
    explicit Storage_lock(Temporary_storage &fs)
    : header(*reinterpret_cast<Temporary_storage::Header *>(fs.page.data)), lock(header.locked, 1) {}
    explicit operator bool() const { return bool(lock); }
    Temporary_storage::Header &get() { return header; }
};

unsigned char *file_data(Temporary_storage &files, size_t index)
{
    return files.page.data + files.page.size - (files.capacity() - index) * Temporary_storage::File_bytes;
}

long find_slot(Temporary_directory &directory, Temporary_storage::Header &header,
               std::string const &leaf, uint32_t flags, size_t &slot)
{
    bool local = directory.private_directory();
    auto entries = local ? directory.names.data() : header.entries();
    size_t count = local ? directory.names.size() : directory.capacity();
    // パスを同じ表に保持し、途中の通常ファイルをディレクトリとして扱わない。
    auto slash = leaf.rfind('/');
    if (slash != std::string::npos) {
        if (!count) return -ENOENT;
        auto parent = leaf.substr(0, slash);
        auto end = entries + count;
        auto it = std::find_if(entries, end, [&](auto const &entry) { return parent == entry.name; });
        if (it == end)
            return -ENOENT;
        if (!(it->mode & 0040000))
            return -ENOTDIR;
    }
    size_t empty = count;
    for (size_t i = 0; i < count; ++i) {
        if (!entries[i].name[0])
            empty = i;
        else if (leaf == entries[i].name) {
            if ((flags & O_CREAT) && (flags & O_EXCL))
                return -EEXIST;
            slot = i;
            return 0;
        }
    }
    if (!(flags & O_CREAT))
        return -ENOENT;
    if (empty == count) {
        if (!local) return -ENOSPC;
        directory.names.emplace_back();
        directory.slots.emplace_back();
    }
    slot = empty;
    return 0;
}

long allocate_file(std::shared_ptr<Temporary_storage> &slot, uint32_t mode)
{
    auto memory = resource_caps().guest;
    if (!memory.is_valid())
        return -EACCES;
    auto storage = std::make_shared<Temporary_storage>();
    if (storage->page.allocate(Temporary_storage::Single_bytes, memory) < 0)
        return -ENOMEM;
    // 公開前なので、ファイル固有の管理情報はロックなしで初期化できる。
    auto header = reinterpret_cast<Temporary_storage::Header *>(storage->page.data);
    header->entries()[0].mode = mode & 0777;
    slot = std::move(storage);
    return 0;
}
}

std::shared_ptr<Temporary_directory> open_temporary_files()
{
    auto env = L4Re::Env::env();
    auto source = env->get_cap<L4Re::Dataspace>("linux_tmp");
    if (!source.is_valid())
        return {};
    auto fs = std::make_shared<Temporary_directory>();
    long error = fs->page.copy_cap(source, L4_CAP_FPAGE_RW);
    L4Re::Dataspace::Stats stats{};
    if (error < 0 || fs->page.cap->info(&stats) < 0 || (stats.size < Page_size || (stats.size != Page_size && stats.size < Temporary_storage::Single_bytes))
        || fs->page.attach_sparse(stats.size, L4Re::Rm::F::RW) < 0)
        fail("Cannot map temporary file storage");
    return fs;
}

bool temporary_path(std::string const &name)
{
    return name == "tmp" || name.compare(0, 4, "tmp/") == 0;
}

long lookup_temporary(Fs_context &fs, std::string const &name, uint32_t flags, uint32_t mode,
                      std::shared_ptr<File_object> &file)
{
    if (!fs.temporary)
        return -EACCES;
    if (name == "tmp")
        return -EISDIR;
    std::string leaf = name.substr(4);
    bool directory = mode & 0040000;
    if (leaf.size() >= sizeof(Temporary_storage::Entry::name))
        return -ENAMETOOLONG;
    Storage_lock lock(*fs.temporary);
    if (!lock) return -EAGAIN;
    size_t slot;
    long result = find_slot(*fs.temporary, lock.get(), leaf, flags, slot);
    if (result < 0)
        return result;
    auto entries = fs.temporary->private_directory() ? fs.temporary->names.data() : lock.get().entries();
    if (!entries[slot].name[0]) {
        if (!directory && fs.temporary->private_directory()) {
            result = allocate_file(fs.temporary->slots[slot], mode);
            if (result < 0)
                return result;
        }
        std::memcpy(entries[slot].name, leaf.c_str(), leaf.size() + 1);
        __atomic_store_n(&entries[slot].mode, mode & 040777, __ATOMIC_RELEASE);
        if (directory)
            return 0;
    }
    if (entries[slot].mode & 0040000)
        return -EISDIR;
    std::shared_ptr<Temporary_storage> storage = fs.temporary;
    auto index = slot;
    if (fs.temporary->private_directory()) {
        storage = fs.temporary->slots[slot];
        if (!storage)
            return -EIO;
        index = 0;
    }
    if ((flags & O_TRUNC) && (flags & O_ACCMODE) != O_RDONLY) {
        auto truncate = [&](Temporary_storage::Entry &entry) {
            std::memset(file_data(*storage, index), 0, std::min<size_t>(entry.size, Temporary_storage::File_bytes));
            __atomic_store_n(&entry.size, 0U, __ATOMIC_RELEASE);
        };
        if (storage == fs.temporary)
            truncate(entries[slot]);
        else {
            Storage_lock data(*storage);
            if (!data) return -EAGAIN;
            truncate(data.get().entries()[0]);
        }
    }
    file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Temporary;
    file->temporary = std::move(storage);
    file->temporary_index = index;
    file->inode = slot;
    return 0;
}

long unlink_temporary(Temporary_directory &files, std::string const &name)
{
    if (name == "tmp")
        return -EISDIR;
    auto leaf = name.substr(4);
    Storage_lock lock(files);
    if (!lock) return -EAGAIN;
    size_t slot;
    long result = find_slot(files, lock.get(), leaf, 0, slot);
    if (result < 0)
        return result;
    auto &entry = files.names[slot];
    if (entry.mode & 0040000)
        return -EISDIR;
    // 開いているfdと転送済みのCapabilityは、名前を消した後も元の実体を保持する。
    files.slots[slot].reset();
    std::memset(entry.name, 0, sizeof(entry.name));
    __atomic_store_n(&entry.size, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&entry.mode, 0U, __ATOMIC_RELEASE);
    entry.exclusive = 0;
    return 0;
}

size_t temporary_size(File_object const &file)
{
    auto header = reinterpret_cast<Temporary_storage::Header const *>(file.temporary->page.data);
    return std::min<size_t>(Temporary_storage::File_bytes,
        __atomic_load_n(&header->entries()[file.temporary_index].size, __ATOMIC_ACQUIRE));
}

uint32_t temporary_mode(File_object const &file)
{
    auto header = reinterpret_cast<Temporary_storage::Header const *>(file.temporary->page.data);
    return __atomic_load_n(&header->entries()[file.temporary_index].mode, __ATOMIC_ACQUIRE);
}

static long try_seek_temporary(File_description &file, uint64_t delta, uint32_t whence)
{
    Storage_lock lock(*file.object->temporary);
    if (!lock) return -EBUSY;
    auto &offset = file.position();
    uint64_t base;
    switch (whence) {
    case SEEK_SET:
        base = 0;
        break;
    case SEEK_CUR:
        base = offset;
        break;
    case SEEK_END:
        base = lock.get().entries()[file.object->temporary_index].size;
        break;
    default:
        return -EINVAL;
    }
    uint64_t next;
    if (delta > uint64_t(INT64_MAX)) {
        uint64_t backwards = uint64_t(0) - delta;
        if (backwards > base)
            return -EINVAL;
        next = base - backwards;
    } else {
        if (delta > uint64_t(INT64_MAX) - base)
            return -EINVAL;
        next = base + delta;
    }
    offset = next;
    return next;
}

static long try_transfer_temporary(Thread_state &thread, File_description &file, Io_vector const *vectors, size_t count,
                        size_t total, bool write, size_t *position)
{
    uint32_t flags = __atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED);
    if ((flags & O_ACCMODE) == (write ? O_RDONLY : O_WRONLY))
        return -EBADF;
    if (!total)
        return 0;
    auto &object = *file.object;
    Storage_lock lock(*object.temporary);
    if (!lock) return -EBUSY;
    Guest_access access(*thread.process->address_space);
    for (size_t i = 0; i < count; ++i) {
        if (vectors[i].size && !(write ? access.input(vectors[i].base, vectors[i].size)
                                      : access.output(vectors[i].base, vectors[i].size)))
            return -EFAULT;
    }
    auto &entry = lock.get().entries()[object.temporary_index];
    size_t current = __atomic_load_n(&entry.size, __ATOMIC_RELAXED);
    if (current > Temporary_storage::File_bytes)
        return -EIO;
    // 位置の共有とappend判定を同じlockで扱い、別Taskの追記が互いを上書きしないようにする。
    auto &cursor = position ? *position : file.position();
    size_t offset = __atomic_load_n(&cursor, __ATOMIC_RELAXED);
    if (write && (flags & O_APPEND))
        offset = current;
    size_t bytes;
    if (write) {
        if (offset >= Temporary_storage::File_bytes)
            return -ENOSPC;
        bytes = std::min(total, Temporary_storage::File_bytes - offset);
    } else
        bytes = offset >= current ? 0 : std::min<size_t>(total, current - offset);
    auto data = file_data(*object.temporary, object.temporary_index);
    size_t remaining = bytes;
    for (size_t i = 0; i < count && remaining; ++i) {
        size_t size = std::min<size_t>(vectors[i].size, remaining);
        auto guest = reinterpret_cast<void *>(vectors[i].base);
        if (write)
            std::memcpy(data + offset, guest, size);
        else
            std::memcpy(guest, data + offset, size);
        remaining -= size;
        offset += size;
    }
    __atomic_store_n(&cursor, offset, __ATOMIC_RELAXED);
    if (write && offset > current)
        __atomic_store_n(&entry.size, uint32_t(offset), __ATOMIC_RELEASE);
    return bytes;
}

long seek_temporary(Thread_state &thread, File_description &file, uint64_t delta, uint32_t whence)
{
    for (;;) {
        long result = try_seek_temporary(file, delta, whence);
        if (result != -EBUSY) return result;
        if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
        wait_for_object_retry();
    }
}

long transfer_temporary(Thread_state &thread, File_description &file, Io_vector const *vectors,
                        size_t count, size_t total, bool write, size_t *position)
{
    for (;;) {
        long result = try_transfer_temporary(thread, file, vectors, count, total, write, position);
        if (result != -EBUSY) return result;
        if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
        wait_for_object_retry();
    }
}
}

namespace Capcomp {
void release_temporary_lock(File_description &file)
{
    if (!file.file_locked) return;
    if (lock_temporary(file, 8) == 0) return;
    auto storage = file.object->temporary;
    auto index = file.object->temporary_index;
    defer_object_work([storage, index] {
        Storage_lock lock(*storage);
        if (!lock) return false;
        lock.get().entries()[index].exclusive = 0;
        return true;
    });
}

long lock_temporary(File_description &file, unsigned op)
{
    if (!file.object->temporary) return -EOPNOTSUPP;
    Storage_lock guard(*file.object->temporary);
    if (!guard) return -EAGAIN;
    auto &locked = guard.get().entries()[file.object->temporary_index].exclusive;
    if (op == 8) { // LOCK_UN
        if (file.file_locked) locked = 0;
        file.file_locked = false;
        return 0;
    }
    if ((op & ~4U) != 2) return -EOPNOTSUPP;
    if (locked && !file.file_locked) return -EAGAIN;
    file.file_locked = true;
    locked = 1;
    return 0;
}
}
