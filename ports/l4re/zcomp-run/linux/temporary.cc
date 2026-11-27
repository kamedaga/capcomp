#include "temporary.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace Zcomp {
namespace {
class Directory_lock {
    Temporary_files::Header &header;
public:
    explicit Directory_lock(Temporary_files &fs) : header(*reinterpret_cast<Temporary_files::Header *>(fs.page.data))
    {
        while (__atomic_exchange_n(&header.locked, 1, __ATOMIC_ACQUIRE))
            __asm__ volatile("pause");
    }
    ~Directory_lock()
    {
        __atomic_store_n(&header.locked, 0, __ATOMIC_RELEASE);
    }
    Temporary_files::Header &get() { return header; }
};

unsigned char *file_data(Temporary_files &files, size_t index)
{
    return files.page.data + Page_size + index * Temporary_files::File_bytes;
}
}

std::shared_ptr<Temporary_files> open_temporary_files()
{
    auto env = L4Re::Env::env();
    auto source = env->get_cap<L4Re::Dataspace>("linux_tmp");
    if (!source.is_valid())
        return {};
    auto fs = std::make_shared<Temporary_files>();
    long error = l4_error(env->task()->map(env->task(), source.fpage(L4_CAP_FPAGE_RW),
                                          fs->page.cap.get().snd_base()));
    L4Re::Dataspace::Stats stats{};
    if (error < 0 || fs->page.cap->info(&stats) < 0 || stats.size != Temporary_files::Bytes
        || fs->page.attach(Temporary_files::Bytes, L4Re::Rm::F::RW) < 0)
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
    if (leaf.find('/') != std::string::npos)
        return -ENOENT;
    if (leaf.size() >= sizeof(Temporary_files::Entry::name))
        return -ENAMETOOLONG;
    Directory_lock lock(*fs.temporary);
    auto &entries = lock.get().entries;
    size_t slot = Temporary_files::Count;
    size_t empty = Temporary_files::Count;
    for (size_t i = 0; i < Temporary_files::Count; ++i) {
        if (!entries[i].name[0])
            empty = i;
        else if (leaf == entries[i].name) {
            slot = i;
            break;
        }
    }
    if (slot != Temporary_files::Count && (flags & O_CREAT) && (flags & O_EXCL))
        return -EEXIST;
    if (slot == Temporary_files::Count) {
        if (!(flags & O_CREAT))
            return -ENOENT;
        if (empty == Temporary_files::Count)
            return -ENOSPC;
        slot = empty;
        std::memcpy(entries[slot].name, leaf.c_str(), leaf.size() + 1);
        entries[slot].mode = mode & 0777;
    }
    if ((flags & O_TRUNC) && (flags & O_ACCMODE) != O_RDONLY) {
        // 再び伸びたときに古い内容を露出しないよう、切り詰めたデータもゼロに戻す。
        std::memset(file_data(*fs.temporary, slot), 0, entries[slot].size);
        entries[slot].size = 0;
    }
    file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Temporary;
    file->temporary = fs.temporary;
    file->temporary_index = slot;
    file->inode = slot;
    return 0;
}

size_t temporary_size(File_object const &file)
{
    Directory_lock lock(*file.temporary);
    return lock.get().entries[file.temporary_index].size;
}

uint32_t temporary_mode(File_object const &file)
{
    Directory_lock lock(*file.temporary);
    return lock.get().entries[file.temporary_index].mode;
}

long seek_temporary(File_description &file, uint64_t delta, uint32_t whence)
{
    Directory_lock lock(*file.object->temporary);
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
        base = lock.get().entries[file.object->temporary_index].size;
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

long transfer_temporary(File_description &file, Io_vector const *vectors, size_t count,
                        size_t total, bool write, size_t *position)
{
    uint32_t flags = __atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED);
    if ((flags & O_ACCMODE) == (write ? O_RDONLY : O_WRONLY))
        return -EBADF;
    if (!total)
        return 0;
    auto &object = *file.object;
    Directory_lock lock(*object.temporary);
    auto &entry = lock.get().entries[object.temporary_index];
    // 位置の共有とappend判定を同じlockで扱い、別Taskの追記が互いを上書きしないようにする。
    size_t &offset = position ? *position : file.position();
    if (write && (flags & O_APPEND))
        offset = entry.size;
    size_t bytes;
    if (write) {
        if (offset >= Temporary_files::File_bytes)
            return -ENOSPC;
        bytes = std::min(total, Temporary_files::File_bytes - offset);
    } else
        bytes = offset >= entry.size ? 0 : std::min<size_t>(total, entry.size - offset);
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
    if (write && offset > entry.size)
        entry.size = offset;
    return bytes;
}
}
