#include "../extension.h"
#include "random.h"
#include <zlib.h>
#include "timerfd.h"
#include "../guest.h"
#include "../task.h"
#include "path.h"
#include "proc.h"
#include <l4/sys/meta>
#include "lifecycle.h"
#include "pipe.h"
#include "memfd.h"
#include "eventfd.h"
#include "drm.h"
#include "evdev.h"
#include "socket.h"
#include "socket_namespace.h"
#include "temporary.h"
#include "ram_files.h"
#include "terminal.h"
#include <l4/sys/vcon.h>
#include <l4/re/env>
#include <l4/re/util/cap_alloc>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unordered_map>
#include <unordered_set>

namespace Capcomp {
namespace {
long archive_file(std::string const &name, File_object &file);

// native muslのO_ACCMODEにはO_SEARCHも含まれ、LinuxのO_PATHを誤って拒否する。
constexpr uint64_t Linux_access_mode = 3;
constexpr uint64_t Linux_o_largefile = 0100000;
// 大きな共有ライブラリを含むアーカイブも mmap する。ELF ロードとは別に通常ファイルの上限を設ける。
constexpr size_t Max_file_bytes = 512 * 1024 * 1024;
constexpr size_t Max_io_vectors = 1024;
constexpr uint64_t Fcntl = 72;
constexpr uint64_t Dup2 = 33;
constexpr uint64_t Dup3 = 292;

// Linuxのfdはintであり、syscallレジスタ上位32ビットはfdの一部ではない。
File_description *find_file(Thread_state &thread, uint32_t fd)
{
    auto description = thread.files->get(fd);
    return description && description->object->kind == File_object::Kind::Regular
        && !(description->flags & Linux_o_path) ? description : nullptr;
}

long check_output(Thread_state const &thread, uint32_t fd)
{
    auto description = thread.files->get(fd);
    if (!description)
        return -EBADF;
    return description->object->console.is_valid() ? 0 : -EACCES;
}

long read_at(Thread_state &thread, File_description const &description, uint64_t buffer,
             uint64_t count, uint64_t offset)
{
    auto &space = *thread.process->address_space;
    auto &file = *description.object;
    if (count > LONG_MAX)
        return -EINVAL;
    // lseekはEOFの先にも移動できる。先に減算するとsize_tが巻き戻って領域外を読んでしまう。
    if (!count || offset >= file.size)
        return 0;
    size_t size = file.size - offset;
    if (size > count)
        size = count;
    if (!Guest_access(space).copy_out(buffer, file.data + offset, size)) return -EFAULT;
    return static_cast<long>(size);
}

}

long guest_path(Address_space const &space, uint64_t address, char (&path)[256], bool allow_empty)
{
    // open/stat/accessのどの経路でも、NUL終端までをゲストの有効範囲内で読む。
    Guest_access access(space);
    for (size_t i = 0; i < sizeof(path); ++i) {
        if (address > UINT64_MAX - i || !access.load(address + i, path[i]))
            return -EFAULT;
        if (!path[i])
            return i || allow_empty ? 0 : -ENOENT;
    }
    return -ENAMETOOLONG;
}

long path_at(Thread_state const &thread, int32_t dirfd, uint64_t address, std::string &name, bool follow)
{
    char path[256];
    long result = guest_path(*thread.process->address_space, address, path);
    if (result < 0)
        return result;
    if (path[0] != '/' && dirfd != AT_FDCWD) {
        auto dir = thread.files->get(dirfd);
        if (!dir) return -EBADF;
        if (dir->object->kind != File_object::Kind::Directory) return -ENOTDIR;
        if (dir->object->path.empty()) return -EOPNOTSUPP;
        result = namespace_path((dir->object->path + "/" + path).c_str(), name);
    } else if (path[0] && path[0] != '/' && !thread.filesystem->cwd.empty())
        result = namespace_path((thread.filesystem->cwd + "/" + path).c_str(), name);
    else
        result = namespace_path(path, name);
    if (!result) {
        if (auto ram = thread.filesystem->ram) {
            for (auto const &[link, source] : ram->links) {
                if ((follow && name == link) || (!name.compare(0, link.size(), link) && name[link.size()] == '/')) {
                    name.replace(0, link.size(), source);
                    if (name.size() >= 256) return -ENAMETOOLONG;
                    break;
                }
            }
        }
        for (auto const &[target, source] : thread.filesystem->binds) {
            if (name.compare(0, target.size(), target) || (name != target && name[target.size()] != '/'))
                continue;
            name.replace(0, target.size(), source);
            if (name.size() >= 256) return -ENAMETOOLONG;
            break;
        }
    }
    return result;
}

namespace {
void regular_stat(File_object const &file, Linux_stat &stat)
{
    unsigned mode = 0444;
    if (file.temporary)
        mode = temporary_mode(file);
    else if (file.kind == File_object::Kind::Memfd)
        mode = __atomic_load_n(&memfd_header(*file.shared_backing).seals, __ATOMIC_ACQUIRE) & Seal_exec ? 0666 : 0777;
    if (file.ram_attrs) {
        stat.uid = file.ram_attrs->uid;
        stat.gid = file.ram_attrs->gid;
    }
    stat.mode = file.ram_attrs ? file.ram_attrs->mode : 0100000 | mode;
    // ROMにはUnixの実行bitがないため、公開されたELFは実行可能な通常ファイルとして表す。
    if (file.data && file.size >= SELFMAG && !std::memcmp(file.data, ELFMAG, SELFMAG))
        stat.mode |= 0111;
    stat.device = file.temporary ? 2 : file.kind == File_object::Kind::Memfd ? 3 : 1;
    stat.inode = file.inode;
    stat.size = file.temporary ? temporary_size(file) : file.kind == File_object::Kind::Memfd
        ? memfd_size(*file.shared_backing) : file.size;
    stat.blocks = (stat.size + 511) / 512;
}

bool cached_stat(File_namespace const &root, std::string const &name, Linux_stat &stat)
{
    // procは呼出し時に名前の解決先が変わり得る。
    if (!root.immutable || !name.compare(0, 5, "proc/"))
        return false;
    for (size_t i = 0; i < root.metadata.size(); ++i) {
        auto const &entry = root.metadata[i];
        if (!entry.mode || root.file_names[i] != name)
            continue;
        stat.device = 1;
        stat.inode = i + 1;
        stat.mode = entry.mode;
        stat.size = entry.size;
        stat.blocks = (stat.size + 511) / 512;
        return true;
    }
    return false;
}

long resolve(Thread_state &thread, std::string const &name, std::shared_ptr<File_object> &file)
{
    if (name.compare(0, 5, "proc/") == 0) {
        long result = proc_file(thread, name, file);
        if (result != -ENOENT)
            return result;
    }
    return lookup_file(*thread.filesystem->root, name.c_str(), file);
}


long path_stat(Thread_state &thread, uint64_t address, Linux_stat &stat, bool nofollow = false,
               int32_t dirfd = AT_FDCWD)
{
    std::string name;
    long result = path_at(thread, dirfd, address, name, !nofollow);
    // rootの存在もlinux_filesの付与に従う。
    if (result == -EISDIR) {
        if (!thread.filesystem->root->capability.is_valid())
            return -EACCES;
        stat.mode = 0040000 | 0555;
        stat.device = 1;
        stat.inode = UINT64_MAX;
        return 0;
    }
    if (result < 0)
        return result;
    if (name.compare(0, 5, "proc/") == 0) {
        std::string target;
        if (!proc_link(thread, name, target)) {
            if (nofollow) {
                stat.mode = 0120777;
                stat.size = target.size();
                return 0;
            }
            if (target == "/" || name == "proc/self" || name == "proc/thread-self") {
                stat.mode = 0040555;
                return 0;
            }
            name = target.substr(1);
        }
    }
    if (long status = module_stat(thread, name, stat)) return status < 0 ? status : 0;
    if (auto driver = device_driver(name)) {
        if (!driver->available()) return -EACCES;
        stat.mode = 0020666;
        return 0;
    }
    if (int index = evdev_index(name); index >= 0) {
        stat.mode = 0020660;
        stat.rdevice = stat.inode = evdev_number(index);
        return 0;
    }
    if ((name.compare(0, 7, "dev/dri") == 0 || name.compare(0, 17, "sys/dev/char/226:") == 0)
        && drm_available()) {
        if (name == "dev/dri/card0" || name == "dev/dri/renderD128") {
            stat.mode = 0020660;
            stat.rdevice = (226 << 8) | (name == "dev/dri/card0" ? 0 : 128);
            stat.inode = stat.rdevice;
            return 0;
        }
        if (name == "dev/dri" || name == "sys/dev/char/226:0/device/drm"
            || name == "sys/dev/char/226:128/device/drm") {
            stat.mode = 0040555;
            return 0;
        }
    }
    if (name == "dev/null") {
        stat.mode = 0020666;
        return 0;
    }
    if (name == "dev/urandom") {
        stat.mode = 0020444;
        return 0;
    }
    std::shared_ptr<File_object> file;
    if (ram_path(thread, name)) {
        result = ram_open(thread, name, 0, 0, file);
        if (result < 0 && result != -EISDIR) return result;
        regular_stat(*file, stat);
        if (stat.uid == UINT32_MAX) stat.uid = thread.process->identity.uid.effective;
        if (stat.gid == UINT32_MAX) stat.gid = thread.process->identity.gid.effective;
        return 0;
    }
    if (temporary_path(name)) {
        if (!thread.filesystem->temporary)
            return -EACCES;
        if (name == "tmp") {
            stat.mode = 0040000 | 0777;
            stat.device = 2;
            stat.inode = UINT64_MAX;
            return 0;
        }
        result = lookup_temporary(*thread.filesystem, name, 0, 0, file);
    } else {
        if (cached_stat(*thread.filesystem->root, name, stat))
            return 0;
        result = resolve(thread, name, file);
    }
    if (result == -EISDIR) {
        stat.mode = 0040555;
        stat.inode = std::hash<std::string>{}(name);
        return 0;
    }
    if (result >= 0)
        regular_stat(*file, stat);
    return result;
}

long write_stat(Address_space &space, uint64_t address, Linux_stat &stat)
{
    // Dataspaceには所有者・時刻がない。0は仮想メタデータであり、権限判定には使わない。
    stat.links = 1;
    stat.block_size = Page_size;
    return Guest_access(space).store(address, stat) ? 0 : -EFAULT;
}

long read_console(Thread_state &thread, File_description &description, Registers const &r)
{
    auto console = description.object->console;
    if (!console.is_valid())
        return -EACCES;
    if (r.rdx > LONG_MAX)
        return -EINVAL;
    if (!r.rdx)
        return 0;
    if (!thread.process->address_space->writable(r.rsi, r.rdx))
        return -EFAULT;
    unsigned size = std::min<uint64_t>(r.rdx, L4_VCON_READ_SIZE);
    for (;;) {
        // Moeの診断Logや起動ROMへ代替しない。Vconのread権限はkernelも検査する。
        char data[L4_VCON_READ_SIZE];
        int count = l4_vcon_read(console.cap(), data, size);
        if (count < 0)
            return count == -L4_EPERM ? -EACCES : -EIO;
        if (count) {
            auto bytes = std::min<unsigned>(count, size);
            if (!Guest_access(*thread.process->address_space).copy_out(r.rsi, data, bytes))
                return -EFAULT;
            return bytes;
        }
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        if (__atomic_load_n(&description.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK)
            return -EAGAIN;
        timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += 1000000;
        if (deadline.tv_nsec >= 1000000000) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= 1000000000;
        }
        wait_state_change_until(deadline);
    }
}

}

std::shared_ptr<File_object> File_namespace::cached(std::string const &name) const
{
    if (!immutable)
        return {};
    for (auto const &entry : _cache)
        if (entry.file && entry.name == name)
            return entry.file;
    for (size_t i = 0; i < metadata.size(); ++i)
        if (metadata[i].mode && file_names[i] == name)
            return metadata[i].live.lock();
    return {};
}

void File_namespace::remember(std::string const &name, std::shared_ptr<File_object> const &file)
{
    if (!immutable)
        return;
    auto mapped_size = [](File_object const &object) {
        return (object.size + Page_size - 1) & ~(Page_size - 1);
    };
    size_t size = mapped_size(*file);
    if (size > cache_bytes)
        return;
    // 単純なFIFOで上限を守る。追い出しても、開いているfdの参照と位置は残る。
    size_t slot = _next;
    do {
        auto &entry = _cache[_next];
        if (entry.file)
            _cached_bytes -= mapped_size(*entry.file);
        entry = {};
        _next = (_next + 1) % Cache_entries;
    } while (_cached_bytes > cache_bytes - size);
    _cache[slot] = {name, file};
    _cached_bytes += size;
    // 容量回収が一周した場合も、入れた直後の項目を次の追い出し対象にしない。
    if (_next == slot)
        _next = (_next + 1) % Cache_entries;
}

bool File_namespace::clear_cache()
{
    bool had_entries = false;
    for (auto &entry : _cache) {
        had_entries |= bool(entry.file);
        entry = {};
    }
    _cached_bytes = 0;
    _next = 0;
    return had_entries;
}

File_object::~File_object()
{
    if (owns_console && console.is_valid())
        L4Re::Util::cap_alloc.free(console, L4Re::This_task, L4_FP_ALL_SPACES);
    if (data)
        L4Re::Env::env()->rm()->detach(data, nullptr);
    if (dataspace.is_valid())
        L4Re::Util::cap_alloc.free(dataspace, L4Re::This_task, L4_FP_ALL_SPACES);
}

long read_link(Thread_state &thread, Registers const &r)
{
    bool at = r.rax == 267;
    auto &space = *thread.process->address_space;
    long result;
    int capacity = int32_t(at ? r.r10 : r.rdx);
    if (capacity <= 0)
        return -EINVAL;
    std::string name, target;
    result = path_at(thread, at ? int32_t(r.rdi) : AT_FDCWD, at ? r.rsi : r.rdi, name, false);
    if (result < 0)
        return result == -EISDIR ? -EINVAL : result;
    auto ram = thread.filesystem->ram;
    if (ram && ram->links.count(name))
        target = "/" + ram->links.at(name);
    else if ((name == "sys/dev/char/226:0/device/subsystem"
         || name == "sys/dev/char/226:128/device/subsystem") && drm_available())
        target = "/sys/bus/pci";
    else if (proc_link(thread, name, target) < 0) {
        Linux_stat stat{};
        result = path_stat(thread, at ? r.rsi : r.rdi, stat, false, at ? int32_t(r.rdi) : AT_FDCWD);
        return result < 0 ? result : -EINVAL;
    }
    // readlinkは切り詰め時も末尾にNULを付けない。
    size_t size = std::min<size_t>(capacity, target.size());
    auto buffer = at ? r.rdx : r.rsi;
    if (!Guest_access(space).copy_out(buffer, target.data(), size)) return -EFAULT;
    return size;
}

long file_xattr(Thread_state &thread, Registers const &r)
{
    std::shared_ptr<File_object> file;
    if (r.rax == 190 || r.rax == 193 || r.rax == 199) {
        auto fd = thread.files->get(uint32_t(r.rdi));
        if (!fd || (fd->flags & Linux_o_path)) return -EBADF;
        file = fd->object;
    } else {
        std::string path;
        long result = path_at(thread, AT_FDCWD, r.rdi, path, r.rax != 189 && r.rax != 192 && r.rax != 198);
        if (result < 0) return result;
        if (!ram_path(thread, path)) return -EOPNOTSUPP;
        result = ram_open(thread, path, 0, 0, file);
        if (result < 0 && result != -EISDIR) return result;
    }
    if (!file->ram_attrs) return -EOPNOTSUPP;
    long sync = refresh_dirs(*thread.filesystem);
    if (sync < 0) return sync;

    auto &space = *thread.process->address_space;
    char name[256];
    long result = guest_path(space, r.rsi, name);
    if (result < 0) return result;
    auto &attrs = file->ram_attrs->xattrs;
    if (r.rax >= 191 && r.rax <= 193) {
        auto it = attrs.find(name);
        if (it == attrs.end()) return -ENODATA;
        auto &value = it->second;
        if (!r.r10 || value.empty()) return value.size();
        if (r.r10 < value.size()) return -ERANGE;
        if (!Guest_access(space).copy_out(r.rdx, value.data(), value.size())) return -EFAULT;
        return value.size();
    }
    bool acl = !std::strcmp(name, "system.posix_acl_default");
    if (acl && file->kind != File_object::Kind::Directory) return -EACCES;
    if (acl || thread.filesystem->root->privileged_xattr == name) {
        if (thread.process->identity.uid.effective) return -EPERM;
    } else if (std::strncmp(name, "user.", 5) != 0) return -EOPNOTSUPP;
    if (!name[5]) return -EINVAL;
    if (r.rax >= 197) return attrs.erase(name) ? publish_dirs(*thread.filesystem) : -ENODATA;
    if (r.r8 & ~3UL) return -EINVAL;
    if (r.r10 > 65536) return -E2BIG;
    if (r.r10 && !space.readable(r.rdx, r.r10)) return -EFAULT;
    bool exists = attrs.count(name);
    if ((r.r8 & 1) && exists) return -EEXIST;
    if ((r.r8 & 2) && !exists) return -ENODATA;
    std::string value;
    if (r.r10) value.assign(reinterpret_cast<char const *>(r.rdx), r.r10);
    if (acl && !valid_default_acl(value)) return -EINVAL;
    attrs[name] = std::move(value);
    return publish_dirs(*thread.filesystem);
}

long prepare_path_change(Thread_state &thread, Registers const &r, std::string &name)
{
    bool at = r.rax == 264 || r.rax == 316 || r.rax == 258 || r.rax == 263 || r.rax == 268 || r.rax == 260;
    if (r.rax == 263 && r.rdx && r.rdx != AT_REMOVEDIR) return -EINVAL;
    return path_at(thread, at ? int32_t(r.rdi) : AT_FDCWD, at ? r.rsi : r.rdi, name,
                   r.rax == 90 || r.rax == 92 || r.rax == 260 || r.rax == 268);
}

long change_path(Thread_state &thread, Registers const &r)
{
    std::string name;
    long result = prepare_path_change(thread, r, name);
    return result < 0 ? result : change_named_path(thread, r, name);
}

long change_named_path(Thread_state &thread, Registers const &r, std::string const &name)
{
    long result;
    bool at = r.rax == 264 || r.rax == 316 || r.rax == 258 || r.rax == 263 || r.rax == 268 || r.rax == 260;
    bool remove_dir = r.rax == 84 || (r.rax == 263 && r.rdx == AT_REMOVEDIR);
    if (remove_dir && !ram_path(thread, name)) return -EOPNOTSUPP;
    bool rename = r.rax == 82 || r.rax == 264 || r.rax == 316;
    if (ram_path(thread, name)) {
        std::string dest;
        if (rename) {
            if (r.rax == 316 && r.r8) return -EOPNOTSUPP;
            result = path_at(thread, at ? int32_t(r.rdx) : AT_FDCWD, at ? r.r10 : r.rsi, dest);
            if (result < 0) return result;
        }
        result = ram_change(thread, name, dest, r, at);
        return result < 0 ? result : publish_dirs(*thread.filesystem);
    }
    if (rename) return -EROFS;
    if (r.rax == 87 || r.rax == 263) {
        auto &tmp = thread.filesystem->temporary;
        if (temporary_path(name) && tmp && tmp->private_directory())
            return unlink_temporary(*tmp, name);
        return unlink_unix_socket(name);
    }
    if (!temporary_path(name)) {
        Linux_stat stat{};
        long status = path_stat(thread, at ? r.rsi : r.rdi, stat, false, at ? int32_t(r.rdi) : AT_FDCWD);
        if (r.rax == 83 || r.rax == 258)
            return status >= 0 ? -EEXIST : -EROFS;
        if (status < 0)
            return status;
        return -EROFS;
    }
    if (r.rax != 83 && r.rax != 258)
        return -EOPNOTSUPP;
    if (name == "tmp")
        return thread.filesystem->temporary ? -EEXIST : -EACCES;
    auto mode = (at ? r.rdx : r.rsi) & 0777 & ~thread.filesystem->umask;
    std::shared_ptr<File_object> unused;
    return lookup_temporary(*thread.filesystem, name, O_CREAT | O_EXCL, 0040000 | mode, unused);
}

long read_directory(Thread_state &thread, Registers const &r)
{
    auto file = thread.files->get(uint32_t(r.rdi));
    if (!file || file->object->kind != File_object::Kind::Directory)
        return file ? -ENOTDIR : -EBADF;
    Position_lock lock(*file);
    auto const &names = file->object->directory_entries;
    struct Entry {
        uint64_t inode, next;
        uint16_t size;
        uint8_t type;
        char name[256];
    };
    size_t used = 0;
    while (file->position() < names.size()) {
        std::string_view name = names[file->position()];
        bool directory = !name.empty() && name.back() == '/';
        if (directory)
            name.remove_suffix(1);
        if (name.size() >= sizeof(Entry::name))
            return -EIO;
        size_t size = (offsetof(Entry, name) + name.size() + 8) & ~size_t(7);
        if (r.rdx - used < size)
            return used ? long(used) : -EINVAL;
        uint8_t type = directory ? 4 : file->object->entry_type;
        auto ram = thread.filesystem->ram;
        if (ram && !ram->links.empty() && !file->object->path.empty()
            && ram->links.count(file->object->path + "/" + std::string(name)))
            type = 10; // DT_LNK
        Entry entry{file->position() + 1, file->position() + 1, uint16_t(size), type, {}};
        std::memcpy(entry.name, name.data(), name.size());
        if (!Guest_access(*thread.process->address_space).copy_out(r.rsi + used, &entry, size))
            return -EFAULT;
        ++file->position();
        used += size;
    }
    return used;
}

long prepare_open(Thread_state &thread, Registers &args, std::string &name)
{
    // openをopenatと同じ引数配置に揃え、ゲストのパスを一度だけ読む。
    if (args.rax == 2) {
        ++thread.counters.legacy_opens;
        args.r10 = args.rdx;
        args.rdx = args.rsi;
        args.rsi = args.rdi;
        args.rdi = AT_FDCWD;
    } else {
        ++thread.counters.opens;
    }
    return path_at(thread, int32_t(args.rdi), args.rsi, name, !(args.rdx & O_NOFOLLOW));
}

long open_file(Thread_state &thread, Registers const &r)
{
    Registers args = r;
    std::string name;
    long result = prepare_open(thread, args, name);
    return result < 0 ? result : open_path(thread, args, std::move(name));
}

long open_path(Thread_state &thread, Registers const &r, std::string name)
{
    long result;
    auto &files = *thread.files;
    if (auto driver = device_driver(name))
        return open_device(*driver, thread, name, r.rdx);
    if (int index = evdev_index(name); index >= 0)
        return open_evdev(thread, index, r.rdx);
    if (name == "dev/dri/card0" || name == "dev/dri/renderD128" || name == "dev/dri")
        return open_drm(thread, name, r.rdx);
    // 別プロセスのTIDは検索対象に含めない。
    uint32_t slack = 0;
    if (name.compare(0, 5, "proc/") == 0 && name.find("/timerslack_ns") != name.npos) {
        Process_guard guard;
        for (auto t : thread.process->threads)
            if (!t->exited() && name == "proc/" + std::to_string(t->tid) + "/timerslack_ns") {
                slack = t->tid;
                break;
            }
    }
    if (name == "dev/null" || slack) {
        if (r.rdx & O_DIRECTORY)
            return -ENOTDIR;
        auto desc = std::make_shared<File_description>();
        desc->object = std::make_shared<File_object>();
        desc->object->kind = slack ? File_object::Kind::Timer_slack : File_object::Kind::Null;
        if (slack)
            desc->object->inode = slack;
        desc->flags = r.rdx & O_ACCMODE;
        return files.install(std::move(desc), r.rdx & O_CLOEXEC);
    }
    bool interfaces = name == "sys/class/net" && L4Re::Env::env()->get_cap<void>("linux_net_admin").is_valid();
    if (interfaces || name == "proc/self/fd" || name == "proc/self/task"
        || name == "proc/" + std::to_string(thread.process->pid) + "/task") {
        if (!(r.rdx & O_DIRECTORY))
            return -EISDIR;
        int fd = files.find_free_fd();
        if (fd < 0)
            return fd;
        auto desc = std::make_shared<File_description>();
        desc->object = std::make_shared<File_object>();
        desc->object->kind = File_object::Kind::Directory;
        desc->object->path = name;
        files.replace(fd, desc, bool(r.rdx & O_CLOEXEC));
        auto &entries = desc->object->directory_entries;
        if (interfaces) entries.emplace_back("lo/");
        else if (name == "proc/self/fd") {
            for (unsigned i = 0; i < files.entries().size(); ++i)
                if (files.get(i))
                    entries.push_back(std::to_string(i));
        } else {
            for (auto t : thread.process->threads)
                if (!t->exited()) entries.push_back(std::to_string(t->tid));
        }
        return fd;
    }
    bool ram = ram_path(thread, name);
    bool temporary = temporary_path(name);
    bool terminal = name == "dev/tty";
    if (name == "dev/kmsg" && (r.rdx & O_ACCMODE) == O_WRONLY) {
        auto log = L4Re::Env::env()->get_cap<L4::Vcon>("linux_kmsg");
        if (!log.is_valid())
            return -EACCES;
        int i = files.find_free_fd();
        if (i < 0)
            return i;
        auto desc = std::make_shared<File_description>();
        desc->object = std::make_shared<File_object>();
        desc->object->kind = File_object::Kind::Console;
        desc->object->console = log;
        auto &names = thread.filesystem->root->file_names;
        auto pos = std::find(names.begin(), names.end(), name);
        desc->object->inode = (pos - names.begin()) + 1;
        desc->object->named_file = true;
        if (pos == names.end())
            names.push_back(name);
        desc->flags = O_WRONLY;
        files.replace(i, std::move(desc), bool(r.rdx & O_CLOEXEC));
        return i;
    }
    if ((r.rdx & Linux_access_mode) == Linux_access_mode)
        return -EINVAL;
    // muslのopenはx86-64でもO_LARGEFILEを付ける。offsetは初めから64ビットなので害なく許せる。
    // procのリンクからも公開rootの外へは探索しない。
    if (name.compare(0, 5, "proc/") == 0) {
        std::string target;
        if (!proc_link(thread, name, target)) {
            if (r.rdx & O_NOFOLLOW)
                return -ELOOP;
            if (target == "/" || name == "proc/self" || name == "proc/thread-self")
                return -EISDIR;
            name = target.substr(1);
            ram = ram_path(thread, name);
        }
    }
    if (!ram && !temporary && !terminal && (r.rdx & (Linux_access_mode | O_CREAT | O_TRUNC | O_APPEND)))
        return -EACCES;
    // BionicのrealpathはO_PATHで開き、proc/self/fdと元のファイルを照合する。
    uint64_t allowed = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | Linux_o_largefile;
    if (!temporary && !terminal)
        allowed |= Linux_o_path | O_DIRECTORY;
    if (ram) allowed |= O_SYNC | O_DSYNC | O_NOCTTY;
    if (temporary || ram)
        allowed |= Linux_access_mode | O_CREAT | O_EXCL | O_TRUNC | O_APPEND;
    if (terminal)
        allowed |= Linux_access_mode;
    if (r.rdx & ~allowed)
        return -EOPNOTSUPP;
    int index = files.find_free_fd();
    if (index < 0)
        return index;
    std::shared_ptr<File_object> file;
    if (name == "dev/urandom") {
        if (r.rdx & O_DIRECTORY)
            return -ENOTDIR;
        file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Random;
        result = 0;
    } else if (terminal) {
        auto tty = L4Re::Env::env()->get_cap<L4::Vcon>("linux_tty");
        if (!tty.is_valid() || !thread.process->family)
            return -EACCES;
        file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Input;
        file->terminal = true;
        file->console = tty;
        result = 0;
    } else if (ram) {
        result = ram_open(thread, name, r.rdx, r.r10 & 0777, file);
        if (result == -EISDIR && !(r.rdx & (Linux_access_mode | O_CREAT | O_TRUNC)))
            result = 0;
    } else if (temporary)
        result = lookup_temporary(*thread.filesystem, name, r.rdx,
                                  r.r10 & 0777 & ~thread.filesystem->umask, file);
    else
        result = resolve(thread, name, file);
    if (ram && !result && file->kind == File_object::Kind::Directory) {
        file = ram_directory(thread, file);
    } else if (!ram && (r.rdx & O_DIRECTORY)) {
        if (result != -EISDIR)
            return result < 0 ? result : -ENOTDIR;
        file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Directory;
        file->path = name;
        if (name == "dev/input") {
            if (name == "dev/input" && evdev_available()) {
                file->directory_entries = {"event0", "event1"};
                file->entry_type = 2; // DT_CHR
            }
        } else if (name == "dev") {
            file->directory_entries = {"null", "urandom"};
            std::shared_ptr<File_object> input;
            if (resolve(thread, "dev/input", input) == -EISDIR)
                file->directory_entries.emplace_back("input");
        } else {

            // Namespace自身は列挙できない。公開アーカイブ内の直下の通常ファイルを列挙する。
            result = archive_file(name + "/", *file);
            if (result < 0)
                return result == -ENOENT ? -EOPNOTSUPP : result;
        }
        result = 0;
    }
    if (result < 0)
        return result;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = r.rdx & (Linux_access_mode | O_NONBLOCK | O_APPEND | Linux_o_path);
    files.replace(index, std::move(description), bool(r.rdx & O_CLOEXEC));
    return static_cast<long>(index);
}

namespace {
// 連続したDataspaceと写像先の境界を揃えると、Moeが複数ページを一つのIPCで渡せる。
// 割当ての端数が大きくならないよう、ファイルサイズの1/8以下の境界を使う。
unsigned file_alignment(size_t size)
{
    unsigned shift = L4_PAGESHIFT;
    while (shift < L4_SUPERPAGESHIFT && (1UL << (shift + 1)) <= size / 8)
        ++shift;
    return shift;
}

// 起動モジュール数の上限を越える構成では、追加の通常ファイルをUSTARでまとめて渡す。
// fd転送時に他のファイルまで渡らないよう、選んだ内容だけを専用Dataspaceへ取り出す。
long archive_file(std::string const &name, File_object &file)
{
    auto env = L4Re::Env::env();
    auto archive = env->get_cap<L4Re::Dataspace>("linux_archive");
    if (!archive.is_valid())
        return -ENOENT;
    struct Archive_entry {
        size_t pos;
        size_t size;
        bool compressed;
    };
    static L4Re::Rm::Unique_region<unsigned char *> region;
    static size_t bytes;
    static bool indexed = false;
    static bool index_ok = false;
    static std::unordered_map<std::string, Archive_entry> entries;
    static std::unordered_map<std::string, std::vector<std::string>> directories;
    static std::unordered_set<std::string> dir_paths;
    if (!region.get()) {
        L4Re::Dataspace::Stats stats{};
        if (archive->info(&stats) < 0 || stats.size > 1024ULL * 1024 * 1024)
            return -EIO;
        bytes = stats.size;
        if (env->rm()->attach(&region, bytes, L4Re::Rm::F::Search_addr | L4Re::Rm::F::R | L4Re::Rm::F::No_eager_map,
                              L4::Ipc::make_cap(archive, L4_CAP_FPAGE_R)) < 0)
            return -ENOMEM;
    }
    if (!indexed) {
        indexed = true;
        constexpr size_t Block = 512;
        bool ok = true;
        for (size_t pos = 0; pos + Block <= bytes;) {
            auto header = reinterpret_cast<char const *>(region.get() + pos);
            if (!header[0])
                break;
            if (std::memcmp(header + 257, "ustar", 6) || header[156] != '0') {
                ok = false;
                break;
            }
            size_t size = 0;
            for (unsigned i = 124; i < 135; ++i) {
                if (header[i] < '0' || header[i] > '7') {
                    ok = false;
                    break;
                }
                size = size * 8 + header[i] - '0';
            }
            if (!ok)
                break;
            pos += Block;
            if (size > bytes - pos) {
                ok = false;
                break;
            }
            std::string_view raw_path(header, strnlen(header, 100));
            std::string full_path;
            if (header[345]) {
                full_path.assign(header + 345, strnlen(header + 345, 155));
                full_path += '/';
                full_path.append(raw_path);
                raw_path = full_path;
            }
            // ページ境界を調整する __pad/<番号> はディレクトリにも公開しない。
            if (raw_path.substr(0, 6) == "__pad/" && raw_path.size() > 6
                && raw_path.find_first_not_of("0123456789", 6) == raw_path.npos
                && size < Page_size && (pos + size + Block) % Page_size == 0) {
                pos += size;
                continue;
            }
            bool rom = !size && raw_path.size() > 4 && raw_path.substr(raw_path.size() - 4) == ".rom";
            if (rom)
                raw_path.remove_suffix(4);
            // ディレクトリ階層を事前に登録し、open/stat/getdents を O(1) 化する。
            std::string_view logical = raw_path;
            if (logical.size() > 2 && logical.substr(logical.size() - 2) == ".z")
                logical.remove_suffix(2);
            size_t slash = 0;
            while ((slash = logical.find('/', slash)) != logical.npos) {
                std::string dir(logical.substr(0, slash));
                if (dir_paths.insert(dir).second) {
                    // 親ディレクトリへの登録も行う。
                    size_t parent_slash = dir.rfind('/');
                    std::string parent_key = parent_slash == dir.npos ? std::string() : dir.substr(0, parent_slash + 1);
                    std::string leaf = (parent_slash == dir.npos ? dir : dir.substr(parent_slash + 1)) + '/';
                    auto &list = directories[parent_key];
                    if (std::find(list.begin(), list.end(), leaf) == list.end())
                        list.push_back(std::move(leaf));
                }
                ++slash;
            }
            {
                size_t last = logical.rfind('/');
                std::string parent_key = last == logical.npos ? std::string() : std::string(logical.substr(0, last + 1));
                std::string_view leaf_view = last == logical.npos ? logical : logical.substr(last + 1);
                if (!leaf_view.empty() && leaf_view != "." && leaf_view != "..") {
                    auto &list = directories[parent_key];
                    std::string leaf(leaf_view);
                    if (std::find(list.begin(), list.end(), leaf) == list.end())
                        list.push_back(std::move(leaf));
                }
            }
            if (!rom) {
                bool compressed = raw_path.size() > 2 && raw_path.substr(raw_path.size() - 2) == ".z";
                std::string key(compressed ? raw_path.substr(0, raw_path.size() - 2) : raw_path);
                entries.emplace(std::move(key), Archive_entry{pos, size, compressed});
            }
            pos += (size + Block - 1) & ~(Block - 1);
        }
        index_ok = ok;
    }
    if (!index_ok)
        return -EIO;
    if (file.kind == File_object::Kind::Directory) {
        auto it = directories.find(name);
        if (it == directories.end() || it->second.empty())
            return -ENOENT;
        file.directory_entries = it->second;
        return 0;
    }
    if (dir_paths.find(name) != dir_paths.end())
        return -EISDIR;
    auto it = entries.find(name);
    if (it == entries.end())
        return -ENOENT;
    auto const &entry = it->second;
    auto memory = env->get_cap<L4Re::Mem_alloc>("linux_memory");
    if (!memory.is_valid())
        return -EACCES;
    if (entry.compressed) {
        uint32_t length;
        if (entry.size <= sizeof(length))
            return -EIO;
        auto src = region.get() + entry.pos;
        std::memcpy(&length, src, sizeof(length));
        if (!length)
            return -EIO;
        if (length > Max_file_bytes)
            return -EFBIG;
        L4Re::Rm::Unique_region<unsigned char *> output;
        unsigned align = file_alignment(length);
        // 連続領域を確保できなくても、従来のページ単位の割当てで読めるようにする。
        bool contiguous = align > L4_PAGESHIFT
            && memory->alloc(length, file.dataspace, L4Re::Mem_alloc::Continuous, align) >= 0;
        if (!contiguous && memory->alloc(length, file.dataspace) < 0)
            return -ENOMEM;
        using F = L4Re::Rm::F;
        if (env->rm()->attach(&output, length, F::Search_addr | F::RW | F::No_eager_map,
                              L4::Ipc::make_cap(file.dataspace, L4_CAP_FPAGE_RW), 0, align) < 0)
            return -ENOMEM;
        auto base = reinterpret_cast<uintptr_t>(output.get());
        if (file.dataspace->map_region(0, L4Re::Dataspace::F::RW, base, base + length) < 0)
            return -ENOMEM;
        uLongf written = length;
        if (uncompress(output.get(), &written, src + 4, entry.size - 4) != Z_OK || written != length)
            return -EIO;
        file.size = length;
        return 0;
    }
    if (entry.size > Max_file_bytes)
        return -EFBIG;
    long result = memory->alloc(entry.size, file.dataspace);
    if (result < 0)
        return -ENOMEM;
    file.size = entry.size;
    return file.dataspace->copy_in(0, archive, entry.pos, entry.size) < 0 ? -EIO : 0;
}

long load_file(File_namespace &root, std::string const &name, std::shared_ptr<File_object> &output)
{
    auto file = std::make_shared<File_object>();
    file->dataspace = L4Re::Util::cap_alloc.alloc<L4Re::Dataspace>();
    if (!file->dataspace.is_valid())
        return -ENOMEM;
    // interpreterとopenは同じ公開rootを使う。起動用ROMへのフォールバックは設けない。
    long result = root.capability->query(name.c_str(), file->dataspace, 0);
    bool const direct = result >= 0;
    if (result == -L4_ENOENT) {
        result = archive_file(name, *file);
        if (result < 0)
            return result;
    } else if (result < 0)
        return result == -L4_EPERM ? -EACCES : -EIO;
    // archive_file()は論理サイズと確保サイズを確定済みのため、Moeへのinfo IPCを省略する。
    if (direct || !file->size) {
        L4Re::Dataspace::Stats stats{};
        result = file->dataspace->info(&stats);
        if (result < 0 && l4_error(L4::Cap<L4::Meta>(file->dataspace.cap())->supports(L4Re::Namespace::Protocol)) > 0)
            return -EISDIR;
        if (result < 0 || stats.size > Max_file_bytes)
            return result < 0 ? -EIO : -EFBIG;
        // allocatorのページ丸めをファイルの論理サイズに含めない。
        if (!file->size)
            file->size = stats.size;
        if (file->size > stats.size)
            return -EIO;
    }
    if (file->size) {
        size_t mapped = (file->size + Page_size - 1) & ~(Page_size - 1);
        result = L4Re::Env::env()->rm()->attach(&file->data, mapped,
            L4Re::Rm::F::Search_addr | L4Re::Rm::F::R | L4Re::Rm::F::No_eager_map,
            L4::Ipc::make_cap(file->dataspace, L4_CAP_FPAGE_R), 0, file_alignment(file->size));
        if (result < 0)
            return -ENOMEM;
        // 大きなROMはヘッダだけ調べて閉じることが多い。先頭で読取りを確認し、
        // 残りのページは実際に読んだときにRMから受け取る。
        size_t eager = root.immutable && mapped > File_namespace::Small_file_bytes
            ? Page_size : mapped;
        auto base = reinterpret_cast<uintptr_t>(file->data);
        result = file->dataspace->map_region(0, L4Re::Dataspace::F::R, base, base + eager);
        if (result < 0)
            return result == -L4_EPERM ? -EACCES : -ENOMEM;
    }
    size_t identity = 0;
    while (identity < root.file_names.size() && root.file_names[identity] != name)
        ++identity;
    if (identity == root.file_names.size())
        root.file_names.emplace_back(name);
    // Dataspaceのnative inodeはないため、公開namespace内の名前をこのtask内のidentityにする。
    file->inode = identity + 1;
    file->named_file = true;
    // 大きなファイルは本体をキャッシュから追い出しても、statやaccessのたびに再展開しない。
    if (root.immutable && file->size > File_namespace::Small_file_bytes) {
        Linux_stat stat{};
        regular_stat(*file, stat);
        if (root.metadata.size() <= identity) root.metadata.resize(identity + 1);
        root.metadata[identity] = {file->size, stat.mode, file};
    }
    output = std::move(file);
    return 0;
}
}

long lookup_file(File_namespace &root, char const *path, std::shared_ptr<File_object> &output)
{
    std::string name;
    long result = namespace_path(path, name);
    if (result < 0)
        return result;
    if (!root.capability.is_valid())
        return -EACCES;
    if (auto file = root.cached(name)) {
        output = std::move(file);
        return 0;
    }
    static l4_cap_idx_t cached_root_cap = L4_INVALID_CAP;
    static std::unordered_set<std::string> missing_files;
    if (root.immutable) {
        if (cached_root_cap != root.capability.cap()) {
            cached_root_cap = root.capability.cap();
            missing_files.clear();
        }
        if (missing_files.find(name) != missing_files.end())
            return -ENOENT;
    }
    result = load_file(root, name, output);
    // 空きslot・写像の不足をcacheだけで引き起こさない。開いているfdの参照は回収されない。
    if (result == -ENOMEM && root.clear_cache())
        result = load_file(root, name, output);
    // 成功した実体だけを保持し、EACCESや失敗途中のCapabilityを再利用しない。
    // 不変namespaceでのENOENTは再度のMoe IPCを避けるため記録する。
    if (result >= 0)
        root.remember(name, output);
    else if (result == -ENOENT && root.immutable && missing_files.size() < 4096)
        missing_files.insert(name);
    return result;
}

long inotify_call(Thread_state &thread, Registers const &r)
{
    auto &files = *thread.files;
    if (r.rax == 253 || r.rax == 294) {
        unsigned flags = r.rax == 294 ? r.rdi : 0;
        if (flags & ~(O_NONBLOCK | O_CLOEXEC)) return -EINVAL;
        int fd = files.find_free_fd();
        if (fd < 0)
            return fd;
        auto desc = std::make_shared<File_description>();
        desc->object = std::make_shared<File_object>();
        desc->object->kind = File_object::Kind::Inotify;
        desc->object->inotify = std::make_shared<Directory_watch>();
        desc->flags = flags & O_NONBLOCK;
        files.replace(fd, std::move(desc), bool(flags & O_CLOEXEC));
        return fd;
    }
    auto desc = files.get(uint32_t(r.rdi));
    if (!desc) return -EBADF;
    if (!desc->object->inotify) return -EINVAL;
    auto &watch = *desc->object->inotify;
    if (r.rax == 255) {
        unsigned id = r.rsi;
        if (!id || id > watch.paths.size() || watch.paths[id - 1].empty()) return -EINVAL;
        watch.paths[id - 1].clear();
        watch.removed.push_back(id);
        watch.readiness.notify(Ready_read);
        notify_state_change();
        return 0;
    }
    std::string name;
    long result = path_at(thread, AT_FDCWD, r.rsi, name);
    if (result < 0) return result;
    // 動的なファイル変更を通知できない場所で監視に成功したことにしない。
    if (name != "dev" && name != "dev/input") return -EOPNOTSUPP;
    if (!(r.rdx & 0xfff)) return -EINVAL;
    std::shared_ptr<File_object> dir;
    result = resolve(thread, name, dir);
    if (result != -EISDIR) return result < 0 ? result : -ENOTDIR;
    auto it = std::find(watch.paths.begin(), watch.paths.end(), name);
    if (it != watch.paths.end()) return it - watch.paths.begin() + 1;
    watch.paths.push_back(name);
    return watch.paths.size();
}

long read_file(Thread_state &thread, Registers const &r)
{
    auto description = thread.files->share(uint32_t(r.rdi));
    if (description && description->object->ops)
        return description->object->ops->read(thread, r);
    if (description && description->object->evdev)
        return description->object->evdev->read(thread, *description, r);
    if (description && description->object->inotify) {
        auto &removed = description->object->inotify->removed;
        while (removed.empty()) {
            if (description->status_flags() & O_NONBLOCK) return -EAGAIN;
            if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
            wait_state_change();
        }
        uint32_t event[] = {uint32_t(removed.front()), 0x8000, 0, 0};
        if (r.rdx < sizeof(event)) return -EINVAL;
        if (!Guest_access(*thread.process->address_space).store(r.rsi, event)) return -EFAULT;
        removed.erase(removed.begin());
        return sizeof(event);
    }
    if (description && description->object->kind == File_object::Kind::Timer_slack) {
        if ((description->flags & O_ACCMODE) == O_WRONLY)
            return -EBADF;
        Process_guard guard;
        std::string text;
        for (auto t : thread.process->threads)
            if (!t->exited() && t->tid == description->object->inode) {
                text = std::to_string(t->timer_slack) + "\n";
                break;
            }
        if (text.empty()) return -ESRCH;
        auto &offset = description->offset;
        if (offset >= text.size()) return 0;
        auto bytes = std::min<size_t>(r.rdx, text.size() - offset);
        if (!Guest_access(*thread.process->address_space).copy_out(r.rsi, text.data() + offset, bytes))
            return -EFAULT;
        offset += bytes;
        return bytes;
    }
    if (description && description->object->kind == File_object::Kind::Null)
        return (description->flags & O_ACCMODE) == O_WRONLY ? -EBADF : 0;
    if (description && description->object->kind == File_object::Kind::Random) {
        Guest_access access(*thread.process->address_space);
        auto dest = access.output(r.rsi, r.rdx);
        return r.rdx && !dest ? -EFAULT : hardware_random(dest, r.rdx);
    }
    if (description && description->object->timer)
        return read_timer(thread, *description, r);
    if (description && description->object->eventfd) {
        Io_vector vector{r.rsi, r.rdx};
        return transfer_eventfd(thread, *description, &vector, 1, r.rdx, false);
    }
    if (description && (description->object->terminal || description->object->pipe || description->object->temporary || description->object->kind == File_object::Kind::Socket || description->object->kind == File_object::Kind::Memfd)) {
        if (r.rdx > LONG_MAX)
            return -EINVAL;
        if (r.rdx && !thread.process->address_space->writable(r.rsi, r.rdx))
            return -EFAULT;
        if (description->object->terminal)
            return terminal_read(thread, *description, r.rsi, r.rdx);
        Io_vector vector{r.rsi, r.rdx};
        if (description->object->kind == File_object::Kind::Memfd)
            return transfer_memfd(thread, *description, &vector, 1, r.rdx, false);
        if (description->object->kind == File_object::Kind::Socket)
            return transfer_socket(thread, *description, &vector, 1, r.rdx, false);
        if (description->object->pipe)
            return transfer_pipe(thread, *description, &vector, 1, r.rdx, false);
        return transfer_temporary(*description, &vector, 1, r.rdx, false);
    }
    if (description && description->object->kind == File_object::Kind::Input)
        return read_console(thread, *description, r);
    auto file = find_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    Position_lock lock(*file);
    long result = read_at(thread, *file, r.rsi, r.rdx, file->position());
    if (result > 0)
        file->position() += result;
    return result;
}

long pread_file(Thread_state &thread, Registers const &r)
{
    if (r.r10 > uint64_t(INT64_MAX))
        return -EINVAL;
    auto description = thread.files->get(r.rdi);
    if (description && (description->object->pipe || description->object->kind == File_object::Kind::Socket
                        || description->object->eventfd))
        return -ESPIPE;
    if (description && description->object->kind == File_object::Kind::Memfd) {
        if (r.rdx > LONG_MAX)
            return -EINVAL;
        Io_vector vector{r.rsi, r.rdx};
        size_t position = r.r10;
        return transfer_memfd(thread, *description, &vector, 1, r.rdx, false, &position);
    }
    if (description && description->object->temporary) {
        if (r.rdx > LONG_MAX)
            return -EINVAL;
        if (r.rdx && !thread.process->address_space->writable(r.rsi, r.rdx))
            return -EFAULT;
        Io_vector vector{r.rsi, r.rdx};
        size_t offset = r.r10;
        return transfer_temporary(*description, &vector, 1, r.rdx, false, &offset);
    }
    auto file = find_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    // 通常のreadと同じ範囲検査を使うが、fdの共有位置は変更しない。
    return read_at(thread, *file, r.rsi, r.rdx, r.r10);
}

long seek_file(Thread_state &thread, Registers const &r)
{
    uint32_t fd = r.rdi;
    auto description = thread.files->get(fd);
    if (description && description->object->eventfd)
        return 0;
    if (description && (description->object->pipe || description->object->kind == File_object::Kind::Socket))
        return -ESPIPE;
    if (description && description->object->temporary)
        return seek_temporary(*description, r.rsi, r.rdx);
    if (description && description->object->kind != File_object::Kind::Regular
        && description->object->kind != File_object::Kind::Memfd) {
        long result = check_output(thread, fd);
        return result < 0 ? result : -ESPIPE;
    }
    auto file = description && description->object->kind == File_object::Kind::Memfd ? description : find_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    Position_lock lock(*file);
    uint64_t base;
    switch (static_cast<uint32_t>(r.rdx)) {
    case SEEK_SET:
        base = 0;
        break;
    case SEEK_CUR:
        base = file->position();
        break;
    case SEEK_END:
        base = file->object->kind == File_object::Kind::Memfd ? memfd_size(*file->object->shared_backing) : file->object->size;
        break;
    default:
        return -EINVAL;
    }
    uint64_t position;
    if (r.rsi > uint64_t(INT64_MAX)) {
        // INT64_MINの符号反転を符号付きで行うと未定義動作になるため、絶対値もunsignedで求める。
        uint64_t backwards = uint64_t(0) - r.rsi;
        if (backwards > base)
            return -EINVAL;
        position = base - backwards;
    } else {
        if (r.rsi > uint64_t(INT64_MAX) - base)
            return -EINVAL;
        position = base + r.rsi;
    }
    // エラー時は位置を変えない。次のreadまで含めてLinuxの挙動を維持する。
    file->position() = position;
    return static_cast<long>(position);
}

static long fd_stat(Thread_state &thread, uint32_t fd, Linux_stat &stat)
{
    auto description = thread.files->get(fd);
    if (description && description->object->ops) {
        long mode = description->object->ops->mode();
        if (mode < 0) return mode;
        stat.mode = mode;
        stat.inode = description->object->inode;
    } else if (description && description->object->ram_attrs) {
        long result = refresh_dirs(*thread.filesystem);
        if (result < 0) return result;
        regular_stat(*description->object, stat);
        if (stat.uid == UINT32_MAX) stat.uid = thread.process->identity.uid.effective;
        if (stat.gid == UINT32_MAX) stat.gid = thread.process->identity.gid.effective;
    } else if (description && description->object->kind == File_object::Kind::Directory) {
        stat.mode = 0040555;
    } else if (description && (description->object->eventfd || description->object->epoll)) {
        stat.mode = 0600;
        stat.links = 1;
        stat.device = 4;
        stat.inode = 1;
    } else if (description && description->object->kind == File_object::Kind::Null) {
        stat.mode = 0020666;
    } else if (description && description->object->kind == File_object::Kind::Random) {
        stat.mode = 0020444;
    } else if (description && (description->object->drm || description->object->evdev)) {
        stat.mode = 0020660;
        stat.rdevice = stat.inode = description->object->inode;
    } else if (description && description->object->kind == File_object::Kind::Drm) {
        stat.mode = 0100600;
        stat.size = description->object->size;
    } else if (description && description->object->kind == File_object::Kind::Socket) {
        stat.mode = 0140000 | 0600;
    } else if (description && description->object->pipe) {
        stat.mode = 0010000 | 0600;
    } else if (description && (description->object->temporary || description->object->kind == File_object::Kind::Memfd)) {
        regular_stat(*description->object, stat);
    } else if (description && description->object->kind != File_object::Kind::Regular) {
        long result = check_output(thread, fd);
        if (result < 0)
            return result;
        // Vconはseekできない出力デバイスとして公開し、通常ファイルと区別する。
        stat.mode = 0020000 | (description->object->kind == File_object::Kind::Input ? 0444 : 0222);
        stat.inode = 1;
    } else {
        if (!description)
            return -EBADF;
        regular_stat(*description->object, stat);
    }
    return 0;
}

long stat_file(Thread_state &thread, Registers const &r)
{
    Linux_stat stat{};
    long result = fd_stat(thread, r.rdi, stat);
    return result < 0 ? result : write_stat(*thread.process->address_space, r.rsi, stat);
}

long stat_path(Thread_state &thread, Registers const &r)
{
    Linux_stat stat{};
    long result = path_stat(thread, r.rdi, stat, r.rax == 6);
    return result < 0 ? result : write_stat(*thread.process->address_space, r.rsi, stat);
}

long access_file(Thread_state &thread, Registers const &r)
{
    uint32_t mode = r.rsi;
    if (mode & ~7U)
        return -EINVAL;
    Linux_stat stat{};
    long result = path_stat(thread, r.rdi, stat);
    if (result < 0)
        return result;
    // ROMの書込みは禁止し、ELF・directory・一時ファイルのmodeをそれぞれ反映する。
    return (((mode & 2) && !(stat.mode & 0222)) || ((mode & 1) && !(stat.mode & 0111))) ? -EACCES : 0;
}

// HWUIはフォントの同一性をstatxのデバイス番号とinodeで判定する。
// 従来のstatと同じ公開範囲・inodeを使い、ROMにない時刻は未提供とする。
static long write_statx(Address_space &space, uint64_t address, Linux_stat const &stat)
{
    struct Linux_statx {
        uint32_t mask, block_size;
        uint64_t attributes;
        uint32_t links, uid, gid;
        uint16_t mode, padding;
        uint64_t inode, size, blocks, attributes_mask;
        uint64_t timestamps[8];
        uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
        uint64_t reserved[14];
    } out{};
    static_assert(sizeof(out) == 256 && offsetof(Linux_statx, rdev_major) == 128);
    out.mask = 0x71f; // STATX_BASIC_STATSからATIME、MTIME、CTIMEを除く。
    out.block_size = Page_size;
    out.links = 1;
    out.uid = stat.uid;
    out.gid = stat.gid;
    out.mode = stat.mode;
    out.inode = stat.inode;
    out.size = stat.size;
    out.blocks = stat.blocks;
    out.rdev_major = stat.rdevice >> 8;
    out.rdev_minor = stat.rdevice & 255;
    out.dev_major = stat.device >> 8;
    out.dev_minor = stat.device & 255;
    return Guest_access(space).store(address, out) ? 0 : -EFAULT;
}

long stat_at(Thread_state &thread, Registers const &r)
{
    constexpr unsigned Empty_path = 0x1000;
    constexpr unsigned No_automount = 0x800;
    constexpr unsigned Sync = 0x6000;
    bool extended = r.rax == 332;
    uint32_t flags = extended ? r.rdx : r.r10;
    if (extended && ((r.r10 & 0x80000000U) || (flags & Sync) == Sync))
        return -EINVAL;
    if (flags & ~(Empty_path | No_automount | AT_SYMLINK_NOFOLLOW | (extended ? Sync : 0)))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    bool by_fd = false;
    if (flags & Empty_path) {
        if (r.rsi && !space.readable(r.rsi, 1)) return -EFAULT;
        by_fd = !r.rsi || !*reinterpret_cast<char const *>(r.rsi);
    }
    Linux_stat stat{};
    long result = by_fd ? fd_stat(thread, r.rdi, stat)
                          : path_stat(thread, r.rsi, stat, flags & AT_SYMLINK_NOFOLLOW, r.rdi);
    if (result < 0) return result;
    return extended ? write_statx(space, r.r8, stat) : write_stat(space, r.rdx, stat);
}

long access_at(Thread_state &thread, Registers const &r)
{
    if (r.rdx & ~7U) return -EINVAL;
    Linux_stat stat{};
    long result = path_stat(thread, r.rsi, stat, false, int32_t(r.rdi));
    if (result < 0) return result;
    return (((r.rdx & 2) && !(stat.mode & 0222)) || ((r.rdx & 1) && !(stat.mode & 0111))) ? -EACCES : 0;
}

long statfs_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    Linux_statfs stat{};
    stat.block_size = stat.fragment_size = Page_size;
    stat.name_length = 255;
    bool ram = false;
    if (r.rax == 137) {
        std::string name;
        long result = path_at(thread, AT_FDCWD, r.rdi, name);
        if (result < 0) return result;
        std::shared_ptr<File_object> status;
        ram = ram_path(thread, name);
        if (ram) {
            result = ram_open(thread, name, 0, 0, status);
            if (result < 0 && result != -EISDIR) return result;
        }
        else return -ENOENT;
    } else {
        auto description = thread.files->get(uint32_t(r.rdi));
        if (!description) return -EBADF;
        auto &file = *description->object;
        ram = file.ram_attrs != 0;
        if (file.ops && file.ops->fs_type()) stat.type = file.ops->fs_type();
        else if (file.eventfd || file.epoll) stat.type = 0x09041934; // ANON_INODE_FS_MAGIC
        else if (file.kind == File_object::Kind::Regular) {
            stat.type = 0x7275; // ROMFS_MAGIC
            stat.flags = 1; // ST_RDONLY
        } else if (file.kind == File_object::Kind::Memfd)
            stat.type = 0x01021994;
        else if (!ram) return -EOPNOTSUPP;
    }
    if (!space.writable(r.rsi, sizeof(stat))) return -EFAULT;
    if (ram) {
        // RAMファイルと通常メモリは同じallocatorの残量を消費する。
        L4Re::Mem_alloc::Stats stats{};
        if (!space.memory.is_valid() || space.memory->info(stats) < 0) return -EIO;
        stat.type = 0x01021994; // TMPFS_MAGIC
        stat.blocks = stats.mem_limit / Page_size;
        stat.blocks_free = stat.blocks_available = stats.mem_free / Page_size;
    }
    return Guest_access(space).store(r.rsi, stat) ? 0 : -EFAULT;
}

long read_vector(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto description = thread.files->share(uint32_t(r.rdi));
    if (!description)
        return -EBADF;
    if (description->object->kind == File_object::Kind::Console
        || description->object->kind == File_object::Kind::Pipe_write
        || ((description->object->temporary || description->object->terminal)
            && (__atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_WRONLY))
        return -EBADF;
    if (r.rdx > Max_io_vectors)
        return -EINVAL;
    if (!r.rdx)
        return 0;
    // 読み取り先がiovec自身と重なっても、後続の要素の解釈を変えないよう先に複製する。
    std::array<Io_vector, Max_io_vectors> vectors;
    if (!Guest_access(space).copy_in(vectors.data(), r.rsi, r.rdx * sizeof(Io_vector)))
        return -EFAULT;
    uint64_t total = 0;
    for (uint64_t i = 0; i < r.rdx; ++i) {
        if (vectors[i].size > uint64_t(LONG_MAX) - total)
            return -EINVAL;
        total += vectors[i].size;
        if ((description->object->pipe || description->object->temporary || description->object->kind == File_object::Kind::Socket || description->object->kind == File_object::Kind::Memfd)
            && vectors[i].size && !space.writable(vectors[i].base, vectors[i].size))
            return -EFAULT;
    }
    if (description->object->eventfd)
        return total ? transfer_eventfd(thread, *description, vectors.data(), r.rdx, total, false) : 0;
    if (description->object->kind == File_object::Kind::Memfd)
        return transfer_memfd(thread, *description, vectors.data(), r.rdx, total, false);
    if (description->object->kind == File_object::Kind::Socket)
        return transfer_socket(thread, *description, vectors.data(), r.rdx, total, false);
    if (description->object->pipe)
        return transfer_pipe(thread, *description, vectors.data(), r.rdx, total, false);
    if (description->object->temporary)
        return transfer_temporary(*description, vectors.data(), r.rdx, total, false);
    if (description->object->kind == File_object::Kind::Input) {
        for (uint64_t i = 0; i < r.rdx; ++i) {
            if (!vectors[i].size)
                continue;
            Registers part = r;
            part.rsi = vectors[i].base;
            part.rdx = vectors[i].size;
            // Vconで一度受け取れた入力は部分成功として返し、次のvectorまで待ち直さない。
            return read_file(thread, part);
        }
        return 0;
    }
    auto file = find_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    Position_lock lock(*file);
    long copied = 0;
    for (uint64_t i = 0; i < r.rdx; ++i) {
        auto const &vector = vectors[i];
        long result = read_at(thread, *file, vector.base, vector.size, file->position());
        // 後半のバッファだけが不正なら、既に読めたバイト数と位置を保持して部分成功を返す。
        if (result < 0)
            return copied ? copied : result;
        file->position() += result;
        copied += result;
        if (uint64_t(result) != vector.size)
            break;
    }
    return copied;
}

long control_fd(Thread_state &thread, Registers const &r)
{
    auto &files = *thread.files;
    uint32_t source = r.rdi;
    auto description = files.get(source);
    if (!description)
        return -EBADF;
    bool cloexec = false;
    uint32_t destination = 0;
    if (r.rax == Fcntl) {
        switch (uint32_t(r.rsi)) {
        case F_GETLK:
        case F_SETLK:
        case F_SETLKW: {
            // POSIXのロック所有者はプロセス単位。転送禁止のTask専用ファイルに競合相手はいない。
            if (!description->object->ram_attrs || description->object->kind != File_object::Kind::Memfd)
                return -EOPNOTSUPP;
            auto &space = *thread.process->address_space;
            if (!space.readable(r.rdx, 32)) return -EFAULT;
            auto type = reinterpret_cast<int16_t *>(r.rdx);
            if (*type != F_RDLCK && *type != F_WRLCK && *type != F_UNLCK) return -EINVAL;
            if (r.rsi == F_GETLK) {
                if (!space.writable(r.rdx, 32)) return -EFAULT;
                *type = F_UNLCK;
            } else if ((*type == F_WRLCK && (description->flags & 3) == O_RDONLY)
                       || (*type == F_RDLCK && (description->flags & 3) == O_WRONLY)) return -EBADF;
            return 0;
        }
        case 1033: // F_ADD_SEALS
        case 1034: // F_GET_SEALS
            return description->object->kind == File_object::Kind::Memfd
                ? memfd_seal(*description, r.rsi, r.rdx) : -EINVAL;
        case F_GETFD:
            return files.entries()[source].close_on_exec ? FD_CLOEXEC : 0;
        case F_SETFD:
            files.set_cloexec(source, r.rdx & FD_CLOEXEC);
            return 0;
        case F_GETFL:
            return __atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED)
                | (!description->object->terminal && (description->object->kind == File_object::Kind::Console
                    || description->object->kind == File_object::Kind::Pipe_write) ? O_WRONLY : O_RDONLY);
        case F_SETFL: {
            if (description->flags & Linux_o_path)
                return -EBADF;
            if (r.rdx & ~(uint64_t(O_ACCMODE | O_NONBLOCK | O_APPEND) | Linux_o_largefile))
                return -EOPNOTSUPP;
            uint32_t access = __atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED) & O_ACCMODE;
            uint32_t status = access | (r.rdx & (O_NONBLOCK | O_APPEND));
            __atomic_store_n(&description->status_flags(), status, __ATOMIC_RELAXED);
            return 0;
        }
        case F_DUPFD:
        case F_DUPFD_CLOEXEC:
            if (int32_t(r.rdx) < 0 || r.rdx >= files.limit)
                return -EINVAL;
            destination = r.rdx;
            cloexec = r.rsi == F_DUPFD_CLOEXEC;
            break;
        default:
            return -EOPNOTSUPP;
        }
    } else if (r.rax == Dup2 || r.rax == Dup3) {
        destination = r.rsi;
        if (destination >= files.limit)
            return -EBADF;
        if (r.rax == Dup3) {
            if (r.rdx & ~uint64_t(O_CLOEXEC) || source == destination)
                return -EINVAL;
            cloexec = r.rdx & O_CLOEXEC;
        } else if (source == destination)
            return destination;
        // 複製は同じopen file descriptionを共有する。closeは片方のfdだけを外す。
        return files.replace(destination, files.share(source), cloexec);
    }
    return files.install(files.share(source), cloexec, destination);
}

long close_file(Thread_state &thread, uint64_t raw_fd)
{
    return thread.files->close(uint32_t(raw_fd));
}
}
