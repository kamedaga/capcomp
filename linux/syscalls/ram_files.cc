#include "ram_files.h"
#include "memfd.h"
#include "path.h"
#include "temporary.h"
#include <l4/re/env>
#include <string_view>
#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <map>

namespace Capcomp {
std::shared_ptr<File_object> ram_make_directory(std::string const &name, unsigned mode, unsigned uid)
{
    auto file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Directory;
    file->path = name;
    file->inode = std::hash<std::string>{}(name);
    file->ram_attrs = std::make_shared<Ram_attributes>();
    file->ram_attrs->mode = 0040000 | mode;
    file->ram_attrs->uid = file->ram_attrs->gid = uid;
    return file;
}

constexpr char Default_acl[] = "system.posix_acl_default";
// 親とヘルパーのアドレス空間は異なる。共有するのはディレクトリ名と属性の値だけ。
struct Directory_table {
    uint32_t version, size;
    char data[64 * 1024 - 8];
};

static Directory_table &table(Ram_files &ram)
{
    return *reinterpret_cast<Directory_table *>(ram.shared->data);
}

// 偶数は確定した世代、奇数は書込み中。別Taskと競合してもロックを持ったまま待たない。
long refresh_dirs(Fs_context &fs)
{
    if (!fs.ram || !fs.ram->shared) return 0;
    auto &ram = *fs.ram;
    auto &src = table(ram);
    auto version = __atomic_load_n(&src.version, __ATOMIC_ACQUIRE);
    if (version & 1) return -EAGAIN;
    if (version == ram.version) return 0;
    auto size = __atomic_load_n(&src.size, __ATOMIC_RELAXED);
    if (!size || size > sizeof(src.data)) return -EIO;
    std::string copy(src.data, size);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&src.version, __ATOMIC_RELAXED) != version) return -EAGAIN;

    std::string_view input(copy);
    auto number = [&](uint32_t &value) {
        if (input.size() < sizeof(value)) return false;
        memcpy(&value, input.data(), sizeof(value));
        input.remove_prefix(sizeof(value));
        return true;
    };
    auto text = [&](std::string &value) {
        uint32_t len;
        if (!number(len) || len > input.size()) return false;
        value.assign(input.data(), len);
        input.remove_prefix(len);
        return true;
    };
    decltype(ram.data) dirs;
    while (!input.empty()) {
        std::string path;
        if (!text(path) || !ram.contains(path)) return -EIO;
        auto dir = ram_make_directory(path, 0);
        auto &a = *dir->ram_attrs;
        a.xattrs.clear();
        uint32_t count;
        if (!number(a.mode) || !number(a.uid) || !number(a.gid) || !number(count)) return -EIO;
        for (uint32_t i = 0; i < count; ++i) {
            std::string key, value;
            if (!text(key) || !text(value)) return -EIO;
            if (key == Default_acl && !valid_default_acl(value)) return -EIO;
            a.xattrs.emplace(std::move(key), std::move(value));
        }
        dirs.emplace(path, std::move(dir));
    }
    // 開いているディレクトリfdからも更新後の属性を参照できるようにする。
    for (auto &[path, dir] : dirs) {
        auto old = ram.data.find(path);
        if (old == ram.data.end()) continue;
        *old->second->ram_attrs = std::move(*dir->ram_attrs);
        dir = old->second;
    }
    ram.data.swap(dirs);
    ram.version = version;
    return 0;
}

long publish_dirs(Fs_context &fs)
{
    if (!fs.ram || !fs.ram->shared) return 0;
    auto &ram = *fs.ram;
    auto &dst = table(ram);
    std::string bytes;
    auto number = [&](uint32_t n) { bytes.append(reinterpret_cast<char const *>(&n), sizeof(n)); };
    auto text = [&](std::string const &s) { number(s.size()); bytes.append(s); };
    auto version = ram.version;
    // 失敗した場合は次の参照時に確定済みの表を読み直す。
    ram.version = 0;
    for (auto const &[path, dir] : ram.data) {
        auto const &a = *dir->ram_attrs;
        text(path);
        number(a.mode);
        number(a.uid);
        number(a.gid);
        number(a.xattrs.size());
        for (auto const &[key, value] : a.xattrs) {
            text(key);
            text(value);
        }
        if (bytes.size() > sizeof(dst.data)) return -ENOSPC;
    }
    if (!__atomic_compare_exchange_n(&dst.version, &version, version + 1, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return -EAGAIN;
    memcpy(dst.data, bytes.data(), bytes.size());
    __atomic_store_n(&dst.size, bytes.size(), __ATOMIC_RELAXED);
    ram.version = version + 2;
    __atomic_store_n(&dst.version, ram.version, __ATOMIC_RELEASE);
    return 0;
}

void init_ram_files(Fs_context &fs, std::string const &root, char const *list_path)
{
    auto env = L4Re::Env::env();
    auto source = env->get_cap<L4Re::Dataspace>("linux_dirs");
    if (!source.is_valid() && (!fs.temporary || !fs.temporary->private_directory())) return;
    std::shared_ptr<File_object> config;
    if (lookup_file(*fs.root, list_path, config) < 0)
        return;
    if (!config->size || config->size > Page_size)
        fail("Invalid RAM directory list");
    auto ram = std::make_shared<Ram_files>();
    ram->root = root;
    std::string list(reinterpret_cast<char const *>(config->data), config->size);
    for (size_t begin = 0; begin < list.size();) {
        auto end = list.find('\n', begin);
        auto line = list.substr(begin, end - begin);
        std::string name;
        if (namespace_path(line.c_str(), name) < 0 || !ram->contains(name) || name == root)
            fail("Invalid RAM directory path");
        // 親ディレクトリを同じTaskの中に用意する。
        while (!name.empty() && !ram->data.count(name)) {
            ram->data.emplace(name, ram_make_directory(name, 0700, UINT32_MAX));
            if (name == root) break;
            name.resize(name.rfind('/'));
        }
        if (end == list.npos) break;
        begin = end + 1;
    }
    fs.ram = ram;
    if (!source.is_valid()) return;
    ram->shared = std::make_shared<Local_dataspace>();
    auto &page = *ram->shared;
    if (l4_error(env->task()->map(env->task(), source.fpage(L4_CAP_FPAGE_RW), page.cap.get().snd_base())) < 0
        || page.attach(sizeof(Directory_table), L4Re::Rm::F::RW) < 0)
        fail("Cannot map shared directory table");
    if (!__atomic_load_n(&table(*ram).version, __ATOMIC_ACQUIRE) && publish_dirs(fs) < 0)
        fail("Cannot initialize shared directory table");
}

// RAM上の名前表はTask内で保持する。ROMにある起動用ファイルは引き続き公開Namespaceで探す。
bool ram_path(Thread_state &thread, std::string const &name)
{
    auto &ram = thread.filesystem->ram;
    if (!ram) return false;
    if (!ram->contains(name)) {
        for (auto const &root : ram->extra_roots)
            if (name == root || (!name.compare(0, root.size(), root) && name[root.size()] == '/')) return true;
        return false;
    }
    // 設定に列挙された直下のツリーだけ書込み可能にする。
    return ram->data.count(name.substr(0, name.find('/', ram->root.size() + 1))) != 0;
}

namespace {
// Linux x86-64のPOSIX ACL xattr。固定長のヘッダの後に8バイトのエントリが並ぶ。
struct Acl_entry {
    uint16_t tag, perm;
    uint32_t id;
};
enum : unsigned { Owner = 1, User = 2, Group = 4, Named_group = 8, Mask = 16, Other = 32 };
}

bool valid_default_acl(std::string const &value)
{
    uint32_t version;
    if (value.size() < sizeof(version) || (value.size() - sizeof(version)) % sizeof(Acl_entry))
        return false;
    std::memcpy(&version, value.data(), sizeof(version));
    if (version != 2) return false;
    unsigned previous = 0, seen = 0;
    for (size_t i = sizeof(version); i < value.size(); i += sizeof(Acl_entry)) {
        Acl_entry e;
        std::memcpy(&e, value.data() + i, sizeof(e));
        bool named = e.tag == User || e.tag == Named_group;
        if (!e.tag || e.tag > Other || (e.tag & (e.tag - 1)) || e.perm > 7
            || e.tag < previous || (!named && e.tag == previous) || (named && e.id == UINT32_MAX))
            return false;
        seen |= e.tag;
        previous = e.tag;
    }
    unsigned required = Owner | Group | Other;
    if (seen & (User | Named_group)) required |= Mask;
    return (seen & required) == required;
}

// 親ディレクトリの既定ACLを子の作成モードで絞る。別Taskの権限は変えない。
static void inherit_acl(Ram_attributes &child, std::string const &value, unsigned mode)
{
    if (mode & 0040000) child.xattrs[Default_acl] = value;
    auto &access = child.xattrs["system.posix_acl_access"];
    access = value;
    Acl_entry group;
    std::memcpy(&group, value.data() + value.size() - 2 * sizeof(group), sizeof(group));
    unsigned group_tag = group.tag == Mask ? Mask : Group;
    unsigned bits = 0;
    for (size_t i = sizeof(uint32_t); i < access.size(); i += sizeof(Acl_entry)) {
        Acl_entry e;
        std::memcpy(&e, access.data() + i, sizeof(e));
        if (e.tag != Owner && e.tag != group_tag && e.tag != Other) continue;
        unsigned shift = e.tag == Owner ? 6 : e.tag == Other ? 0 : 3;
        e.perm &= mode >> shift;
        bits |= e.perm << shift;
        std::memcpy(access.data() + i, &e, sizeof(e));
    }
    child.mode = (child.mode & ~0777U) | bits;
}

static long ram_parent(Ram_files &tmp, std::string const &name)
{
    auto it = tmp.data.find(name.substr(0, name.rfind('/')));
    if (it == tmp.data.end()) return -ENOENT;
    return it->second->kind == File_object::Kind::Directory ? 0 : -ENOTDIR;
}

long ram_open(Thread_state &thread, std::string const &name, unsigned flags, unsigned mode,
              std::shared_ptr<File_object> &file)
{
    long sync = refresh_dirs(*thread.filesystem);
    if (sync < 0) return sync;
    auto &tmp = *thread.filesystem->ram;
    if (flags & Linux_o_path)
        flags &= Linux_o_path | O_DIRECTORY | O_NOFOLLOW;
    auto it = tmp.data.find(name);
    if (it != tmp.data.end()) {
        if ((flags & O_CREAT) && (flags & O_EXCL)) return -EEXIST;
        file = it->second;
        if (tmp.links.count(name) && (flags & O_NOFOLLOW) && !(flags & Linux_o_path)) return -ELOOP;
        if (file->kind == File_object::Kind::Directory) return -EISDIR;
        if (flags & O_DIRECTORY) return -ENOTDIR;
        if (flags & O_TRUNC) return reset_ram_file(thread, *file);
        return 0;
    }
    if (!(flags & O_CREAT)) return -ENOENT;
    long result = ram_parent(tmp, name);
    if (result < 0) return result;
    unsigned permissions = mode & 07777 & ~thread.filesystem->umask;
    auto const &id = thread.process->identity;
    if (mode & 0040000) {
        file = ram_make_directory(name, permissions, id.uid.effective);
    } else {
        if (flags & O_DIRECTORY) return -ENOTDIR;
        // ファイル内容のDataspaceはこの表に含まれない。
        if (tmp.shared) return -EOPNOTSUPP;
        result = make_ram_file(*thread.process->address_space, name.data(), name.size(), Seal_seal | Seal_exec, file);
        if (result < 0) return result;
        file->ram_attrs = std::make_shared<Ram_attributes>();
        file->ram_attrs->mode = 0100000 | permissions;
        file->ram_attrs->uid = id.uid.effective;
        file->path = name;
    }
    file->ram_attrs->gid = id.gid.effective;
    auto const &attrs = tmp.data.at(name.substr(0, name.rfind('/')))->ram_attrs->xattrs;
    auto acl = attrs.find(Default_acl);
    if (acl != attrs.end()) inherit_acl(*file->ram_attrs, acl->second, mode);
    auto const &[key, value] = thread.creation_xattr;
    if (!key.empty()) file->ram_attrs->xattrs[key] = value;
    tmp.data.emplace(name, file);
    return 0;
}

// Taskの資格情報やDataspaceの権限は変えず、RAMファイルの所有者だけを更新する。
long ram_chown(Thread_state &thread, File_object &file, uint32_t uid, uint32_t gid)
{
    auto &id = thread.process->identity;
    auto owner = file.ram_attrs->uid == UINT32_MAX ? id.uid.effective : file.ram_attrs->uid;
    auto groups_end = id.groups + id.group_count;
    bool member = gid == id.gid.effective || std::find(id.groups, groups_end, gid) != groups_end;
    if (id.uid.effective && (id.uid.effective != owner || (uid != UINT32_MAX && uid != owner)
        || (gid != UINT32_MAX && gid != file.ram_attrs->gid && !member)))
        return -EPERM;
    if (uid != UINT32_MAX) file.ram_attrs->uid = uid;
    if (gid != UINT32_MAX) file.ram_attrs->gid = gid;
    return 0;
}

long ram_change(Thread_state &thread, std::string const &name, std::string const &dest,
                Registers const &r, bool at)
{
    long sync = refresh_dirs(*thread.filesystem);
    if (sync < 0) return sync;
    auto &tmp = *thread.filesystem->ram;
    if (r.rax == 83 || r.rax == 258) {
        std::shared_ptr<File_object> dir;
        return ram_open(thread, name, O_CREAT | O_EXCL, 0040000 | ((at ? r.rdx : r.rsi) & 07777), dir);
    }
    auto it = tmp.data.find(name);
    if (it == tmp.data.end()) return -ENOENT;
    auto file = it->second;
    if (tmp.links.count(name) || tmp.links.count(dest)) return -EBUSY;
    if (r.rax == 92 || r.rax == 260)
        return ram_chown(thread, *file, at ? r.rdx : r.rsi, at ? r.r10 : r.rdx);
    if (r.rax == 90 || r.rax == 268) {
        file->ram_attrs->mode = (file->ram_attrs->mode & 0170000) | ((at ? r.rdx : r.rsi) & 07777);
        return 0;
    }
    // 空の作業ディレクトリを改名して公開する。子がある場合は部分的に移動しない。
    auto empty = [&](std::string const &path) {
        auto prefix = path + "/";
        auto child = tmp.data.lower_bound(prefix);
        return child == tmp.data.end() || child->first.compare(0, prefix.size(), prefix) != 0;
    };
    bool dir = file->kind == File_object::Kind::Directory;
    bool rmdir = r.rax == 84 || (r.rax == 263 && r.rdx == AT_REMOVEDIR);
    if (rmdir && !dir) return -ENOTDIR;
    if (dir && name.find('/', tmp.root.size() + 1) == name.npos) return -EBUSY;
    if (rmdir && !empty(name)) return -ENOTEMPTY;
    if (dir && dest.empty() && !rmdir) return -EISDIR;
    if (!dest.empty()) {
        if (dest == name) return 0;
        if (!ram_path(thread, dest)) return -EXDEV;
        long result = ram_parent(tmp, dest);
        if (result < 0) return result;
        if (dir && !dest.compare(0, name.size() + 1, name + "/")) return -EINVAL;
        if (dir && !empty(name)) return -EOPNOTSUPP;
        auto &target = tmp.data[dest];
        if (target && dir != (target->kind == File_object::Kind::Directory))
            return dir ? -ENOTDIR : -EISDIR;
        if (dir && target && !empty(dest)) return -ENOTEMPTY;
        if (target) target->path += " (deleted)";
        target = file;
        file->path = dest;
    } else if (rmdir || r.rax == 87 || r.rax == 263)
        file->path += " (deleted)";
    else return -EOPNOTSUPP;
    tmp.data.erase(it);
    return 0;
}

std::shared_ptr<File_object> ram_directory(Thread_state &thread, std::shared_ptr<File_object> const &file)
{
    auto &name = file->path;
    // 列挙中の削除や追記で別のfdの読取り位置をずらさない。
    auto dir = std::make_shared<File_object>();
    dir->kind = file->kind;
    dir->path = name;
    dir->ram_attrs = file->ram_attrs;
    dir->inode = file->inode;
    auto prefix = name + "/";
    for (auto &item : thread.filesystem->ram->data)
        if (item.first.compare(0, prefix.size(), prefix) == 0 && item.first.find('/', prefix.size()) == name.npos)
            dir->directory_entries.push_back(item.first.substr(prefix.size())
                + (item.second->kind == File_object::Kind::Directory ? "/" : ""));
    return dir;
}
}
