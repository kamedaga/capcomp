#include "archive.h"
#include "../task.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <unordered_map>
#include <unordered_set>
#include <zlib.h>

namespace Capcomp {
// 連続したDataspaceと写像先の境界を揃えると、Moeが複数ページを一つのIPCで渡せる。
// 割当ての端数が大きくならないよう、ファイルサイズの1/8以下の境界を使う。
unsigned file_alignment(size_t size)
{
    unsigned shift = L4_PAGESHIFT;
    while (shift < L4_SUPERPAGESHIFT && (1UL << (shift + 1)) <= size / 8)
        ++shift;
    return shift;
}

namespace {
// ファイル本体や権限は渡さず、同じ不変USTAR内の名前・位置・長さだけを共有する。
// .rom と .z の処理やディレクトリの列挙順序は親子で同じにする。
struct Archive_member {
    uint32_t pos;
    uint32_t size;
    uint64_t mtime;
    bool directory;
    char name[257];
};

constexpr size_t Max_shared_members = 4096;
std::vector<Archive_member> archive_members;
std::unordered_map<std::string, uint64_t> directory_times;
L4Re::Util::Unique_cap<L4Re::Dataspace> archive_index;

// Launcherが別の公開範囲を選んだ子には索引も渡さない。
bool same_grant(Native_task const &child, char const *name, bool optional = false)
{
    auto env = L4Re::Env::env();
    auto local = env->get_cap<void>(name);
    for (auto const &entry : child.named_caps) {
        if (std::strcmp(entry.name, name))
            continue;
        auto granted = L4Re::Util::make_unique_cap<void>();
        if (!local.is_valid() || !granted.is_valid())
            return false;
        auto source = L4::Cap<void>(entry.cap).fpage(L4_CAP_FPAGE_R);
        long result = l4_error(env->task()->map(child.task.get(), source, granted.get().snd_base()));
        return result >= 0 && same_object(local, granted.get());
    }
    return optional && !local.is_valid();
}

static long read_archive_members(unsigned char const *data, size_t bytes)
{
    constexpr size_t Block = 512;
    std::vector<Archive_member> members;
    for (size_t pos = 0; pos + Block <= bytes;) {
        auto header = reinterpret_cast<char const *>(data + pos);
        if (!header[0])
            break;
        bool directory = header[156] == '5';
        if (std::memcmp(header + 257, "ustar", 6) || (!directory && header[156] != '0')) {
            return -EIO;
        }
        size_t size = 0;
        for (unsigned i = 124; i < 135; ++i) {
            if (header[i] < '0' || header[i] > '7') {
                return -EIO;
            }
            size = size * 8 + header[i] - '0';
        }
        pos += Block;
        if (size > bytes - pos) {
            return -EIO;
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
        uint64_t mtime = 0;
        for (unsigned i = 136; i < 148 && header[i] && header[i] != ' '; ++i) {
            if (header[i] < '0' || header[i] > '7') return -EIO;
            mtime = mtime * 8 + header[i] - '0';
        }
        if (directory && size) return -EIO;
        Archive_member member{uint32_t(pos), uint32_t(size), mtime, directory, {}};
        std::memcpy(member.name, raw_path.data(), raw_path.size());
        members.push_back(member);
        pos += (size + Block - 1) & ~(Block - 1);
    }
    archive_members = std::move(members);
    return 0;
}

}

uint64_t archive_directory_mtime(std::string const &name)
{
    auto it = directory_times.find(name);
    return it == directory_times.end() ? 0 : it->second;
}

bool same_file_namespace(Native_task const &child)
{
    return same_grant(child, "linux_files") && same_grant(child, "linux_archive", true);
}

// 索引の作成・転送に失敗しても、子は元のアーカイブを通常どおり解析できる。
l4_cap_idx_t share_archive_index(Native_task &child)
{
    if (!archive_index.is_valid() && archive_members.empty())
        return L4_INVALID_CAP;
    if (!same_grant(child, "linux_archive"))
        return L4_INVALID_CAP;
    if (!archive_index.is_valid()) {
        auto memory = L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_memory");
        if (!memory.is_valid() || archive_members.size() > Max_shared_members)
            return L4_INVALID_CAP;
        Local_dataspace index;
        size_t bytes = sizeof(Archive_member) * archive_members.size();
        if (index.allocate(bytes, memory) < 0)
            return L4_INVALID_CAP;
        std::memcpy(index.data, archive_members.data(), bytes);
        if (index.detach() < 0)
            return L4_INVALID_CAP;
        archive_index = std::move(index.cap);
        std::vector<Archive_member>().swap(archive_members);
    }
    l4_cap_idx_t slot;
    if (child.add_cap(archive_index.get(), L4_CAP_FPAGE_R, &slot) < 0)
        return L4_INVALID_CAP;
    return slot;
}

void inherit_archive_index(l4_cap_idx_t slot)
{
    archive_index = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(slot));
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
        uint64_t mtime;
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
        auto inherited = archive_index.get();
        L4Re::Dataspace::Stats stats{};
        L4Re::Rm::Unique_region<Archive_member *> shared;
        const Archive_member *members = nullptr;
        size_t count = 0;
        if (inherited.is_valid() && inherited->info(&stats) >= 0 && stats.size
            && stats.size % sizeof(Archive_member) == 0
            && stats.size <= Max_shared_members * sizeof(Archive_member)
            && env->rm()->attach(&shared, stats.size, L4Re::Rm::F::Search_addr | L4Re::Rm::F::R,
                                 L4::Ipc::make_cap(inherited, L4_CAP_FPAGE_R)) >= 0) {
            members = shared.get();
            count = stats.size / sizeof(Archive_member);
        } else {
            if (read_archive_members(region.get(), bytes) < 0)
                return -EIO;
            members = archive_members.data();
            count = archive_members.size();
        }
        for (size_t i = 0; i < count; ++i) {
            auto const &member = members[i];
            size_t pos = member.pos, size = member.size;
            if (pos > bytes || size > bytes - pos || member.name[256])
                return -EIO;
            std::string_view raw_path(member.name);
            if (member.directory) {
                if (!raw_path.empty() && raw_path.back() == '/') raw_path.remove_suffix(1);
                if (raw_path.empty()) return -EIO;
                directory_times[std::string(raw_path)] = member.mtime;
                dir_paths.emplace(raw_path);
                directories.try_emplace(std::string(raw_path) + '/');
            }
            bool rom = !member.directory && !size && raw_path.size() > 4 && raw_path.substr(raw_path.size() - 4) == ".rom";
            if (rom)
                raw_path.remove_suffix(4);
            // ディレクトリ階層を事前に登録し、open/stat/getdents を O(1) 化する。
            std::string_view logical = raw_path;
            if (!member.directory && logical.size() > 2 && logical.substr(logical.size() - 2) == ".z")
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
                    if (member.directory) leaf += '/';
                    if (std::find(list.begin(), list.end(), leaf) == list.end())
                        list.push_back(std::move(leaf));
                }
            }
            if (!rom && !member.directory) {
                bool compressed = raw_path.size() > 2 && raw_path.substr(raw_path.size() - 2) == ".z";
                std::string key(compressed ? raw_path.substr(0, raw_path.size() - 2) : raw_path);
                entries.emplace(std::move(key), Archive_entry{pos, size, member.mtime, compressed});
            }
        }
        index_ok = true;
    }
    if (!index_ok)
        return -EIO;
    if (file.kind == File_object::Kind::Directory) {
        auto it = directories.find(name);
        if (it == directories.end())
            return -ENOENT;
        file.directory_entries = it->second;
        file.modify_time = archive_directory_mtime(name.substr(0, name.size() - 1));
        return 0;
    }
    if (dir_paths.find(name) != dir_paths.end())
        return -EISDIR;
    auto it = entries.find(name);
    if (it == entries.end())
        return -ENOENT;
    auto const &entry = it->second;
    file.modify_time = entry.mtime;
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
}
