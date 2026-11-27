#include "../runtime.h"
#include "../task.h"
#include "path.h"
#include "lifecycle.h"
#include "pipe.h"
#include "temporary.h"
#include "terminal.h"
#include <l4/sys/vcon.h>
#include <l4/re/env>
#include <l4/re/util/cap_alloc>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace Zcomp {
size_t &File_description::position()
{
    return shared_offset ? shared_offset->value().offset : offset;
}
uint32_t &File_description::status_flags()
{
    return shared_offset ? shared_offset->value().flags : flags;
}
namespace {
constexpr uint64_t Linux_o_largefile = 0100000;
constexpr size_t Max_file_bytes = 64 * 1024 * 1024;
constexpr size_t Max_io_vectors = 1024;
constexpr uint64_t Fcntl = 72;
constexpr uint64_t Dup2 = 33;
constexpr uint64_t Dup3 = 292;

// fd表は別でもopen file descriptionの位置は共有する。readv全体を一つの更新にする。
// 保持中はIPCや待ちを行わない。非信頼ゲストによるlock破壊への耐性は主張しない。
class Position_lock {
    Shared_offset *shared;
public:
    explicit Position_lock(File_description &file) : shared(file.shared_offset.get())
    {
        if (shared)
            while (__atomic_exchange_n(&shared->value().locked, 1, __ATOMIC_ACQUIRE))
                __asm__ volatile("pause");
    }
    ~Position_lock()
    {
        if (shared)
            __atomic_store_n(&shared->value().locked, 0, __ATOMIC_RELEASE);
    }
};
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

// Linuxのfdはintであり、syscallレジスタ上位32ビットはfdの一部ではない。
File_description *find_file(Thread_state &thread, uint32_t fd)
{
    auto description = thread.files->get(fd);
    return description && description->object->kind == File_object::Kind::Regular ? description : nullptr;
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
    if (!space.writable(buffer, size))
        return -EFAULT;
    std::memcpy(reinterpret_cast<void *>(buffer), file.data + offset, size);
    return static_cast<long>(size);
}

long guest_path(Address_space const &space, uint64_t address, char (&path)[256])
{
    // open/stat/accessのどの経路でも、NUL終端までをゲストの有効範囲内で読む。
    for (size_t i = 0; i < sizeof(path); ++i) {
        if (address > UINT64_MAX - i || !space.readable(address + i, 1))
            return -EFAULT;
        path[i] = *reinterpret_cast<char const *>(address + i);
        if (!path[i])
            return i ? 0 : -ENOENT;
    }
    return -ENAMETOOLONG;
}

void regular_stat(File_object const &file, Linux_stat &stat)
{
    stat.mode = 0100000 | (file.temporary ? temporary_mode(file) : 0444);
    // ROMにはUnixの実行bitがないため、公開されたELFは実行可能な通常ファイルとして表す。
    if (file.size >= SELFMAG && !std::memcmp(file.data, ELFMAG, SELFMAG))
        stat.mode |= 0111;
    stat.device = file.temporary ? 2 : 1;
    stat.inode = file.inode;
    stat.size = file.temporary ? temporary_size(file) : file.size;
    stat.blocks = (stat.size + 511) / 512;
}

long path_stat(Thread_state &thread, uint64_t address, Linux_stat &stat)
{
    char path[256];
    long result = guest_path(*thread.process->address_space, address, path);
    if (result < 0)
        return result;
    std::string name;
    result = namespace_path(path, name);
    // cwdは公開rootに固定されている。rootの存在もlinux_filesの付与に従う。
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
    std::shared_ptr<File_object> file;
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
    } else
        result = lookup_file(*thread.filesystem->root, path, file);
    if (result >= 0)
        regular_stat(*file, stat);
    return result;
}

long write_stat(Address_space &space, uint64_t address, Linux_stat &stat)
{
    if (!space.writable(address, sizeof(stat)))
        return -EFAULT;
    // Dataspaceには所有者・時刻がない。0は仮想メタデータであり、権限判定には使わない。
    stat.links = 1;
    stat.block_size = Page_size;
    std::memcpy(reinterpret_cast<void *>(address), &stat, sizeof(stat));
    return 0;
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
        int count = l4_vcon_read(console.cap(), reinterpret_cast<char *>(r.rsi), size);
        if (count < 0)
            return count == -L4_EPERM ? -EACCES : -EIO;
        if (count)
            return std::min<unsigned>(count, size);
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
        runtime_wait_until(deadline);
    }
}

}

std::shared_ptr<File_object> File_namespace::cached(std::string const &name) const
{
    if (immutable)
        for (auto const &entry : _cache)
            if (entry.file && entry.name == name)
                return entry.file;
    return {};
}

void File_namespace::remember(std::string const &name, std::shared_ptr<File_object> const &file)
{
    if (!immutable || file->size > Cache_bytes)
        return;
    auto mapped_size = [](File_object const &object) {
        return (object.size + Page_size - 1) & ~(Page_size - 1);
    };
    size_t size = mapped_size(*file);
    // 単純なFIFOで上限を守る。追い出しても、開いているfdの参照と位置は残る。
    size_t slot = _next;
    do {
        auto &entry = _cache[_next];
        if (entry.file)
            _cached_bytes -= mapped_size(*entry.file);
        entry = {};
        _next = (_next + 1) % Cache_entries;
    } while (_cached_bytes > Cache_bytes - size);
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
    if (data)
        L4Re::Env::env()->rm()->detach(data, nullptr);
    if (dataspace.is_valid())
        L4Re::Util::cap_alloc.free(dataspace, L4Re::This_task, L4_FP_ALL_SPACES);
}

long open_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto &files = *thread.files;
    auto &root = *thread.filesystem->root;
    char path[256];
    long result = guest_path(space, r.rsi, path);
    if (result < 0)
        return result;
    // Linux同様に絶対パスはdirfdを使わない。相対パスのdirectory fdはまだ受理しない。
    if (path[0] != '/' && static_cast<int32_t>(r.rdi) != AT_FDCWD)
        return -EBADF;
    std::string name;
    result = namespace_path(path, name);
    if (result < 0)
        return result;
    bool temporary = temporary_path(name);
    bool terminal = name == "dev/tty";
    if (!temporary && !terminal && (r.rdx & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)))
        return -EACCES;
    if ((r.rdx & O_ACCMODE) == O_ACCMODE)
        return -EINVAL;
    // muslのopenはx86-64でもO_LARGEFILEを付ける。offsetは初めから64ビットなので害なく許せる。
    // 公開namespaceにはsymlinkを置かないため、NOFOLLOWでも同じ名前解決を利用できる。
    uint64_t allowed = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | Linux_o_largefile;
    if (temporary)
        allowed |= O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND;
    if (terminal)
        allowed |= O_ACCMODE;
    if (r.rdx & ~allowed)
        return -EOPNOTSUPP;
    size_t index = 0;
    while (index < files.entries.size() && files.entries[index].description)
        ++index;
    if (index == files.entries.size())
        return -EMFILE;
    std::shared_ptr<File_object> file;
    if (terminal) {
        auto tty = L4Re::Env::env()->get_cap<L4::Vcon>("linux_tty");
        if (!tty.is_valid() || !thread.process->family)
            return -EACCES;
        file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Input;
        file->terminal = true;
        file->console = tty;
        result = 0;
    } else if (temporary)
        result = lookup_temporary(*thread.filesystem, name, r.rdx,
                                  r.r10 & ~thread.filesystem->umask, file);
    else
        result = lookup_file(root, path, file);
    if (result < 0)
        return result;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = r.rdx & (O_ACCMODE | O_NONBLOCK | O_APPEND);
    files.entries[index] = {std::move(description), bool(r.rdx & O_CLOEXEC)};
    return static_cast<long>(index);
}

namespace {
long load_file(File_namespace &root, std::string const &name, std::shared_ptr<File_object> &output)
{
    auto file = std::make_shared<File_object>();
    file->dataspace = L4Re::Util::cap_alloc.alloc<L4Re::Dataspace>();
    if (!file->dataspace.is_valid())
        return -ENOMEM;
    // interpreterとopenは同じ公開rootを使う。起動用ROMへのフォールバックは設けない。
    long result = root.capability->query(name.c_str(), file->dataspace, 0);
    if (result < 0)
        return result == -L4_ENOENT ? -ENOENT : (result == -L4_EPERM ? -EACCES : -EIO);
    L4Re::Dataspace::Stats stats{};
    result = file->dataspace->info(&stats);
    if (result < 0 || stats.size > Max_file_bytes)
        return result < 0 ? -EIO : -EFBIG;
    file->size = stats.size;
    if (file->size) {
        size_t mapped = (file->size + Page_size - 1) & ~(Page_size - 1);
        result = L4Re::Env::env()->rm()->attach(&file->data, mapped,
            L4Re::Rm::F::Search_addr | L4Re::Rm::F::R | L4Re::Rm::F::No_eager_map,
            L4::Ipc::make_cap(file->dataspace, L4_CAP_FPAGE_R));
        if (result < 0)
            return -ENOMEM;
        result = file->dataspace->map_region(0, L4Re::Dataspace::F::R,
            reinterpret_cast<uintptr_t>(file->data), reinterpret_cast<uintptr_t>(file->data) + mapped);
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
    result = load_file(root, name, output);
    // 空きslot・写像の不足をcacheだけで引き起こさない。開いているfdの参照は回収されない。
    if (result == -ENOMEM && root.clear_cache())
        result = load_file(root, name, output);
    // 成功した実体だけを保持し、ENOENT/EACCESや失敗途中のCapabilityを再利用しない。
    if (result >= 0)
        root.remember(name, output);
    return result;
}

long read_file(Thread_state &thread, Registers const &r)
{
    std::shared_ptr<File_description> description;
    if (uint32_t(r.rdi) < Max_fds)
        description = thread.files->entries[uint32_t(r.rdi)].description;
    if (description && (description->object->terminal || description->object->pipe || description->object->temporary)) {
        if (r.rdx > LONG_MAX)
            return -EINVAL;
        if (r.rdx && !thread.process->address_space->writable(r.rsi, r.rdx))
            return -EFAULT;
        if (description->object->terminal)
            return terminal_read(thread, *description, r.rsi, r.rdx);
        Io_vector vector{r.rsi, r.rdx};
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
    if (description && description->object->pipe)
        return -ESPIPE;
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
    if (description && description->object->pipe)
        return -ESPIPE;
    if (description && description->object->temporary)
        return seek_temporary(*description, r.rsi, r.rdx);
    if (description && description->object->kind != File_object::Kind::Regular) {
        long result = check_output(thread, fd);
        return result < 0 ? result : -ESPIPE;
    }
    auto file = find_file(thread, r.rdi);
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
        base = file->object->size;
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

long stat_file(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    Linux_stat stat{};
    uint32_t fd = r.rdi;
    auto description = thread.files->get(fd);
    if (description && description->object->pipe) {
        stat.mode = 0010000 | 0600;
    } else if (description && description->object->temporary) {
        regular_stat(*description->object, stat);
    } else if (description && description->object->kind != File_object::Kind::Regular) {
        long result = check_output(thread, fd);
        if (result < 0)
            return result;
        // Vconはseekできない出力デバイスとして公開し、通常ファイルと区別する。
        stat.mode = 0020000 | (description->object->kind == File_object::Kind::Input ? 0444 : 0222);
        stat.inode = 1;
    } else {
        auto file = find_file(thread, r.rdi);
        if (!file)
            return -EBADF;
        regular_stat(*file->object, stat);
    }
    return write_stat(space, r.rsi, stat);
}

long stat_path(Thread_state &thread, Registers const &r)
{
    Linux_stat stat{};
    // 公開モデルにsymlinkはない。stat/lstatともopenと同じnamespaceの実体を調べる。
    long result = path_stat(thread, r.rdi, stat);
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

long read_vector(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto description = uint32_t(r.rdi) < Max_fds ? thread.files->entries[uint32_t(r.rdi)].description : nullptr;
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
    if (!space.readable(r.rsi, r.rdx * sizeof(Io_vector)))
        return -EFAULT;
    // 読み取り先がiovec自身と重なっても、後続の要素の解釈を変えないよう先に複製する。
    std::array<Io_vector, Max_io_vectors> vectors;
    std::memcpy(vectors.data(), reinterpret_cast<void const *>(r.rsi), r.rdx * sizeof(Io_vector));
    uint64_t total = 0;
    for (uint64_t i = 0; i < r.rdx; ++i) {
        if (vectors[i].size > uint64_t(LONG_MAX) - total)
            return -EINVAL;
        total += vectors[i].size;
        if ((description->object->pipe || description->object->temporary)
            && vectors[i].size && !space.writable(vectors[i].base, vectors[i].size))
            return -EFAULT;
    }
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
        case F_GETFD:
            return files.entries[source].close_on_exec ? FD_CLOEXEC : 0;
        case F_SETFD:
            files.entries[source].close_on_exec = r.rdx & FD_CLOEXEC;
            return 0;
        case F_GETFL:
            return __atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED)
                | (!description->object->terminal && (description->object->kind == File_object::Kind::Console
                    || description->object->kind == File_object::Kind::Pipe_write) ? O_WRONLY : O_RDONLY);
        case F_SETFL: {
            if (r.rdx & ~(uint64_t(O_ACCMODE | O_NONBLOCK | O_APPEND) | Linux_o_largefile))
                return -EOPNOTSUPP;
            uint32_t access = __atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED) & O_ACCMODE;
            uint32_t status = access | (r.rdx & (O_NONBLOCK | O_APPEND));
            __atomic_store_n(&description->status_flags(), status, __ATOMIC_RELAXED);
            return 0;
        }
        case F_DUPFD:
        case F_DUPFD_CLOEXEC:
            if (int32_t(r.rdx) < 0 || r.rdx >= Max_fds)
                return -EINVAL;
            destination = r.rdx;
            cloexec = r.rsi == F_DUPFD_CLOEXEC;
            break;
        default:
            return -EOPNOTSUPP;
        }
    } else if (r.rax == Dup2 || r.rax == Dup3) {
        destination = r.rsi;
        if (destination >= Max_fds)
            return -EBADF;
        if (r.rax == Dup3) {
            if (r.rdx & ~uint64_t(O_CLOEXEC) || source == destination)
                return -EINVAL;
            cloexec = r.rdx & O_CLOEXEC;
        } else if (source == destination)
            return destination;
        // 複製は同じopen file descriptionを共有する。closeは片方のfdだけを外す。
        files.entries[destination] = {files.entries[source].description, cloexec};
        return destination;
    }
    while (destination < Max_fds && files.get(destination))
        ++destination;
    if (destination == Max_fds)
        return -EMFILE;
    files.entries[destination] = {files.entries[source].description, cloexec};
    return destination;
}

long close_file(Thread_state &thread, uint64_t raw_fd)
{
    uint32_t fd = raw_fd;
    auto &files = *thread.files;
    if (!files.get(fd))
        return -EBADF;
    // ここで消すのはfdだけ。複製した表や別fdの参照があれば記述と位置は存続する。
    files.entries[fd] = {};
    return 0;
}
}
