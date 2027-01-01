#include "control.h"
#include "proc.h"
#include "terminal.h"
#include "../extension.h"
#include "ram_files.h"
#include "memfd.h"
#include "identity.h"
#include "lifecycle.h"
#include "path.h"
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace Capcomp {
bool set_executable(Address_space &space, char const *path)
{
    std::string name;
    if (namespace_path(path, name) < 0 || name.size() + 2 > sizeof(space.info.executable))
        return false;
    space.info.executable[0] = '/';
    std::memcpy(space.info.executable + 1, name.c_str(), name.size() + 1);
    return true;
}

void reset_comm(Thread_state &thread)
{
    auto name = std::strrchr(thread.process->address_space->info.executable, '/');
    thread.comm.fill(0);
    if (name)
        std::memcpy(thread.comm.data(), name + 1, strnlen(name + 1, thread.comm.size() - 1));
    publish_comm(thread);
}

namespace {
long name_mapping(Address_space &space, Registers const &r)
{
    if (r.rsi || r.rdx % Page_size || r.r10 > SIZE_MAX - Page_size + 1)
        return -EINVAL;
    std::string label;
    if (r.r8) {
        for (size_t i = 0; i < 80; ++i) {
            if (!space.readable(r.r8 + i, 1))
                return -EFAULT;
            char c = *reinterpret_cast<char const *>(r.r8 + i);
            if (!c)
                break;
            if (i == 79 || c < 32 || c > 126 || std::strchr("[]\\$`", c))
                return -EINVAL;
            label += c;
        }
    }
    size_t length = (r.r10 + Page_size - 1) & ~(Page_size - 1);
    if (!length)
        return 0;
    auto &layout = space.mappings;
    if (!layout.covers(r.rdx, length))
        return -ENOMEM;
    for (auto const &span : layout.spans)
        if (span.address < r.rdx + length && span.end() > r.rdx && (span.backing->file || (!span.label.empty() && span.label.front() == '/')))
            return -EBADF;
    // 名前だけの変更でRMへの再写像やページの破棄を発生させない。
    if (!label.empty())
        label = "[anon:" + label + "]";
    auto next = layout.modify(r.rdx, length, [&](auto &span) { span.label = label; });
    Mapping_write write(space.mapping_lock);
    if (!layout.prepare(next))
        return -ENOMEM;
    layout.commit(next);
    return 0;
}

std::string maps(Address_space const &space)
{
    // nativeのスタックやUTCBはゲストの写像一覧に含めない。
    std::vector<std::pair<uintptr_t, std::string>> lines;
    auto add = [&](uintptr_t start, size_t bytes, unsigned flags, bool shared, std::string const &label, size_t offset) {
        char prefix[112];
        std::snprintf(prefix, sizeof(prefix), "%08lx-%08lx %c%c%c%c %08lx 00:00 0 ",
                      start, start + bytes, flags & PF_R ? 'r' : '-', flags & PF_W ? 'w' : '-',
                      flags & PF_X ? 'x' : '-', shared ? 's' : 'p', offset);
        lines.emplace_back(start, prefix + label + "\n");
    };
    for (auto const &region : space.regions)
        if (region->address)
            add(region->address, region->size, region->elf_flags, false,
                region->address == Stack_address ? "[stack]" : space.info.executable, 0);
    for (auto const &span : space.mappings.spans)
        add(span.address, span.size, span.flags, span.backing->externally_shared,
            span.label, span.label.empty() || span.label.front() != '/' ? 0 : span.file_base + span.offset);
    std::sort(lines.begin(), lines.end());
    std::string text;
    for (auto const &line : lines)
        text += line.second;
    return text;
}
}

long process_control(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    switch (r.rdi) {
    case 38: // PR_SET_NO_NEW_PRIVS。exec でファイル由来の権限は付与しない。
        if (r.rsi != 1 || r.rdx || r.r10 || r.r8) return -EINVAL;
        thread.no_new_privs = true;
        return 0;
    case 39: // PR_GET_NO_NEW_PRIVS
        if (r.rsi || r.rdx || r.r10 || r.r8) return -EINVAL;
        return thread.no_new_privs;
    case 21: return thread.filter ? 2 : 0; // PR_GET_SECCOMP
    case 22: return install_filter(thread, r); // PR_SET_SECCOMP
    case 29: // PR_SET_TIMERSLACK
        thread.timer_slack = r.rsi ? r.rsi : 50000;
        return 0;
    case 30: // PR_GET_TIMERSLACK
        return thread.timer_slack;
    case 7: // PR_GET_KEEPCAPS
        return thread.process->identity.keep_caps;
    case 8: // PR_SET_KEEPCAPS
        if (r.rsi > 1)
            return -EINVAL;
        thread.process->identity.keep_caps = r.rsi;
        return 0;
    case 23: // PR_CAPBSET_READ
    case 24: // PR_CAPBSET_DROP
        // execで追加できるLinux権限はない。現在のeffective集合とは独立。
        return r.rsi <= 40 ? 0 : -EINVAL;
    case 4: // PR_SET_DUMPABLE
        if (r.rsi > 1)
            return -EINVAL;
        thread.process->identity.dumpable = r.rsi;
        return 0;
    case 3: // PR_GET_DUMPABLE
        return thread.process->identity.dumpable;
    case 15: { // PR_SET_NAME
        decltype(thread.comm) name{};
        for (size_t i = 0; i + 1 < name.size(); ++i) {
            if (!space.readable(r.rsi + i, 1))
                return -EFAULT;
            name[i] = *reinterpret_cast<char const *>(r.rsi + i);
            if (!name[i])
                break;
        }
        thread.comm = name;
        publish_comm(thread);
        return 0;
    }
    case 16: // PR_GET_NAME
        if (!space.writable(r.rsi, thread.comm.size()))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rsi), thread.comm.data(), thread.comm.size());
        return 0;
    case 0x53564d41: // PR_SET_VMA
        return name_mapping(space, r);
    default:
        return -EINVAL;
    }
}

long proc_link(Thread_state &thread, std::string const &name, std::string &target)
{
    auto &process = *thread.process;
    if (name == "proc/self")
        target = std::to_string(process.pid);
    else if (name == "proc/thread-self")
        target = std::to_string(process.pid) + "/task/" + std::to_string(thread.tid);
    else if (name == "proc/self/exe")
        target = process.address_space->info.executable;
    else if (name == "proc/self/cwd" || name == "proc/self/root")
        target = "/";
    else if (name.compare(0, 13, "proc/self/fd/") == 0) {
        unsigned fd = 0;
        if (name.size() == 13)
            return -ENOENT;
        for (char c : name.substr(13)) {
            if (c < '0' || c > '9' || (fd = fd * 10 + c - '0') >= Nr_open)
                return -ENOENT;
        }
        auto file = thread.files->get(fd);
        if (!file)
            return -ENOENT;
        auto &object = *file->object;
        if (object.ram_attrs || (object.kind == File_object::Kind::Directory && !object.path.empty())) {
            target = "/" + object.path;
            if (file->bind_mount) {
                auto const &[mount, source] = *file->bind_mount;
                if (!object.path.compare(0, source.size(), source)
                    && (object.path.size() == source.size() || object.path[source.size()] == '/'))
                    target.replace(1, source.size(), mount);
            }
            return 0;
        }
        if (object.kind == File_object::Kind::Memfd) {
            auto &label = memfd_header(*object.shared_backing).name;
            target = "/memfd:" + std::string(label, strnlen(label, sizeof(label))) + " (deleted)";
            return 0;
        }
        if (object.kind == File_object::Kind::Null || object.kind == File_object::Kind::Random) {
            target = object.kind == File_object::Kind::Null ? "/dev/null" : "/dev/urandom";
            return 0;
        }
        auto &names = thread.filesystem->root->file_names;
        // SCM_RIGHTSで受け取った他Taskのinodeを、自分の名前表の添字にしない。
        if (!object.named_file || !object.inode || object.inode > names.size())
            return -ENOENT;
        target = "/" + names[object.inode - 1];
    } else
        return -ENOENT;
    return 0;
}

// 同じプロセス表のPIDだけを扱う。別Taskのアドレスやネイティブの状態は公開しない。
static bool family_proc(Process_state const &process, std::string const &name, std::string &text)
{
    if (!process.process_index || name.compare(0, 5, "proc/") || name.size() <= 5 || name[5] == '0')
        return false;
    uint32_t pid = 0;
    size_t i = 5;
    for (; i < name.size() && name[i] >= '0' && name[i] <= '9'; ++i) {
        unsigned digit = name[i] - '0';
        if (pid > (INT32_MAX - digit) / 10) return false;
        pid = pid * 10 + digit;
    }
    bool status = name.compare(i, name.npos, "/status") == 0;
    bool comm = name.compare(i, name.npos, "/comm") == 0;
    if (!pid || (!status && !comm && name.compare(i, name.npos, "/stat"))) return false;
    auto record = process.process_index->events().process(pid);
    if (!record.job.pid) return false;
    if (comm) {
        text = std::string(record.comm.data()) + "\n";
        return true;
    }
    auto const &job = record.job;
    auto ppid = record.view.parent;
    bool zombie = record.view.kind == Process_view::Zombie;
    char state = zombie ? 'Z'
               : job.state == Job_record::Stopped ? 'T' : 'R';
    if (status) {
        char buf[512];
        std::snprintf(buf, sizeof(buf), "Name:\t%.15s\nState:\t%c\nTgid:\t%u\nPid:\t%u\nPPid:\t%u\n"
                      "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
                      record.comm.data(), state, pid, pid, ppid,
                      record.uid.real, record.uid.effective, record.uid.saved, record.uid.effective,
                      record.gid.real, record.gid.effective, record.gid.saved, record.gid.effective);
        text = buf;
    } else {
        text = std::to_string(pid) + " (" + record.comm.data() + ") " + state
            + " " + std::to_string(ppid) + " " + std::to_string(job.group)
            + " " + std::to_string(job.session);
        auto foreground = process.process_index->events().foreground(job.session);
        text += " " + std::to_string(foreground < 0 ? 0 : Console_device) + " " + std::to_string(foreground);
        for (size_t field = 9; field <= 52; ++field) text += " 0";
        text += "\n";
    }
    return true;
}

long proc_file(Thread_state &thread, std::string const &name, std::shared_ptr<File_object> &file)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    auto &info = space.info;
    std::string text;
    Process_guard guard;
    auto leader = std::find_if(process.threads.begin(), process.threads.end(),
                               [&](auto t) { return t->tid == process.pid; });
    auto &main = leader == process.threads.end() ? thread : **leader;
    if (name == "proc/meminfo") {
        // ゲストに渡したallocatorの範囲で報告する。予約済みのquotaは新規割当には使えない。
        if (!space.memory.is_valid())
            return -EACCES;
        L4Re::Mem_alloc::Stats stats{};
        if (space.memory->info(stats) < 0)
            return -EIO;
        // Moeのmem_freeは物理残量とquota残量の小さい方。回収可能なページキャッシュは加算しない。
        auto free_kb = std::to_string(stats.mem_free / 1024);
        text = "MemTotal: " + std::to_string(stats.mem_limit / 1024) + " kB\n"
               "MemFree: " + free_kb + " kB\n"
               "MemAvailable: " + free_kb + " kB\n"
               "SwapTotal: 0 kB\nSwapFree: 0 kB\n";
    } else if (name == "proc/filesystems") {
        text = "nodev\tcapcomp\nnodev\tproc\nnodev\ttmpfs\n";
    } else if (name == "proc/mounts" || name == "proc/self/mounts") {
        // ゲストに見える固定の公開rootのみ。ホストのマウント表を転送しない。
        text = "namespace / capcomp ro 0 0\n";
        if (thread.filesystem->ram) text += "tmpfs /" + thread.filesystem->ram->root + " tmpfs rw,nosuid,nodev 0 0\n";
        std::string extra;
        long result = module_proc_text(thread, name, extra);
        if (result < 0) return result;
        if (result) text += extra;
        std::shared_ptr<File_object> mounts;
        if (!lookup_file(*thread.filesystem->root, "proc/mounts", mounts) && mounts->size)
            text.append(reinterpret_cast<char const *>(mounts->data), mounts->size);
        for (auto const &[target, source] : thread.filesystem->binds)
            text += "/" + source + " /" + target + " capcomp ro,bind 0 0\n";
    } else if (name == "proc/self/cmdline") {
        if (info.argument_bytes > info.stack_limit || !space.readable(info.arguments, info.argument_bytes))
            return -EFAULT;
        text.assign(reinterpret_cast<char const *>(info.arguments), info.argument_bytes);
    } else if (name == "proc/self/maps")
        text = maps(space);
    else if (name == "proc/self/comm" || name == "proc/thread-self/comm") {
        auto &t = name == "proc/self/comm" ? main : thread;
        text = std::string(t.comm.data()) + "\n";
    } else if (name == "proc/self/stat" || name == "proc/" + std::to_string(process.pid) + "/stat"
               || name == "proc/self/task/" + std::to_string(process.pid) + "/stat"
               || name == "proc/" + std::to_string(process.pid) + "/task/" + std::to_string(process.pid) + "/stat") {
        // Bionicは第28フィールドのstartstackを含む写像を主スレッドのスタックとする。
        // 未計測のCPU時間などはゼロとし、nativeの番地は返さない。
        uint64_t fields[53]{};
        fields[4] = parent_pid(process);
        int foreground = -1;
        if (process.process_index) {
            auto &events = process.process_index->events();
            auto job = events.read(process.pid);
            fields[5] = job.group;
            fields[6] = job.session;
            foreground = events.foreground(job.session);
            if (foreground >= 0) fields[7] = Console_device;
        } else {
            fields[5] = process.pid;
            fields[6] = process.external_parent_pid ? process.external_parent_pid : process.pid;
        }
        auto sched = main.scheduling_policy;
        fields[18] = sched.priority ? -1 - sched.priority : 20 + std::min(main.nice, main.inherited_nice);
        fields[40] = sched.priority;
        fields[41] = sched.policy & ~Scheduling_policy::Reset_on_fork;
        fields[19] = main.nice;
        fields[20] = process.threads.size();
        fields[28] = info.initial_sp;
        fields[48] = info.arguments;
        fields[49] = info.arguments + info.argument_bytes;
        text = std::to_string(process.pid) + " (" + main.comm.data() + ") R";
        for (size_t i = 4; i <= 52; ++i)
            text += " " + (i == 8 ? std::to_string(foreground) : std::to_string(fields[i]));
        text += "\n";
    } else if (name == "proc/self/status" || name == "proc/" + std::to_string(process.pid) + "/status") {
        char status[512];
        std::snprintf(status, sizeof(status), "Name:\t%s\nTgid:\t%u\nPid:\t%u\nPPid:\t%u\n"
                      "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\nThreads:\t%zu\n",
                      main.comm.data(), process.pid, process.pid, parent_pid(process),
                      process.identity.uid.real, process.identity.uid.effective, process.identity.uid.saved, process.identity.uid.effective,
                      process.identity.gid.real, process.identity.gid.effective, process.identity.gid.saved, process.identity.gid.effective,
                      process.threads.size());
        text = status;
    } else if (!family_proc(process, name, text)) {
        long result = module_proc_text(thread, name, text);
        if (result <= 0) return result ? result : -ENOENT;
    }

    // openごとに内容を固定する。名前空間の静的ファイルcacheには入れない。
    if (!space.memory.is_valid())
        return -EACCES;
    Local_dataspace snapshot;
    size_t bytes = (text.size() + Page_size - 1) & ~(Page_size - 1);
    if (snapshot.allocate(std::max(bytes, Page_size), space.memory) < 0)
        return -ENOMEM;
    std::memcpy(snapshot.data, text.data(), text.size());
    file = std::make_shared<File_object>();
    file->dataspace = std::move(snapshot.cap);
    file->data = snapshot.data;
    snapshot.data = nullptr;
    file->size = text.size();
    file->inode = std::hash<std::string>{}(name);
    return 0;
}
}
