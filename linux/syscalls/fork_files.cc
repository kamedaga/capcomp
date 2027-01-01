#include "../resources.h"
#include "fork_snapshot.h"
#include <map>
#include "eventfd.h"
#include "memfd.h"
#include "pipe.h"
#include "temporary.h"
#include <l4/re/env>
#include <algorithm>
#include <cstring>

namespace Capcomp {
long copy_files(Thread_state &thread, Native_task &child, Fork_snapshot &snapshot, Copied_backings &copied,
                L4::Cap<L4Re::Mem_alloc> memory)
{
    size_t index = 0;
    std::map<File_description const *, unsigned> aliases;
    auto &files = *thread.files;
    for (unsigned fd = files.next_open(); fd < Nr_open; fd = files.next_open(fd + 1)) {
        if (index == snapshot.fd_count) return -EAGAIN;
        auto const &entry = files.entry(fd);
        // 親のcloseで派生capを取り消さないよう、子の終了までは供給元を保持する。
        child.inherited_files.push_back({entry.description->object, entry.description->shared_offset});
        auto &description = *entry.description;
        auto &file = *description.object;
        auto &record = *new (&snapshot.files()[index++]) Fd_record{};
        record.fd = fd;
        record.close_on_exec = entry.close_on_exec;
        record.kind = file.kind;
        record.terminal = file.terminal;
        record.named_file = file.named_file;
        record.size = file.size;
        record.inode = file.inode;
        record.flags = __atomic_load_n(&description.status_flags(), __ATOMIC_RELAXED);
        auto [first, inserted] = aliases.emplace(&description, fd);
        if (!inserted) record.alias = first->second;
        // CLOEXECはfdごとの指定なので、dupした別名も個別に確認する。
        // 親の接続を子に渡さず、execまではfd番号だけを予約する。
        if (file.unix_socket && file.unix_socket->detach_on_fork) {
            record.kind = File_object::Kind::Detached;
            continue;
        }
        if (file.ops) {
            File_cap transfer{};
            long error = file.ops->fork_cap(record.flags, transfer);
            if (error == -EOPNOTSUPP) {
                error = file.ops->delegate(description, memory.cap());
                if (!error) {
                    auto &grant = file.ops->delegation;
                    record.file_protocol = grant.protocol;
                    // The child holds its own file token. Keeping the parent
                    // handle until waitpid would extend flock past last close.
                    child.inherited_files.back() = {nullptr, description.shared_offset};
                    if (record.alias >= 0) continue;
                    error = child.add_cap(description.shared_offset->page.cap.get(),
                                          L4_CAP_FPAGE_RW, &record.position);
                    if (error < 0) return error;
                    transfer = {0, grant.cap, L4_CAP_FPAGE_RS};
                }
            }
            if (error == -EOPNOTSUPP && entry.close_on_exec) {
                record.kind = File_object::Kind::Detached;
                continue;
            }
            if (error < 0) return error;
            if (record.alias >= 0) continue;
            record.module = transfer.module;
            // Path-backed module directories use the regular snapshot for the
            // directory listing and shared position; they need no object cap.
            if (record.kind != File_object::Kind::Directory || transfer.cap != L4_INVALID_CAP) {
                error = child.add_cap(L4::Cap<void>(transfer.cap), transfer.rights, &record.object);
                if (error < 0) return error;
                continue;
            }
            if (record.module == ~0u) return -EINVAL;
        }
        if (file.netlink || file.kind == File_object::Kind::Detached) {
            if (!entry.close_on_exec) return -EOPNOTSUPP;
            record.kind = File_object::Kind::Detached;
            continue;
        }
        if (record.alias >= 0)
            continue;
        if (file.timer || file.kind == File_object::Kind::Epoll)
            return -EOPNOTSUPP;
        if (file.eventfd) {
            auto futex = std::shared_ptr<Shared_futex>(file.eventfd, &file.eventfd->event);
            record.event_owner = futex->allocate_owner();
            if (!record.event_owner) return -EOVERFLOW;
            child.resources->futexes.push_back({futex, record.event_owner});
            long result = snapshot_eventfd(*file.eventfd, child, record.object);
            if (result < 0)
                return result;
            continue;
        }
        L4::Cap<void> cap(L4_INVALID_CAP);
        if (file.kind == File_object::Kind::Memfd) {
            // DONTFORKで親子の区間番号がずれる。fd同士も含め、実体で照合する。
            auto it = std::find(copied.begin(), copied.end(), file.shared_backing.get());
            record.backing = it - copied.begin();
            if (it == copied.end()) {
                if (snapshot.backing_count == snapshot.capacity + snapshot.fd_count)
                    return -L4_ENOMEM;
                copied.push_back(file.shared_backing.get());
                snapshot.backing_count = copied.size();
                long result = export_shared_backing(*file.shared_backing, child, snapshot.backings()[record.backing], false);
                if (result < 0)
                    return result;
            }
        }
        if (file.temporary && file.temporary->single_file())
            return -EOPNOTSUPP;
        if (auto endpoint = file.unix_socket) {
            auto &out = record.endpoint;
            // 未接続・未 bind のソケットには引き継ぐ通信相手や待ち行列がない。
            bool unbound = endpoint->address.empty() && endpoint->peer.empty() && !endpoint->connecting
                && !endpoint->listening && !endpoint->service && !endpoint->destination;
            if (!file.socket && !unbound && !(endpoint->service && endpoint->type == Socket_dgram))
                return -EOPNOTSUPP;
            if (endpoint->address.bytes.size() > sizeof(out.local) || endpoint->peer.bytes.size() > sizeof(out.peer))
                return -ENAMETOOLONG;
            out.local_size = endpoint->address.bytes.size();
            out.peer_size = endpoint->peer.bytes.size();
            std::memcpy(out.local, endpoint->address.bytes.data(), out.local_size);
            std::memcpy(out.peer, endpoint->peer.bytes.data(), out.peer_size);
            out.peer_pid = endpoint->peer_pid;
            out.passcred = endpoint->passcred;
            out.send_buffer = endpoint->send_buffer;
            out.receive_buffer = endpoint->receive_buffer;
            out.send_timeout = endpoint->send_timeout_us;
            out.receive_timeout = endpoint->receive_timeout_us;
            if (!file.socket) {
                record.socket.type = endpoint->type;
                continue;
            }
        } else if (file.kind == File_object::Kind::Socket && !file.socket) return -EOPNOTSUPP;
        if (file.socket) {
            // 別Taskから転送されたpacket pairは接続ソケットと所有者・待機表の形式が異なる。
            if (file.socket->owner_id && !file.unix_socket) return -EOPNOTSUPP;
            record.socket_side = file.socket_side;
            for (auto previous = snapshot.files(); previous != &record; ++previous)
                if (previous->socket.id == file.socket->id) {
                    record.socket = previous->socket;
                    break;
                }
            if (!record.socket.id) {
                child.resources->sockets.push_back({file.socket, file.socket->child_owner(child.pid)});
                long result = snapshot_socket(*file.socket, child, record.socket);
                if (result < 0)
                    return result;
            }
            long result = file.socket->retain(file.socket->child_owner(child.pid), file.socket_side);
            if (result < 0)
                return result;
        } else if (file.pipe)
            cap = file.pipe->page.cap.get();
        else if (!file.terminal && !file.temporary && file.kind != File_object::Kind::Memfd)
            cap = file.kind == File_object::Kind::Regular
                ? L4::Cap<void>(file.dataspace.get()) : L4::Cap<void>(file.console);
        // 出力権限なしの開いたfdも引き継ぐ。無効capをマップしてEBADFへ変えてはいけない。
        record.object = L4_INVALID_CAP;
        if (cap.is_valid()) {
            auto rights = file.pipe || file.temporary || file.kind == File_object::Kind::Input
                ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R;
            long result = child.add_cap(cap, rights, &record.object);
            if (result < 0)
                return result;
        }
        if (file.pipe) {
            l4_cap_idx_t first;
            long result = export_readiness(file.pipe->readiness, child, first);
            if (result < 0)
                return result;
            result = file.pipe->reserve(file.kind == File_object::Kind::Pipe_write, record.pipe_owner);
            if (result < 0) return result;
            child.resources->track_pipe(file.pipe, record.pipe_owner);
        }
        if (!description.shared_offset) {
            auto shared = std::make_shared<Shared_offset>();
            long result = shared->page.allocate(Page_size, memory);
            if (result < 0)
                return result;
            shared->value().offset = description.offset;
            shared->value().flags = description.flags;
            description.shared_offset = std::move(shared);
        }
        child.inherited_files.back().offset = description.shared_offset;
        long result = child.add_cap(description.shared_offset->page.cap.get(), L4_CAP_FPAGE_RWS, &record.position);
        if (result < 0)
            return result;
    }
    if (index != snapshot.fd_count) return -EAGAIN;
    auto const &fs = *thread.filesystem;
    if (fs.root->file_names.size() + 2 * fs.binds.size() > snapshot.name_count)
        return -ENOMEM;
    snapshot.private_mounts = fs.private_mounts;
    snapshot.bind_count = fs.binds.size();
    // inode番号を変えないよう、マウント対はファイル名の後ろに置く。
    size_t index_name = 0, cursor = 0;
    auto append = [&](std::string const &name) {
        if (index_name >= snapshot.name_count || name.size() >= snapshot.name_bytes - cursor) return false;
        snapshot.offsets()[index_name++] = cursor;
        std::memcpy(snapshot.strings() + cursor, name.c_str(), name.size() + 1);
        cursor += name.size() + 1;
        return true;
    };
    for (auto const &name : fs.root->file_names)
        if (!append(name)) return -ENAMETOOLONG;
    for (auto const &[target, source] : fs.binds)
        if (!append(target) || !append(source)) return -ENAMETOOLONG;
    // dirfd の相対パスと列挙内容を、名前表の末尾に保存する。
    snapshot.directory_names = snapshot.name_count - index_name;
    for (size_t i = 0; i < snapshot.fd_count; ++i) {
        auto &record = snapshot.files()[i];
        if (record.kind != File_object::Kind::Directory) continue;
        auto const &dir = *thread.files->get(record.fd)->object;
        record.directory = index_name;
        record.entries = dir.directory_entries.size();
        record.entry_type = dir.entry_type;
        if (!append(dir.path)) return -ENAMETOOLONG;
        for (auto const &name : dir.directory_entries)
            if (!append(name)) return -ENAMETOOLONG;
    }
    if (index_name != snapshot.name_count || cursor != snapshot.name_bytes) return -ENOMEM;
    return 0;
}

void restore_files(Process_state &process, Fork_snapshot const &snapshot, Restored_backings const &backings)
{
    auto env = L4Re::Env::env();
    long result;
    // soft limit を下げる前に開いた高番号の FD も継承させる。
    process.files->limit = Nr_open;
    for (size_t i = 0; i < snapshot.fd_count; ++i) {
        auto const &record = snapshot.files()[i];
        unsigned fd = record.fd;
        if (fd >= Nr_open || (i && fd <= snapshot.files()[i - 1].fd))
            fail("Invalid inherited fd number");
        if (record.alias >= 0) {
            if (size_t(record.alias) >= fd || !process.files->get(record.alias))
                fail("Invalid inherited fd alias");
            process.files->replace(fd, process.files->share(record.alias), record.close_on_exec);
            continue;
        }
        auto file = std::make_shared<File_object>();
        file->kind = record.kind;
        file->size = record.size;
        file->inode = record.inode;
        file->terminal = record.terminal;
        file->named_file = record.named_file;
        auto description = std::make_shared<File_description>();
        description->object = file;
        description->flags = record.flags;
        if (record.file_protocol) {
            auto token = import_slot<void>(record.object);
            if (receive_file(record.file_protocol, *description, token.get().cap(), snapshot.pid) < 0)
                fail("Cannot restore delegated file");
        } else if (record.kind == File_object::Kind::External) {
            file->ops = restore_file(record.module, import_slot<void>(record.object));
            if (!file->ops) fail("Cannot restore module file");
            process.files->replace(fd, std::move(description), record.close_on_exec);
            continue;
        }
        if (record.kind == File_object::Kind::Socket && (record.socket.owner_id || !record.position)) {
            auto const &in = record.endpoint;
            if (in.local_size > sizeof(in.local) || in.peer_size > sizeof(in.peer))
                fail("Invalid Unix socket address");
            auto endpoint = std::make_shared<Unix_socket>();
            endpoint->id = allocate_socket_id();
            endpoint->type = record.socket.type;
            endpoint->address.bytes.assign(in.local, in.local_size);
            endpoint->peer.bytes.assign(in.peer, in.peer_size);
            endpoint->peer_pid = in.peer_pid;
            endpoint->passcred = in.passcred;
            endpoint->send_buffer = in.send_buffer;
            endpoint->receive_buffer = in.receive_buffer;
            endpoint->send_timeout_us = in.send_timeout;
            endpoint->receive_timeout_us = in.receive_timeout;
            file->unix_socket = std::move(endpoint);
        }
        if (record.kind == File_object::Kind::Socket && !record.position) {
            process.files->replace(fd, std::move(description), record.close_on_exec);
            continue;
        }
        if (record.kind == File_object::Kind::Detached || (record.kind == File_object::Kind::Null && !record.position)) {
            process.files->replace(fd, std::move(description), record.close_on_exec);
            continue;
        }
        if (record.kind == File_object::Kind::Eventfd) {
            Futex_caps notifications;
            for (size_t i = 0; i < notifications.size(); ++i)
                notifications[i] = import_slot<void>(record.object + (i + 1) * L4_CAP_OFFSET);
            file->eventfd = import_eventfd(import_slot<L4Re::Dataspace>(record.object), std::move(notifications),
                import_readiness(record.object + (1 + Futex_cap_count) * L4_CAP_OFFSET), record.event_owner);
            if (!file->eventfd)
                fail("Cannot restore eventfd");
            // eventfdのstatus flagも共有ページに置くため、別のoffset実体は要らない。
            process.files->replace(fd, std::move(description), record.close_on_exec);
            continue;
        }
        if (record.kind == File_object::Kind::Directory) {
            if (record.directory < snapshot.name_count - snapshot.directory_names ||
                record.directory >= snapshot.name_count || record.entries >= snapshot.name_count - record.directory)
                fail("Invalid directory names");
            file->path = snapshot.name(record.directory);
            if (record.module != ~0u && !record.file_protocol) {
                file->ops = restore_file(record.module, {}, &file->path);
                if (!file->ops) fail("Cannot restore module directory");
            }
            file->entry_type = record.entry_type;
            for (size_t j = 0; j < record.entries; ++j)
                file->directory_entries.emplace_back(snapshot.name(record.directory + j + 1));
        } else if (record.file_protocol) {
            // The module has restored the file. Attach its shared position below.
        } else if (record.kind == File_object::Kind::Console || record.kind == File_object::Kind::Input)
            file->own_console(import_slot<L4::Vcon>(record.object));
        else if (record.kind == File_object::Kind::Pipe_read || record.kind == File_object::Kind::Pipe_write) {
            file->pipe = std::make_shared<Shared_pipe>();
            file->pipe->page.cap = import_slot<L4Re::Dataspace>(record.object);
            if (file->pipe->page.attach_records() < 0)
                fail("Cannot restore a pipe");
            file->pipe->readiness.restore(file->pipe->state().readiness, import_readiness(record.object + L4_CAP_OFFSET));
            // 親が起動前に予約した端点を引き取る。ここで再加算すると最後のcloseでEOFにならない。
            if (!file->pipe->active(record.pipe_owner)) fail("Missing inherited pipe endpoint");
            description->pipe_owner = record.pipe_owner;
        } else if (record.kind == File_object::Kind::Memfd) {
            if (record.backing >= backings.size() || !backings[record.backing]->memfd
                || restore_memfd_view(*file, backings[record.backing]) < 0)
                fail("Cannot restore memfd descriptor");
        } else if (record.kind == File_object::Kind::Socket) {
            file->socket = restore_socket(record.socket, snapshot.pid);
            file->socket_side = record.socket_side;
            description->socket_owner = record.socket.owner_id ? record.socket.owner_id : snapshot.pid;
        } else if (record.kind == File_object::Kind::Temporary) {
            file->temporary = process.filesystem->temporary;
            if (!file->temporary || record.inode >= file->temporary->capacity())
                fail("Invalid temporary file index");
            file->temporary_index = record.inode;
        } else {
            file->dataspace = import_slot<L4Re::Dataspace>(record.object);
            if (file->size) {
                size_t size = (file->size + Page_size - 1) & ~(Page_size - 1);
                // 直後の close/exec で破棄される FD もある。読取り時に RM が必要なページだけを写像する。
                result = env->rm()->attach(&file->data, size,
                                           L4Re::Rm::F::R | L4Re::Rm::F::Search_addr | L4Re::Rm::F::No_eager_map,
                                           file->dataspace.get());
                if (result < 0)
                    fail("Cannot restore an inherited file", result);
            }
        }
        description->shared_offset = std::make_shared<Shared_offset>();
        description->shared_offset->page.cap = import_slot<L4Re::Dataspace>(record.position);
        if (description->shared_offset->page.attach(Page_size, L4Re::Rm::F::RW) < 0)
            fail("Cannot restore shared fd state");
        process.files->replace(fd, std::move(description), record.close_on_exec);
    }
    process.files->limit = snapshot.fd_limit;
    process.nofile_hard = snapshot.fd_hard;
}
}
