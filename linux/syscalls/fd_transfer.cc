#include "fd_transfer.h"
#include "../extension.h"
#include "drm.h"
#include "lifecycle.h"
#include "eventfd.h"
#include "memfd.h"
#include "socket.h"
#include "socket_namespace.h"
#include <cstring>
#include "temporary.h"
#include <l4/re/env>
#include <l4/sys/ipc.h>
#include <cerrno>
#include <fcntl.h>

namespace Capcomp {
long Rights_packet::send(L4::Cap<L4::Ipc_gate> gate, long protocol, L4::Cap<L4Re::Mem_alloc> memory,
                         l4_umword_t const *packet, size_t words, size_t items,
                         L4Re::Util::Unique_cap<L4::Ipc_gate> *replies, size_t count)
{
    Shared_directory names;
    if (create_directory(names) < 0) return -ENOMEM;
    Local_dataspace data;
    size_t bytes = words * sizeof(*packet);
    if (data.allocate((bytes + Page_size - 1) & ~(Page_size - 1), memory) < 0) return -ENOMEM;
    std::memcpy(data.data, packet, bytes);
    for (size_t i = 0; i < items; ++i) {
        l4_fpage_t fp{};
        fp.raw = packet[words + 2 * i + 1];
        auto cap = L4::Cap<void>(l4_fpage_obj(fp));
        auto rights = static_cast<L4_cap_fpage_rights>(l4_fpage_rights(fp));
        auto key = std::to_string(i);
        if (names->register_obj(key.c_str(), L4::Ipc::make_cap(cap, rights), rights) < 0)
            return -ENOMEM;
    }
    auto mr = l4_utcb_mr()->mr;
    mr[0] = protocol;
    mr[1] = words;
    mr[2] = items;
    mr[3] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
    mr[4] = data.cap.get().fpage(L4_CAP_FPAGE_R).raw;
    mr[5] = mr[3];
    mr[6] = names.get().fpage(count ? L4_CAP_FPAGE_RWS : L4_CAP_FPAGE_RS).raw;
    auto tag = l4_ipc_call(gate.cap(), l4_utcb(), l4_msgtag(Large_rights_protocol, 3, 2, 0),
                           l4_timeout(l4_timeout_from_us(1000000), L4_IPC_TIMEOUT_NEVER));
    if (l4_msgtag_has_error(tag) || l4_msgtag_words(tag) != 1) return -EIO;
    if (long(mr[0]) < 0) return long(mr[0]);
    for (size_t i = 0; i < count; ++i) {
        auto key = "r" + std::to_string(i);
        if (names->query(key.c_str(), replies[i].get(), L4Re::Namespace::To_non_blocking) < 0)
            return -EIO;
    }
    return 0;
}

long Rights_packet::receive(Transfer_caps &incoming, size_t words, size_t items)
{
    // 最長の sun_path と SCM_MAX_FD、および各 stream の cap と本文・待機通知。
    if (!words || words > 3 + Fd_words * Max_transferred_fds + (Unix_path_bytes + 7) / 8
        || !items || items > 2 + Max_transferred_fds * (Connection_caps + 1))
        return -EINVAL;
    Local_dataspace data;
    data.cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(incoming[0].release().cap()));
    directory = Shared_directory(L4::Cap<L4Re::Namespace>(incoming[1].release().cap()));
    size_t bytes = words * sizeof(l4_umword_t);
    if (data.attach((bytes + Page_size - 1) & ~(Page_size - 1), L4Re::Rm::F::R) < 0) return -EIO;
    metadata.resize(words);
    std::memcpy(metadata.data(), data.data, bytes);
    caps.reserve(items);
    for (size_t i = 0; i < items; ++i) {
        auto cap = L4Re::Util::make_unique_cap<void>();
        if (!cap.is_valid()) return -ENOMEM;
        auto key = std::to_string(i);
        if (directory->query(key.c_str(), cap.get(), L4Re::Namespace::To_non_blocking) < 0) return -EIO;
        caps.push_back(std::move(cap));
    }
    return 0;
}

long Rights_packet::reply(Reply_gates const &gates)
{
    size_t i = 0;
    for (auto gate : gates) {
        if (!gate.is_valid()) continue;
        auto key = "r" + std::to_string(i++);
        if (directory->register_obj(key.c_str(), L4::Ipc::make_cap(gate, L4_CAP_FPAGE_RS),
                                    L4Re::Namespace::Rs) < 0) return -EIO;
    }
    return 0;
}

// 両端をまとめて渡すときは、通知先とリングを一度だけ送る。
// 先行するfdの番号を1始まりで記録し、各端点のフラグだけを個別に転送する。
static size_t socket_ref(Transferred_fds const &files, size_t i)
{
    auto const &socket = files[i]->object->socket;
    if (socket)
        for (size_t j = 0; j < i; ++j)
            if (files[j]->object->socket == socket)
                return j + 1;
    return 0;
}

static size_t socket_ref(l4_umword_t word)
{
    return (word & 0xff) == unsigned(File_object::Kind::Socket) ? word >> 9 : 0;
}

static size_t rights_cap_count(File_object::Kind kind, bool stream)
{
    switch (kind) {
    case File_object::Kind::Drm: return 1;
    case File_object::Kind::Socket: return 3 + Futex_cap_count + 1 + stream;
    case File_object::Kind::Memfd: return Memfd_caps + 1;
    case File_object::Kind::Eventfd: return Eventfd_caps;
    case File_object::Kind::Pipe_read:
    case File_object::Kind::Pipe_write: return 2 + 1;
    default: return 2;
    }
}

// 読み取り専用の RAM ファイルは現在の長さと読み取り用の実体だけを渡す。
// 更新可能な長さや seal を含む制御ページは受信側に公開しない。
static File_object::Kind transfer_kind(File_description const &file)
{
    auto const &object = *file.object;
    if (object.kind == File_object::Kind::Memfd && object.ram_attrs && (file.flags & O_ACCMODE) == O_RDONLY)
        return File_object::Kind::Regular;
    return object.kind;
}

size_t fd_cap_count(Transferred_fds const &files)
{
    size_t count = 0;
    for (size_t i = 0; i < files.size(); ++i)
        count += (files[i]->object->terminal || socket_ref(files, i)) ? 1 : rights_cap_count(transfer_kind(*files[i]),
            files[i]->object->socket && files[i]->object->socket->type == Socket_stream);
    return count;
}

size_t fd_cap_count(l4_umword_t const *words, size_t count)
{
    size_t caps = 0;
    for (size_t i = 0; i < count; ++i)
        caps += ((words[Fd_words * i] & 0x100) || socket_ref(words[Fd_words * i])) ? 1 : rights_cap_count(
            static_cast<File_object::Kind>(words[Fd_words * i] & 0xff), words[Fd_words * i + 1] & 2);
    return caps;
}

long prepare_fd_transfer(Transferred_fds const &files, L4::Cap<L4Re::Mem_alloc> memory, Fd_transport transport)
{
    for (size_t i = 0; i < files.size(); ++i) {
        auto const &file = files[i];
        auto const &object = *file->object;
        if (object.ops && object.kind == File_object::Kind::External) {
            long error = object.ops->delegate(*file, memory.cap());
            if (error < 0) return error;
            if (transport != Fd_transport::Delegated && !accepts_scm_rights(object.ops->delegation.protocol))
                return -EOPNOTSUPP;
            continue;
        }
        if (object.ops || object.unix_socket)
            return -EOPNOTSUPP;
        if (object.ram_attrs) {
            if (transport != Fd_transport::Delegated || object.kind != File_object::Kind::Memfd
                || (file->flags & Linux_o_path) || file->file_locked)
                return -EOPNOTSUPP;
            // L4 の書込み用 Dataspace は読取りも可能。既存データは渡さない。
            if ((file->flags & O_ACCMODE) == O_WRONLY && memfd_size(*object.shared_backing))
                return -EOPNOTSUPP;
        }
        if (object.kind == File_object::Kind::Drm) {
            // 通常のDRM fdや、コマンド領域と同居する非公開GEMは転送しない。
            if (transport != Fd_transport::Delegated || !dma_buf_token(object).is_valid())
                return -EOPNOTSUPP;
            continue;
        }
        if (object.eventfd) {
            long result = object.eventfd->publish();
            if (result < 0)
                return -ENOMEM;
            continue;
        }
        if (object.temporary) {
            // 共有/tmp全体のcapや、読取り専用fdに書込み権限を渡してはいけない。
            if (transport != Fd_transport::Delegated || !object.temporary->single_file()
                || (file->status_flags() & O_ACCMODE) != O_RDWR)
                return -EOPNOTSUPP;
        } else if (object.socket) {
            auto &pair = *object.socket;
            if ((transport != Fd_transport::Delegated && transport != Fd_transport::Stream)
                || (pair.type != Socket_seqpacket && pair.type != Socket_stream))
                return -EOPNOTSUPP;
            bool published = transport == Fd_transport::Stream && pair.type == Socket_stream
                             && pair.local_gate.is_valid() && pair.owner_id == native_pid();
            if (!socket_ref(files, i) && !published && pair.local_gate.is_valid())
                return -EOPNOTSUPP;
            if (!socket_ref(files, i) && !published && pair.owner_id != Delegated_owner) {
                if (pair.owner_id)
                    return -EOPNOTSUPP;
                if (pair.event.prepare() < 0 || pair.readiness.prepare() < 0)
                    return -ENOMEM;
                if (pair.type == Socket_stream) {
                    long error = ensure_socket_gate(pair);
                    if (error < 0) return error;
                }
                pair.owner_id = pair.event.owner_id = native_pid();
            }
        } else if (object.kind == File_object::Kind::Memfd) {
            if (transfer_kind(*file) == File_object::Kind::Memfd) {
                long result = object.ram_attrs ? prepare_ram_transfer(*file->object, memory)
                                               : publish_memfd(*object.shared_backing);
                if (result < 0) return result;
            }
        } else if (object.pipe) {
            if (transport == Fd_transport::Independent || transport == Fd_transport::Stream)
                return -EOPNOTSUPP;
            long result = object.pipe->readiness.prepare();
            if (result < 0)
                return result;
        } else if (object.terminal) {
            if (transport != Fd_transport::Family) return -EOPNOTSUPP;
        } else if (!object.dataspace.is_valid() && !object.console.is_valid())
            return -EOPNOTSUPP;
        if (!file->shared_offset) {
            auto offset = std::make_shared<Shared_offset>();
            if (offset->page.allocate(Page_size, memory) < 0)
                return -ENOMEM;
            // 並行する read が使っている位置を引き継いでから共有を開始する。
            std::lock_guard lock(file->position_mutex);
            offset->value().offset = file->offset;
            offset->value().flags = file->flags;
            file->shared_offset = std::move(offset);
        }
    }
    return 0;
}

void encode_fds(l4_umword_t *words, Transferred_fds const &files)
{
    for (size_t i = 0; i < files.size(); ++i) {
        auto const &object = *files[i]->object;
        words[0] = unsigned(transfer_kind(*files[i])) | (object.terminal ? 0x100 : 0) | (socket_ref(files, i) << 9);
        // 長さを使わない socketpair は bit 0 に端点番号、bit 1 にストリーム種別を格納。
        words[1] = object.size;
        if (object.socket)
            words[1] = object.socket_side | (object.socket->type == Socket_stream ? 2U : 0U);
        if (object.kind == File_object::Kind::Memfd)
            words[1] = memfd_size(*object.shared_backing);
        words[2] = object.socket && object.socket->type == Socket_stream ? object.socket->owner() : object.inode;
        if (object.ops) {
            words[1] = object.ops->delegation.protocol;
            words[2] = files[i]->flags;
        }
        words += Fd_words;
    }
}

void append_fd_caps(l4_umword_t *words, l4_msgtag_t &tag, Transferred_fds const &files)
{
    write_fd_caps(words + l4_msgtag_words(tag) + 2 * l4_msgtag_items(tag), files);
    tag = l4_msgtag(l4_msgtag_label(tag), l4_msgtag_words(tag), l4_msgtag_items(tag) + fd_cap_count(files), 0);
}

void write_fd_caps(l4_umword_t *items, Transferred_fds const &files)
{
    auto add = [&](L4::Cap<void> cap, L4_cap_fpage_rights rights) {
        *items++ = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
        *items++ = cap.fpage(rights).raw;
    };
    for (size_t i = 0; i < files.size(); ++i) {
        auto const &file = files[i];
        auto const &object = *file->object;
        if (object.ops) {
            add(L4::Cap<void>(object.ops->delegation.cap), L4_CAP_FPAGE_RS);
            add(file->shared_offset->page.cap.get(), L4_CAP_FPAGE_RW);
            continue;
        }
        if (object.kind == File_object::Kind::Drm) {
            add(dma_buf_token(object), L4_CAP_FPAGE_R);
            continue;
        }
        if (object.terminal || socket_ref(files, i)) {
            add(file->shared_offset->page.cap.get(), L4_CAP_FPAGE_RW);
            continue;
        }
        if (object.eventfd) {
            auto &event = object.eventfd->event;
            add(event.page.cap.get(), L4_CAP_FPAGE_RW);
            for (size_t i = 0; i < Futex_cap_count; ++i)
                add(event.notifications[i].get(), L4_CAP_FPAGE_RWS);
            add(object.eventfd->readiness.directory(), L4_CAP_FPAGE_RWS);
            continue;
        }
        if (object.kind == File_object::Kind::Memfd)
            add(object.shared_backing->dataspace(), (file->flags & O_ACCMODE) == O_RDONLY
                || memfd_export_read_only(*object.shared_backing, false)
                ? L4_CAP_FPAGE_R : L4_CAP_FPAGE_RW);
        else if (object.temporary)
            add(object.temporary->page.cap.get(), L4_CAP_FPAGE_RW);
        else if (object.socket)
            add(object.socket->page.cap.get(), L4_CAP_FPAGE_RW);
        else if (object.pipe)
            add(object.pipe->page.cap.get(), L4_CAP_FPAGE_RW);
        else if (object.dataspace.is_valid())
            add(object.dataspace.get(), L4_CAP_FPAGE_R);
        else
            add(object.console, object.kind == File_object::Kind::Input
                                ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R);
        add(file->shared_offset->page.cap.get(), L4_CAP_FPAGE_RW);
        if (object.socket) {
            auto &pair = *object.socket;
            add(pair.event.page.cap.get(), L4_CAP_FPAGE_RW);
            for (size_t i = 0; i < Futex_cap_count; ++i)
                add(pair.event.notifications[i].get(), L4_CAP_FPAGE_RWS);
            add(pair.readiness.directory(), L4_CAP_FPAGE_RWS);
            if (pair.type == Socket_stream)
                add(pair.local_gate.get(), L4_CAP_FPAGE_RS);
        }
        if (object.pipe)
            add(object.pipe->readiness.directory(), L4_CAP_FPAGE_RWS);
        if (transfer_kind(*file) == File_object::Kind::Memfd) {
            auto &futex = *object.shared_backing->shared_futex;
            add(futex.page.cap.get(), L4_CAP_FPAGE_RW);
            for (size_t i = 0; i < Futex_cap_count; ++i)
                add(futex.notifications[i].get(), L4_CAP_FPAGE_RWS);
        }
    }
}

namespace {
// 受信slotから所有権を一度だけ移す。添字は各fdの先頭を基準にする。
struct Received_caps {
    L4Re::Util::Unique_cap<void> *slots;
    size_t first;

    template<typename T>
    L4Re::Util::Unique_cap<T> take(size_t index)
    {
        return L4Re::Util::Unique_cap<T>(L4::Cap<T>(slots[first + index].release().cap()));
    }

    template<typename T, size_t N>
    std::array<L4Re::Util::Unique_cap<T>, N> take_array(size_t start)
    {
        std::array<L4Re::Util::Unique_cap<T>, N> result;
        for (size_t i = 0; i < N; ++i)
            result[i] = take<T>(start + i);
        return result;
    }

    Shared_directory observers(size_t start)
    {
        return take<L4Re::Namespace>(start);
    }
};

long receive_socket_pair(Received_caps &caps, unsigned side, unsigned type,
                         std::shared_ptr<File_description> &description)
{
    auto pair = std::make_shared<Socket_pair>();
    pair->page.cap = caps.take<L4Re::Dataspace>(0);
    pair->event.page.cap = caps.take<L4Re::Dataspace>(2);
    if (pair->page.attach_records() < 0
        || pair->event.page.attach(Page_size, L4Re::Rm::F::RW) < 0)
        return -EIO;
    for (size_t i = 0; i < Futex_cap_count; ++i)
        pair->event.notifications[i] = caps.take<void>(3 + i);
    pair->readiness.restore(pair->state().readiness, caps.observers(3 + Futex_cap_count));
    // 独立したTaskではPIDが重なるので、転送先にはfamily PIDの範囲外の番号を使う。
    pair->owner_id = pair->event.owner_id = Delegated_owner;
    pair->type = type;
    description = make_socket_description(pair, side, 0);
    return description ? 0 : -EMFILE;
}
}

long decode_fds(l4_umword_t const *words, size_t count, Cap_slots caps, size_t first_cap,
                Transferred_fds &files,
                Fd_transport transport, uint32_t remote_owner, Reply_gates *reply_gates)
{
    if ((transport != Fd_transport::Delegated && count > Max_transferred_fds)
        || first_cap > caps.size || count > caps.size - first_cap
        || fd_cap_count(words, count) > caps.size - first_cap)
        return -EINVAL;
    for (size_t i = 0; i < count; ++i, words += Fd_words) {
        Received_caps received{caps.data, first_cap};
        auto file = std::make_shared<File_object>();
        auto description = std::make_shared<File_description>();
        description->object = file;
        file->kind = static_cast<File_object::Kind>(words[0] & 0xff);
        file->terminal = words[0] & 0x100;
        file->size = words[1];
        file->inode = words[2];
        size_t ref = socket_ref(words[0]);
        if (file->terminal && (transport != Fd_transport::Family || ref
            || (file->kind != File_object::Kind::Console && file->kind != File_object::Kind::Input)))
            return -EOPNOTSUPP;
        first_cap += (ref || file->terminal) ? 1 : rights_cap_count(file->kind, words[1] & 2);
        if (transport != Fd_transport::Delegated &&
            (file->kind == File_object::Kind::Drm ||
             (file->kind == File_object::Kind::Socket && transport != Fd_transport::Stream) ||
             file->kind == File_object::Kind::Temporary))
            return -EOPNOTSUPP;
        switch (file->kind) {
        case File_object::Kind::External: {
            if (!words[1] || words[1] > UINT32_MAX ||
                (transport != Fd_transport::Delegated && !accepts_scm_rights(words[1])))
                return -EOPNOTSUPP;
            auto token = received.take<void>(0);
            description->flags = words[2];
            file->size = 0;
            long error = receive_file(words[1], *description, token.get().cap(), native_pid());
            if (error < 0) return error;
            break;
        }
        case File_object::Kind::Drm:
            if (!receive_dma_buf(*file, received.take<void>(0)))
                return -EINVAL;
            description->flags = O_RDWR;
            files.push_back(std::move(description));
            continue;
        case File_object::Kind::Eventfd:
            // eventfdはファイル位置を持たず、フラグもカウンタと同じページに置く。
            file->eventfd = import_eventfd(received.take<L4Re::Dataspace>(0),
                received.take_array<void, Futex_cap_count>(1), received.observers(1 + Futex_cap_count));
            if (!file->eventfd)
                return -EIO;
            files.push_back(std::move(description));
            continue;
        case File_object::Kind::Temporary: {
            auto storage = std::make_shared<Temporary_storage>();
            storage->page.cap = received.take<L4Re::Dataspace>(0);
            if (storage->page.attach(Temporary_storage::Single_bytes, L4Re::Rm::F::RW) < 0)
                return -EIO;
            file->temporary = std::move(storage);
            break;
        }
        case File_object::Kind::Socket: {
            if (ref > i || words[1] > 3) return -EINVAL;
            unsigned side = words[1] & 1;
            unsigned type = words[1] & 2 ? Socket_stream : Socket_seqpacket;
            if (ref) {
                auto const &socket = files[files.size() - i + ref - 1]->object->socket;
                if (!socket || socket->type != type)
                    return -EINVAL;
                description = make_socket_description(socket, side, 0);
                if (!description)
                    return -EMFILE;
                break;
            }
            if (type == Socket_stream && transport == Fd_transport::Stream) {
                if (!reply_gates) return -EINVAL;
                auto existing = imported_stream(L4::Cap<L4Re::Dataspace>(caps.data[received.first].get().cap()));
                if (existing) {
                    description = make_socket_description(existing, side, 0);
                    if (!description) return -EMFILE;
                    (*reply_gates)[i] = existing->local_gate.get();
                    break;
                }
            }
            long result = receive_socket_pair(received, side, type, description);
            if (result < 0) return result;
            if (type == Socket_stream) {
                auto gate = received.take<L4::Ipc_gate>(3 + Futex_cap_count + 1);
                result = connect_delegated_stream(description->object->socket, words[2], std::move(gate),
                                                  reply_gates ? &(*reply_gates)[i] : nullptr);
                if (result < 0) return result;
            }
            break;
        }
        case File_object::Kind::Memfd: {
            auto backing = import_memfd(received.take<L4Re::Dataspace>(0), received.take<L4Re::Dataspace>(2),
                                        received.take_array<void, Futex_cap_count>(3));
            if (!backing || restore_memfd_view(*file, std::move(backing)) < 0)
                return -EIO;
            break;
        }
        case File_object::Kind::Regular: {
            file->dataspace = received.take<L4Re::Dataspace>(0);
            L4Re::Dataspace::Stats stats{};
            if (file->dataspace->info(&stats) < 0 || file->size > stats.size || file->size > SIZE_MAX - Page_size)
                return -EIO;
            if (file->size) {
                size_t bytes = (file->size + Page_size - 1) & ~(Page_size - 1);
                auto env = L4Re::Env::env();
                long result = env->rm()->attach(&file->data, bytes, L4Re::Rm::F::R | L4Re::Rm::F::Search_addr,
                                                 file->dataspace.get());
                if (result < 0)
                    return -ENOMEM;
                result = file->dataspace->map_region(0, L4Re::Dataspace::F::R,
                    reinterpret_cast<uintptr_t>(file->data), reinterpret_cast<uintptr_t>(file->data) + bytes);
                if (result < 0)
                    return -EIO;
            }
            break;
        }
        case File_object::Kind::Pipe_read:
        case File_object::Kind::Pipe_write: {
            if (transport != Fd_transport::Family && !(transport == Fd_transport::Delegated && remote_owner))
                return -EOPNOTSUPP;
            file->pipe = std::make_shared<Shared_pipe>();
            file->pipe->page.cap = received.take<L4Re::Dataspace>(0);
            if (file->pipe->page.attach_records() < 0)
                return -EIO;
            file->pipe->readiness.restore(file->pipe->state().readiness, received.observers(2));
            bool writer = file->kind == File_object::Kind::Pipe_write;
            if (transport == Fd_transport::Family) {
                // 送信側が確保した端点を一度だけ取得する。
                if (!file->pipe->accept(words[1], writer)) return -EINVAL;
                description->pipe_owner = words[1];
            } else {
                long result = file->pipe->reserve(writer, description->pipe_owner);
                if (result < 0) return result;
            }
            file->size = 0;
            break;
        }
        case File_object::Kind::Console:
        case File_object::Kind::Input:
            if (file->terminal) break;
            file->own_console(received.take<L4::Vcon>(0));
            break;
        default:
            return -EOPNOTSUPP;
        }
        description->shared_offset = std::make_shared<Shared_offset>();
        auto &page = description->shared_offset->page;
        page.cap = received.take<L4Re::Dataspace>((ref || file->terminal) ? 0 : 1);
        if (page.attach(Page_size, L4Re::Rm::F::RW) < 0)
            return -EIO;
        // アクセスモードは受信時に確定する。未設定のままでは転送したmemfdがO_RDONLYになる。
        if (!file->ops)
            description->flags = __atomic_load_n(&description->status_flags(), __ATOMIC_RELAXED);
        files.push_back(std::move(description));
    }
    return 0;
}
}
