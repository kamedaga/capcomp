#include "../resources.h"
#include "identity.h"
#include "socket.h"
#include "socket_namespace.h"
#include "control.h"
#include <l4/re/env>
#include <l4/sys/ipc.h>
#include <pthread-l4.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr unsigned Msg_dontwait = 0x40;
constexpr unsigned Msg_nosignal = 0x4000;
constexpr unsigned Msg_cmsg_cloexec = 0x40000000;
constexpr unsigned Msg_ctrunc = 8;
constexpr unsigned Msg_trunc = 0x20;
constexpr long Rights_protocol = 0x5a50;
constexpr long Route_protocol = 0x5a54;
constexpr unsigned Max_vectors = 1024;

struct Message {
    uint64_t name;
    uint32_t name_length, padding;
    uint64_t vectors, vector_count, control, control_length;
    uint32_t flags, padding2;
};
struct Control_message {
    uint64_t length;
    int32_t level, type;
};
static_assert(sizeof(Message) == 56 && sizeof(Control_message) == 16, "Linux x86-64 socket ABI");

class Socket_lock : public Shared_object_lock<uint32_t> {
public:
    explicit Socket_lock(Socket_pair &socket)
    : Shared_object_lock(socket.state().locked, socket.owner()) {}
};

// SCM_RIGHTSを受け取るTaskを特定する。複数Taskが同じ端点を保持する場合は配送先が未確定。
uint32_t recipient(Socket_pair &socket, unsigned side)
{
    uint32_t pid = 0;
    for (auto const &owner : socket.page) {
        if (!owner.refs[side] || !owner.pid)
            continue;
        if (pid && pid != owner.pid)
            return UINT32_MAX;
        pid = owner.pid;
    }
    return pid;
}

std::vector<std::weak_ptr<Socket_pair>> sockets;
uint32_t next_socket = 1;
pthread_t receiver_thread;
L4::Cap<L4::Thread> receiver;
bool receiver_started = false, receiver_stopping = false;

std::shared_ptr<Socket_pair> find_socket(uint64_t id)
{
    for (auto it = sockets.begin(); it != sockets.end();) {
        auto socket = it->lock();
        if (!socket)
            it = sockets.erase(it);
        else if (socket->id == id)
            return socket;
        else
            ++it;
    }
    return {};
}

// 他方の端点に、新たに受信可能になった子の配送先を通知する。
long add_peer_route(Socket_pair &socket, uint32_t peer, Transfer_caps &caps)
{
    auto side = socket.owner_id & 3;
    bool delegated = peer == Delegated_owner && socket.type == Socket_stream && socket.owner_id == native_pid();
    if (!delegated && ((side != 1 && side != 2) || (peer & 3) != 3 - side)) return -EINVAL;
    Socket_lock lock(socket);
    if (!lock) return -EAGAIN;
    auto active = [&](uint32_t id) {
        for (auto const &owner : socket.page)
            if (owner.pid == id && (delegated ? (owner.refs[0] || owner.refs[1]) : owner.refs[2 - side]))
                return true;
        return false;
    };
    if (!active(peer)) return -ENOENT;
    auto &routes = socket.routes;
    routes.erase(std::remove_if(routes.begin(), routes.end(),
        [&](auto const &entry) { return !active(entry.pid); }), routes.end());
    for (auto const &route : routes)
        if (route.pid == peer) return -EEXIST;
    routes.push_back({peer, L4Re::Util::Unique_cap<L4::Ipc_gate>(
        L4::Cap<L4::Ipc_gate>(caps[0].release().cap()))});
    return 0;
}

// 各回とも side, position, cap offset と FD のメタデータを送る。
constexpr size_t Rights_header = 3;
constexpr size_t rights_batch(size_t count)
{
    auto header = Rights_header + Fd_words * count;
    if (header >= L4_UTCB_GENERIC_DATA_SIZE) return 0;
    return std::min(Max_transfer_caps, (L4_UTCB_GENERIC_DATA_SIZE - header) / 2);
}

long accept_rights(Socket_pair &socket, l4_umword_t const *words, size_t count, Transfer_caps &caps,
                   size_t items,
                   Reply_gates &reply_gates, bool large = false)
{
    unsigned side = words[0];
    uint64_t position = words[1];
    if (side > 1 || !count || count > Max_transferred_fds)
        return -EINVAL;
    {
        Socket_lock lock(socket);
        if (!lock) return -EAGAIN;
        auto &ring = socket.state().rings[side ^ 1];
        if (!ring.pending || ring.recipient != socket.owner() || (socket.packet() ? ring.next_packet : ring.written) != position
            || ring.mark_count >= ring.mark_budget() || recipient(socket, side) != socket.owner())
            return -EINVAL;
    }
    size_t offset = words[2];
    auto metadata = words + Rights_header;
    size_t total = fd_cap_count(metadata, count);
    auto &pending = socket.pending_rights[side];
    if (!offset) {
        pending.caps.clear();
        pending.position = position;
    }
    if (position != pending.position || offset != pending.caps.size() || offset >= total
        || (large ? (offset || items != total) : items != std::min(total - offset, rights_batch(count))))
        return -EINVAL;

    std::vector<L4Re::Util::Unique_cap<void>> assembled;
    if (items != total) {
        for (size_t i = 0; i < items; ++i)
            pending.caps.push_back(std::move(caps[i]));
        if (offset + items < total)
            return 0;
        assembled.swap(pending.caps);
    }
    reply_gates.resize(count);
    Socket_pair::Received message{side, position, {}};
    auto const slots = assembled.empty() ? Cap_slots(caps) : Cap_slots(assembled);
    long result = decode_fds(metadata, count, slots, 0,
                             message.files,
                             socket.owner_id ? Fd_transport::Stream : Fd_transport::Family, 0, &reply_gates);
    if (result < 0)
        return result;
    // 送信側のIPCが途中で失敗した位置を再利用した場合、古い受領capを残さない。
    socket.received.erase(std::remove_if(socket.received.begin(), socket.received.end(), [&](auto const &entry) {
        return entry.side == side && entry.position == position;
    }), socket.received.end());
    socket.received.push_back(std::move(message));
    return 0;
}

void *receive_rights(void *)
{
    lock_state();
    receiver = L4::Cap<L4::Thread>(pthread_l4_cap(pthread_self()));
    notify_state_change();
    unlock_state();
    for (;;) {
        Transfer_caps caps(Max_transfer_caps);
        for (size_t i = 0; i < caps.size(); ++i) {
            caps[i] = L4Re::Util::make_unique_cap<void>();
            if (!caps[i].is_valid())
                fail("Cannot allocate socket receive slots");
        }
        // cap allocatorの内部IPCが受信bufferを上書きする可能性があるため、割当後に設定する。
        auto br = l4_utcb_br();
        br->bdr = 0;
        for (size_t i = 0; i < caps.size(); ++i)
            br->br[i] = caps[i].get().cap() | L4_RCV_ITEM_SINGLE_CAP;
        br->br[caps.size()] = 0;
        l4_umword_t label = 0;
        auto tag = l4_ipc_wait(l4_utcb(), &label, L4_IPC_NEVER);
        l4_umword_t words[L4_UTCB_GENERIC_DATA_SIZE];
        std::memcpy(words, l4_utcb_mr()->mr, sizeof(words));
        lock_state();
        if (receiver_stopping) {
            unlock_state();
            return nullptr;
        }
        if (!l4_msgtag_has_error(tag)) {
            long result = -EINVAL;
            Reply_gates reply_gates(1);
            auto socket = find_socket(label & ~3ULL);
            size_t items = l4_msgtag_items(tag);
            unsigned words_count = l4_msgtag_words(tag);
            if (l4_msgtag_label(tag) == Large_rights_protocol && words_count == 3 && items == 2) {
                Rights_packet packet;
                result = packet.receive(caps, words[1], words[2]);
                if (!result) {
                    result = -EINVAL;
                    if (words[0] == Datagram_protocol) {
                        result = receive_datagram(label & ~3ULL, packet.metadata, packet.caps);
                    } else if (socket && words[0] == Rights_protocol && words[1] >= Rights_header
                               && !((words[1] - Rights_header) % Fd_words)) {
                        size_t count = (words[1] - Rights_header) / Fd_words;
                        result = accept_rights(*socket, packet.metadata.data(), count, packet.caps,
                                               packet.caps.size(), reply_gates, true);
                        if (!result) result = packet.reply(reply_gates);
                        reply_gates.clear();
                    }
                }
            } else if (socket && l4_msgtag_label(tag) == Rights_protocol && words_count >= Rights_header
                && !((words_count - Rights_header) % Fd_words)) {
                size_t count = (words_count - Rights_header) / Fd_words;
                if (count && count <= Max_transferred_fds && items <= caps.size())
                    result = accept_rights(*socket, words, count, caps, items, reply_gates);
            }
            else if (socket && l4_msgtag_label(tag) == Route_protocol && words_count == 1 && items == 1)
                result = add_peer_route(*socket, words[0], caps);
            else if (l4_msgtag_label(tag) == Connect_protocol || l4_msgtag_label(tag) == Datagram_protocol
                     || l4_msgtag_label(tag) == Socket_type_protocol)
                result = named_socket_ipc(label & ~3ULL, tag, words, caps, reply_gates[0]);
            auto mr = l4_utcb_mr()->mr;
            mr[0] = result;
            unsigned items_out = 0;
            if (result >= 0) {
                for (auto gate : reply_gates) {
                    if (!gate.is_valid()) continue;
                    mr[1 + 2 * items_out] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
                    mr[2 + 2 * items_out] = gate.fpage(L4_CAP_FPAGE_RS).raw;
                    ++items_out;
                }
            }
            l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, 1, items_out, 0), L4_IPC_NEVER);
        }
        unlock_state();
    }
}

long start_receiver()
{
    if (!receiver_started) {
        long result = create_native_thread(&receiver_thread, receive_rights, nullptr);
        if (result < 0)
            return result;
        receiver_started = true;
    }
    while (!receiver.is_valid())
        wait_state_change();
    return 0;
}

long ensure_gate(Socket_pair &socket)
{
    if (socket.local_gate.is_valid())
        return 0;
    long result = start_receiver();
    if (result < 0)
        return result;
    auto gate = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    if (!gate.is_valid())
        return -ENOMEM;
    result = l4_error(resource_caps().kernel->create_gate(gate.get(), receiver, socket.id));
    if (result < 0)
        return result;
    socket.local_gate = std::move(gate);
    return 0;
}

long forward_rights(Socket_pair &socket, uint32_t pid, unsigned side, uint64_t position,
                    std::vector<std::shared_ptr<File_description>> const &files,
                    L4::Cap<L4Re::Mem_alloc> memory)
{
    if (files.empty() || files.size() > Max_transferred_fds)
        return -EMSGSIZE;
    // 同じ組の両端や dup は 1 本の配送先を共有する。
    std::vector<Socket_pair *> streams(files.size());
    size_t stream_count = 0;
    for (auto const &file : files) {
        auto pair = file->object->socket.get();
        if (!pair) continue;
        // Do not queue a reference to this socket in its own receive buffer.
        if (pair == &socket || pid == socket.owner()) return -EOPNOTSUPP;
        if (pair->type != Socket_stream) continue;
        auto end = streams.begin() + stream_count;
        if (std::find(streams.begin(), end, pair) == end)
            streams[stream_count++] = pair;
    }
    if (pid == socket.owner()) {
        socket.received.erase(std::remove_if(socket.received.begin(), socket.received.end(), [&](auto const &entry) {
            return entry.side == side && entry.position == position;
        }), socket.received.end());
        socket.received.push_back({side, position, files});
        return 0;
    }
    auto route = std::find_if(socket.routes.begin(), socket.routes.end(),
                              [&](auto const &entry) { return entry.pid == pid; });
    if (route == socket.routes.end())
        return -EOPNOTSUPP;
    size_t caps = fd_cap_count(files);
    std::vector<L4Re::Util::Unique_cap<L4::Ipc_gate>> replies(stream_count);
    for (size_t i = 0; i < stream_count; ++i) {
        replies[i] = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
        if (!replies[i].is_valid()) return -ENOMEM;
    }
    long prepared = prepare_fd_transfer(files, memory, socket.owner_id ? Fd_transport::Stream : Fd_transport::Family);
    if (prepared < 0)
        return prepared;
    auto gate = route->gate.get();
    size_t header = Rights_header + Fd_words * files.size();
    // 状態ロックを外す前に各 FD の記述と cap を一度だけ確定する。
    std::vector<l4_umword_t> packet(header + 2 * caps);
    packet[0] = side;
    packet[1] = position;
    encode_fds(packet.data() + Rights_header, files);
    // pipe は SCM_RIGHTS の受信完了まで仮予約とする。途中失敗では未受領分だけ戻す。
    struct Pipe_transfer {
        std::vector<Task_resources::Pipe_end> ends;
        ~Pipe_transfer() { for (auto &end : ends) end.pipe->release(end.token, true); }
    } transfer;
    for (size_t i = 0; i < files.size(); ++i) {
        auto &file = *files[i]->object;
        if (!file.pipe) continue;
        uint64_t token;
        long error = file.pipe->reserve(file.kind == File_object::Kind::Pipe_write, token, true);
        if (error < 0) return error;
        transfer.ends.push_back({file.pipe, token});
        if (auto child = route->child.lock()) child->track_pipe(file.pipe, token);
        packet[Rights_header + i * Fd_words + 1] = token;
    }
    write_fd_caps(packet.data() + header, files);
    long result = 0;
    unlock_state();
    bool large = !rights_batch(files.size()) || stream_count > Max_transfer_caps;
    if (large)
        result = Rights_packet::send(gate, Rights_protocol, memory, packet.data(), header, caps,
                                     replies.data(), replies.size());
    for (size_t offset = 0; !large && offset < caps;) {
        size_t n = std::min(caps - offset, rights_batch(files.size()));
        auto mr = l4_utcb_mr()->mr;
        packet[2] = offset;
        std::memcpy(mr, packet.data(), header * sizeof(*mr));
        std::memcpy(mr + header, packet.data() + header + 2 * offset, 2 * n * sizeof(*mr));
        offset += n;
        size_t reverse = offset == caps ? stream_count : 0;
        auto br = l4_utcb_br();
        br->bdr = 0;
        for (size_t i = 0; i < reverse; ++i)
            br->br[i] = replies[i].get().cap() | L4_RCV_ITEM_SINGLE_CAP;
        br->br[reverse] = 0;
        auto tag = l4_ipc_call(gate.cap(), l4_utcb(), l4_msgtag(Rights_protocol, header, n, 0),
                               l4_timeout(l4_timeout_from_us(1000000), l4_timeout_from_us(1000000)));
        if (l4_msgtag_has_error(tag) || l4_msgtag_words(tag) != 1) {
            result = -EIO;
            break;
        }
        result = static_cast<long>(mr[0]);
        if (result < 0) break;
        if (l4_msgtag_items(tag) != reverse) {
            result = -EIO;
            break;
        }
    }
    lock_state();
    if (result < 0) return result;
    for (size_t i = 0; i < stream_count; ++i) {
        auto &routes = streams[i]->routes;
        auto existing = std::find_if(routes.begin(), routes.end(),
            [](auto const &entry) { return entry.pid == Delegated_owner; });
        if (existing == routes.end())
            routes.push_back({Delegated_owner, std::move(replies[i])});
        else
            existing->gate = std::move(replies[i]);
    }
    return result;
}

void copy_data(Socket_pair::Ring &ring, unsigned char *data, Io_vector const *vectors, size_t count, size_t bytes, bool write)
{
    size_t offset = ring.offset(write ? ring.written : ring.read);
    for (size_t i = 0; i < count && bytes; ++i) {
        size_t left = std::min<size_t>(vectors[i].size, bytes);
        size_t done = 0;
        while (left) {
            size_t chunk = std::min(left, ring.allocated - offset);
            auto guest = reinterpret_cast<void *>(vectors[i].base + done);
            if (write)
                std::memcpy(data + offset, guest, chunk);
            else
                std::memcpy(guest, data + offset, chunk);
            offset = (offset + chunk) % ring.allocated;
            done += chunk;
            left -= chunk;
            bytes -= chunk;
        }
    }
}

// SCM_CREDENTIALSを先頭に置き、残りの領域にSCM_RIGHTSを格納する。
size_t write_credentials(Message &message, Socket_pair::Credentials sender, unsigned &flags)
{
    struct { Control_message header; Socket_pair::Credentials sender; uint32_t pad; } data{
        {sizeof(Control_message) + sizeof(sender), 1, 2}, sender, 0};
    if (message.control_length < data.header.length)
        flags |= Msg_ctrunc;
    if (message.control_length < sizeof(Control_message))
        return 0;
    size_t used = std::min<size_t>(message.control_length, sizeof(data));
    data.header.length = std::min<uint64_t>(data.header.length, used);
    std::memcpy(reinterpret_cast<void *>(message.control), &data, used);
    message.control_length -= used;
    return used;
}

void consume_rights(Thread_state &thread, Socket_pair &socket, unsigned side, uint64_t position,
                    Message *message)
{
    auto found = std::find_if(socket.received.begin(), socket.received.end(), [&](auto const &entry) {
        return entry.side == side && entry.position == position;
    });
    if (found == socket.received.end()) {
        if (message) {
            message->control_length = 0;
            message->flags = Msg_ctrunc;
        }
        return;
    }
    if (message)
        install_socket_rights(thread, found->files, message->control, message->control_length, message->flags);
    socket.received.erase(found);
}

long transfer(Thread_state &thread, File_description &file, Io_vector const *vectors, size_t count,
              size_t total, bool write, unsigned flags, Message *message,
              std::vector<std::shared_ptr<File_description>> const &rights)
{
    auto socket = file.object->socket;
    unsigned side = file.object->socket_side;
    unsigned direction = write ? side : side ^ 1;
    auto &ring = socket->state().rings[direction];
    bool nonblocking = (flags & Msg_dontwait) || (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK);
    bool packet = socket->packet();
    auto const &identity = thread.process->identity;
    Socket_pair::Credentials sender{thread.process->pid, identity.uid.real, identity.gid.real};
    // 起床ごとに制限時間を延ばさないよう、転送開始時に一度だけ期限を決める。
    timespec deadline{};
    auto endpoint = file.object->unix_socket;
    auto timeout = endpoint ? (write ? endpoint->send_timeout_us : endpoint->receive_timeout_us) : 0;
    if (timeout) {
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += (timeout % 1000000) * 1000;
        deadline.tv_sec += timeout / 1000000 + deadline.tv_nsec / 1000000000;
        deadline.tv_nsec %= 1000000000;
    }
    if (!total && !packet) {
        if (message && !write) { message->control_length = 0; message->flags = 0; }
        return 0;
    }
    if (write && packet && total > ring.capacity())
        return -EMSGSIZE;
    for (;;) {
        auto &space = *thread.process->address_space;
        for (size_t i = 0; i < count; ++i)
            if (vectors[i].size && !(write ? space.readable(vectors[i].base, vectors[i].size)
                                         : space.writable(vectors[i].base, vectors[i].size)))
                return -EFAULT;
        if (message && message->control_length && !space.writable(message->control, message->control_length))
            return -EFAULT;
        uint32_t expected, target = 0;
        size_t bytes = 0;
        uint64_t position = 0;
        bool ancillary = false, completed = false;
        uint32_t events = 0;
        size_t packet_size = 0;
        auto protocol = endpoint ? endpoint->protocol.get() : nullptr;
        auto transfer_ring = [&]() -> long {
            Socket_lock lock(*socket);
            if (!lock) return -EAGAIN;
            expected = __atomic_load_n(&socket->state().sequence, __ATOMIC_RELAXED);
            auto peer = recipient(*socket, side ^ 1);
            auto &state = socket->state();
            if (write && (!peer || state.write_closed[side] || state.read_closed[side ^ 1])) {
                if (!peer && socket->type == Socket_dgram)
                    return -ECONNREFUSED;
                return -EPIPE;
            }
            uint64_t written = ring.written, read = ring.read;
            size_t marks = ring.mark_count;
            if (written < read || written - read > ring.allocated || ring.allocated > Socket_pair::Buffer_range
                || marks > ring.mark_slots || ring.mark_slots > Socket_pair::Mark_slots)
                return -EIO;
            size_t used = written - read;
            if (write && !ring.pending && ((!packet && rights.empty()) || marks < ring.mark_budget())) {
                if (packet && total > ring.capacity()) return -EMSGSIZE;
                size_t capacity = ring.capacity();
                size_t wanted = std::min(total, capacity - std::min(used, capacity));
                if (wanted && !socket->reserve_data(direction, used + wanted)
                    && (!ring.allocated || (packet && total > ring.allocated))) return -ENOBUFS;
                bytes = std::min(wanted, ring.allocated - used);
                completed = packet ? total == bytes : bytes != 0;
                if (completed && (packet || !rights.empty()) && !socket->reserve_mark(direction))
                    return -ENOBUFS;
                if (completed && !rights.empty()) {
                    if (peer == UINT32_MAX)
                        return -EOPNOTSUPP;
                    target = peer;
                    position = packet ? ring.next_packet : written;
                    ring.pending = socket->owner();
                    ring.recipient = peer;
                } else if (completed) {
                    copy_data(ring, socket->data(direction), vectors, count, bytes, true);
                    if (protocol) {
                        long error = protocol->send(ring, socket->data(direction), bytes);
                        if (error < 0) return error;
                    }
                    if (packet) {
                        socket->mark(direction, marks) = {written, written + bytes, ring.next_packet++, false, sender};
                        ring.mark_count = marks + 1;
                    }
                    ring.written += bytes;
                }
            } else if (!write && (packet ? marks != 0 : used != 0)) {
                bytes = std::min(total, used);
                if (packet) {
                    auto mark = socket->mark(direction, 0);
                    if (mark.begin != read || mark.end < read || mark.end > written)
                        return -EIO;
                    packet_size = mark.end - read;
                    bytes = std::min(total, packet_size);
                    ancillary = mark.rights;
                    sender = mark.sender;
                    position = mark.id;
                    ring.pop();
                } else if (marks && socket->mark(direction, 0).begin < read + bytes) {
                    auto mark = socket->mark(direction, 0);
                    if (mark.begin > read)
                        bytes = mark.begin - read;
                    else {
                        ancillary = true;
                        position = mark.begin;
                        if (mark.end <= read || mark.end > written)
                            return -EIO;
                        bytes = std::min<uint64_t>(bytes, mark.end - read);
                        ring.pop();
                    }
                }
                if (protocol) {
                    long error = protocol->receive(ring, socket->data(direction), bytes);
                    if (error < 0) return error;
                }
                copy_data(ring, socket->data(direction), vectors, count, bytes, false);
                ring.read += packet ? packet_size : bytes;
                // 受信でpacketを消費したか、送信側の満杯状態・残データを解消した場合に出力を通知する。
                if (packet || used >= std::min(ring.capacity(), ring.allocated) || ring.read == ring.written)
                    events = Ready_write;
                completed = true;
            } else if (!write && (!peer || state.read_closed[side] || state.write_closed[side ^ 1])) {
                if (message) { message->control_length = 0; message->flags = 0; }
                return 0;
            }
            return 1;
        };
        // 通常の送受信は共有リングのlockだけで完結する。FDと制御データの受渡し、
        // プロトコル固有の操作はruntime側の表を参照するので分離しない。
        bool data_only = !protocol && rights.empty() && (!message || !message->control_length);
        long step = data_only && space.execution_threads > 1
            ? with_guest_memory(space, [&](Guest_access const &) { return transfer_ring(); })
            : transfer_ring();
        if (step == -EAGAIN && !nonblocking) {
            if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
            if (timeout) {
                timespec now;
                clock_gettime(CLOCK_REALTIME, &now);
                if (now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec))
                    return -EAGAIN;
            }
            wait_for_object_retry();
            continue;
        }
        if (step <= 0) {
            Process_guard guard;
            if (write && step == -EPIPE && !(flags & Msg_nosignal)
                && thread.process->signal_actions->entries[13].handler != 1)
                thread.pending_signals |= uint64_t(1) << 12;
            return step;
        }
        if (target) {
            // IPC中は状態ロックを外すため、通知に付随するデータは先にnative側へ退避する。
            std::vector<unsigned char> payload(bytes);
            size_t copied = 0;
            for (size_t i = 0; i < count && copied < bytes; ++i) {
                size_t chunk = std::min<size_t>(vectors[i].size, bytes - copied);
                std::memcpy(payload.data() + copied, reinterpret_cast<void const *>(vectors[i].base), chunk);
                copied += chunk;
            }
            Io_vector data{reinterpret_cast<uintptr_t>(payload.data()), bytes};
            long result = forward_rights(*socket, target, side ^ 1, position, rights,
                                         thread.process->address_space->memory);
            for (;;) {
                Socket_lock lock(*socket);
                if (!lock) {
                    bool interrupted = thread.process->group_exiting || signal_ready(thread);
                    bool expired = false;
                    if (timeout) {
                        timespec now;
                        clock_gettime(CLOCK_REALTIME, &now);
                        expired = now.tv_sec > deadline.tv_sec ||
                                  (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec);
                    }
                    if (!interrupted && !expired && !nonblocking) {
                        wait_for_object_retry();
                        continue;
                    }
                    // 送信の予約は実体側に残し、後から取り消す。
                    defer_object_work([socket, side, position] {
                        {
                            Socket_lock retry(*socket);
                            if (!retry) return false;
                            auto &pending = socket->state().rings[side];
                            if (pending.pending == socket->owner()
                                && (socket->packet() ? pending.next_packet : pending.written) == position)
                                pending.pending = 0;
                        }
                        socket->notify();
                        return true;
                    });
                    return interrupted ? -EINTR : -EAGAIN;
                }
                ring.pending = 0;
                size_t marks = ring.mark_count;
                if (result >= 0 && (marks >= Socket_pair::Mark_slots
                    || (packet ? ring.next_packet : ring.written) != position))
                    result = -EIO;
                if (result >= 0) {
                    copy_data(ring, socket->data(direction), &data, 1, bytes, true);
                    socket->mark(direction, marks) = {ring.written, ring.written + bytes, position, true, sender};
                    if (packet)
                        ++ring.next_packet;
                    ring.mark_count = marks + 1;
                    ring.written += bytes;
                }
                break;
            }
            socket->notify((result >= 0 ? Ready_read << (16 * (side ^ 1)) : 0)
                           | (Ready_write << (16 * side)));
            return result < 0 ? result : static_cast<long>(bytes);
        }
        if (completed) {
            unsigned output_flags = 0;
            size_t used = 0;
            if (!write && packet && message && (endpoint ? endpoint->passcred
                    : __atomic_load_n(&socket->state().passcred[side], __ATOMIC_RELAXED))) {
                used = write_credentials(*message, sender, output_flags);
                message->control += used;
            }
            if (ancillary)
                consume_rights(thread, *socket, side, position, message);
            else if (message && !write) {
                message->control_length = 0;
                message->flags = 0;
            }
            if (packet && !write && message) {
                message->control -= used;
                message->control_length += used;
                message->flags |= output_flags;
                if (bytes < packet_size)
                    message->flags |= Msg_trunc;
            }
            socket->notify((write ? Ready_read : events) << (16 * (side ^ 1)));
            return packet && !write && (flags & Msg_trunc) ? packet_size : bytes;
        }
        if (nonblocking)
            return -EAGAIN;
        long result = wait_shared_event(thread, std::shared_ptr<Shared_futex>(socket, &socket->event), &socket->state().sequence, expected,
                                        timeout ? &deadline : nullptr);
        if (result == -ETIMEDOUT)
            return -EAGAIN;
        if (result < 0 && result != -EAGAIN)
            return result;
    }
}
}

void install_socket_rights(Thread_state &thread, Transferred_fds const &files, uintptr_t control,
                           uint64_t &length, uint32_t &flags)
{
    size_t capacity = length;
    size_t count = capacity >= sizeof(Control_message) ? (capacity - sizeof(Control_message)) / sizeof(int) : 0;
    std::vector<int> fds(std::min(count, files.size()));
    size_t installed = 0;
    for (; installed < std::min(count, files.size()); ++installed) {
        int fd = thread.files->install(files[installed], flags & Msg_cmsg_cloexec);
        if (fd < 0)
            break;
        fds[installed] = fd;
    }
    if (installed) {
        Control_message header{sizeof(header) + installed * sizeof(int), 1, 1};
        std::memcpy(reinterpret_cast<void *>(control), &header, sizeof(header));
        std::memcpy(reinterpret_cast<void *>(control + sizeof(header)), fds.data(), installed * sizeof(int));
        length = std::min<size_t>(capacity, (header.length + 7) & ~7ULL);
    } else
        length = 0;
    flags = installed < files.size() ? Msg_ctrunc : 0;
}

// 送信側が quota を確保できてから容量を公開する。拡張前に折り返した部分は
// 新しい後半へ移す。絶対位置は SCM_RIGHTS と受信側が参照するため変えない。
long Socket_pair::create_storage(L4::Cap<L4Re::Mem_alloc> memory)
{
    if (page.create(memory) < 0 || event.page.allocate(Page_size, memory) < 0) return -ENOMEM;
    L4Re::Mem_alloc::Stats stats{};
    size_t initial = Default_buffer;
    if (type == Socket_stream && memory->info(stats) >= 0) {
        // 双方向の既定バッファだけで残りの quota を使い切らない。
        // 明示的な SO_SNDBUF は実際の書き込み時に確保を試みる。
        size_t share = stats.mem_free / 4;
        if (share < initial) {
            initial = Page_size;
            while (initial * 2 <= share) initial *= 2;
        }
    }
    for (unsigned side = 0; side < 2; ++side) {
        state().rings[side].send_buffer = initial;
        state().rings[side].allocated = Page_size;
    }
    return 0;
}

bool Socket_pair::reserve_data(unsigned side, size_t bytes)
{
    auto &ring = state().rings[side];
    size_t old = ring.allocated;
    if (bytes <= old) return true;
    if (bytes > Buffer_range) return false;
    size_t next = old ? old : Page_size;
    while (next < bytes) next *= 2;
    size_t committed = old == Page_size ? 0 : old;
    if (page.cap->allocate(page.Payload_offset + side * Buffer_range + committed, next - committed) < 0)
        return false;
    auto buffer = page.payload() + side * Buffer_range;
    if (!committed) std::memcpy(buffer, data(side), old);
    size_t start = ring.offset(ring.read);
    size_t end = start + (ring.written - ring.read);
    if (end > old) std::memcpy(buffer + old, buffer, end - old);
    ring.origin = ring.read - start;
    ring.allocated = next;
    return true;
}

bool Socket_pair::reserve_mark(unsigned side)
{
    auto &ring = state().rings[side];
    size_t old = ring.mark_slots;
    if (ring.mark_count < old) return true;
    if (old >= Mark_slots) return false;
    size_t next = old ? std::min(2 * old, Mark_slots) : Page_size / sizeof(Mark);
    size_t offset = page.Payload_offset + (2 + side) * Buffer_range;
    auto bytes = [](size_t n) {
        return (n * sizeof(Mark) + Page_size - 1) & ~(Page_size - 1);
    };
    if (page.cap->allocate(offset + bytes(old), bytes(next) - bytes(old)) < 0)
        return false;
    auto base = reinterpret_cast<Mark *>(page.data + offset);
    if (old && ring.first_mark) {
        std::rotate(base, base + ring.first_mark, base + old);
        ring.first_mark = 0;
    }
    ring.mark_slots = next;
    return true;
}

uint32_t Socket_pair::owner() const
{
    auto owner = owner_id.load();
    return owner ? owner : native_pid();
}

uint64_t allocate_socket_id()
{
    return (uint64_t(native_pid()) << 32) | (uint64_t(next_socket++) << 2);
}

void register_socket_pair(std::shared_ptr<Socket_pair> const &socket)
{
    sockets.erase(std::remove_if(sockets.begin(), sockets.end(), [](auto const &entry) { return entry.expired(); }), sockets.end());
    sockets.push_back(socket);
}

long create_socket_gate(L4Re::Util::Unique_cap<L4::Ipc_gate> &gate, uint64_t id)
{
    long result = start_receiver();
    if (result < 0)
        return result;
    auto cap = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    if (!cap.is_valid())
        return -ENOMEM;
    result = l4_error(resource_caps().kernel->create_gate(cap.get(), receiver, id));
    if (result >= 0)
        gate = std::move(cap);
    return result;
}

long ensure_socket_gate(Socket_pair &socket) { return ensure_gate(socket); }

// 別々の sendmsg で同じ socketpair の端点を受け取った場合も、受信キューと
// 通知先を共有する。送信元の PID や FD 番号ではなくリングの cap で識別する。
std::shared_ptr<Socket_pair> imported_stream(L4::Cap<L4Re::Dataspace> page)
{
    auto task = L4Re::Env::env()->task();
    for (auto const &entry : sockets) {
        auto socket = entry.lock();
        if (socket && socket->owner_id == Delegated_owner && socket->type == Socket_stream
            && l4_error(task->cap_equal(page, socket->page.cap.get())) > 0)
            return socket;
    }
    return {};
}

// 委譲後も SCM_RIGHTS の配送先を持てるよう両 Task で受信 gate を交換する。
// 通常の read/write には共有リングだけを使う。
long connect_delegated_stream(std::shared_ptr<Socket_pair> const &socket, uint32_t peer,
                              L4Re::Util::Unique_cap<L4::Ipc_gate> gate, L4::Cap<L4::Ipc_gate> *reply_gate)
{
    if (!peer || peer == Delegated_owner || !gate.is_valid()) return -EINVAL;
    socket->id = allocate_socket_id();
    register_socket_pair(socket);
    long result = ensure_gate(*socket);
    if (result < 0) return result;
    // SCM_RIGHTS is decoded on the socket receiver. Return the reverse
    // route in the same IPC so simultaneous sends cannot wait on each other.
    if (reply_gate) {
        *reply_gate = socket->local_gate.get();
        socket->routes.push_back({peer, std::move(gate)});
        return 0;
    }
    auto mr = l4_utcb_mr()->mr;
    mr[0] = Delegated_owner;
    mr[1] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
    mr[2] = socket->local_gate.get().fpage(L4_CAP_FPAGE_RS).raw;
    auto timeout = l4_timeout_from_us(500000);
    auto tag = l4_ipc_call(gate.get().cap(), l4_utcb(), l4_msgtag(Route_protocol, 1, 1, 0), l4_timeout(timeout, timeout));
    if (l4_msgtag_has_error(tag)) return -EIO;
    result = static_cast<long>(mr[0]);
    if (result < 0) return result;
    socket->routes.push_back({peer, std::move(gate)});
    return 0;
}

std::shared_ptr<File_description> make_socket_description(std::shared_ptr<Socket_pair> const &socket, unsigned side, unsigned flags)
{
    auto file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Socket;
    file->socket = socket;
    file->socket_side = side;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = O_RDWR | (flags & O_NONBLOCK);
    if (socket->retain(socket->owner(), side) < 0)
        return {};
    description->socket_owner = socket->owner();
    return description;
}

void Socket_pair::notify(uint32_t events)
{
    __atomic_add_fetch(&state().sequence, 1, __ATOMIC_RELEASE);
    readiness.notify(events);
    wake_shared_event(std::shared_ptr<Shared_futex>(shared_from_this(), &event));
}

long Socket_pair::retain(uint32_t pid, unsigned side)
{
    Socket_lock lock(*this);
    if (!lock) return -EAGAIN;
    Owner *available = nullptr;
    for (auto &owner : page) {
        if (owner.pid == pid) {
            // 新たに import したリングにはまだ id がない。既存の受信者と
            // 別 Task が同じ所有者番号を共有しないよう、参照の追加と同じロックで判定する。
            if (!id && type == Socket_stream && pid == Delegated_owner && (owner.refs[0] || owner.refs[1]))
                return -EOPNOTSUPP;
            ++owner.refs[side];
            return 0;
        }
        if (!owner.pid || (!owner.refs[0] && !owner.refs[1]))
            available = &owner;
    }
    if (!available) {
        auto n = page.count();
        if (long error = page.extend(n)) return error;
        available = &page[n];
    }
    *available = {pid, {0, 0}};
    available->refs[side] = 1;
    return 0;
}

bool Socket_pair::release(uint32_t pid, unsigned side)
{
    bool last = true;
    bool closed;
    {
        Socket_lock lock(*this);
        if (!lock) return false;
        for (auto &owner : page)
            if (owner.pid == pid && owner.refs[side]) {
                --owner.refs[side];
                last = !owner.refs[side];
                break;
            }
        closed = !recipient(*this, side);
    }
    if (last)
        received.erase(std::remove_if(received.begin(), received.end(), [&](auto const &entry) {
            return entry.side == side;
        }), received.end());
    notify(closed ? Ready_closed << (16 * (side ^ 1)) : 0);
    return true;
}

long snapshot_socket(Socket_pair &socket, Native_task &child, Socket_snapshot &record)
{
    uint32_t peer = 0;
    {
        Socket_lock lock(socket);
        if (!lock) return -EAGAIN;
        if (socket.owner_id) peer = recipient(socket, 2 - (socket.owner_id & 3));
        for (unsigned side = 0; side < 2; ++side) {
            auto const &ring = socket.state().rings[side];
            if (ring.pending || ring.mark_count > ring.mark_slots || ring.mark_slots > Socket_pair::Mark_slots) return -EOPNOTSUPP;
            for (size_t i = 0; i < ring.mark_count; ++i)
                if (socket.mark(side, i).rights) return -EOPNOTSUPP;
        }
    }
    long result = socket.event.prepare();
    if (result < 0)
        return result;
    result = ensure_gate(socket);
    if (result < 0)
        return result;
    auto gate = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    if (!gate.is_valid())
        return -ENOMEM;
    result = l4_error(resource_caps().kernel->create_gate(gate.get(), L4::Cap<L4::Thread>(), socket.id));
    if (result < 0)
        return result;
    // 子自身のgateだけにbind権限を渡す。通常のRWS転送はgateのserver属性を落とす。
    result = child.add_cap(gate.get(), L4_CAP_FPAGE_RWS, &record.local_gate, Native_task::Gate_server);
    if (result < 0)
        return result;
    L4Re::Util::Unique_cap<L4::Ipc_gate> route;
    if (socket.owner_id) {
        record.owner_id = socket.child_owner(child.pid);
        record.peer_pid = 0;
        // 通常のデータは共有リングだけで流れる。SCM_RIGHTSは相手を一意に決定できる時だけ転送する。
        for (auto const &destination : socket.routes)
            if (destination.pid == peer) {
                result = child.add_cap(destination.gate.get(), L4_CAP_FPAGE_RS, &record.peer_gate);
                if (result < 0) return result;
                record.peer_pid = peer;
                break;
            }
    } else {
        route = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
        if (!route.is_valid()) return -ENOMEM;
        auto env = L4Re::Env::env();
        result = l4_error(env->task()->map(env->task(), gate.get().fpage(L4_CAP_FPAGE_RS), route.get().snd_base()));
        if (result < 0) return result;
        record.owner_id = 0;
        record.peer_pid = native_pid();
        result = child.add_cap(socket.local_gate.get(), L4_CAP_FPAGE_RS, &record.peer_gate);
        if (result < 0) return result;
    }
    result = child.add_cap(socket.page.cap.get(), L4_CAP_FPAGE_RW, &record.page);
    if (result < 0)
        return result;
    result = child.add_cap(socket.event.page.cap.get(), L4_CAP_FPAGE_RW, &record.event);
    if (result < 0)
        return result;
    for (size_t i = 0; i < Futex_cap_count; ++i) {
        l4_cap_idx_t slot;
        result = child.add_cap(socket.event.notifications[i].get(), L4_CAP_FPAGE_RWS, &slot);
        if (result < 0)
            return result;
        if (!i)
            record.futex_caps = slot;
    }
    result = export_readiness(socket.readiness, child, record.readiness);
    if (result < 0)
        return result;
    record.id = socket.id;
    record.type = socket.type;
    if (!socket.owner_id) socket.routes.push_back({child.pid, std::move(route), child.resources});
    return 0;
}

std::shared_ptr<Socket_pair> restore_socket(Socket_snapshot const &record, uint32_t pid)
{
    if (auto existing = find_socket(record.id))
        return existing;
    auto socket = std::make_shared<Socket_pair>();
    socket->id = record.id;
    socket->type = record.type;
    socket->owner_id = record.owner_id;
    // register_thread より前に復元するため、呼び出し元が保持する子の番号を使う。
    socket->event.owner_id = record.owner_id ? record.owner_id : pid;
    socket->page.cap = import_slot<L4Re::Dataspace>(record.page);
    socket->event.page.cap = import_slot<L4Re::Dataspace>(record.event);
    if (socket->page.attach_records() < 0
        || socket->event.page.attach(Page_size, L4Re::Rm::F::RW) < 0)
        fail("Cannot restore socket buffers");
    socket->readiness.restore(socket->state().readiness, import_readiness(record.readiness));
    for (size_t i = 0; i < Futex_cap_count; ++i)
        socket->event.notifications[i] = import_slot<void>(record.futex_caps + i * L4_CAP_OFFSET);
    socket->local_gate = import_slot<L4::Ipc_gate>(record.local_gate, true);
    L4::Cap<L4::Ipc_gate> peer;
    if (record.peer_pid) {
        auto gate = import_slot<L4::Ipc_gate>(record.peer_gate);
        peer = gate.get();
        socket->routes.push_back({record.peer_pid, std::move(gate)});
    }
    lock_state();
    sockets.push_back(socket);
    if (start_receiver() < 0)
        fail("Cannot start socket receiver");
    if (l4_error(socket->local_gate->bind_thread(L4::Ipc::make_cap(receiver, L4_CAP_FPAGE_RWS), socket->id)) < 0)
        fail("Cannot bind socket receiver");
    unlock_state();
    if (record.owner_id && record.peer_pid) {
        auto mr = l4_utcb_mr()->mr;
        mr[0] = record.owner_id;
        mr[1] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
        mr[2] = socket->local_gate.get().fpage(L4_CAP_FPAGE_RS).raw;
        // 相手が並行してcloseしても共有データの読取りとEOFは有効。
        auto timeout = l4_timeout_from_us(500000);
        l4_ipc_call(peer.cap(), l4_utcb(), l4_msgtag(Route_protocol, 1, 1, 0), l4_timeout(timeout, timeout));
    }
    return socket;
}

static long make_socket_pair(Thread_state &thread, unsigned type, unsigned flags,
                             std::shared_ptr<File_description> (&ends)[2])
{
    auto memory = thread.process->address_space->memory;
    if (!memory.is_valid())
        return -EACCES;
    auto socket = std::make_shared<Socket_pair>();
    socket->id = allocate_socket_id();
    socket->type = type;
    socket->event.owner_id = socket->owner();
    if (socket->create_storage(memory) < 0)
        return -ENOMEM;
    socket->readiness.attach(socket->state().readiness);
    register_socket_pair(socket);
    for (unsigned side = 0; side < 2; ++side) {
        ends[side] = make_socket_description(socket, side, flags);
        if (!ends[side]) return -EMFILE;
    }
    return 0;
}

// 互換層が生成する最初のパケットは、端点を公開する前にキューに積む。
long make_packet_channel(Thread_state &thread, std::shared_ptr<File_description> (&ends)[2],
                         void const *packet, size_t size)
{
    if (!size || size > Socket_pair::Buffer_range) return -EMSGSIZE;
    long result = make_socket_pair(thread, Socket_seqpacket, 0, ends);
    if (result < 0) return result;
    auto &socket = *ends[1]->object->socket;
    if (!socket.reserve_data(1, size) || !socket.reserve_mark(1)) return -ENOBUFS;
    auto &ring = socket.state().rings[1];
    std::memcpy(ends[1]->object->socket->data(1), packet, size);
    ends[1]->object->socket->mark(1, 0) = {0, size, ring.next_packet++, false, {}};
    ring.mark_count = 1;
    ring.written = size;
    return 0;
}

long create_socketpair(Thread_state &thread, Registers const &r)
{
    if (r.rdi != 1)
        return -EAFNOSUPPORT;
    uint64_t type = r.rsi & ~uint64_t(O_NONBLOCK | O_CLOEXEC);
    if ((type != Socket_stream && type != Socket_dgram && type != Socket_seqpacket) || r.rdx)
        return -EPROTONOSUPPORT;
    if (!thread.process->address_space->writable(r.r10, 2 * sizeof(int)))
        return -EFAULT;
    unsigned fds[2];
    if (!thread.files->find_free_fds(fds, 2))
        return -EMFILE;
    std::shared_ptr<File_description> ends[2];
    long result = make_socket_pair(thread, type, r.rsi, ends);
    if (result < 0) return result;
    for (unsigned side = 0; side < 2; ++side)
        thread.files->replace(fds[side], std::move(ends[side]), bool(r.rsi & O_CLOEXEC));
    std::memcpy(reinterpret_cast<void *>(r.r10), fds, sizeof(fds));
    return 0;
}

long transfer_socket(Thread_state &thread, File_description &file, Io_vector const *vectors,
                     size_t count, size_t total, bool write)
{
    return transfer_socket_flags(thread, file, vectors, count, total, write, 0);
}

long transfer_socket_flags(Thread_state &thread, File_description &file, Io_vector const *vectors,
                           size_t count, size_t total, bool write, unsigned flags)
{
    if (!file.object->socket)
        return named_socket_io(thread, file, vectors, count, total, write, flags, nullptr, nullptr, nullptr);
    return transfer(thread, file, vectors, count, total, write, flags, nullptr, {});
}

long socket_message(Thread_state &thread, Registers const &r, bool write)
{
    auto description = thread.files->share(r.rdi);
    if (!description)
        return -EBADF;
    if (description->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    // libbaseは受信にもMSG_NOSIGNALとMSG_CTRUNCを渡す。実際の切捨ては受信結果で報告する。
    if (r.rdx & ~uint64_t(Msg_dontwait | Msg_nosignal | (write ? 0 : (Msg_cmsg_cloexec | Msg_trunc | Msg_ctrunc))))
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
    if (!space.readable(r.rsi, sizeof(Message)) || (!write && !space.writable(r.rsi, sizeof(Message))))
        return -EFAULT;
    Message message;
    std::memcpy(&message, reinterpret_cast<void const *>(r.rsi), sizeof(message));
    Unix_address address;
    bool named = !description->object->socket;
    if (write && message.name && message.name_length) {
        if (!named)
            return -EISCONN;
        long result = read_unix_address(space, message.name, message.name_length, address);
        if (result < 0)
            return result;
    } else if (!write && message.name && message.name_length
               && !space.writable(message.name, std::min<uint32_t>(message.name_length, 110)))
        return -EFAULT;
    if (message.vector_count > Max_vectors)
        return -EMSGSIZE;
    if (message.vector_count && !space.readable(message.vectors, message.vector_count * sizeof(Io_vector)))
        return -EFAULT;
    std::array<Io_vector, Max_vectors> vectors;
    if (message.vector_count)
        std::memcpy(vectors.data(), reinterpret_cast<void const *>(message.vectors), message.vector_count * sizeof(Io_vector));
    size_t total = 0;
    for (size_t i = 0; i < message.vector_count; ++i) {
        auto &v = vectors[i];
        if (v.size > size_t(LONG_MAX) - total)
            return -EINVAL;
        if (v.size && !(write ? space.readable(v.base, v.size) : space.writable(v.base, v.size)))
            return -EFAULT;
        total += v.size;
    }
    std::vector<std::shared_ptr<File_description>> rights;
    if (message.control_length) {
        if (!(write ? space.readable(message.control, message.control_length)
                    : space.writable(message.control, message.control_length)))
            return -EFAULT;
        if (write) {
            if (message.control_length < sizeof(Control_message))
                return -EINVAL;
            auto cursor = message.control;
            size_t left = message.control_length;
            while (left >= sizeof(Control_message)) {
                Control_message header;
                std::memcpy(&header, reinterpret_cast<void const *>(cursor), sizeof(header));
                if (header.level != 1 || header.type != 1 || header.length < sizeof(header)
                    || header.length > left || (header.length - sizeof(header)) % sizeof(int))
                    return -EINVAL;
                size_t count = (header.length - sizeof(header)) / sizeof(int);
                if (count > Max_transferred_fds - rights.size()) return -EINVAL;
                auto data = cursor + sizeof(header);
                for (size_t i = 0; i < count; ++i) {
                    int fd;
                    std::memcpy(&fd, reinterpret_cast<void const *>(data + i * sizeof(fd)), sizeof(fd));
                    if (fd < 0 || !thread.files->get(fd))
                        return -EBADF;
                    auto file = thread.files->share(fd);
                    if (file->object->socket && named)
                        return -EOPNOTSUPP;
                    rights.push_back(file);
                }
                size_t aligned = (header.length + 7) & ~7ULL;
                if (aligned >= left) break;
                cursor += aligned;
                left -= aligned;
            }
            if (!total && !rights.empty() && !named && !description->object->socket->packet())
                return -EINVAL;
        }
    }
    message.flags = r.rdx;
    long result;
    if (named) {
        Transferred_fds received;
        uint32_t sender = 0;
        unsigned output_flags = 0;
        result = named_socket_io(thread, *description, vectors.data(), message.vector_count, total, write, r.rdx,
                                write && message.name && message.name_length ? &address : nullptr,
                                write ? nullptr : &address, &output_flags, write ? &rights : &received, &sender);
        if (!write && result >= 0) {
            if (message.control_length && !space.writable(message.control, message.control_length))
                return -EFAULT;
            size_t used = 0;
            if (description->object->unix_socket->passcred)
                used = write_credentials(message, {sender, Guest_uid, Guest_gid}, output_flags);
            if (received.empty()) {
                message.control_length = 0;
                message.flags = 0;
            } else
                install_socket_rights(thread, received, message.control + used, message.control_length, message.flags);
            message.control_length += used;
            message.flags |= output_flags;
        }
    } else {
        result = transfer(thread, *description, vectors.data(), message.vector_count, total, write, r.rdx,
                          write ? nullptr : &message, rights);
        if (!write && description->object->unix_socket)
            address = description->object->unix_socket->peer;
    }
    if (result >= 0 && !write) {
        if (!space.writable(r.rsi, sizeof(Message)))
            return -EFAULT;
        if (message.name) {
            uint32_t length;
            long error = write_unix_address(space, message.name, message.name_length, address, length, true);
            if (error < 0)
                return error;
            message.name_length = length;
        } else
            message.name_length = 0;
        std::memcpy(reinterpret_cast<void *>(r.rsi), &message, sizeof(message));
    }
    return result;
}

long shutdown_socket(Thread_state &thread, Registers const &r)
{
    auto file = r.rdi < Nr_open ? thread.files->get(r.rdi) : nullptr;
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    if (r.rsi > 2)
        return -EINVAL;
    auto socket = file->object->socket;
    if (!socket) {
        auto endpoint = file->object->unix_socket;
        return endpoint && !endpoint->peer.empty() ? -EOPNOTSUPP : -ENOTCONN;
    }
    // dup・fork後も端点ごとに方向を閉じる。送信済みのデータはEOFより先に読ませる。
    unsigned side = file->object->socket_side;
    {
        Socket_lock lock(*socket);
        if (!lock) return -EAGAIN;
        if (r.rsi != 1)
            socket->state().read_closed[side] = true;
        if (r.rsi != 0)
            socket->state().write_closed[side] = true;
    }
    uint32_t events = Ready_read | Ready_write | Ready_closed;
    socket->notify(events | (events << 16));
    return 0;
}

unsigned socket_events(File_description &file)
{
    if (!file.object->socket)
        return named_socket_events(file);
    auto &socket = *file.object->socket;
    unsigned side = file.object->socket_side;
    Socket_lock lock(socket);
    if (!lock) return Ready_retry;
    auto &in = socket.state().rings[side ^ 1];
    auto &out = socket.state().rings[side];
    bool peer = recipient(socket, side ^ 1);
    bool eof = !peer || socket.state().read_closed[side] || socket.state().write_closed[side ^ 1];
    bool closed = !peer || socket.state().write_closed[side] || socket.state().read_closed[side ^ 1];
    bool readable = socket.packet() ? in.mark_count != 0 : in.written != in.read;
    bool writable = out.written - out.read < out.capacity()
        && (!socket.packet() || out.mark_count < out.mark_budget());
    return (readable || eof ? 1 : 0) | (peer && (writable || closed) ? 4 : 0)
        | (eof && socket.type != Socket_dgram ? 0x2000 : 0) | (eof && closed ? 16 : 0);
}

bool Socket_pair::retire(uint32_t id)
{
    // 子が持っていた lock と待機スロットは、共有リングを再度ロックする前に回収する。
    uint32_t expected = id;
    __atomic_compare_exchange_n(&state().locked, &expected, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    if (!event.retire(id)) return false;
    bool changed = false;
    {
        Socket_lock lock(*this);
        if (!lock) return false;
        for (auto &entry : page)
            if (entry.pid == id) {
                changed = entry.refs[0] || entry.refs[1];
                entry = {};
                break;
            }
        for (auto &ring : state().rings)
            if (ring.pending == id) {
                ring.pending = 0;
                changed = true;
            }
    }
    routes.erase(std::remove_if(routes.begin(), routes.end(),
        [id](auto const &route) { return route.pid == id; }), routes.end());
    if (changed) notify();
    return true;
}

void finish_socket_receiver()
{
    lock_state();
    receiver_stopping = true;
    bool started = receiver_started;
    unlock_state();
    if (started) {
        // 終了通知も直接送る。受信threadは通常時に周期起床しない。
        l4_ipc_send(receiver.cap(), l4_utcb(), l4_msgtag(0, 0, 0, 0), L4_IPC_NEVER);
        pthread_join(receiver_thread, nullptr);
    }
}
}
