#include "../resources.h"
#include "identity.h"
#include "socket_namespace.h"
#include "epoll.h"
#include "lifecycle.h"
#include "path.h"
#include <l4/re/env>
#include <l4/re/namespace>
#include <l4/sys/ipc.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr uint64_t Wait_for_space = 0x100;
constexpr unsigned Msg_dontwait = 0x40, Msg_trunc = 0x20, Msg_waitall = 0x100, Msg_nosignal = 0x4000;
std::vector<std::weak_ptr<Unix_socket>> endpoints;

L4::Cap<L4Re::Namespace> socket_namespace()
{
    auto env = L4Re::Env::env();
    return env->get_cap<L4Re::Namespace>("linux_sockets");
}

std::shared_ptr<File_description> socket_file(Thread_state &thread, uint64_t fd)
{
    return thread.files->share(fd);
}

std::shared_ptr<Unix_socket> find_endpoint(uint64_t id)
{
    for (auto it = endpoints.begin(); it != endpoints.end();) {
        auto endpoint = it->lock();
        if (!endpoint)
            it = endpoints.erase(it);
        else if (endpoint->id == id)
            return endpoint;
        else
            ++it;
    }
    return {};
}

long namespace_error(long result)
{
    switch (result) {
    case -L4_ENOENT: return -ENOENT;
    case -L4_EEXIST: return -EADDRINUSE;
    case -L4_EPERM: case -L4_EACCESS: return -EACCES;
    case -L4_ENOMEM: return -ENOMEM;
    default: return -EIO;
    }
}

long lookup(Unix_address const &address, L4Re::Util::Unique_cap<L4::Ipc_gate> &gate,
            L4::Cap<L4Re::Namespace> names = L4::Cap<L4Re::Namespace>())
{
    if (!names.is_valid()) names = socket_namespace();
    if (!names.is_valid())
        return -EACCES;
    auto cap = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    if (!cap.is_valid())
        return -ENOMEM;
    auto key = address.key();
    long result = names->query(key.c_str(), cap.get(), L4Re::Namespace::To_non_blocking);
    if (result) {
        long error = result < 0 ? namespace_error(result) : -ENOENT;
        return error == -ENOENT && address.abstract() ? -ECONNREFUSED : error;
    }
    gate = std::move(cap);
    return 0;
}

unsigned write_ipc_address(l4_umword_t *words, unsigned start, Unix_address const &address)
{
    words[start] = address.bytes.size();
    size_t count = (address.bytes.size() + sizeof(l4_umword_t) - 1) / sizeof(l4_umword_t);
    std::memset(words + start + 1, 0, count * sizeof(l4_umword_t));
    if (count)
        std::memcpy(words + start + 1, address.bytes.data(), address.bytes.size());
    return start + 1 + count;
}

bool read_ipc_address(l4_umword_t const *words, unsigned start, unsigned count, Unix_address &address)
{
    if (count <= start || words[start] > Unix_path_bytes
        || count != start + 1 + (words[start] + sizeof(l4_umword_t) - 1) / sizeof(l4_umword_t))
        return false;
    address.bytes.assign(reinterpret_cast<char const *>(words + start + 1), words[start]);
    return true;
}

void add_cap(l4_umword_t *words, l4_msgtag_t &tag, L4::Cap<void> cap, L4_cap_fpage_rights rights)
{
    unsigned i = l4_msgtag_words(tag) + 2 * l4_msgtag_items(tag);
    words[i] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
    words[i+1] = cap.fpage(rights).raw;
    tag = l4_msgtag(l4_msgtag_label(tag), l4_msgtag_words(tag), l4_msgtag_items(tag) + 1, 0);
}

long ipc_result(l4_msgtag_t tag)
{
    if (l4_msgtag_has_error(tag))
        return -ECONNREFUSED;
    return l4_msgtag_words(tag) ? static_cast<long>(l4_utcb_mr()->mr[0]) : -EIO;
}

std::shared_ptr<Socket_pair> connection(unsigned type, uint32_t owner)
{
    auto pair = std::make_shared<Socket_pair>();
    pair->id = allocate_socket_id();
    pair->type = type;
    pair->owner_id = owner;
    pair->event.owner_id = owner;
    return pair;
}

long queue_waiter(Unix_socket &endpoint, Transfer_caps &caps, size_t index, bool wait)
{
    if (!wait)
        return -EAGAIN;
    endpoint.waiters.emplace_back(L4::Cap<L4::Semaphore>(caps[index].release().cap()));
    return -EAGAIN;
}

long incoming_connection(Unix_socket &endpoint, l4_msgtag_t tag, l4_umword_t const *words,
                         Transfer_caps &caps, L4::Cap<L4::Ipc_gate> &reply)
{
    if (!endpoint.listening)
        return -ECONNREFUSED;
    if ((uint32_t(words[0]) & ~Wait_for_space) != endpoint.type)
        return -EPROTOTYPE;
    Unix_address peer;
    if (l4_msgtag_items(tag) != Connection_caps || !read_ipc_address(words, 2, l4_msgtag_words(tag), peer))
        return -EINVAL;
    if (endpoint.pending.size() >= endpoint.backlog)
        return queue_waiter(endpoint, caps, 3, words[0] & Wait_for_space);
    auto pair = connection(endpoint.type, 2);
    pair->page.cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(caps[0].release().cap()));
    pair->event.page.cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(caps[1].release().cap()));
    pair->routes.push_back({1, L4Re::Util::Unique_cap<L4::Ipc_gate>(L4::Cap<L4::Ipc_gate>(caps[2].release().cap()))});
    for (size_t i = 0; i < Futex_cap_count; ++i)
        pair->event.notifications[i] = std::move(caps[3+i]);
    if (pair->page.attach_records() < 0
        || pair->event.page.attach(Page_size, L4Re::Rm::F::RW) < 0)
        return -EIO;
    Shared_directory names{L4::Cap<L4Re::Namespace>(caps[3 + Futex_cap_count].release().cap())};
    pair->readiness.restore(pair->state().readiness, std::move(names));
    long result = ensure_socket_gate(*pair);
    if (result < 0)
        return -ENOMEM;
    auto description = make_socket_description(pair, 1, 0);
    if (!description)
        return -EMFILE;
    auto address = std::make_shared<Unix_socket>();
    address->type = endpoint.type;
    address->address = endpoint.address;
    address->peer = peer;
    address->peer_pid = words[0] >> 32;
    address->peer_uid = uint32_t(words[1]);
    address->peer_gid = words[1] >> 32;
    address->passcred = endpoint.passcred;
    description->object->unix_socket = std::move(address);
    register_socket_pair(pair);
    endpoint.pending.push_back({std::move(description), std::move(peer)});
    endpoint.readiness.notify(Ready_read);
    reply = pair->local_gate.get();
    endpoint.incoming.notify();
    return 0;
}

long incoming_datagram(Unix_socket &endpoint, size_t count, size_t items,
                       l4_umword_t const *words, Transfer_caps &caps)
{
    if (endpoint.type != Socket_dgram)
        return -EPROTOTYPE;
    if (count < 3 || uint32_t(words[0]) > Socket_pair::Buffer_range || (words[1] & ~Wait_for_space) > Max_transferred_fds)
        return -EINVAL;
    size_t size = uint32_t(words[0]), rights_count = words[1] & ~Wait_for_space;
    bool wait = words[1] & Wait_for_space;
    if (wait && !items)
        return -EINVAL;
    unsigned data_items = items - wait;
    unsigned address_start = 2 + Fd_words * rights_count;
    if (count <= address_start || words[address_start] > Unix_path_bytes)
        return -EINVAL;
    unsigned address_end = address_start + 1 + (words[address_start] + 7) / 8;
    size_t rights_caps = fd_cap_count(words + 2, rights_count);
    bool mapped = data_items == 1 + rights_caps;
    if (items > caps.size() || (!mapped && data_items != rights_caps) || count != address_end + (mapped ? 0 : (size + 7) / 8))
        return -EINVAL;
    Unix_socket::Datagram packet;
    packet.pid = words[0] >> 32;
    if (!read_ipc_address(words, address_start, address_end, packet.source))
        return -EINVAL;
    if (!endpoint.peer.empty() && endpoint.peer.key() != packet.source.key())
        return -EPERM;
    if (!endpoint.datagrams.empty()
        && endpoint.queued_bytes + size + sizeof(packet) > endpoint.receive_buffer)
        return queue_waiter(endpoint, caps, items - 1, wait);
    if (mapped) {
        Local_dataspace data;
        data.cap = L4Re::Util::Unique_cap<L4Re::Dataspace>(L4::Cap<L4Re::Dataspace>(caps[0].release().cap()));
        if (size && data.attach((size + Page_size - 1) & ~(Page_size - 1), L4Re::Rm::F::R) < 0)
            return -EIO;
        if (size)
            packet.data.assign(data.data, data.data + size);
    } else {
        auto data = reinterpret_cast<unsigned char const *>(words + address_end);
        packet.data.assign(data, data + size);
    }
    long result = decode_fds(words + 2, rights_count, caps, mapped ? 1 : 0, packet.rights,
                             Fd_transport::Independent);
    if (result < 0)
        return result;
    endpoint.queued_bytes += size + sizeof(packet);
    endpoint.datagrams.push_back(std::move(packet));
    endpoint.readiness.notify(Ready_read);
    endpoint.incoming.notify();
    return 0;
}
}

std::string Unix_address::key() const
{
    // Moeの名前は'/'を含められない。abstractとpathnameを別の名前空間として符号化する。
    static constexpr char hex[] = "0123456789abcdef";
    std::string name = abstract() ? "a" : "p";
    for (unsigned char byte : bytes) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return name;
}

void Unix_socket::notify_waiters()
{
    // accept/recvが枠を空けた時だけ、登録済みの送信元を起床する。
    for (auto &waiter : waiters)
        waiter->up();
    waiters.clear();
}

Unix_socket::~Unix_socket()
{
    notify_waiters();
    // pathnameはunlinkまで残す。abstract名の寿命はbindした端点に従う。
    if (gate.is_valid() && address.abstract() && names.is_valid())
        names->unlink(address.key().c_str());
}

long read_unix_address(Address_space const &space, uintptr_t pointer, size_t length, Unix_address &address)
{
    if (length < 2 || length > Unix_path_bytes + 2)
        return -EINVAL;
    if (!space.readable(pointer, length))
        return -EFAULT;
    uint16_t family;
    std::memcpy(&family, reinterpret_cast<void const *>(pointer), sizeof(family));
    if (family != 1)
        return -EAFNOSUPPORT;
    if (length == 2)
        return -EINVAL;
    auto path = reinterpret_cast<char const *>(pointer + 2);
    if (!path[0]) {
        address.bytes.assign(path, length - 2);
        return 0;
    }
    size_t count = strnlen(path, length - 2);
    std::string input(path, count), normalized;
    long result = namespace_path(input.c_str(), normalized);
    if (result < 0)
        return result;
    address.bytes = "/" + normalized;
    return address.bytes.size() >= Unix_path_bytes ? -ENAMETOOLONG : 0;
}

long write_unix_address(Address_space const &space, uintptr_t pointer, size_t capacity,
                        Unix_address const &address, uint32_t &length, bool unnamed)
{
    unsigned char data[Unix_path_bytes + 2]{};
    if (address.empty() && unnamed) {
        length = 0;
        return 0;
    }
    data[0] = 1;
    size_t size = address.bytes.size();
    if (size > Unix_path_bytes)
        return -EIO;
    if (size)
        std::memcpy(data + 2, address.bytes.data(), size);
    length = 2 + size + (!address.empty() && !address.abstract() && size < Unix_path_bytes);
    size_t bytes = std::min<size_t>(capacity, length);
    if (bytes && !space.writable(pointer, bytes))
        return -EFAULT;
    if (bytes)
        std::memcpy(reinterpret_cast<void *>(pointer), data, bytes);
    return 0;
}

long receive_datagram(uint64_t id, std::vector<l4_umword_t> const &words, Transfer_caps &caps)
{
    auto endpoint = find_endpoint(id);
    if (!endpoint) return -ECONNREFUSED;
    return incoming_datagram(*endpoint, words.size(), caps.size(), words.data(), caps);
}

long named_socket_ipc(uint64_t id, l4_msgtag_t tag, l4_umword_t const *words, Transfer_caps &caps,
                      L4::Cap<L4::Ipc_gate> &reply)
{
    auto endpoint = find_endpoint(id);
    if (!endpoint)
        return -ECONNREFUSED;
    if (l4_msgtag_label(tag) == Socket_type_protocol)
        return !l4_msgtag_items(tag) && !l4_msgtag_words(tag) ? static_cast<long>(endpoint->type) : -EINVAL;
    if (l4_msgtag_label(tag) == Connect_protocol)
        return incoming_connection(*endpoint, tag, words, caps, reply);
    if (l4_msgtag_label(tag) == Datagram_protocol)
        return incoming_datagram(*endpoint, l4_msgtag_words(tag), l4_msgtag_items(tag), words, caps);
    return -EINVAL;
}

long unix_socket_option(Thread_state &thread, Registers const &r)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    auto pair = file->object->socket;
    if (r.rsi != 1 || (!endpoint && (!pair || (r.rdx != 16 && r.rdx != 3 && r.rdx != 7 && r.rdx != 8))))
        return -ENOPROTOOPT;
    auto type = endpoint ? endpoint->type : pair->type;
    unsigned side = file->object->socket_side;
    auto &space = *thread.process->address_space;
    if (r.rax == 54) {
        if (r.rdx == 7 || r.rdx == 8) {
            int value;
            if (r.r8 < sizeof(value)) return -EINVAL;
            if (!Guest_access(space).load(r.r10, value)) return -EFAULT;
            auto bytes = std::clamp<size_t>(2UL * unsigned(value), Page_size, Socket_pair::Buffer_range);
            if (r.rdx == 7) {
                if (endpoint) endpoint->send_buffer = bytes;
                if (pair) {
                    __atomic_store_n(&pair->state().rings[side].send_buffer, uint32_t(bytes), __ATOMIC_RELAXED);
                    pair->notify();
                }
            } else if (endpoint) {
                endpoint->receive_buffer = bytes;
                endpoint->notify_waiters();
            } else {
                __atomic_store_n(&pair->state().receive_buffer[side], uint32_t(bytes), __ATOMIC_RELAXED);
            }
            return 0;
        }
        if ((r.rdx == 20 || r.rdx == 21) && endpoint->type != Socket_dgram) {
            int64_t time[2];
            if (r.r8 < sizeof(time))
                return -EINVAL;
            if (!space.readable(r.r10, sizeof(time)))
                return -EFAULT;
            std::memcpy(time, reinterpret_cast<void const *>(r.r10), sizeof(time));
            if (time[0] < 0 || time[0] > INT_MAX || time[1] < 0 || time[1] >= 1000000)
                return -EDOM;
            auto &timeout = r.rdx == 20 ? endpoint->receive_timeout_us : endpoint->send_timeout_us;
            timeout = time[0] * 1000000 + time[1];
            return 0;
        }
        if (r.rdx != 16 || type == Socket_stream)
            return -ENOPROTOOPT;
        if (r.r8 < sizeof(int))
            return -EINVAL;
        if (!space.readable(r.r10, sizeof(int)))
            return -EFAULT;
        int value;
        std::memcpy(&value, reinterpret_cast<void const *>(r.r10), sizeof(value));
        if (endpoint)
            endpoint->passcred = value != 0;
        else
            __atomic_store_n(&pair->state().passcred[side], value != 0, __ATOMIC_RELAXED);
        return 0;
    }
    // PIDは相手のshimの申告値。権限の判定は引き続きNamespaceとgateに委ねる。
    uint32_t values[] = {endpoint ? endpoint->peer_pid : 0, endpoint ? endpoint->peer_uid : Guest_uid,
                         endpoint ? endpoint->peer_gid : Guest_gid};
    int64_t timeout[2];
    void const *data = values;
    uint32_t size = sizeof(int);
    switch (r.rdx) {
    case 7:
        values[0] = pair ? pair->state().rings[side].capacity() : endpoint->send_buffer;
        break;
    case 8:
        values[0] = endpoint ? endpoint->receive_buffer
                             : __atomic_load_n(&pair->state().receive_buffer[side], __ATOMIC_RELAXED);
        if (!values[0]) values[0] = Socket_pair::Default_buffer;
        break;
    case 3: values[0] = type; break; // SO_TYPE
    case 16: // SO_PASSCRED
        values[0] = endpoint ? endpoint->passcred
                             : __atomic_load_n(&pair->state().passcred[side], __ATOMIC_RELAXED);
        break;
    case 17: // SO_PEERCRED
        if (!endpoint->peer_pid)
            return -ENOTCONN;
        size = sizeof(values);
        break;
    case 20: case 21: { // SO_RCVTIMEO / SO_SNDTIMEO
        auto us = r.rdx == 20 ? endpoint->receive_timeout_us : endpoint->send_timeout_us;
        timeout[0] = us / 1000000;
        timeout[1] = us % 1000000;
        data = timeout;
        size = sizeof(timeout);
        break;
    }
    case 30: values[0] = endpoint->listening; break;
    case 38: values[0] = 0; break; // SO_PROTOCOL
    case 39: values[0] = 1; break; // SO_DOMAIN = AF_UNIX
    default: return -ENOPROTOOPT;
    }
    if (!space.readable(r.r8, 4) || !space.writable(r.r8, 4))
        return -EFAULT;
    uint32_t length;
    std::memcpy(&length, reinterpret_cast<void const *>(r.r8), 4);
    length = std::min(length, size);
    if (length && !space.writable(r.r10, length))
        return -EFAULT;
    if (length)
        std::memcpy(reinterpret_cast<void *>(r.r10), data, length);
    std::memcpy(reinterpret_cast<void *>(r.r8), &length, 4);
    return 0;
}

long create_unix_socket(Thread_state &thread, Registers const &r)
{
    if (r.rdi != 1)
        return -EAFNOSUPPORT;
    uint64_t type = r.rsi & ~uint64_t(O_NONBLOCK | O_CLOEXEC);
    if ((type != Socket_stream && type != Socket_dgram && type != Socket_seqpacket) || r.rdx)
        return -EPROTONOSUPPORT;
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    auto endpoint = std::make_shared<Unix_socket>();
    endpoint->id = allocate_socket_id();
    endpoint->type = type;
    auto file = std::make_shared<File_object>();
    file->kind = File_object::Kind::Socket;
    file->unix_socket = endpoint;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = O_RDWR | (r.rsi & O_NONBLOCK);
    thread.files->replace(fd, std::move(description), bool(r.rsi & O_CLOEXEC));
    return fd;
}

long publish_socket(Thread_state &, std::shared_ptr<Unix_socket> const &endpoint,
                    Unix_address address, L4::Cap<L4Re::Namespace> names)
{
    if (!names.is_valid()) names = socket_namespace();
    if (!names.is_valid())
        return -EACCES;
    // 接続側が共有実体を提供するため、bindする側にLinuxのメモリallocatorは不要。
    long result = create_socket_gate(endpoint->gate, endpoint->id);
    if (result < 0)
        return -ENOMEM;
    auto key = address.key();
    result = names->register_obj(key.c_str(), L4::Ipc::make_cap(endpoint->gate.get(), L4_CAP_FPAGE_RS), L4Re::Namespace::Rs);
    if (result < 0) {
        endpoint->gate.reset();
        return namespace_error(result);
    }
    endpoint->address = std::move(address);
    endpoint->names = names;
    endpoints.erase(std::remove_if(endpoints.begin(), endpoints.end(), [](auto const &entry) { return entry.expired(); }), endpoints.end());
    endpoints.push_back(endpoint);
    return 0;
}

long bind_unix_socket(Thread_state &thread, Registers const &r)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    if (!endpoint || file->object->socket || !endpoint->address.empty())
        return -EINVAL;
    Unix_address address;
    long result = read_unix_address(*thread.process->address_space, r.rsi, r.rdx, address);
    if (result < 0)
        return result;
    return publish_socket(thread, endpoint, std::move(address));
}

long listen_unix_socket(Thread_state &thread, Registers const &r)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    if (!endpoint || !endpoint->gate.is_valid() || file->object->socket)
        return -EINVAL;
    if (endpoint->type == Socket_dgram)
        return -EOPNOTSUPP;
    endpoint->backlog = std::max<int32_t>(1, r.rsi);
    endpoint->listening = true;
    return 0;
}

long connect_unix_socket(Thread_state &thread, Registers const &r)
{
    std::shared_ptr<File_description> file;
    Unix_address address;
    long result = prepare_connect(thread, r, file, address);
    if (result < 0 || address.empty()) return result;
    return connect_peer(thread, file, std::move(address));
}

long prepare_connect(Thread_state &thread, Registers const &r, std::shared_ptr<File_description> &file,
                     Unix_address &address)
{
    file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    if (!endpoint)
        return -EISCONN;
    if (file->object->socket || endpoint->listening
        || (endpoint->service && endpoint->type != Socket_dgram))
        return -EISCONN;
    if (endpoint->connecting)
        return -EALREADY;
    auto &space = *thread.process->address_space;
    if (endpoint->type == Socket_dgram && r.rdx >= 2 && space.readable(r.rsi, 2)) {
        uint16_t family;
        std::memcpy(&family, reinterpret_cast<void const *>(r.rsi), sizeof(family));
        if (!family) {
            endpoint->service.reset();
            endpoint->destination.reset();
            endpoint->peer = {};
            return 0;
        }
    }
    return read_unix_address(space, r.rsi, r.rdx, address);
}

long connect_peer(Thread_state &thread, std::shared_ptr<File_description> const &file,
                  Unix_address address, L4::Cap<L4Re::Namespace> names)
{
    auto endpoint = file->object->unix_socket;
    L4Re::Util::Unique_cap<L4::Ipc_gate> destination;
    long result = lookup(address, destination, names);
    if (result < 0)
        return result;
    if (endpoint->type == Socket_dgram) {
        endpoint->connecting = true;
        unlock_state();
        auto tag = l4_ipc_call(destination.get().cap(), l4_utcb(), l4_msgtag(Socket_type_protocol, 0, 0, 0),
                               l4_timeout(l4_timeout_from_us(1000000), l4_timeout_from_us(1000000)));
        result = ipc_result(tag);
        lock_state();
        endpoint->connecting = false;
        if (result != Socket_dgram)
            return result < 0 ? result : -EPROTOTYPE;
        endpoint->service.reset();
        endpoint->destination = std::make_shared<L4Re::Util::Unique_cap<L4::Ipc_gate>>(std::move(destination));
        endpoint->peer = std::move(address);
        return 0;
    }
    auto memory = thread.process->address_space->memory;
    if (!memory.is_valid())
        return -EACCES;
    auto pair = connection(endpoint->type, 1);
    if (pair->create_storage(memory) < 0
        || pair->event.prepare() < 0 || ensure_socket_gate(*pair) < 0)
        return -ENOMEM;
    pair->state().rings[0].send_buffer = endpoint->send_buffer;
    pair->readiness.attach(pair->state().readiness);
    result = pair->readiness.prepare();
    if (result < 0)
        return result;
    auto reply = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    if (!reply.is_valid())
        return -ENOMEM;
    result = pair->retain(1, 0);
    if (result < 0)
        return result;
    register_socket_pair(pair);
    bool blocking = !(__atomic_load_n(&file->status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK);
    endpoint->connecting = true;
    auto local_address = endpoint->address;
    auto const &identity = thread.process->identity;
    uint64_t credentials = (uint64_t(identity.gid.effective) << 32) | identity.uid.effective;
    for (;;) {
        unlock_state();
        auto words = l4_utcb_mr()->mr;
        words[0] = (uint64_t(thread.process->pid) << 32) | endpoint->type | (blocking ? Wait_for_space : 0);
        words[1] = credentials;
        auto tag = l4_msgtag(Connect_protocol, write_ipc_address(words, 2, local_address), 0, 0);
        add_cap(words, tag, pair->page.cap.get(), L4_CAP_FPAGE_RW);
        add_cap(words, tag, pair->event.page.cap.get(), L4_CAP_FPAGE_RW);
        add_cap(words, tag, pair->local_gate.get(), L4_CAP_FPAGE_RS);
        for (size_t i = 0; i < Futex_cap_count; ++i)
            add_cap(words, tag, pair->event.notifications[i].get(), L4_CAP_FPAGE_RWS);
        add_cap(words, tag, pair->readiness.directory(), L4_CAP_FPAGE_RWS);
        auto br = l4_utcb_br();
        br->bdr = 0;
        br->br[0] = reply.get().cap() | L4_RCV_ITEM_SINGLE_CAP;
        br->br[1] = 0;
        tag = l4_ipc_call(destination.get().cap(), l4_utcb(), tag,
                          l4_timeout(l4_timeout_from_us(1000000), l4_timeout_from_us(1000000)));
        result = ipc_result(tag);
        lock_state();
        if (result != -EAGAIN || !blocking) {
            if (result >= 0 && l4_msgtag_items(tag) != 1)
                result = -EIO;
            break;
        }
        result = wait_native_notification(thread, pair->event.first());
        if (result < 0)
            break;
    }
    endpoint->connecting = false;
    if (result < 0) {
        pair->release(1, 0);
        return result;
    }
    pair->routes.push_back({2, std::move(reply)});
    result = epoll_move_source(*file, pair->readiness);
    if (result < 0) {
        pair->release(1, 0);
        return result;
    }
    file->object->socket = std::move(pair);
    file->object->socket_side = 0;
    file->socket_owner = 1;
    endpoint->peer = std::move(address);
    return 0;
}

long accept_unix_socket(Thread_state &thread, Registers const &r)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    if (!endpoint || !endpoint->listening)
        return -EINVAL;
    uint64_t flags = r.rax == 288 ? r.r10 : 0;
    if (flags & ~uint64_t(O_NONBLOCK | O_CLOEXEC))
        return -EINVAL;
    auto &space = *thread.process->address_space;
    while (endpoint->pending.empty()) {
        if (__atomic_load_n(&file->status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK)
            return -EAGAIN;
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        endpoint->incoming.wait(thread);
    }
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    auto &pending = endpoint->pending.front();
    if (r.rsi) {
        if (!space.readable(r.rdx, sizeof(uint32_t)) || !space.writable(r.rdx, sizeof(uint32_t)))
            return -EFAULT;
        uint32_t capacity, length;
        std::memcpy(&capacity, reinterpret_cast<void const *>(r.rdx), sizeof(capacity));
        long result = write_unix_address(space, r.rsi, capacity, pending.peer, length);
        if (result < 0)
            return result;
        std::memcpy(reinterpret_cast<void *>(r.rdx), &length, sizeof(length));
    }
    pending.description->flags = O_RDWR | (flags & O_NONBLOCK);
    thread.files->replace(fd, std::move(pending.description), bool(flags & O_CLOEXEC));
    endpoint->pending.pop_front();
    endpoint->readiness.notify(0);
    endpoint->notify_waiters();
    return fd;
}

long name_unix_socket(Thread_state &thread, Registers const &r, bool peer)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    auto endpoint = file->object->unix_socket;
    if (peer && !file->object->socket && (!endpoint || endpoint->peer.empty()))
        return -ENOTCONN;
    auto &space = *thread.process->address_space;
    if (!space.readable(r.rdx, sizeof(uint32_t)) || !space.writable(r.rdx, sizeof(uint32_t)))
        return -EFAULT;
    uint32_t capacity, length;
    std::memcpy(&capacity, reinterpret_cast<void const *>(r.rdx), sizeof(capacity));
    Unix_address address = endpoint ? (peer ? endpoint->peer : endpoint->address) : Unix_address{};
    long result = write_unix_address(space, r.rsi, capacity, address, length);
    if (result >= 0)
        std::memcpy(reinterpret_cast<void *>(r.rdx), &length, sizeof(length));
    return result;
}

long unlink_unix_socket(std::string const &normalized)
{
    if (normalized.size() + 1 >= Unix_path_bytes)
        return -ENAMETOOLONG;
    auto names = socket_namespace();
    if (!names.is_valid())
        return -EACCES;
    Unix_address address{"/" + normalized};
    long result = names->unlink(address.key().c_str());
    return result < 0 ? namespace_error(result) : 0;
}

long named_socket_io(Thread_state &thread, File_description &file, Io_vector const *vectors,
                    size_t count, size_t total, bool write, unsigned flags,
                    Unix_address const *destination, Unix_address *source, unsigned *output_flags, Transferred_fds *rights,
                    uint32_t *sender)
{
    auto endpoint = file.object->unix_socket;
    if (endpoint && endpoint->service && !destination) {
        if (rights && !rights->empty()) return -EOPNOTSUPP;
        auto service = endpoint->service; // 転送中の再接続で破棄させない。
        auto before = service->events();
        long result = service->transfer(vectors, count, total, write);
        if (!write && source) *source = endpoint->peer;
        auto ready = service->events() & ~before;
        if (ready) endpoint->readiness.notify(ready);
        return result;
    }
    if (!endpoint || endpoint->type != Socket_dgram)
        return -ENOTCONN;
    if (write) {
        if (total > endpoint->send_buffer)
            return -EMSGSIZE;
        L4Re::Util::Unique_cap<L4::Ipc_gate> target;
        auto connected = endpoint->destination;
        L4::Cap<L4::Ipc_gate> gate = connected ? connected->get() : L4::Cap<L4::Ipc_gate>();
        if (destination) {
            long result = lookup(*destination, target);
            if (result < 0)
                return result;
            gate = target.get();
        }
        if (!gate.is_valid())
            return -EDESTADDRREQ;
        auto memory = thread.process->address_space->memory;
        Transferred_fds empty;
        auto const &files = rights ? *rights : empty;
        auto address = endpoint->address;
        size_t header_words = 3 + Fd_words * files.size() + (address.bytes.size() + 7) / 8;
        size_t caps = fd_cap_count(files);
        bool mapped = header_words + (total + 7) / 8 + 2 * caps + 2 > L4_UTCB_GENERIC_DATA_SIZE;
        bool large = caps + mapped + 1 > Max_transfer_caps
            || header_words + 2 * (caps + mapped + 1) > L4_UTCB_GENERIC_DATA_SIZE;
        if (large) mapped = true;
        long prepared = prepare_fd_transfer(files, memory, Fd_transport::Independent);
        if (prepared < 0)
            return prepared;
        // 小さいdatagramはUTCBだけで運び、大きいものだけDataspaceを使う。
        std::unique_ptr<Local_dataspace> data;
        unsigned char inline_data[L4_UTCB_GENERIC_DATA_SIZE * sizeof(l4_umword_t)]{};
        if (mapped) {
            if (!memory.is_valid())
                return -EACCES;
            data = std::make_unique<Local_dataspace>();
            if (data->allocate(std::max(Page_size, (total + Page_size - 1) & ~(Page_size - 1)), memory) < 0)
                return -ENOMEM;
        }
        auto payload = mapped ? data->data : inline_data;
        size_t copied = 0;
        for (size_t i = 0; i < count; ++i) {
            if (vectors[i].size)
                std::memcpy(payload + copied, reinterpret_cast<void const *>(vectors[i].base), vectors[i].size);
            copied += vectors[i].size;
        }
        bool blocking = !(flags & Msg_dontwait)
            && !(__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK);
        L4Re::Util::Unique_cap<L4::Semaphore> waiter;
        for (;;) {
            std::vector<l4_umword_t> packet;
            if (large) packet.resize(header_words + 2 * (caps + 2));
            auto words = large ? packet.data() : l4_utcb_mr()->mr;
            words[0] = (uint64_t(thread.process->pid) << 32) | total;
            words[1] = files.size() | (waiter.is_valid() ? Wait_for_space : 0);
            encode_fds(words + 2, files);
            unsigned end = write_ipc_address(words, 2 + Fd_words * files.size(), address);
            if (!mapped && total) {
                size_t count = (total + 7) / 8;
                std::memcpy(words + end, inline_data, count * sizeof(l4_umword_t));
                end += count;
            }
            long result;
            if (large) {
                auto items = words + end;
                items[1] = data->cap.get().fpage(L4_CAP_FPAGE_R).raw;
                write_fd_caps(items + 2, files);
                if (waiter.is_valid())
                    items[2 * caps + 3] = waiter.get().fpage(L4_CAP_FPAGE_RWS).raw;
                unlock_state();
                result = Rights_packet::send(gate, Datagram_protocol, memory, words, end,
                                             1 + caps + waiter.is_valid());
            } else {
                auto tag = l4_msgtag(Datagram_protocol, end, 0, 0);
                if (mapped) add_cap(words, tag, data->cap.get(), L4_CAP_FPAGE_R);
                append_fd_caps(words, tag, files);
                if (waiter.is_valid()) add_cap(words, tag, waiter.get(), L4_CAP_FPAGE_RWS);
                // unlock_state 自身が IPC を行えるため、UTCB の内容を退避する。
                size_t n = end + 2 * l4_msgtag_items(tag);
                l4_umword_t saved[L4_UTCB_GENERIC_DATA_SIZE];
                std::copy_n(words, n, saved);
                unlock_state();
                std::copy_n(saved, n, words);
                tag = l4_ipc_call(gate.cap(), l4_utcb(), tag,
                                  l4_timeout(l4_timeout_from_us(1000000), l4_timeout_from_us(1000000)));
                result = ipc_result(tag);
            }
            lock_state();
            if (result != -EAGAIN || !blocking)
                return result < 0 ? result : static_cast<long>(total);
            if (!waiter.is_valid()) {
                waiter = L4Re::Util::make_unique_cap<L4::Semaphore>();
                if (!waiter.is_valid() || l4_error(resource_caps().kernel->create(waiter.get())) < 0)
                    return -ENOMEM;
                // 枠が既に空いている場合もあるので、待機capを添えて登録し直す。
                continue;
            }
            result = wait_native_notification(thread, waiter.get());
            if (result < 0)
                return result;
        }
    }
    while (endpoint->datagrams.empty()) {
        if ((flags & Msg_dontwait) || (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK))
            return -EAGAIN;
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        endpoint->incoming.wait(thread);
    }
    auto &packet = endpoint->datagrams.front();
    size_t bytes = std::min(total, packet.data.size()), copied = 0;
    auto &space = *thread.process->address_space;
    for (size_t i = 0; i < count; ++i)
        if (vectors[i].size && !space.writable(vectors[i].base, vectors[i].size))
            return -EFAULT;
    for (size_t i = 0; i < count && copied < bytes; ++i) {
        size_t size = std::min<size_t>(vectors[i].size, bytes - copied);
        std::memcpy(reinterpret_cast<void *>(vectors[i].base), packet.data.data() + copied, size);
        copied += size;
    }
    if (sender)
        *sender = packet.pid;
    if (source)
        *source = packet.source;
    if (rights)
        *rights = std::move(packet.rights);
    if (output_flags)
        *output_flags = bytes < packet.data.size() ? Msg_trunc : 0;
    size_t result = flags & Msg_trunc ? packet.data.size() : bytes;
    endpoint->queued_bytes -= packet.data.size() + sizeof(packet);
    endpoint->datagrams.pop_front();
    endpoint->readiness.notify(0);
    endpoint->notify_waiters();
    return result;
}

long socket_address_io(Thread_state &thread, Registers const &r, bool write)
{
    auto file = socket_file(thread, r.rdi);
    if (!file)
        return -EBADF;
    if (file->object->kind != File_object::Kind::Socket)
        return -ENOTSOCK;
    // ローカルサービスの応答は1回のtransferで確定する。
    bool service = file->object->unix_socket && file->object->unix_socket->service;
    if (r.r10 & ~uint64_t(Msg_dontwait | (write ? Msg_nosignal : Msg_trunc | (service ? Msg_waitall : 0))))
        return -EOPNOTSUPP;
    auto &space = *thread.process->address_space;
    if (r.rdx > LONG_MAX)
        return -EINVAL;
    if (r.rdx && !(write ? space.readable(r.rsi, r.rdx) : space.writable(r.rsi, r.rdx)))
        return -EFAULT;
    Io_vector vector{r.rsi, r.rdx};
    Unix_address address;
    uint32_t capacity = 0;
    if (write && r.r8) {
        if (file->object->socket)
            return -EISCONN;
        long result = read_unix_address(space, r.r8, r.r9, address);
        if (result < 0)
            return result;
    } else if (!write && r.r8) {
        if (!space.readable(r.r9, sizeof(capacity)) || !space.writable(r.r9, sizeof(capacity)))
            return -EFAULT;
        std::memcpy(&capacity, reinterpret_cast<void const *>(r.r9), sizeof(capacity));
        if (capacity && !space.writable(r.r8, std::min<size_t>(capacity, Unix_path_bytes + 2)))
            return -EFAULT;
    }
    long result;
    if (file->object->socket) {
        result = transfer_socket_flags(thread, *file, &vector, 1, r.rdx, write, r.r10);
        if (!write && file->object->unix_socket)
            address = file->object->unix_socket->peer;
    } else
        result = named_socket_io(thread, *file, &vector, 1, r.rdx, write, r.r10,
                                write && r.r8 ? &address : nullptr, write ? nullptr : &address, nullptr);
    if (result >= 0 && !write && r.r8) {
        uint32_t length;
        if (!space.writable(r.r9, sizeof(length)))
            return -EFAULT;
        long error = write_unix_address(space, r.r8, capacity, address, length, true);
        if (error < 0)
            return error;
        std::memcpy(reinterpret_cast<void *>(r.r9), &length, sizeof(length));
    }
    return result;
}

unsigned named_socket_events(File_description &file)
{
    auto endpoint = file.object->unix_socket;
    if (!endpoint)
        return 0;
    if (endpoint->service) return endpoint->service->events();
    if (endpoint->listening)
        return endpoint->pending.empty() ? 0 : 1;
    return endpoint->type == Socket_dgram ? (endpoint->datagrams.empty() ? 4 : 5) : 0;
}
}
