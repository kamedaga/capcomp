#include "netlink.h"
#include "pipe.h"
#include "lifecycle.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>

namespace Capcomp {
namespace {
// LinuxのNetlink ABI。制御要求への応答は要求元のソケットにだけ返す。
enum Protocol : unsigned { Route = 0, Nflog = 5, Xfrm = 6, Netfilter = 12, Uevent = 15 };
enum Route_message : unsigned { New_link = 16, Get_link = 18, Get_address = 22,
                                Get_route = 26, New_rule = 32, Del_rule = 33, Get_rule = 34 };
using Bytes = std::vector<unsigned char>;
struct Header {
    uint32_t size;
    uint16_t type, flags;
    uint32_t sequence, pid;
};
struct Message {
    uintptr_t name;
    unsigned length, padding;
    uintptr_t vectors, count, control, capacity;
    unsigned flags, pad;
};
static_assert(sizeof(Message) == 56 && sizeof(Header) == 16);

template<typename T> void append(Bytes &bytes, T const &value)
{
    auto p = reinterpret_cast<unsigned char const *>(&value);
    bytes.insert(bytes.end(), p, p + sizeof(value));
}

// このTask内だけで管理する経路規則。ホストの経路やネットワーク設定には触れない。
std::vector<Bytes> rules;
std::map<unsigned, Bytes> log_groups;

void reply(Netlink &sock, Header const &request, unsigned type, Bytes body, unsigned flags = 0)
{
    Header header{unsigned(sizeof(Header) + body.size()), uint16_t(type), uint16_t(flags),
                  request.sequence, sock.address.pid};
    auto &packet = sock.queue.emplace_back();
    append(packet, header);
    packet.insert(packet.end(), body.begin(), body.end());
}

void route_dump(Netlink &sock, Header const &request, Bytes const &payload)
{
    if (request.type == Get_rule) {
        for (auto const &rule : rules)
            if (payload.empty() || !payload[0] || payload[0] == rule[0])
                reply(sock, request, New_rule, rule, 2);
    } else if (request.type == Get_link) {
        // この構成ではループバックだけを公開する。
        struct Link { uint16_t family, type; uint32_t index, flags, change; };
        Bytes link;
        append(link, Link{0, 772, 1, 0x10049, 0});
        append(link, uint16_t(7));
        append(link, uint16_t(3));
        append(link, "lo\0");
        reply(sock, request, New_link, std::move(link), 2);
    }
    reply(sock, request, 3, Bytes(4), 2);
}

int process(Netlink &sock, Header h, Bytes const &body)
{
    int error = -EOPNOTSUPP;
    if (sock.protocol == Route) {
        if ((h.type == Get_rule || h.type == Get_link || h.type == Get_address || h.type == Get_route) && (h.flags & 0x300)) {
            route_dump(sock, h, body);
            return 0;
        }
        if (h.type == New_rule || h.type == Del_rule) {
            if (body.size() < 12) return -EINVAL;
            auto it = std::find(rules.begin(), rules.end(), body);
            if (h.type == New_rule) {
                if (rules.size() == 512) error = -ENOSPC;
                else if (it != rules.end() && (h.flags & 0x200)) error = -EEXIST;
                else { rules.push_back(body); error = 0; }
            } else if (it == rules.end()) error = -ENOENT;
            else { rules.erase(it); error = 0; }
        }
    } else if (sock.protocol == Xfrm && (h.type == 28 || h.type == 29)) {
        // IPsecのSAとポリシーの追加は未対応なので、flush対象は常に空。
        error = 0;
    } else if (sock.protocol == Netfilter && h.type == 0x401 && body.size() >= 4) {
        unsigned group = (body[2] << 8) | body[3];
        log_groups[group] = body;
        error = 0;
    }
    if (error || (h.flags & 4)) {
        Bytes ack;
        append(ack, error);
        append(ack, h);
        reply(sock, h, 2, std::move(ack));
    }
    return 0;
}

long submit(Netlink &sock, Bytes const &data)
{
    size_t pos = 0;
    while (pos < data.size()) {
        if (sock.queue.size() >= 1024) return -ENOBUFS;
        Header h;
        if (data.size() - pos < sizeof(h)) return -EINVAL;
        memcpy(&h, data.data() + pos, sizeof(h));
        if (h.size < sizeof(h) || h.size > data.size() - pos) return -EINVAL;
        int error = process(sock, h, Bytes(data.begin() + pos + sizeof(h), data.begin() + pos + h.size));
        if (error) return error;
        pos += (h.size + 3) & ~3U;
    }
    if (!sock.queue.empty()) sock.source.notify(Ready_read);
    return data.size();
}
}

long create_netlink(Thread_state &thread, Registers const &r)
{
    // UeventはTask内のデバイス通知用。ネットワーク設定用の権限は渡さない。
    if (r.rdx != Uevent && !L4Re::Env::env()->get_cap<void>("linux_net_admin").is_valid())
        return -EAFNOSUPPORT;
    if ((r.rsi & 15) != SOCK_DGRAM && (r.rsi & 15) != SOCK_RAW) return -ESOCKTNOSUPPORT;
    switch (r.rdx) {
    case Route: case Nflog: case Xfrm: case Netfilter: case Uevent: break;
    default: return -EPROTONOSUPPORT;
    }
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    auto file = std::make_shared<File_description>();
    file->object = std::make_shared<File_object>();
    file->object->kind = File_object::Kind::Socket;
    auto sock = std::make_shared<Netlink>();
    sock->protocol = r.rdx;
    sock->address.pid = thread.process->pid + (fd << 16);
    file->object->netlink = sock;
    file->flags = O_RDWR | (r.rsi & SOCK_NONBLOCK);
    thread.files->replace(fd, file, bool(r.rsi & SOCK_CLOEXEC));
    return fd;
}

long netlink_io(Thread_state &thread, Registers const &r, std::shared_ptr<Netlink> sock)
{
    auto &space = *thread.process->address_space;
    auto addr = [&](uintptr_t dst, uintptr_t len, Nl_address const &value) -> long {
        if (!space.writable(len, 4)) return -EFAULT;
        unsigned n;
        memcpy(&n, reinterpret_cast<void *>(len), 4);
        unsigned size = sizeof(value);
        n = std::min(n, size);
        if (!space.writable(dst, n)) return -EFAULT;
        memcpy(reinterpret_cast<void *>(dst), &value, n);
        memcpy(reinterpret_cast<void *>(len), &size, 4);
        return 0;
    };
    switch (r.rax) {
    case 42: case 49: {
        if (r.rdx < sizeof(Nl_address)) return -EINVAL;
        if (!space.readable(r.rsi, sizeof(Nl_address))) return -EFAULT;
        Nl_address name;
        memcpy(&name, reinterpret_cast<void *>(r.rsi), sizeof(name));
        if (name.family != 16) return -EINVAL;
        if (r.rax == 42) return name.pid ? -ECONNREFUSED : 0;
        if (name.pid) sock->address.pid = name.pid;
        sock->address.groups = name.groups;
        return 0;
    }
    case 51: return addr(r.rsi, r.rdx, sock->address);
    case 52: return addr(r.rsi, r.rdx, {});
    case 54: {
        if (r.rsi != 1 && r.rsi != 270) return -ENOPROTOOPT;
        if (r.r8 < 4 || !space.readable(r.r10, 4)) return -EINVAL;
        memcpy(&sock->options[r.rsi * 256 + r.rdx], reinterpret_cast<void *>(r.r10), 4);
        return 0;
    }
    case 0: case 1: case 19: case 20: case 44: case 45: case 46: case 47: break;
    default: return -EOPNOTSUPP;
    }
    bool input = r.rax == 0 || r.rax == 19 || r.rax == 45 || r.rax == 47;
    bool message = r.rax == 46 || r.rax == 47;
    unsigned flags = message ? r.rdx : r.rax >= 44 ? r.r10 : 0;
    bool nonblock = (thread.files->get(r.rdi)->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT);
    while (input && sock->queue.empty()) {
        if (nonblock) return -EAGAIN;
        if (signal_ready(thread) || thread.process->group_exiting) return -EINTR;
        wait_state_change();
    }
    Message m{};
    std::vector<Io_vector> vectors;
    if (message || r.rax == 19 || r.rax == 20) {
        if (message) {
            if (!space.readable(r.rsi, sizeof(m)) || (input && !space.writable(r.rsi, sizeof(m)))) return -EFAULT;
            memcpy(&m, reinterpret_cast<void *>(r.rsi), sizeof(m));
        } else { m.vectors = r.rsi; m.count = r.rdx; }
        if (m.count > 1024 || !space.readable(m.vectors, m.count * sizeof(Io_vector))) return -EINVAL;
        vectors.resize(m.count);
        memcpy(vectors.data(), reinterpret_cast<void *>(m.vectors), m.count * sizeof(Io_vector));
    } else vectors.push_back({r.rsi, r.rdx});
    Bytes bytes;
    size_t used = 0;
    for (auto v : vectors) {
        if (!v.size) continue;
        auto ptr = reinterpret_cast<unsigned char *>(v.base);
        if (input) {
            auto &packet = sock->queue.front();
            size_t n = std::min<size_t>(v.size, packet.size() - used);
            if (!n) break;
            if (!space.writable(v.base, n)) return -EFAULT;
            memcpy(ptr, packet.data() + used, n);
            used += n;
        } else {
            if (v.size > 65536 - bytes.size()) return -EMSGSIZE;
            if (!space.readable(v.base, v.size)) return -EFAULT;
            bytes.insert(bytes.end(), ptr, ptr + v.size);
        }
    }
    if (!input) return submit(*sock, bytes);
    size_t size = sock->queue.front().size();
    if (message) {
        m.flags = used < size ? MSG_TRUNC : 0;
        m.capacity = 0;
        if (m.name) {
            auto n = std::min<unsigned>(m.length, sizeof(Nl_address));
            if (!space.writable(m.name, n)) return -EFAULT;
            Nl_address kernel;
            memcpy(reinterpret_cast<void *>(m.name), &kernel, n);
            m.length = sizeof(kernel);
        } else m.length = 0;
        memcpy(reinterpret_cast<void *>(r.rsi), &m, sizeof(m));
    }
    if (r.rax == 45 && r.r8 && addr(r.r8, r.r9, {}) < 0) return -EFAULT;
    if (!(flags & MSG_PEEK)) sock->queue.pop_front();
    return flags & MSG_TRUNC ? size : used;
}
}
