#pragma once

#include "socket.h"
#include <deque>
#include <string>

namespace Capcomp {
// sun_pathのバイト列を保持する。abstract名の先頭NULも名前の一部。
constexpr size_t Unix_path_bytes = 108;
struct Unix_address {
    std::string bytes;
    bool empty() const { return bytes.empty(); }
    bool abstract() const { return !empty() && bytes[0] == '\0'; }
    std::string key() const;
};

// Task内で完結する接続先。dupしたFDは応答と読取り位置を共有する。
struct Unix_service {
    virtual ~Unix_service() = default;
    virtual long transfer(Io_vector const *, size_t count, size_t total, bool write) = 0;
    virtual unsigned events() const = 0;
};

// 実際に転送する範囲だけをリングの公開・消費直前に処理する。
struct Stream_protocol {
    virtual ~Stream_protocol() = default;
    virtual long send(Socket_pair::Ring const &, unsigned char const *, size_t) = 0;
    virtual long receive(Socket_pair::Ring const &, unsigned char const *, size_t) = 0;
};

struct Unix_socket {
    std::shared_ptr<Unix_service> service;
    std::unique_ptr<Stream_protocol> protocol;
    bool detach_on_fork = false;
    struct Pending {
        std::shared_ptr<File_description> description;
        Unix_address peer;
    };
    struct Datagram {
        uint32_t pid = 0;
        Unix_address source;
        std::vector<unsigned char> data;
        Transferred_fds rights;
    };
    ~Unix_socket();
    uint64_t id = 0;
    unsigned type = Socket_stream;
    Unix_address address, peer;
    L4::Cap<L4Re::Namespace> names;
    L4Re::Util::Unique_cap<L4::Ipc_gate> gate;
    std::shared_ptr<L4Re::Util::Unique_cap<L4::Ipc_gate>> destination;
    size_t backlog = 0;
    bool listening = false, connecting = false;
    uint32_t peer_pid = 0, peer_uid = 0, peer_gid = 0;
    uint64_t send_timeout_us = 0, receive_timeout_us = 0;
    bool passcred = false;
    std::vector<L4Re::Util::Unique_cap<L4::Semaphore>> waiters;
    void notify_waiters();
    Wait_queue incoming;
    std::deque<Pending> pending;
    std::deque<Datagram> datagrams;
    size_t queued_bytes = 0;
    uint32_t send_buffer = Socket_pair::Default_buffer;
    uint32_t receive_buffer = Socket_pair::Default_buffer;
    Readiness_source readiness;
};

constexpr long Connect_protocol = 0x5a51;
constexpr long Datagram_protocol = 0x5a52;
constexpr long Socket_type_protocol = 0x5a53;
long receive_datagram(uint64_t id, std::vector<l4_umword_t> const &words, Transfer_caps &caps);
long named_socket_ipc(uint64_t id, l4_msgtag_t tag, l4_umword_t const *words, Transfer_caps &caps,
                      L4::Cap<L4::Ipc_gate> &reply);
long read_unix_address(Address_space const &space, uintptr_t pointer, size_t length, Unix_address &address);
long write_unix_address(Address_space const &space, uintptr_t pointer, size_t capacity,
                        Unix_address const &address, uint32_t &length, bool unnamed = false);
long unix_socket_option(Thread_state &thread, Registers const &r);
long create_unix_socket(Thread_state &thread, Registers const &r);
long publish_socket(Thread_state &, std::shared_ptr<Unix_socket> const &, Unix_address,
                    L4::Cap<L4Re::Namespace> names = L4::Cap<L4Re::Namespace>());
long prepare_connect(Thread_state &, Registers const &, std::shared_ptr<File_description> &, Unix_address &);
long connect_peer(Thread_state &, std::shared_ptr<File_description> const &, Unix_address,
                  L4::Cap<L4Re::Namespace> names = L4::Cap<L4Re::Namespace>());
long bind_unix_socket(Thread_state &thread, Registers const &r);
long listen_unix_socket(Thread_state &thread, Registers const &r);
long connect_unix_socket(Thread_state &thread, Registers const &r);
long accept_unix_socket(Thread_state &thread, Registers const &r);
long name_unix_socket(Thread_state &thread, Registers const &r, bool peer);
long unlink_unix_socket(std::string const &normalized);
long socket_address_io(Thread_state &thread, Registers const &r, bool write);
long named_socket_io(Thread_state &thread, File_description &file, Io_vector const *vectors,
                    size_t count, size_t total, bool write, unsigned flags,
                    Unix_address const *destination, Unix_address *source, unsigned *output_flags, Transferred_fds *rights = nullptr,
                    uint32_t *sender = nullptr);
unsigned named_socket_events(File_description &file);
}
