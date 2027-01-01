#pragma once

#include "fd_transfer.h"
#include "futex.h"
#include "pipe.h"
#include <atomic>

namespace Capcomp {
constexpr unsigned Socket_stream = 1, Socket_dgram = 2, Socket_seqpacket = 5;
constexpr size_t Connection_waiters = 16;
constexpr size_t Connection_caps = Connection_waiters + 3 + Readiness_observers;
void install_socket_rights(Thread_state &thread, Transferred_fds const &files, uintptr_t control,
                           uint64_t &length, uint32_t &flags);

struct Socket_pair {
    static constexpr size_t Capacity = 4096;
    static constexpr size_t Max_messages = 16;
    // 接続後にforkやfd転送があっても、資格情報は各パケットの送信時点のものを返す。
    // 共有領域の値はLinux ABI用。送信元の権限の判定には使わない。
    struct Credentials { uint32_t pid, uid, gid; };
    struct Mark { uint64_t begin, end, id; bool rights; Credentials sender; };
    struct Ring {
        uint64_t read = 0, written = 0, next_packet = 0;
        uint32_t pending = 0, recipient = 0;
        size_t mark_count = 0;
        Mark marks[Max_messages];
        unsigned char data[Capacity];
    };
    struct Owner {
        uint32_t pid;
        uint32_t refs[2];
    };
    struct State {
        uint32_t locked;
        uint32_t sequence;
        bool read_closed[2], write_closed[2];
        // 名前のない socketpair でも fork / FD 転送後の受信側と共有する。
        bool passcred[2];
        Owner owners[32];
        Readiness_state readiness;
        Ring rings[2];
    };
    static constexpr size_t Bytes = (sizeof(State) + Page_size - 1) & ~(Page_size - 1);
    struct Received {
        unsigned side;
        uint64_t position;
        std::vector<std::shared_ptr<File_description>> files;
    };
    struct Route {
        uint32_t pid;
        L4Re::Util::Unique_cap<L4::Ipc_gate> gate;
    };
    uint64_t id = 0;
    unsigned type = Socket_stream;
    // SOCK_SEQPACKETのFD公開で、別スレッドのリング操作中にも所有者が確定し得る。
    std::atomic<uint32_t> owner_id{0};
    uint32_t owner() const;
    // 別family同士の接続は下位2ビットを端点(1,2)に予約する。
    uint32_t child_owner(uint32_t pid) const { return owner_id ? (pid << 2) | (owner_id & 3) : pid; }
    bool packet() const { return type != Socket_stream; }
    Local_dataspace page;
    Shared_futex event;
    Readiness_source readiness;
    std::shared_ptr<Process_family> family;
    L4Re::Util::Unique_cap<L4::Ipc_gate> local_gate;
    std::vector<Route> routes;
    std::vector<Received> received;
    // ring.pending は送信を片方向ごとに直列化する。受信途中の cap は
    // 共有リングに置かず、最後の IPC までこの Task だけが保持する。
    struct Pending_rights {
        uint64_t position = 0;
        std::vector<L4Re::Util::Unique_cap<void>> caps;
    };
    Pending_rights pending_rights[2];
    State &state() { return *reinterpret_cast<State *>(page.data); }
    long retain(uint32_t pid, unsigned side);
    void release(uint32_t pid, unsigned side);
    void notify(uint32_t events = UINT32_MAX);
};

struct Socket_snapshot {
    uint64_t id = 0;
    l4_cap_idx_t page, event, semaphores, readiness, local_gate, peer_gate;
    uint32_t peer_pid, owner_id;
    unsigned type;
};
long snapshot_socket(Socket_pair &socket, Native_task &child, Socket_snapshot &record);
std::shared_ptr<Socket_pair> restore_socket(Process_state &process, Socket_snapshot const &record);
uint64_t allocate_socket_id();
long create_socket_gate(L4Re::Util::Unique_cap<L4::Ipc_gate> &gate, uint64_t id);
void register_socket_pair(std::shared_ptr<Socket_pair> const &socket);
long ensure_socket_gate(Socket_pair &socket);
std::shared_ptr<Socket_pair> imported_stream(L4::Cap<L4Re::Dataspace> page);
constexpr uint32_t Delegated_owner = UINT32_MAX - 1;
long connect_delegated_stream(std::shared_ptr<Socket_pair> const &, uint32_t,
                              L4Re::Util::Unique_cap<L4::Ipc_gate>, L4::Cap<L4::Ipc_gate> *reply_gate);
std::shared_ptr<File_description> make_socket_description(std::shared_ptr<Socket_pair> const &socket, unsigned side, unsigned flags);
long shutdown_socket(Thread_state &thread, Registers const &r);
long make_packet_channel(Thread_state &, std::shared_ptr<File_description> (&ends)[2],
                         void const *packet, size_t size);
long create_socketpair(Thread_state &thread, Registers const &r);
long socket_message(Thread_state &thread, Registers const &r, bool write);
long transfer_socket(Thread_state &thread, File_description &file, Io_vector const *vectors,
                     size_t count, size_t total, bool write);
long transfer_socket_flags(Thread_state &thread, File_description &file, Io_vector const *vectors,
                           size_t count, size_t total, bool write, unsigned flags);
unsigned socket_events(File_description &file);
void notify_socket_task_dead(Process_family const *family, uint32_t pid);
void finish_socket_receiver();
}
