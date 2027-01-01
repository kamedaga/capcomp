#pragma once

#include "../task.h"
#include "../shared_directory.h"

namespace Capcomp {
constexpr size_t Fd_words = 3;
constexpr size_t Max_transferred_fds = 253; // Linux SCM_MAX_FD
constexpr size_t Max_transfer_caps = 28;
using Transfer_caps = std::vector<L4Re::Util::Unique_cap<void>>;
using Reply_gates = std::vector<L4::Cap<L4::Ipc_gate>>;
// UTCB にメタデータが入り切らない場合は送信ごとに独立した名前空間を
// 渡す。本文に生の selector を公開せず、受領した cap だけで復元する。
constexpr long Large_rights_protocol = 0x5a55;
struct Rights_packet {
    static long send(L4::Cap<L4::Ipc_gate> gate, long protocol, L4::Cap<L4Re::Mem_alloc> memory,
                     l4_umword_t const *packet, size_t words, size_t items,
                     L4Re::Util::Unique_cap<L4::Ipc_gate> *replies = nullptr, size_t count = 0);
    Shared_directory directory;
    std::vector<l4_umword_t> metadata;
    Transfer_caps caps;
    long receive(Transfer_caps &incoming, size_t words, size_t items);
    long reply(Reply_gates const &gates);
};
using Transferred_fds = std::vector<std::shared_ptr<File_description>>;
size_t fd_cap_count(Transferred_fds const &files);
size_t fd_cap_count(l4_umword_t const *words, size_t count);
// Familyは同じプロセス家族、Independentは独立したUnixソケット。
// Stream は受信時にソケットの逆方向の配送先を IPC 応答で返す。
// Delegatedでは単一ファイル、パケット端点、dma-bufの個別の権限も渡せる。
enum class Fd_transport { Family, Independent, Delegated, Stream };
long prepare_fd_transfer(Transferred_fds const &files, L4::Cap<L4Re::Mem_alloc> memory, Fd_transport transport);
void encode_fds(l4_umword_t *words, Transferred_fds const &files);
void write_fd_caps(l4_umword_t *items, Transferred_fds const &files);
void append_fd_caps(l4_umword_t *words, l4_msgtag_t &tag, Transferred_fds const &files);
struct Cap_slots {
    L4Re::Util::Unique_cap<void> *data;
    size_t size;
    template<typename T>
    Cap_slots(T &slots) : data(slots.data()), size(slots.size()) {}
};
long decode_fds(l4_umword_t const *words, size_t count, Cap_slots caps, size_t first_cap,
                Transferred_fds &files,
                Fd_transport transport, uint32_t remote_owner = 0,
                Reply_gates *reply_gates = nullptr);
}
