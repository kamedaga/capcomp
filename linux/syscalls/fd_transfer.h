#pragma once

#include "../task.h"

namespace Capcomp {
constexpr size_t Fd_words = 3;
constexpr size_t Max_transferred_fds = 4;
constexpr size_t Max_transfer_caps = 28;
using Transfer_caps = std::array<L4Re::Util::Unique_cap<void>, Max_transfer_caps>;
using Reply_gates = std::array<L4::Cap<L4::Ipc_gate>, Max_transferred_fds>;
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
                std::shared_ptr<Process_family> const &family, Transferred_fds &files,
                Fd_transport transport, uint32_t remote_owner = 0,
                Reply_gates *reply_gates = nullptr);
}
