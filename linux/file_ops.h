#pragma once

#include <l4/sys/types.h>
#include <cerrno>
#include <cstdint>
#include <cstddef>
#include <string>
#include <memory>
#include <mutex>

namespace Capcomp {
struct Thread_state;
struct Address_space;

// address は仮決定。ロックを解放して準備した場合は公開直前に再検査する。
struct Map_request {
    uintptr_t address, hint;
    size_t size;
    uint64_t options, offset, revision;
    unsigned flags, open_flags;
    bool fixed, shared;
    long revalidate(Address_space &space);
};
struct File_description;
struct Registers;
struct Linux_stat;
class Readiness_source;

// モジュールが所有する open ごとの状態。dup は同じファイル記述を参照する。
struct File_cap {
    unsigned module;
    l4_cap_idx_t cap;
    L4_cap_fpage_rights rights;
};
struct File_mapping {
    virtual ~File_mapping() = default;
    virtual long sync() = 0;
    // Return a fresh mapping capability for the child, or zero for a
    // private mapping that should follow the normal copy-on-write path.
    virtual uint32_t shared_protocol() const { return 0; }
    virtual long clone_view(l4_cap_idx_t) { return -EOPNOTSUPP; }
};
struct File_ops {
    // RTTI を使わず、実装を提供したモジュール内で型を照合する。
    explicit File_ops(void const *type = nullptr) : type(type) {}
    void const *const type;
    virtual ~File_ops() = default;
    // dupで実体が残っても、閉じたFD番号を待つ処理に再検査させる。
    virtual void descriptor_closed() {}
    virtual long socket_call(Thread_state &, Registers const &) { return -ENOTSOCK; }
    // 借用した cap を子にマップする。未対応の場合は CLOEXEC の番号だけを保持する。
    virtual long fork_cap(unsigned, File_cap &) const { return -EOPNOTSUPP; }
    // Delegation is opt-in. The protocol id is independent of module load order.
    struct Delegation {
        uint32_t protocol = 0;
        l4_cap_idx_t cap = L4_INVALID_CAP;
    } delegation;
    virtual long delegate(File_description &, l4_cap_idx_t) { return -EOPNOTSUPP; }
    virtual long chown(uint32_t, uint32_t) { return -EOPNOTSUPP; }
    virtual long stat(Linux_stat &) { return -ENOSYS; }
    virtual long mode() const { return 0020666; }
    virtual unsigned fs_type() const { return 0; }
    virtual long read(Thread_state &, Registers const &) { return -EBADF; }
    virtual long write(Thread_state &, Registers const &) { return -EBADF; }
    virtual long ioctl(Thread_state &, File_description &, Registers const &) { return -ENOTTY; }
    virtual long map(Thread_state &, Map_request) { return -ENODEV; }
    virtual Readiness_source *source() { return nullptr; }
    // 通知手段のないFDだけ、待機中にこの間隔で準備状態を再取得する。
    virtual int64_t poll_interval_ns() const { return 0; }
    // 独立したキューの状態を epoll から調べる場合の所有者。
    virtual std::mutex *event_mutex() { return nullptr; }
    virtual unsigned events() { return 0; }
};
}
