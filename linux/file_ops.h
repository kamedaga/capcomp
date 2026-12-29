#pragma once

#include <l4/sys/types.h>
#include <cerrno>
#include <cstdint>
#include <cstddef>
#include <string>
#include <memory>

namespace Capcomp {
struct Thread_state;
struct Registers;
class Readiness_source;

// モジュールが所有する open ごとの状態。dup は同じファイル記述を参照する。
struct File_cap {
    unsigned module;
    l4_cap_idx_t cap;
    L4_cap_fpage_rights rights;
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
    virtual long mode() const { return 0020666; }
    virtual unsigned fs_type() const { return 0; }
    virtual long read(Thread_state &, Registers const &) { return -EBADF; }
    virtual long write(Thread_state &, Registers const &) { return -EBADF; }
    virtual long ioctl(Thread_state &, Registers const &) { return -ENOTTY; }
    virtual long map(Thread_state &, uintptr_t, size_t, unsigned, bool, uint64_t) { return -ENODEV; }
    virtual Readiness_source *source() { return nullptr; }
    // 通知手段のないFDだけ、待機中にこの間隔で準備状態を再取得する。
    virtual int64_t poll_interval_ns() const { return 0; }
    virtual unsigned events() { return 0; }
};
}
