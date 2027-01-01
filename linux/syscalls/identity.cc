#include "control.h"
#include "../guest.h"
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
// ゲストのcapability集合はL4のCapabilityと独立してスレッドごとに管理する。
static long linux_caps(Thread_state &thread, Registers const &r, bool set)
{
    auto &space = *thread.process->address_space;
    uint32_t header[2];
    if (!space.readable(r.rdi, sizeof(header)))
        return -EFAULT;
    std::memcpy(header, reinterpret_cast<void const *>(r.rdi), sizeof(header));
    if (header[0] != 0x20080522 && header[0] != 0x20071026 && header[0] != 0x19980330) {
        if (!space.writable(r.rdi, sizeof(uint32_t)))
            return -EFAULT;
        uint32_t version = 0x20080522;
        std::memcpy(reinterpret_cast<void *>(r.rdi), &version, sizeof(version));
        return !set && !r.rsi ? 0 : -EINVAL;
    }
    if (header[1] && header[1] != thread.tid)
        return set ? -EPERM : -ESRCH;
    if (!set && !r.rsi)
        return 0;
    size_t size = header[0] == 0x19980330 ? 12 : 24;
    constexpr uint32_t Block_suspend = 1U << (36 - 32);
    uint32_t bits[6]{};
    auto &cap = thread.suspend;
    if (set) {
        if (!space.readable(r.rsi, size)) return -EFAULT;
        std::memcpy(bits, reinterpret_cast<void const *>(r.rsi), size);
        if (bits[0] || bits[1] || bits[2] || ((bits[3] | bits[4] | bits[5]) & ~Block_suspend)
            || (bits[3] & ~bits[4]) || (bits[4] && !cap.permitted)
            || (bits[5] && !cap.permitted && !cap.inheritable))
            return -EPERM;
        cap = {bool(bits[3]), bool(bits[4]), bool(bits[5])};
        return 0;
    }
    if (!space.writable(r.rsi, size)) return -EFAULT;
    bits[3] = cap.effective ? Block_suspend : 0;
    bits[4] = cap.permitted ? Block_suspend : 0;
    bits[5] = cap.inheritable ? Block_suspend : 0;
    std::memcpy(reinterpret_cast<void *>(r.rsi), bits, size);
    return 0;
}

long supplementary_groups(Process_state &process, Registers const &r)
{
    auto &identity = process.identity;
    // 補助グループはLinux側の属性。L4ReのCapabilityは追加しない。
    bool set = r.rax == 116;
    uint32_t n = r.rdi;
    if (set && identity.uid.effective != 0)
        return -EPERM;
    if (!set && !n)
        return identity.group_count;
    if (set ? n > std::size(identity.groups) : int32_t(n) < int32_t(identity.group_count))
        return -EINVAL;
    auto &space = *process.address_space;
    auto bytes = (set ? n : identity.group_count) * sizeof(uint32_t);
    if (bytes) {
        Guest_access access(space);
        if (set ? !space.readable(r.rsi, bytes) : !space.writable(r.rsi, bytes))
            return -EFAULT;
        auto buffer = reinterpret_cast<uint32_t *>(r.rsi);
        if (set) {
            if (std::find(buffer, buffer + n, UINT32_MAX) != buffer + n)
                return -EINVAL;
            std::memcpy(identity.groups, buffer, bytes);
            std::sort(identity.groups, identity.groups + n);
        } else
            std::memcpy(buffer, identity.groups, bytes);
    }
    if (set) identity.group_count = n;
    return set ? 0 : identity.group_count;
}
}

long prepare_id_change(Guest_identity const &identity, Registers const &r, Id_change &change)
{
    bool group = r.rax == 106 || r.rax == 114 || r.rax == 119;
    auto const &ids = group ? identity.gid : identity.uid;
    bool privileged = identity.uid.effective == 0;
    uint32_t real = r.rdi, effective = r.rsi, saved = r.rdx;
    constexpr uint32_t keep = UINT32_MAX;
    if (r.rax == 105 || r.rax == 106) {
        if (real == keep)
            return -EINVAL;
        effective = real;
        if (privileged)
            saved = real;
        else {
            if (real != ids.real && real != ids.saved)
                return -EPERM;
            real = saved = keep;
        }
    } else if (r.rax == 113 || r.rax == 114) {
        if (!privileged && real != keep && real != ids.real && real != ids.effective)
            return -EPERM;
        saved = real != keep || (effective != keep && effective != ids.real)
              ? (effective == keep ? ids.effective : effective) : keep;
    }
    Ids next{real == keep ? ids.real : real, effective == keep ? ids.effective : effective,
             saved == keep ? ids.saved : saved};
    if (!privileged && (!ids.contains(next.real) || !ids.contains(next.effective) || !ids.contains(next.saved)))
        return -EPERM;
    change = {group, next};
    return 0;
}

void commit_id_change(Thread_state &thread, Id_change const &change)
{
    auto &identity = thread.process->identity;
    auto const &[group, next] = change;
    auto &ids = group ? identity.gid : identity.uid;
    if (!group) {
        // 実効UIDだけを一時的に下げても、保存UIDが0ならpermittedは失わない。
        auto &cap = thread.suspend;
        if (ids.contains(0) && !next.contains(0) && !identity.keep_caps)
            cap.effective = cap.permitted = false;
        if (!ids.effective && next.effective)
            cap.effective = false;
        else if (ids.effective && !next.effective)
            cap.effective = cap.permitted;
    }
    if (ids.effective != next.effective)
        identity.dumpable = false;
    ids = next;
    auto &process = *thread.process;
    if (process.family) {
        Family_lock lock(*process.family);
        if (auto record = find_record(lock.get(), process.pid))
            (group ? record->gid : record->uid) = next;
    }
}

long identity_call(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto const &identity = process.identity;
    switch (r.rax) {
    case 125: case 126:
        return linux_caps(thread, r, r.rax == 126);
    case 115: case 116:
        return supplementary_groups(process, r);
    case 105: case 106: case 113: case 114: case 117: case 119: {
        Id_change change;
        long result = prepare_id_change(identity, r, change);
        if (result < 0) return result;
        commit_id_change(thread, change);
        return 0;
    }
    }
    auto const &ids = (r.rax == 104 || r.rax == 108 || r.rax == 120) ? identity.gid : identity.uid;
    if (r.rax == 102 || r.rax == 104)
        return ids.real;
    if (r.rax == 107 || r.rax == 108)
        return ids.effective;
    if (r.rax == 118 || r.rax == 120) {
        auto &space = *process.address_space;
        Guest_access access(space);
        for (auto pointer : {r.rdi, r.rsi, r.rdx})
            if (!space.writable(pointer, 4))
                return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rdi), &ids.real, 4);
        std::memcpy(reinterpret_cast<void *>(r.rsi), &ids.effective, 4);
        std::memcpy(reinterpret_cast<void *>(r.rdx), &ids.saved, 4);
        return 0;
    }
    return -ENOSYS;
}
}
