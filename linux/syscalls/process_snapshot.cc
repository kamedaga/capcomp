#include "process_snapshot.h"

namespace Capcomp {
namespace {
// 全フィールドを個別に atomic で転送し、前後の sequence で世代を揃える。
// padding や native のアドレスを共有領域へコピーしない。
template<bool Write>
void transfer(Process_snapshot &dst, Process_snapshot const &src)
{
    auto field = [](auto &out, auto const &in) {
        if constexpr (Write) __atomic_store_n(&out, in, __ATOMIC_RELAXED);
        else out = __atomic_load_n(&in, __ATOMIC_RELAXED);
    };
    field(dst.job.pid, src.job.pid);
    field(dst.job.group, src.job.group);
    field(dst.job.session, src.job.session);
    field(dst.job.state, src.job.state);
    field(dst.job.stop_signal, src.job.stop_signal);
    field(dst.job.stops, src.job.stops);
    field(dst.job.continues, src.job.continues);
    field(dst.view.kind, src.view.kind);
    field(dst.view.parent, src.view.parent);
    field(dst.view.instance, src.view.instance);
    field(dst.owner_instance, src.owner_instance);
    field(dst.uid.real, src.uid.real);
    field(dst.uid.effective, src.uid.effective);
    field(dst.uid.saved, src.uid.saved);
    field(dst.gid.real, src.gid.real);
    field(dst.gid.effective, src.gid.effective);
    field(dst.gid.saved, src.gid.saved);
    for (size_t i = 0; i < dst.comm.size(); ++i) field(dst.comm[i], src.comm[i]);
}
}

void Family_events::Slot::publish(Process_snapshot const &info)
{
    __atomic_add_fetch(&sequence, 1, __ATOMIC_ACQ_REL);
    transfer<true>(value, info);
    __atomic_add_fetch(&sequence, 1, __ATOMIC_RELEASE);
}

Process_snapshot Family_events::Slot::snapshot() const
{
    Process_snapshot result;
    for (;;) {
        unsigned before = __atomic_load_n(&sequence, __ATOMIC_ACQUIRE);
        if (before & 1) continue;
        transfer<false>(result, value);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (before == __atomic_load_n(&sequence, __ATOMIC_RELAXED)) return result;
    }
}

Process_snapshot Family_events::process(uint32_t pid) const
{
    auto slot = table.find(pid);
    if (!slot) return {};
    auto info = slot->snapshot();
    if (info.job.pid != pid || info.view.kind == Process_view::Thread) return {};
    return info;
}

Process_view Family_events::lookup(uint32_t id) const
{
    auto slot = table.find(id);
    if (!slot) return {};
    auto info = slot->snapshot();
    if (info.view.kind == Process_view::Thread) {
        auto owner = process(info.view.parent).view;
        if (!owner.live() || owner.instance != info.owner_instance ||
            slot->snapshot().view.instance != info.view.instance) return {};
    }
    return info.view;
}
}
