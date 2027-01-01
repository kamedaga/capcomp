#include "../resources.h"
#include "control.h"
#include <l4/re/env>
#include <l4/sys/ipc.h>
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
constexpr long Signal_protocol = 0x5a4b;
enum Operation : unsigned {
    Grant, Cancel, Send, Take, Change_uid, Change_gid, Change_name,
};
constexpr unsigned Kill = 9, Continue = 18, First_stop = 19, Last_stop = 22;
constexpr uint64_t bit(unsigned sig) { return uint64_t(1) << (sig - 1); }
constexpr uint64_t Stop_mask = bit(19) | bit(20) | bit(21) | bit(22);
constexpr unsigned Request_words = 6, Reply_words = 5;

}

Signal_routes::Route *Signal_routes::reserve(uint32_t pid)
{
    if (!pid || pid >= Id_limit || routes.count(pid) || !events->table.find(pid)) return nullptr;
    auto &route = routes[pid];
    route.info.job.pid = pid;
    route.info.view.instance = next_instance++;
    return &route;
}

bool Signal_routes::reserved_by(uint32_t pid, uint32_t parent) const
{
    auto it = routes.find(pid);
    return it != routes.end() && !it->second.slot && it->second.creator == parent;
}

void Signal_routes::publish_view(uint32_t pid, Process_view view)
{
    auto it = routes.find(pid);
    if (it == routes.end()) fail("Missing process route");
    auto &route = it->second;
    // 未起動の子は私有の予約だけを持ち、起動確認後に初めて公開する。
    if (!route.slot) {
        route.slot = &events->table.at(pid);
    }
    view.instance = route.info.view.instance;
    route.info.view = view;
    route.publish();
}

void Signal_routes::add_thread(uint32_t tid, uint32_t pid)
{
    Process_snapshot info{};
    info.view = {Process_view::Thread, pid, next_instance++};
    info.owner_instance = events->process(pid).view.instance;
    events->table.at(tid).publish(info);
}

void Signal_routes::publish_job(Job_record const &job)
{
    auto it = routes.find(job.pid);
    if (it == routes.end()) fail("Missing job route");
    it->second.info.job = job;
    if (it->second.slot) it->second.publish();
}

void Signal_routes::initialize(Family_events &page, Process_state const &root, Job_record const &job)
{
    events = &page;
    auto route = reserve(root.pid);
    if (!route) fail("Cannot initialize signal route");
    route->uid = root.identity.uid;
    route->info.job = job;
    route->info.uid = root.identity.uid;
    route->info.gid = root.identity.gid;
    if (!root.threads.empty()) route->info.comm = root.threads.front()->comm;
    publish_view(root.pid, {Process_view::Root, root.external_parent_pid});
}

void Signal_routes::revoke(uint32_t pid)
{
    auto it = routes.find(pid);
    if (it == routes.end()) return;
    // 実行終了時に gate と配送待ちを破棄し、回収まで公開情報を残す。
    it->second.gate.reset();
    it->second.pending.clear();
}

void Signal_routes::remove(uint32_t pid)
{
    auto it = routes.find(pid);
    if (it == routes.end()) return;
    if (auto slot = it->second.slot) {
        slot->publish({});
    }
    routes.erase(it);
}

void Signal_routes::drop_thread(uint32_t tid)
{
    events->table.at(tid).publish({});
    for (auto &entry : routes) {
        auto &pending = entry.second.pending;
        pending.erase(pending.lower_bound(uint64_t(tid) << 8), pending.lower_bound(uint64_t(tid + 1) << 8));
    }
}

bool Signal_routes::Route::permits(Route const &to, unsigned signal) const
{
    if (this == &to || manager) return true;
    // Launcher が作ったアプリの権限は初期 UID 変更前から独立させる。
    if (scope || to.scope)
        return (scope && scope == to.scope) || to.creator_instance == info.view.instance;
    return !uid.effective || uid.real == to.uid.real || uid.real == to.uid.saved
        || uid.effective == to.uid.real || uid.effective == to.uid.saved
        || (signal == Continue && info.job.session == to.info.job.session);
}

long Signal_routes::deliver(Process_index const &index, Route const *source, int32_t target,
                            unsigned signal, uint32_t tid, uint32_t group, uint32_t session)
{
    if (signal > 64) return -EINVAL;
    if (tid) {
        auto thread = index.lookup(tid);
        uint32_t owner = thread.kind == Process_view::Thread ? thread.parent : thread.live() ? tid : 0;
        if (!owner || (target && uint32_t(target) != owner)) return -ESRCH;
        target = owner;
    } else if (target > 0) {
        auto view = index.lookup(target);
        if (view.kind == Process_view::Thread) target = view.parent;
    }
    bool found = false, allowed = false;
    for (auto &[pid, to] : routes) {
        if (target > 0 && uint32_t(target) != pid) continue;
        if (target == 0 && to.info.job.group != group) continue;
        if (target == -1 && (pid == 1 || (source && pid == source->info.job.pid))) continue;
        if (target < -1 && to.info.job.group != uint64_t(-int64_t(target))) continue;
        if ((session && to.info.job.session != session) || !index.lookup(pid).live()) continue;
        found = true;
        if (source && !source->permits(to, signal)) continue;
        allowed = true;
        if (!signal) continue;
        if (signal == Continue || (signal >= First_stop && signal <= Last_stop)) {
            uint64_t cancel = signal == Continue ? Stop_mask : bit(Continue);
            for (auto i = to.pending.begin(); i != to.pending.end();) {
                if (bit(i->first & 255) & cancel) i = to.pending.erase(i);
                else ++i;
            }
        }
        uint32_t directed = signal == Kill || signal == Continue || signal == First_stop ? 0 : tid;
        Route::Source info{source ? source->info.job.pid : 0, source ? source->uid.real : 0,
                           source ? (tid ? -6 : 0) : 128}; // SI_TKILL, SI_USER, SI_KERNEL
        if (!to.pending.emplace((uint64_t(directed) << 8) | signal, info).second) continue;
        __atomic_add_fetch(&events->table.at(pid).notifications, 1, __ATOMIC_RELEASE);
    }
    return allowed ? 0 : found ? -EPERM : -ESRCH;
}

// 端末制御が確定した配送先だけを使う。ゲストが宛先を指定する操作は公開しない。
void Signal_routes::terminal(Process_index const &index, unsigned signal, uint32_t group, uint32_t session)
{
    if (group && session) deliver(index, nullptr, 0, signal, 0, group, session);
}

long Signal_routes::dispatch(Process_index const &index, uint32_t sender, l4_umword_t const *in,
                             l4_umword_t *out, L4::Cap<L4::Ipc_gate> &grant)
{
    auto it = routes.find(sender);
    if (it == routes.end() || !index.lookup(sender).live()) return -ESRCH;
    auto &from = it->second;
    uint32_t id = in[1];
    switch (in[0]) {
    case Grant: {
        bool new_task = in[2] & 1;
        auto policy = Signal_grant(in[2] >> 1);
        if (in[1] != id || id < 2 || id >= Id_limit || in[3] > UINT32_MAX
            || (in[2] >> 1) > unsigned(Signal_grant::Manager))
            return -EINVAL;
        if (policy != Signal_grant::Inherit && !new_task) return -EPERM;
        if (policy == Signal_grant::Manager && from.creator) return -EPERM;
        if (index.lookup(id).kind != Process_view::Missing) return -EAGAIN;
        auto child = reserve(id);
        if (!child) return -EAGAIN;
        child->creator = sender;
        child->creator_instance = from.info.view.instance;
        if (policy == Signal_grant::Inherit) {
            child->uid = from.uid;
            child->scope = from.scope;
        } else {
            child->scope = child->info.view.instance;
            child->manager = policy == Signal_grant::Manager;
            uint32_t uid = in[3];
            child->uid = {uid, uid, uid};
        }
        if (new_task || from.gate.is_valid()) {
            child->gate = L4Re::Util::make_unique_del_cap<L4::Ipc_gate>();
            if (!child->gate.is_valid()
                || l4_error(resource_caps().kernel->create_gate(child->gate.get(), child_receiver(),
                              Label | (uintptr_t(id) << 2))) < 0) {
                remove(id);
                return -ENOMEM;
            }
            grant = child->gate.get();
        }
        child->info.uid = from.info.uid;
        child->info.gid = from.info.gid;
        std::memcpy(child->info.comm.data(), in + 4, child->info.comm.size());
        child->info.comm.back() = 0;
        return 0;
    }
    case Cancel: {
        auto child = routes.find(id);
        if (child == routes.end() || child->second.creator != sender
            || index.lookup(id).kind != Process_view::Missing) return -EPERM;
        remove(id);
        return 0;
    }
    case Send:
        if (in[2] > 64 || in[3] >= Id_limit) return -EINVAL;
        return deliver(index, &from, int32_t(id), in[2], in[3], from.info.job.group, 0);
    case Take:
        if (!from.pending.empty()) {
            auto first = from.pending.begin();
            out[1] = first->first;
            out[2] = (uint64_t(first->second.uid) << 32) | first->second.pid;
            out[3] = first->second.code;
            from.pending.erase(first);
            out[4] = !from.pending.empty();
        }
        return 0;
    case Change_name:
        std::memcpy(from.info.comm.data(), in + 4, from.info.comm.size());
        from.info.comm.back() = 0;
        from.publish();
        return 0;
    case Change_gid:
    case Change_uid: {
        if (in[1] >= UINT32_MAX || in[2] >= UINT32_MAX || in[3] >= UINT32_MAX) return -EINVAL;
        Ids next{id, uint32_t(in[2]), uint32_t(in[3])};
        auto &current = in[0] == Change_gid ? from.info.gid : from.info.uid;
        if (!from.scope && from.uid.effective
            && (!current.contains(next.real) || !current.contains(next.effective)
                || !current.contains(next.saved))) return -EPERM;
        current = next;
        // Android の表示用 UID は特殊化時に更新する。配送権限は Launcher が決める。
        if (in[0] == Change_uid && !from.scope) from.uid = next;
        from.publish();
        return 0;
    }
    default: return -EINVAL;
    }
}

void Signal_routes::reply(Process_index const &index, uint32_t sender, l4_msgtag_t tag,
                          l4_umword_t const *words)
{
    l4_umword_t out[Reply_words]{};
    L4::Cap<L4::Ipc_gate> grant;
    long result = -EINVAL;
    if (l4_msgtag_label(tag) == Signal_protocol && l4_msgtag_words(tag) == Request_words
        && !l4_msgtag_items(tag))
        result = dispatch(index, sender, words, out, grant);
    out[0] = result;
    auto mr = l4_utcb_mr()->mr;
    std::memcpy(mr, out, sizeof(out));
    if (grant.is_valid()) {
        mr[Reply_words] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
        mr[Reply_words + 1] = grant.fpage(L4_CAP_FPAGE_R).raw;
    }
    l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, Reply_words, grant.is_valid(), 0), L4_IPC_NEVER);
}

long Signal_routes::call(Process_state const &sender, unsigned op, uint64_t a, uint64_t b,
                         uint64_t c, Signal_endpoint *endpoint, l4_umword_t *reply,
                         std::array<char, 16> const *comm)
{
    l4_umword_t in[Request_words]{op, a, b, c};
    if (comm) std::memcpy(in + 4, comm->data(), comm->size());
    l4_umword_t out[Reply_words]{};
    auto &index = *sender.process_index;
    if (index.is_root()) {
        L4::Cap<L4::Ipc_gate> grant;
        long result = index.signals().dispatch(index, sender.pid, in, out, grant);
        if (endpoint) endpoint->gate = grant;
        if (reply) std::memcpy(reply, out, sizeof(out));
        return result;
    }

    // 送信元は gate の label で決まる。PID を送信者として引数に含めない。
    if (!sender.signal_endpoint) return -EPERM;
    auto gate = sender.signal_endpoint->gate;
    if (!gate.is_valid()) return -EPERM;
    if (endpoint) {
        endpoint->received = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
        if (!endpoint->received.is_valid()) return -ENOMEM;
    }
    auto br = l4_utcb_br();
    br->bdr = 0;
    br->br[0] = endpoint ? endpoint->received.get().cap() | L4_RCV_ITEM_SINGLE_CAP : 0;
    br->br[1] = 0;
    auto mr = l4_utcb_mr()->mr;
    std::memcpy(mr, in, sizeof(in));
    auto tag = l4_ipc_call(gate.cap(), l4_utcb(), l4_msgtag(Signal_protocol, Request_words, 0, 0), L4_IPC_NEVER);
    br->br[0] = 0;
    if (l4_msgtag_has_error(tag) || l4_msgtag_words(tag) != Reply_words) return -EIO;
    if (long(mr[0]) < 0) return long(mr[0]);
    if (endpoint) {
        if (l4_msgtag_items(tag) != 1) return -EIO;
        endpoint->gate = endpoint->received.get();
    }
    if (reply) std::memcpy(reply, mr, sizeof(out));
    return long(mr[0]);
}

long grant_signals(Thread_state &parent, uint32_t pid, Signal_endpoint &endpoint,
                   bool new_task, Signal_grant grant, uint32_t uid)
{
    return Signal_routes::call(*parent.process, Grant, pid, (uint64_t(grant) << 1) | new_task,
                               uid, &endpoint, nullptr, &parent.comm);
}

void cancel_signals(Process_state &parent, uint32_t pid)
{
    Signal_routes::call(parent, Cancel, pid);
}

void publish_identity(Process_state &process, bool group)
{
    auto ids = group ? process.identity.gid : process.identity.uid;
    long err = Signal_routes::call(process, group ? Change_gid : Change_uid,
                                   ids.real, ids.effective, ids.saved);
    if (err < 0) fail("Cannot publish process credentials", err);
}

void publish_comm(Thread_state const &thread)
{
    auto &process = *thread.process;
    if (thread.tid != process.pid || !process.process_index) return;
    long err = Signal_routes::call(process, Change_name, 0, 0, 0, nullptr, nullptr, &thread.comm);
    if (err < 0) fail("Cannot publish process name", err);
}

uint64_t receive_signals(Process_state &process)
{
    auto generation = process.process_index->events().generation(process.pid);
    if (generation == process.observed_signal_generation) return 0;
    // 読み取り中に届いた分は次の世代で再確認する。
    process.observed_signal_generation = generation;
    uint64_t pending = 0;
    bool directed = false;
    l4_umword_t out[Reply_words];
    do {
        long result = Signal_routes::call(process, Take, 0, 0, 0, nullptr, out);
        if (result < 0) fail("Cannot receive signals", result);
        if (!out[1]) break;
        unsigned signal = out[1] & 255;
        uint32_t tid = out[1] >> 8;
        Signal_source source{uint32_t(out[2]), uint32_t(out[2] >> 32), int32_t(out[3])};
        if (!tid) {
            if (!((process.pending_signals | pending) & bit(signal)))
                process.signal_sources[signal] = source;
            pending |= bit(signal);
        } else {
            for (auto thread : process.threads)
                if (!thread->exited() && thread->tid == tid) {
                    if (!(thread->pending_signals & bit(signal))) thread->signal_sources[signal] = source;
                    thread->pending_signals |= bit(signal);
                    thread->refresh_id_cache();
                    directed = true;
                    break;
                }
        }
    } while (out[4]);
    if (directed) notify_control_change();
    if (process.stop_reported && (pending & (bit(Kill) | bit(Continue)))) {
        report_resume(process, pending & bit(Continue));
    }
    return pending;
}

long send_signal(Thread_state &thread, Registers const &r)
{
    constexpr unsigned Tkill = 200, Tgkill = 234;
    bool directed = r.rax == Tkill || r.rax == Tgkill;
    uint32_t signal = r.rax == Tgkill ? r.rdx : r.rsi;
    int32_t target = r.rax == Tkill ? 0 : int32_t(r.rdi);
    uint32_t tid = !directed ? 0 : r.rax == Tgkill ? r.rsi : r.rdi;
    if (signal > 64 || (directed && int32_t(tid) <= 0) || (r.rax == Tgkill && target <= 0))
        return -EINVAL;
    if (tid >= Id_limit) return -ESRCH;
    auto &process = *thread.process;
    if (long error = ensure_process_index(process)) return error;
    return Signal_routes::call(process, Send, uint32_t(target), signal, tid);
}
}
