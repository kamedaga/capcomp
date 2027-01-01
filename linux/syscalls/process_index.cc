#include "../resources.h"
#include "process_index.h"
#include "../task.h"
#include <l4/sys/ipc.h>
#include <l4/re/env>
#include <l4/sys/task>
#include <cerrno>

namespace Capcomp {
namespace {
constexpr size_t Table_offset = offsetof(Family_events, table);
constexpr size_t Event_bytes = Table_offset + Family_events::Table::Bytes;
constexpr long Index_protocol = 0x5a4a;
}

Process_view published_process(Thread_state const &thread, uint32_t id)
{
    auto const &index = thread.process->process_index;
    return index ? index->events().lookup(id) : Process_view{};
}

Process_view Process_index::Entry::read() const
{
    if (view.kind != Process_view::Missing) return view;
    auto record = child.lock();
    if (!record || !record->ready() || record->phase == Child_task::Reaped) return {};
    return {record->exited() ? Process_view::Zombie : Process_view::Running, record->parent_pid()};
}

long Process_index::start_root(Process_state const &process)
{
    auto memory = resource_caps().process;
    if (!memory.is_valid()) memory = process.address_space->memory;
    if (!memory.is_valid()) return -EACCES;
    if (publication.allocate_sparse(Event_bytes, sizeof(Family_events), memory) < 0) return -ENOMEM;
    auto &events = *new (publication.data) Family_events{};
    local = std::make_unique<Owner>();
    auto pid = process.pid, parent = process.external_parent_pid;
    local->entries.emplace(pid, Entry{0, {Process_view::Root, parent}, {}});
    if (events.table.ensure(pid, publication.cap.get(), Table_offset) < 0) return -ENOMEM;
    local->signals.initialize(events, process, local->jobs.initialize(events, pid, parent));
    return 0;
}

long Process_index::grant_reader(Native_task &child, L4::Cap<L4::Thread> receiver) const
{
    // 直下の子にだけ新しい系統を割り当てる。孫へも同じ R 権限で引き継ぐ。
    auto endpoint = gate;
    if (is_root()) {
        child.index_gate = L4Re::Util::make_unique_del_cap<L4::Ipc_gate>();
        if (!child.index_gate.is_valid()) return -ENOMEM;
        endpoint = child.index_gate.get();
        auto label = Label | (uintptr_t(child.pid) << 2);
        long result = l4_error(resource_caps().kernel->create_gate(endpoint, receiver, label));
        if (result < 0) return result;
    }
    long result = child.add_named("capcomp_index", endpoint, L4_CAP_FPAGE_R);
    if (result < 0) return result;
    return child.add_named("capcomp_events", publication.cap.get(), L4_CAP_FPAGE_R);
}

long Process_index::attach_reader()
{
    auto env = L4Re::Env::env();
    gate = env->get_cap<L4::Ipc_gate>("capcomp_index");
    auto source = env->get_cap<L4Re::Dataspace>("capcomp_events");
    if (!gate.is_valid() || !source.is_valid()) return -ENOENT;
    if (!publication.cap.is_valid()) return -ENOMEM;
    auto task = env->task();
    auto reader = publication.cap.get();
    long result = l4_error(task->map(task, source.fpage(L4_CAP_FPAGE_R), reader.snd_base()));
    if (result < 0) return result;
    // 自分で作った複製だけでなく、起動時に受け取った slot 自体が R 限定であることを確認する。
    if (l4_error(task->cap_equal(source, reader)) <= 0) return -EACCES;
    return publication.attach_sparse(Event_bytes, L4Re::Rm::F::R);
}

long Process_index::reserve(uint32_t branch, Id_kind kind, uint32_t requested)
{
    auto busy = [&](uint32_t id) {
        return local->entries.count(id) || local->tasks.count(id) ||
               local->reservations.count(id) || local->jobs.references(id);
    };
    if (requested && (requested < 2 || requested >= Id_limit || busy(requested))) return -EAGAIN;
    long id = requested ? long(requested) : local->ids.allocate(busy);
    if (id < 0) return id;
    auto &page = *reinterpret_cast<Family_events *>(publication.data);
    if (page.table.ensure(id, publication.cap.get(), Table_offset) < 0) return -ENOMEM;
    local->reservations.emplace(id, branch);
    if (kind == Id_kind::Task) local->tasks.emplace(id, branch);
    return id;
}

long Process_index::allocate_id(Id_kind kind, uint32_t requested)
{
    if (is_root()) return reserve(0, kind, requested);
    call(Allocate_id, requested, uint32_t(kind));
    return long(l4_utcb_mr()->mr[0]);
}

void Process_index::start(std::shared_ptr<Child_task> const &child)
{
    if (!is_root()) {
        report(Start, child->pid, child->parent_pid());
        return;
    }
    local->reservations.erase(child->pid);
    if (!local->entries.emplace(child->pid, Entry{0, {}, child}).second)
        fail("Conflicting child identity");
    local->signals.publish_job(local->jobs.start(child->pid, child->parent_pid()));
    local->signals.publish_view(child->pid, lookup(child->pid));
}

bool Process_index::adopt(std::shared_ptr<Child_task> const &child)
{
    if (!is_root()) return false;
    // 同じ Task 内での付け替えは同一の記録を維持する。転送された養子は登録元を照合する。
    auto it = local->entries.find(child->pid);
    if (it == local->entries.end()) return false;
    auto &entry = it->second;
    if (!child->forwarded_by) {
        if (entry.child.lock() != child) return false;
    } else {
        if (entry.branch != child->forwarded_by
            || entry.view.kind != (child->exited() ? Process_view::Zombie : Process_view::Running))
            return false;
        entry.view = {};
        entry.child = child;
    }
    local->signals.publish_view(child->pid, entry.read());
    return true;
}

void Process_index::exit(uint32_t pid)
{
    if (!is_root()) report(Exit, pid);
    else {
        local->signals.revoke(pid);
        auto it = local->entries.find(pid);
        if (it != local->entries.end() && it->second.view.kind == Process_view::Root)
            it->second.view.kind = Process_view::Zombie;
        // 直接の子の終了状態は Child_task 自体が保持する。
        if (it != local->entries.end()) local->signals.publish_view(pid, it->second.read());
    }
}

void Process_index::reap(uint32_t pid)
{
    if (!is_root()) report(Reap, pid);
    else {
        local->jobs.reap(pid);
        local->signals.remove(pid);
        local->entries.erase(pid);
    }
}

void Process_index::drop_branch(uint32_t pid)
{
    if (!is_root()) return;
    for (auto table : {&local->tasks, &local->reservations}) {
        for (auto it = table->begin(); it != table->end();) {
            if (it->second == pid) it = table->erase(it);
            else ++it;
        }
    }
    for (auto it = local->entries.begin(); it != local->entries.end();) {
        if (it->second.branch == pid && it->second.view.kind != Process_view::Missing) {
            if (it->second.view.kind == Process_view::Thread) local->signals.drop_thread(it->first);
            else {
                local->jobs.reap(it->first);
                local->signals.remove(it->first);
            }
            it = local->entries.erase(it);
        } else ++it;
    }
}

bool Process_index::update(uint32_t branch, Operation op, uint32_t id, uint32_t parent)
{
    if (id < 2 || id >= Id_limit) return false;
    auto it = local->entries.find(id);
    auto reservation = local->reservations.find(id);
    if (op == Release_id) {
        if (reservation != local->reservations.end() && reservation->second == branch)
            local->reservations.erase(reservation);
        auto task = local->tasks.find(id);
        if (task != local->tasks.end() && task->second == branch) local->tasks.erase(task);
        return true;
    }
    if (op == Start || op == Add_thread) {
        if (reservation == local->reservations.end() || reservation->second != branch) return false;
        if (it != local->entries.end()) return false;
        auto owner = local->entries.find(parent);
        if (owner == local->entries.end() || !owner->second.read().live()) return false;
        // 初代の子には、対応する gate の下で生成された子孫だけを登録させる。
        if (branch && branch != parent && owner->second.branch != branch) return false;
        if (op == Start && !local->signals.reserved_by(id, parent)) return false;
        local->reservations.erase(reservation);
        auto kind = op == Start ? Process_view::Running : Process_view::Thread;
        local->entries.emplace(id, Entry{branch, {kind, parent}, {}});
        if (op == Add_thread) local->signals.add_thread(id, parent);
        else {
            local->signals.publish_job(local->jobs.start(id, parent));
            local->signals.publish_view(id, {kind, parent});
        }
        return true;
    }
    if (it == local->entries.end() || it->second.branch != branch) return false;
    auto &kind = it->second.view.kind;
    if (op == Exit && kind == Process_view::Running) {
        local->signals.revoke(id);
        kind = Process_view::Zombie;
        local->signals.publish_view(id, it->second.view);
        return true;
    }
    if ((op == Reap && kind == Process_view::Zombie)
        || (op == Drop_thread && kind == Process_view::Thread)) {
        if (op == Reap) {
            local->jobs.reap(id);
            local->signals.remove(id);
        } else local->signals.drop_thread(id);
        local->entries.erase(it);
        return true;
    }
    return false;
}

void Process_index::call(Operation op, uint32_t id, uint32_t parent) const
{
    auto mr = l4_utcb_mr()->mr;
    mr[0] = op;
    mr[1] = id;
    mr[2] = parent;
    auto tag = l4_ipc_call(gate.cap(), l4_utcb(), l4_msgtag(Index_protocol, 3, 0, 0), L4_IPC_NEVER);
    if (l4_msgtag_has_error(tag) || l4_msgtag_words(tag) != 1)
        fail("Cannot update process index");
}

void Process_index::report(Operation op, uint32_t id, uint32_t parent)
{
    if (is_root()) {
        if (!update(0, op, id, parent)) fail("Invalid local process event");
        return;
    }
    call(op, id, parent);
    if (!l4_utcb_mr()->mr[0]) fail("Invalid process event");
}

Process_view Process_index::lookup(uint32_t id) const
{
    if (!id || id >= Id_limit) return {};
    if (!is_root()) return events().lookup(id);
    auto it = local->entries.find(id);
    return it == local->entries.end() ? Process_view{} : it->second.read();
}

void Process_index::reply(uint32_t branch, l4_msgtag_t tag, l4_umword_t const *words)
{
    auto mr = l4_utcb_mr()->mr;
    bool valid = is_root() && l4_msgtag_label(tag) == Index_protocol
        && l4_msgtag_words(tag) == 3 && !l4_msgtag_items(tag)
        && words[1] < Id_limit && words[2] < Id_limit;
    long result = valid && ((words[0] >= Start && words[0] <= Drop_thread) || words[0] == Release_id)
        && update(branch, Operation(words[0]), words[1], words[2]);
    if (valid && words[0] == Allocate_id)
        result = words[2] <= unsigned(Id_kind::Thread)
            ? reserve(branch, Id_kind(words[2]), words[1]) : -EINVAL;
    mr[0] = result;
    l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, 1, 0, 0), L4_IPC_NEVER);
}
}
