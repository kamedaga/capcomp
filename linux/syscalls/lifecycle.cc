#include "../resources.h"
#include "lifecycle.h"
#include "identity.h"
#include "control.h"
#include <l4/re/env>
#include <l4/re/protocols.h>
#include <l4/sys/ipc.h>
#include <l4/sys/utcb.h>
#include <pthread-l4.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace Capcomp {
namespace {
constexpr unsigned Signal_child = 17;
constexpr unsigned Signal_continue = 18;
constexpr uint64_t Child_signal_bit = uint64_t(1) << (Signal_child - 1);
constexpr uint64_t Ignore_handler = 1;
constexpr uint64_t No_child_wait = 2;
constexpr int Exit_code_normal = 1;
constexpr int Exit_code_signal = 2;
constexpr int Exit_code_stopped = 5;
constexpr int Exit_code_continued = 6;

// wait 後も子孫への資源供給が終わるまで native Task の参照を保持する。
std::vector<std::shared_ptr<Child_task>> watched;
pthread_t receiver_id;
L4::Cap<L4::Thread> receiver_cap;
bool receiver_started = false;
bool receiver_stopping = false;
std::weak_ptr<Process_state> native_process;

void send_up(long protocol, l4_umword_t const *words, unsigned count)
{
    if (count)
        std::memcpy(l4_utcb_mr()->mr, words, count * sizeof(*words));
    auto tag = l4_ipc_call(L4Re::Env::env()->parent().cap(), l4_utcb(),
                          l4_msgtag(protocol, count, 0, 0), L4_IPC_NEVER);
    if (l4_msgtag_has_error(tag))
        fail("Cannot forward a process lifecycle event");
}

void notify_exit(Process_state &parent, Child_task &child);

void adopt(std::shared_ptr<Child_task> const &child)
{
    // clone の終了シグナルによらず init の通常の wait 対象へ移す。
    child->clone_child = false;
    child->adopted = true;
    child->parent.reset();
    auto root = native_process.lock();
    if (root && !root->fork_child) {
        if (find_child(*root, child->pid) || !root->process_index->adopt(child)) return;
        child->parent = root;
        root->children.push_back(child);
        if (child->exited())
            notify_exit(*root, *child);
        else
            root->child_events.notify();
    } else {
        // 旧親がすでに消費した停止・再開イベントを新しい親に再通知しない。
        l4_umword_t words[] = {child->pid, child->exited(), l4_umword_t(child->status),
                              l4_umword_t(child->termination_signal), child->group,
                              child->seen_stops, child->seen_continues};
        send_up(Adopt_protocol, words, std::size(words));
    }
    notify_control_change();
}

// 直接の子と、別 Task から引き継いだ子の終了を同じ経路で確定する。
void publish_exit(Child_task &child, int status, int signal, uint32_t group);

void forwarded_exit(uint32_t via, uint32_t pid, int status, int signal, uint32_t group)
{
    auto root = native_process.lock();
    if (root && !root->fork_child) {
        for (auto const &record : root->children) {
            if (record->pid == pid && record->forwarded_by == via) {
                auto child = record; // 自動回収で children から外れても保持する。
                publish_exit(*child, status, signal, group);
                break;
            }
        }
    } else {
        l4_umword_t words[] = {pid, l4_umword_t(status), l4_umword_t(signal), group};
        send_up(Forward_exit_protocol, words, std::size(words));
    }
}

// 同じ子から guest 終了と native 終了が届いても、wait 用の結果は一度だけ確定する。
void publish_exit(Child_task &child, int status, int signal, uint32_t group)
{
    if (child.phase == Child_task::Starting) {
        child.phase = Child_task::Failed;
        return;
    }
    if (child.phase != Child_task::Running) return;
    child.group = group;
    child.phase = Child_task::Zombie;
    child.status = status;
    child.termination_signal = signal;
    if (auto parent = child.parent.lock())
        notify_exit(*parent, child);
    else if (child.adopted)
        forwarded_exit(0, child.pid, status, signal, child.group);
}

void complete_child(Child_task &child, Family_events const &events, int status, int signal)
{
    uint32_t group = child.group;
    if (child.phase == Child_task::Running) {
        auto job = events.read(child.pid);
        if (job.pid) group = job.group;
    }
    publish_exit(child, status, signal, group);
}

std::shared_ptr<Child_task> find_notifying_child(l4_umword_t label)
{
    for (auto const &child : watched)
        if ((uintptr_t(child->pid) << 2) == (label & ~uintptr_t(3)))
            return child;
    return {};
}

void remember_file_faults(Child_task &child, l4_umword_t const *words, unsigned count)
{
    if (!words[0]) {
        child.file_faults.clear();
        return;
    }
    constexpr unsigned Words_per_range = 3;
    if (words[0] != 1 || (count - 1) % Words_per_range
        || (count - 1) / Words_per_range > child.file_faults.max_size() - child.file_faults.size())
        return;
    for (unsigned i = 1; i + 2 < count; i += Words_per_range) {
        uintptr_t first = words[i];
        uintptr_t last = words[i + 1];
        unsigned long flags = words[i + 2];
        if (first >= Page_size && first < last && last <= User_address_end
            && !(flags & ~(PF_R | PF_W | PF_X)))
            child.file_faults.push_back({first, last, unsigned(flags)});
    }
}

int exception_signal(Child_task const &child, l4_exc_regs_t const &exception)
{
    switch (exception.trapno) {
    case 0:
        return 8;
    case 6:
        return 4;
    case 14:
        break;
    default:
        return 11;
    }
    // EOFまで到達できる保護があるアクセスだけがSIGBUS。W禁止やNXはSIGSEGVのまま。
    unsigned required = PF_R;
    if (exception.err & 2)
        required = PF_W;
    else if (exception.err & 16)
        required = PF_X;
    for (auto const &range : child.file_faults) {
        if (exception.pfa >= range.first && exception.pfa < range.last && (range.flags & required))
            return 7;
    }
    return 11;
}

void handle_notification(l4_msgtag_t tag, l4_umword_t label, l4_umword_t const *mr,
                         std::shared_ptr<Child_task> const &child)
{
    auto protocol = l4_msgtag_label(tag);
    unsigned count = l4_msgtag_words(tag);
    if (child && child->vfork && protocol == Vfork_done_protocol && !count) {
        child->vfork_done = true;
    } else if (child && protocol == Guest_exit_protocol && count == 1) {
        // The native exit message has no signal field. Record it here, but
        // keep the child running for wait purposes until native teardown.
        if (child->phase == Child_task::Running)
            child->termination_signal = mr[0];
    } else if (child && protocol == Guest_exit_protocol && count == 2) {
        complete_child(*child, child->native->process_index->events(), mr[0], mr[1]);
    } else if (child && protocol == Adopt_protocol && count == 7 && mr[0] > 1 && mr[0] < Id_limit) {
        auto orphan = std::make_shared<Child_task>();
        orphan->pid = mr[0];
        orphan->phase = mr[1] ? Child_task::Zombie : Child_task::Running;
        orphan->status = mr[2];
        orphan->termination_signal = mr[3];
        orphan->group = mr[4];
        orphan->notified_stops = orphan->seen_stops = mr[5];
        orphan->notified_continues = orphan->seen_continues = mr[6];
        orphan->forwarded_by = child->pid;
        adopt(orphan);
    } else if (child && protocol == Forward_exit_protocol && count == 4) {
        forwarded_exit(child->pid, mr[0], mr[1], mr[2], mr[3]);
    } else if (child && protocol == File_fault_protocol && count >= 1) {
        remember_file_faults(*child, mr, count);
    } else if (child && ((protocol == L4RE_PROTO_PARENT && count == 3 && !mr[0] && !mr[1])
                          || protocol == L4_PROTO_EXCEPTION)) {
        int signal = child->termination_signal;
        if (protocol == L4_PROTO_EXCEPTION) {
            auto exception = reinterpret_cast<l4_exc_regs_t const *>(mr);
            signal = exception_signal(*child, *exception);
            std::printf("[capcomp-process] event=exception pid=%u trap=%lu pc=%#lx signal=%d\n",
                        child->pid, exception->trapno, l4_utcb_exc_pc(exception), signal);
        }
        complete_child(*child, child->native->process_index->events(), signal ? 0 : mr[2] & 255, signal);
        child->native->process_index->drop_branch(child->pid);
        child->stop();
        unregister_child(child);
    } else {
        std::printf("[capcomp-process] event=invalid-notification label=%#lx protocol=%ld\n",
                    label, protocol);
    }
}

void *receive_exits(void *)
{
    lock_state();
    receiver_cap = L4::Cap<L4::Thread>(pthread_l4_cap(pthread_self()));
    notify_control_change();
    unlock_state();
    for (;;) {
        l4_umword_t label = 0;
        auto tag = l4_ipc_wait(l4_utcb(), &label,
            l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(100000)));
        // mutex取得もnative IPCを使う。受信直後に退避しないと、競合時だけ終了status等が壊れる。
        l4_umword_t incoming[L4_UTCB_GENERIC_DATA_SIZE];
        std::memcpy(incoming, l4_utcb_mr()->mr, sizeof(incoming));
        lock_state();
        if (receiver_stopping) {
            unlock_state();
            return nullptr;
        }
        if (l4_msgtag_has_error(tag)) {
            unlock_state();
            continue;
        }

        if (label & Signal_routes::Label) {
            auto root = native_process.lock();
            if (root && root->process_index && root->process_index->is_root()) {
                auto &index = *root->process_index;
                auto sender = (label & ~Signal_routes::Label) >> 2;
                if (l4_msgtag_label(tag) == Job_control::Protocol)
                    index.jobs().reply(index, sender, tag, incoming);
                else
                    index.signals().reply(index, sender, tag, incoming);
                unlock_state();
                continue;
            }
        }
        if (label & Process_index::Label) {
            auto branch = find_notifying_child(label & ~Process_index::Label);
            if (branch) {
                branch->native->process_index->reply(branch->pid, tag, incoming);
                unlock_state();
                continue;
            }
        }
        auto child = find_notifying_child(label);
        bool ready = child && l4_msgtag_label(tag) == Fork_ready_protocol && l4_msgtag_words(tag) == 1
            && child->phase == Child_task::Starting;
        if (ready) {
            // 子が reply 直後に終了しても、生存ビットを再度立てない。
            child->phase = incoming[0] == 0 ? Child_task::Running : Child_task::Failed;
            if (child->ready()) child->native->process_index->start(child);
        }
        // 先に reply を返す。上位への同期 IPC で暗黙の返信先を失わないようにする。
        // 終了させる例外送信元は stop() までブロックさせる。再開すると同じ命令で再度 fault する。
        if (!child || l4_msgtag_label(tag) != L4_PROTO_EXCEPTION) {
            l4_utcb_mr()->mr[0] = 0;
            l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, 1, 0, 0), L4_IPC_NEVER);
        }
        if (!ready) handle_notification(tag, label, incoming, child);
        notify_control_change();
        unlock_state();
    }
}
}

void register_thread(Thread_state &thread)
{
    if (native_process.expired())
        native_process = thread.process;
    auto &threads = thread.process->threads;
    if (std::find(threads.begin(), threads.end(), &thread) == threads.end()) {
        threads.push_back(&thread);
        ++thread.process->address_space->execution_threads;
    }
    thread.refresh_id_cache();
    register_control_process(thread.process);
    if (thread.process->process_index)
        start_control();
}

void publish_file_faults(Thread_state &thread)
{
    auto native = native_process.lock();
    // rootや共有Taskの個別signal配送はまだない。非共有子の親通知経路だけで終了理由を分類する。
    if ((!native && !thread.process->fork_child) || (native && !native->fork_child))
        return;
    auto &space = *thread.process->address_space;
    if (!space.file_faults_dirty)
        return;
    space.file_faults_dirty = false;
    std::vector<File_fault_range> ranges;
    for (auto const &span : space.mappings.spans)
        if (span.backing->file && span.flags && span.mapped_size() < span.size)
            ranges.push_back({span.address + span.mapped_size(), span.end(), span.flags});
    if (ranges == space.reported_file_faults)
        return;
    l4_umword_t clear = 0;
    send_up(File_fault_protocol, &clear, 1);
    // UTCBの容量を超えずに公開する。親へ通知を完了してからguestへ戻る。
    for (size_t i = 0; i < ranges.size();) {
        l4_umword_t words[33];
        words[0] = 1;
        unsigned count = 1;
        while (i < ranges.size() && count + 3 <= 33) {
            words[count++] = ranges[i].first;
            words[count++] = ranges[i].last;
            words[count++] = ranges[i++].flags;
        }
        send_up(File_fault_protocol, words, count);
    }
    space.reported_file_faults = std::move(ranges);
}

uint32_t native_pid()
{
    auto native = native_process.lock();
    return native ? native->pid : 1;
}

long ensure_process_index(Process_state &process)
{
    if (!process.process_index) {
        if (!process.pid || process.pid >= Id_limit)
            return -EAGAIN;
        auto index = std::make_shared<Process_index>();
        if (long error = index->start_root(process)) return error;
        process.process_index = std::move(index);
    }
    start_control();
    return 0;
}

void retire_process_id(uint32_t id)
{
    if (auto provider = module_ids()) provider->retire(id);
}

long allocate_id(Process_state &process, Id_kind kind)
{
    // 既存の子Task内でのスレッド作成には、新しいTaskの生成権限を必要としない。
    if (!resource_caps().process.is_valid()
        && !(kind == Id_kind::Thread && process.fork_child))
        return -EACCES;
    if (long error = ensure_process_index(process)) return error;
    auto provider = module_ids();
    if (!provider) return process.process_index->allocate_id(kind);
    long id = provider->allocate(kind);
    if (id < 0) return id;
    if (id < 2 || id >= Id_limit) return -EIO;
    long result = process.process_index->allocate_id(kind, id);
    if (result < 0) provider->retire(id);
    return result;
}

L4::Cap<L4::Thread> child_receiver()
{
    if (!receiver_started) {
        long error = create_native_thread(&receiver_id, receive_exits, nullptr);
        if (error < 0)
            return L4::Cap<L4::Thread>::Invalid;
        receiver_started = true;
    }
    while (!receiver_cap.is_valid())
        wait_state_change();
    return receiver_cap;
}

void register_child(std::shared_ptr<Child_task> const &child)
{
    watched.push_back(child);
}

void unregister_child(std::shared_ptr<Child_task> const &child)
{
    watched.erase(std::remove(watched.begin(), watched.end(), child), watched.end());
}

Child_task const *find_child(Process_state const &parent, uint32_t pid)
{
    for (auto const &child : parent.children)
        if (child->pid == pid) return child.get();
    return nullptr;
}

uint32_t Child_task::parent_pid() const
{
    auto owner = parent.lock();
    return adopted || !owner ? 1 : owner->pid;
}

uint32_t parent_pid(Process_state const &process)
{
    if (process.parent_record) return process.parent_record->parent_pid();
    if (process.fork_child) return process.process_index->events().process(process.pid).view.parent;
    return process.external_parent_pid;
}

bool retiring_fork_task(Process_state const &process)
{
    return process.fork_child && !process.address_space->execution_threads && watched.empty();
}

void process_exited(Thread_state &thread)
{
    auto &process = *thread.process;
    process.exited = true;
    release_vfork(process);
    if (process.process_index) {
        if (!process.fork_child && !process.parent_record) process.process_index->exit(process.pid);
        if (!process.parent_record) retire_process_id(process.pid);
    }
    // Linuxの親は既に終了した。native backendだけ残し、子の親子関係はPID 1へ移す。
    if (!watched.empty() && !process.address_space->execution_threads)
        process.address_space->release_mappings();
    auto children = std::move(process.children);
    for (auto const &child : children)
        adopt(child);
    auto native = native_process.lock();
    if (native.get() == &process && process.fork_child) {
        // A surviving guest still needs this backend. Only in that case
        // must the parent be able to reap before native task destruction.
        if (!retiring_fork_task(process)) {
            l4_umword_t words[] = {l4_umword_t(process.exit_status), l4_umword_t(process.termination_signal)};
            send_up(Guest_exit_protocol, words, 2);
        } else if (process.termination_signal) {
            l4_umword_t signal = process.termination_signal;
            send_up(Guest_exit_protocol, &signal, 1);
        }
    } else if (process.parent_record) {
        complete_child(*process.parent_record, process.process_index->events(), process.exit_status, process.termination_signal);
    }
}

void release_vfork(Process_state &process)
{
    if (!process.vfork_active)
        return;
    process.vfork_active = false;
    send_up(Vfork_done_protocol, nullptr, 0);
}

void drain_native_children()
{
    while (!watched.empty())
        wait_state_change();
}

namespace {
void reap_child(Process_state &parent, Child_task &child)
{
    child.phase = Child_task::Reaped;
    parent.process_index->reap(child.pid);
    retire_process_id(child.pid);
    parent.children.erase(std::remove_if(parent.children.begin(), parent.children.end(),
        [&](auto const &record) { return record.get() == &child; }), parent.children.end());
    parent.child_events.notify();
}

void notify_exit(Process_state &parent, Child_task &child)
{
    parent.process_index->exit(child.pid);
    int signal = child.termination_signal;
    int status = child.status;
    parent.child_events.notify();
    if (!child.clone_child) {
        auto const &action = parent.signal_actions->entries[Signal_child];
        if (action.handler != Ignore_handler && !(parent.pending_signals & (Child_signal_bit))) {
            parent.pending_signals |= Child_signal_bit;
            parent.child_info = {};
            parent.child_info.signo = Signal_child;
            parent.child_info.code = signal ? Exit_code_signal : Exit_code_normal;
            parent.child_info.uid = Guest_uid;
            parent.child_info.pid = child.pid;
            parent.child_info.status = signal ? signal : status;
        }
        // SIG_DFLと明示的なSIG_IGNは異なる。後者とNOCLDWAITだけはzombieを残さない。
        if (action.handler == Ignore_handler || (action.flags & No_child_wait)) {
            reap_child(parent, child);
        }
    }
    // 受信Threadからの通知でも、getpidだけを繰り返す親に次の安全点を作る。
    for (auto thread : parent.threads)
        thread->refresh_id_cache();
    notify_control_change();
}

constexpr uint64_t Wait_no_hang = 1;
constexpr uint64_t Wait_stopped = 2;
constexpr uint64_t Wait_exited = 4;
constexpr uint64_t Wait_continued = 8;
constexpr uint64_t Nowait = 0x1000000;
constexpr uint64_t Wait_all = 0x40000000;
constexpr uint64_t Wait_clone = 0x80000000;
constexpr uint64_t Wait4_options = Wait_no_hang | Wait_stopped | Wait_continued | Wait_clone | Wait_all;
constexpr uint64_t Waitid_events = Wait_stopped | Wait_exited | Wait_continued;
constexpr uint64_t Waitid_options = Wait4_options | Wait_exited | Nowait;
enum Wait_selection { Select_all = 0, Select_pid = 1, Select_group = 2 };

bool matches_wait_request(Process_state const &process, Child_task const &child,
                          uint32_t group, int32_t wanted, uint64_t options, uint32_t only_group)
{
    if (only_group && group != only_group)
        return false;
    if (wanted > 0 && uint32_t(wanted) != child.pid)
        return false;
    if (wanted == 0 && group != process.process_index->events().read(process.pid).group)
        return false;
    if (wanted < -1 && uint64_t(group) != uint64_t(-int64_t(wanted)))
        return false;
    return (options & Wait_all) || child.clone_child == bool(options & Wait_clone);
}

Child_info wait_info(Child_task const &child, Job_record const &record, bool exited, bool stopped)
{
    Child_info result{};
    result.signo = Signal_child;
    if (exited) {
        result.code = child.termination_signal ? Exit_code_signal : Exit_code_normal;
        result.status = child.termination_signal ? child.termination_signal : child.status;
    } else if (stopped) {
        result.code = Exit_code_stopped;
        result.status = record.stop_signal;
    } else {
        result.code = Exit_code_continued;
        result.status = Signal_continue;
    }
    result.pid = child.pid;
    result.uid = Guest_uid;
    return result;
}

int wait_status(Child_task const &child, Job_record const &record, bool exited, bool stopped)
{
    if (exited)
        return child.termination_signal ? child.termination_signal : child.status << 8;
    if (stopped)
        return (record.stop_signal << 8) | 0x7f;
    return 0xffff;
}

long collect_child(Thread_state &thread, int32_t wanted, uint64_t options,
                   uintptr_t output, bool info, uint32_t only_group = 0)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    if (output && !space.writable(output, info ? sizeof(Child_info) : sizeof(int)))
        return -EFAULT;
    for (;;) {
        bool found = false;
        for (auto i = process.children.begin(); i != process.children.end(); ++i) {
            auto child = *i;
            if (!child->ready()) continue;
            // 終了した子の回収には共有のジョブ制御情報を再参照しない。
            bool zombie = child->phase == Child_task::Zombie;
            Job_record record{};
            if (!zombie && ((options & (Wait_stopped | Wait_continued)) || wanted == 0
                            || wanted < -1 || only_group))
                record = process.process_index->events().read(child->pid);
            uint32_t group = record.pid ? record.group : child->group;
            if (!matches_wait_request(process, *child, group, wanted, options, only_group))
                continue;
            found = true;
            bool stop = (options & Wait_stopped) && record.state == Job_record::Stopped
                && record.stops != child->seen_stops;
            bool continued = !zombie && (options & Wait_continued) && record.continues != child->seen_continues;
            bool exited = zombie && (!info || (options & Wait_exited));
            if (!exited && !stop && !continued)
                continue;
            // 同じVMの兄弟はwait中に出力先を解除できる。回収を確定する直前に再検査する。
            if (output && !space.writable(output, info ? sizeof(Child_info) : sizeof(int)))
                return -EFAULT;
            if (output) {
                if (info) {
                    Child_info result = wait_info(*child, record, exited, stop);
                    std::memcpy(reinterpret_cast<void *>(output), &result, sizeof(result));
                } else {
                    int status = wait_status(*child, record, exited, stop);
                    std::memcpy(reinterpret_cast<void *>(output), &status, sizeof(status));
                }
            }
            long pid = child->pid;
            if (!(options & Nowait)) {
                if (exited) {
                    reap_child(process, *child);
                } else if (stop) {
                    child->seen_stops = record.stops;
                } else {
                    child->seen_continues = record.continues;
                }
            }
            return info ? 0 : pid;
        }
        if (!found)
            return -ECHILD;
        if (options & Wait_no_hang) {
            if (info && output) {
                Child_info empty{};
                if (!Guest_access(space).store(output, empty))
                    return -EFAULT;
            }
            return 0;
        }
        if (!thread.exited() && (process.group_exiting || signal_ready(thread)))
            return -EINTR;
        // どのnative Threadからでも同じzombie表を待てる。IPC受信先とLinux親を同一視しない。
        process.child_events.wait(thread);
    }
}
}

long wait_child(Thread_state &thread, Registers const &r)
{
    if (r.rdx & ~Wait4_options || r.r10)
        return -EOPNOTSUPP;
    return collect_child(thread, int32_t(r.rdi), r.rdx, r.rsi, false);
}

long wait_child_id(Thread_state &thread, Registers const &r)
{
    if (r.rdi > Select_group)
        return -EOPNOTSUPP;
    if (!(r.r10 & Waitid_events) || (r.r10 & ~Waitid_options))
        return -EINVAL;
    if (r.r8)
        return -EOPNOTSUPP;
    if (r.rdi == Select_pid && (!r.rsi || r.rsi > INT32_MAX))
        return -EINVAL;
    if (r.rdi == Select_group && r.rsi > INT32_MAX)
        return -EINVAL;
    uint32_t group = 0;
    if (r.rdi == Select_group) {
        group = r.rsi;
        if (!group && thread.process->process_index)
            group = thread.process->process_index->events().read(thread.process->pid).group;
    }
    int32_t wanted = r.rdi == Select_pid ? int32_t(r.rsi) : -1;
    return collect_child(thread, wanted, r.r10, r.rdx, true, group);
}

void finish_receiver()
{
    lock_state();
    bool started = receiver_started;
    receiver_stopping = true;
    unlock_state();
    if (started)
        pthread_join(receiver_id, nullptr);
}
}
