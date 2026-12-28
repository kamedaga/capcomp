#include "lifecycle.h"
#include "identity.h"
#include "control.h"
#include "futex.h"
#include <l4/re/env>
#include <l4/re/protocols.h>
#include <l4/sys/ipc.h>
#include <l4/sys/scheduler>
#include <l4/sys/utcb.h>
#include <pthread-l4.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace Capcomp {
pthread_mutex_t runtime_mutex;
pthread_cond_t runtime_changed = PTHREAD_COND_INITIALIZER;

namespace {
struct Interruptible_wait {
    Thread_state &thread;
    Wait_queue &queue;
};
std::vector<Interruptible_wait *> sleeping;

// Fiascoは所属CPUが許可されている限りそこに残す。許可されたCPUだけをTID順に使う。
l4_umword_t guest_cpus;

// 同じCPU上で計算が続いても、通信相手が既定の10 msを待たずに済むようにする。
// 優先度とCPUの選択は従来どおり。実行中のスレッドなので設定失敗時は既定値で続ける。
void set_guest_quantum(pthread_t id, l4_sched_cpu_set_t affinity)
{
    constexpr unsigned Quantum_us = 1000;
    auto param = l4_sched_param(2, Quantum_us);
    param.affinity = affinity;
    L4::Cap<L4::Thread> thread(pthread_l4_cap(id));
    auto scheduler = L4Re::Env::env()->scheduler();
    if (l4_error(scheduler->run_thread(thread, param)) < 0)
        std::fprintf(stderr, "[linux-comp] Cannot set guest time slice\n");
}

l4_sched_cpu_set_t guest_affinity(uint32_t tid)
{
    auto mask = guest_cpus;
    unsigned index = tid % __builtin_popcountl(mask);
    while (index--)
        mask &= mask - 1;
    return l4_sched_cpu_set(0, 0, mask & -mask);
}
}

void initialize_scheduling()
{
    l4_umword_t mask;
    if (cpu_mask(mask) < 0 || !(mask & (mask - 1))) {
        if (int error = pthread_mutex_init(&runtime_mutex, nullptr))
            fail("Cannot initialize runtime mutex", error);
        return;
    }

    // 主Threadはローダーの配置を引き継ぐ。ページャと離すと初期化時のIPCがCPUをまたぐ。
    guest_cpus = mask;
    set_guest_quantum(pthread_self(), l4_sched_cpu_set(0, 0, mask));

    // 複数CPUで競合するときは、待機列と所有権の移譲をFiascoのPI mutexに任せる。
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    if (int error = pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT))
        fail("Cannot set runtime mutex protocol", error);
    int error = pthread_mutex_init(&runtime_mutex, &attr);
    pthread_mutexattr_destroy(&attr);
    if (error)
        fail("Cannot initialize runtime mutex", error);
}

void runtime_lock()
{
    if (int error = pthread_mutex_lock(&runtime_mutex))
        fail("Cannot lock runtime mutex", error);
}

void runtime_unlock()
{
    if (int error = pthread_mutex_unlock(&runtime_mutex))
        fail("Cannot unlock runtime mutex", error);
}
void runtime_wait()
{
    pthread_cond_wait(&runtime_changed, &runtime_mutex);
    if (active_syscall)
        control_checkpoint(*active_syscall);
}
int runtime_wait_until(timespec const &deadline)
{
    int result = pthread_cond_timedwait(&runtime_changed, &runtime_mutex, &deadline);
    if (active_syscall)
        control_checkpoint(*active_syscall);
    return result;
}
int Wait_queue::wait(Thread_state &thread, timespec const *deadline)
{
    Interruptible_wait entry{thread, *this};
    sleeping.push_back(&entry);
    int result = deadline ? pthread_cond_timedwait(&changed, &runtime_mutex, deadline)
                          : pthread_cond_wait(&changed, &runtime_mutex);
    sleeping.erase(std::find(sleeping.begin(), sleeping.end(), &entry));
    control_checkpoint(thread);
    return result;
}

void runtime_notify()
{
    pthread_cond_broadcast(&runtime_changed);
    for (auto entry : sleeping) {
        auto &thread = entry->thread;
        if (thread.process->group_exiting || thread.process->stopped || signal_ready(thread))
            entry->queue.notify();
    }
    notify_shared_futex_interrupts();
}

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

struct Watched_child {
    // Linux側でreapしても、native backendが子孫へ供給中のcapを早期に取り消さない。
    std::shared_ptr<Process_state> process;
    std::shared_ptr<Child_task> child;
};
std::vector<Watched_child> watched;
pthread_t receiver_id;
L4::Cap<L4::Thread> receiver_cap;
bool receiver_started = false;
bool receiver_stopping = false;
std::weak_ptr<Process_state> native_process;

bool parent_dead(Process_state const &process)
{
    if (!process.family || !process.parent_pid)
        return false;
    auto bits = reinterpret_cast<uint32_t const *>(process.family->ids.data) + 1;
    return __atomic_load_n(bits + process.parent_pid / 32, __ATOMIC_ACQUIRE)
           & (uint32_t(1) << (process.parent_pid % 32));
}

void send_up(long protocol, l4_umword_t const *words, unsigned count)
{
    if (count)
        std::memcpy(l4_utcb_mr()->mr, words, count * sizeof(*words));
    auto tag = l4_ipc_call(L4Re::Env::env()->parent().cap(), l4_utcb(),
                          l4_msgtag(protocol, count, 0, 0), L4_IPC_NEVER);
    if (l4_msgtag_has_error(tag))
        fail("Cannot forward a process lifecycle event");
}

void adopt(std::shared_ptr<Child_task> const &child)
{
    // 再親子付け後は元のclone終了signalによらず、initの通常のwait対象へ揃える。
    child->clone_child = false;
    auto root = native_process.lock();
    if (root && !root->fork_child) {
        bool present = false;
        for (auto const &record : root->children) {
            if (record->pid == child->pid)
                present = true;
        }
        if (!present)
            root->children.push_back(child);
        if (auto local = child->local_process.lock()) {
            local->parent = root;
            local->parent_pid = 1;
        }
        if (child->exited)
            child_exited(*root, *child, child->status, child->termination_signal);
    } else {
        l4_umword_t words[] = {child->pid, l4_umword_t(child->status), l4_umword_t(child->termination_signal),
                              l4_umword_t(child->clone_child) | (l4_umword_t(child->exited) << 1)};
        send_up(Adopt_protocol, words, 4);
    }
    runtime_notify();
}

void forwarded_exit(uint32_t pid, int status, int signal)
{
    auto root = native_process.lock();
    if (root && !root->fork_child) {
        for (auto const &record : root->children) {
            if (record->pid == pid) {
                child_exited(*root, *record, status, signal);
                break;
            }
        }
    } else {
        l4_umword_t words[] = {pid, l4_umword_t(status), l4_umword_t(signal)};
        send_up(Forward_exit_protocol, words, 3);
    }
}

struct Child_match {
    std::shared_ptr<Child_task> child;
    std::shared_ptr<Process_state> parent;
};

Child_match find_notifying_child(l4_umword_t label)
{
    Child_match match;
    for (auto const &record : watched) {
        if ((uintptr_t(record.child->pid) << 2) == (label & ~uintptr_t(3))) {
            match.child = record.child;
            match.parent = record.process;
        }
    }
    return match;
}

struct Notification_effects {
    bool backend_exited = false;
    std::shared_ptr<Child_task> orphan;
    uint32_t forwarded_pid = 0;
    int forwarded_status = 0;
    int forwarded_signal = 0;
};

void remember_file_faults(Child_task &child, l4_umword_t const *words, unsigned count)
{
    if (!words[0]) {
        child.file_faults.clear();
        return;
    }
    constexpr unsigned Words_per_range = 3;
    if (words[0] != 1 || (count - 1) % Words_per_range
        || child.file_faults.size() + (count - 1) / Words_per_range > Max_mappings)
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

Notification_effects handle_notification(l4_msgtag_t tag, l4_umword_t label,
                                          l4_umword_t const *incoming, Child_match const &match)
{
    auto const &child = match.child;
    auto const &parent = match.parent;
    auto mr = incoming;
    auto protocol = l4_msgtag_label(tag);
    unsigned word_count = l4_msgtag_words(tag);
    Notification_effects effects;
    if (child && protocol == Fork_ready_protocol && word_count == 1) {
        child->ready = mr[0] == 0;
    } else if (child && child->vfork && protocol == Vfork_done_protocol && !word_count) {
        child->vfork_done = true;
    } else if (child && protocol == Guest_exit_protocol && word_count == 2) {
        if (parent->exited) {
            child->status = mr[0];
            child->termination_signal = mr[1];
            child->exited = true;
            effects.forwarded_pid = child->pid;
            effects.forwarded_status = child->status;
            effects.forwarded_signal = child->termination_signal;
        } else {
            child_exited(*parent, *child, mr[0], mr[1]);
        }
    } else if (child && protocol == Adopt_protocol && word_count == 4) {
        effects.orphan = std::make_shared<Child_task>();
        effects.orphan->pid = mr[0];
        effects.orphan->status = mr[1];
        effects.orphan->termination_signal = mr[2];
        effects.orphan->clone_child = mr[3] & 1;
        effects.orphan->exited = mr[3] & 2;
        effects.orphan->indirect = true;
    } else if (child && protocol == Forward_exit_protocol && word_count == 3) {
        // 転送中のIPCは同じUTCBを使うので、入力をCの値へ退避してから上へ送る。
        effects.forwarded_pid = mr[0];
        effects.forwarded_status = mr[1];
        effects.forwarded_signal = mr[2];
    } else if (child && protocol == L4RE_PROTO_PARENT
               && word_count == 3 && !mr[0] && !mr[1]) {
        if (!child->exited) {
            // guest終了をnative通知へ揃えた子も、親guestが先に消えた場合はPID 1へ転送する。
            if (parent->exited) {
                child->status = mr[2] & 255;
                child->termination_signal = 0;
                child->exited = true;
                effects.forwarded_pid = child->pid;
                effects.forwarded_status = child->status;
            } else {
                child_exited(*parent, *child, mr[2] & 255);
            }
        }
        effects.backend_exited = true;
    } else if (child && protocol == File_fault_protocol && word_count >= 1) {
        remember_file_faults(*child, mr, word_count);
    } else if (child && protocol == L4_PROTO_EXCEPTION) {
        auto exception = reinterpret_cast<l4_exc_regs_t const *>(incoming);
        int signal = exception_signal(*child, *exception);
        std::printf("[capcomp-process] event=exception pid=%u trap=%lu pc=%#lx signal=%d\n",
                    child->pid, exception->trapno, l4_utcb_exc_pc(exception), signal);
        child_exited(*parent, *child, 0, signal);
        effects.backend_exited = true;
    } else {
        std::printf("[capcomp-process] event=invalid-notification label=%#lx protocol=%ld\n",
                    label, protocol);
    }
    return effects;
}

void *receive_exits(void *)
{
    runtime_lock();
    receiver_cap = L4::Cap<L4::Thread>(pthread_l4_cap(pthread_self()));
    runtime_notify();
    runtime_unlock();
    for (;;) {
        l4_umword_t label = 0;
        auto tag = l4_ipc_wait(l4_utcb(), &label,
            l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(100000)));
        // mutex取得もnative IPCを使う。受信直後に退避しないと、競合時だけ終了status等が壊れる。
        l4_umword_t incoming[L4_UTCB_GENERIC_DATA_SIZE];
        std::memcpy(incoming, l4_utcb_mr()->mr, sizeof(incoming));
        runtime_lock();
        if (receiver_stopping) {
            runtime_unlock();
            return nullptr;
        }
        if (l4_msgtag_has_error(tag)) {
            runtime_unlock();
            continue;
        }

        auto match = find_notifying_child(label);
        auto effects = handle_notification(tag, label, incoming, match);
        l4_utcb_mr()->mr[0] = 0;
        l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, 1, 0, 0), L4_IPC_NEVER);
        // 上位へcallする前に現在の送信元へreplyし、暗黙reply先を入れ子IPCで失わない。
        if (effects.orphan)
            adopt(effects.orphan);
        if (effects.forwarded_pid)
            forwarded_exit(effects.forwarded_pid, effects.forwarded_status, effects.forwarded_signal);
        // guest終了とnative backend終了は別。孤児へ供給中の資源を前者だけで取り消さない。
        if (effects.backend_exited) {
            match.child->stop();
            watched.erase(std::remove_if(watched.begin(), watched.end(),
                [&](auto const &record) { return record.child == match.child; }), watched.end());
        }
        runtime_notify();
        runtime_unlock();
    }
}
}

long create_native_thread(pthread_t *id, void *(*entry)(void *), void *argument, uint32_t guest_tid)
{
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, 65536);
    if (guest_tid && guest_cpus)
        attributes.affinity = guest_affinity(guest_tid);
    int error = pthread_create(id, &attributes, entry, argument);
    // libpthreadはaffinityだけを受け取るため、生成後に同じ配置で時間枠を指定する。
    if (!error && guest_tid && guest_cpus)
        set_guest_quantum(*id, attributes.affinity);
    pthread_attr_destroy(&attributes);
    return error ? -error : 0;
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
    thread.refresh_getpid_cache();
    register_control_process(thread.process);
    if (thread.process->family)
        start_control();
}

void publish_file_faults(Thread_state &thread)
{
    auto native = native_process.lock();
    // rootや共有Taskの個別signal配送はまだない。非共有子の親通知経路だけで終了理由を分類する。
    if ((!native && !thread.process->fork_child) || (native && !native->fork_child))
        return;
    auto &space = *thread.process->address_space;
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

long ensure_family(Process_state &process)
{
    if (!process.family) {
        auto memory = L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_process");
        auto allocator = memory.is_valid() ? memory : process.address_space->memory;
        if (!allocator.is_valid())
            return -EACCES;
        auto family = std::make_shared<Process_family>();
        family->memory = memory;
        long result = family->ids.allocate(Process_family::Bytes, allocator);
        if (result < 0)
            return -ENOMEM;
        *reinterpret_cast<uint32_t *>(family->ids.data) = process.pid + 1;
        new (&family->control()) Family_control{};
        auto &record = family->control().processes[0];
        record.pid = process.pid;
        record.parent = process.parent_pid;
        record.group = process.pid;
        // 外部から指定された親のセッション内に独立したgroupを作る。
        record.session = process.parent_pid ? process.parent_pid : process.pid;
        record.native_task = native_pid();
        process.family = std::move(family);
    }
    start_control();
    return 0;
}

uint32_t allocate_tid(Process_state &process, long *error, bool same_group)
{
    // 既存の子Task内でのスレッド作成には、新しいTaskの生成権限を必要としない。
    if (!L4Re::Env::env()->get_cap<L4Re::Mem_alloc>("linux_process").is_valid()
        && !(same_group && process.fork_child)) {
        *error = -EACCES;
        return 0;
    }
    *error = ensure_family(process);
    if (*error < 0)
        return 0;
    auto ids = reinterpret_cast<uint32_t *>(process.family->ids.data);
    uint32_t id = __atomic_load_n(ids, __ATOMIC_RELAXED);
    do {
        if (id < 2 || id >= (Page_size / sizeof(uint32_t) - 1) * 32) {
            *error = -EAGAIN;
            return 0;
        }
    } while (!__atomic_compare_exchange_n(ids, &id, id + 1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return id;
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
        runtime_wait();
    return receiver_cap;
}

void register_child(std::shared_ptr<Process_state> const &process,
                    std::shared_ptr<Child_task> const &child)
{
    watched.push_back({process, child});
}

void unregister_child(std::shared_ptr<Child_task> const &child)
{
    watched.erase(std::remove_if(watched.begin(), watched.end(),
        [&](auto const &record) { return record.child == child; }), watched.end());
}

uint32_t parent_pid(Process_state const &process)
{
    return parent_dead(process) ? 1 : process.parent_pid;
}

void process_exited(Thread_state &thread)
{
    auto &process = *thread.process;
    process.exited = true;
    record_exit(process);
    release_vfork(process);
    if (process.family) {
        auto bits = reinterpret_cast<uint32_t *>(process.family->ids.data) + 1;
        __atomic_fetch_or(bits + process.pid / 32, uint32_t(1) << (process.pid % 32), __ATOMIC_RELEASE);
    }
    // Linuxの親は既に終了した。native backendだけ残し、子の親子関係はPID 1へ移す。
    auto children = std::move(process.children);
    for (auto const &child : children)
        adopt(child);
    auto native = native_process.lock();
    if (native.get() == &process && process.fork_child) {
        // 孤児へ資源を供給する場合とsignal終了はguest終了を先に知らせる。それ以外はnative終了通知に揃え、
        // wait直後のforkが前のTask/Thread/FPU状態と一時的に重なってkernel quotaを使い切らないようにする。
        if (!watched.empty() || process.address_space->execution_threads || process.termination_signal) {
            l4_umword_t words[] = {l4_umword_t(process.exit_status), l4_umword_t(process.termination_signal)};
            send_up(Guest_exit_protocol, words, 2);
        }
    } else if (auto parent = process.parent.lock()) {
        if (auto child = process.parent_record.lock()) {
            if (parent->exited)
                forwarded_exit(child->pid, process.exit_status, process.termination_signal);
            else child_exited(*parent, *child, process.exit_status, process.termination_signal);
        }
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
        runtime_wait();
}

void child_exited(Process_state &parent, Child_task &child, int status, int signal)
{
    child.status = status;
    child.termination_signal = signal;
    child.exited = true;
    if (parent.family) {
        Family_lock lock(*parent.family);
        if (auto record = find_record(lock.get(), child.pid)) {
            record->state = Process_record::Exited;
            child.group = record->group;
        }
    }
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
            reap_process_record(parent, child.pid);
            parent.children.erase(std::remove_if(parent.children.begin(), parent.children.end(),
                [&](auto const &record) { return record.get() == &child; }), parent.children.end());
        }
    }
    // 受信Threadからの通知でも、getpidだけを繰り返す親に次の安全点を作る。
    for (auto thread : parent.threads)
        thread->refresh_getpid_cache();
    runtime_notify();
}

namespace {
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
    if (wanted == 0 && group != process_record(process, process.pid).group)
        return false;
    if (wanted < -1 && uint64_t(group) != uint64_t(-int64_t(wanted)))
        return false;
    return (options & Wait_all) || child.clone_child == bool(options & Wait_clone);
}

Child_info wait_info(Child_task const &child, Process_record const &record, bool exited, bool stopped)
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

int wait_status(Child_task const &child, Process_record const &record, bool exited, bool stopped)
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
            auto record = process_record(process, child->pid);
            uint32_t group = record.pid ? record.group : child->group;
            if (!matches_wait_request(process, *child, group, wanted, options, only_group))
                continue;
            found = true;
            bool stop = (options & Wait_stopped) && record.state == Process_record::Stopped
                && record.stops != child->seen_stops;
            bool continued = (options & Wait_continued) && record.continues != child->seen_continues;
            bool exited = child->exited && (!info || (options & Wait_exited));
            if (!exited && !stop && !continued)
                continue;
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
                    reap_process_record(process, child->pid);
                    process.children.erase(i);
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
                std::memcpy(reinterpret_cast<void *>(output), &empty, sizeof(empty));
            }
            return 0;
        }
        if (!thread.exited && (process.group_exiting || signal_ready(thread)))
            return -EINTR;
        // どのnative Threadからでも同じzombie表を待てる。IPC受信先とLinux親を同一視しない。
        runtime_wait();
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
    if (r.rdi == Select_group)
        group = r.rsi ? r.rsi : process_record(*thread.process, thread.process->pid).group;
    int32_t wanted = r.rdi == Select_pid ? int32_t(r.rsi) : -1;
    return collect_child(thread, wanted, r.r10, r.rdx, true, group);
}

void finish_receiver()
{
    runtime_lock();
    bool started = receiver_started;
    receiver_stopping = true;
    runtime_unlock();
    if (started)
        pthread_join(receiver_id, nullptr);
}
}
