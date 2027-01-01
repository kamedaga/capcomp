#include "execution.h"
#include "control.h"
#include "futex.h"
#include <l4/re/env>
#include <l4/sys/irq>
#include <l4/sys/scheduler>
#include <pthread-l4.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace Capcomp {
namespace {
thread_local Thread_state *active_syscall;
thread_local State_domain domain;
pthread_mutex_t process_mutex, files_mutex;
Read_mostly_lock lifecycle;
thread_local std::mutex *device_mutex;
thread_local Mapping_lock *borrowed;
thread_local bool extra_files, extra_process;
pthread_cond_t state_changed = PTHREAD_COND_INITIALIZER;

struct Interruptible_wait {
    Thread_state &thread;
    Wait_queue &queue;
    uint64_t signals;
};
std::vector<Interruptible_wait *> sleeping;

Ipc_wait *ipc_waiters;

// CPU の選択は Scheduler に任せ、許可された集合をそのまま渡す。
l4_umword_t guest_cpus;
bool spin_before_blocking = false;

// 同じCPU上で計算が続いても、通信相手が既定の10 msを待たずに済むようにする。
// 優先度とCPUの選択は従来どおり。実行中のスレッドなので設定失敗時は既定値で続ける。
void set_guest_quantum(pthread_t id, l4_sched_cpu_set_t affinity)
{
    auto param = l4_sched_param(2, Thread_state::Default_quantum_us);
    param.affinity = affinity;
    L4::Cap<L4::Thread> thread(pthread_l4_cap(id));
    auto scheduler = L4Re::Env::env()->scheduler();
    if (l4_error(scheduler->run_thread(thread, param)) < 0)
        std::fprintf(stderr, "[linux-comp] Cannot set guest time slice\n");
}

}

pthread_rwlock_t &Read_mostly_lock::local()
{
    // native スレッドの生存中は区画を変えない。CPU 移動や exec でも対が崩れない。
    static unsigned next;
    thread_local unsigned const slot = __atomic_fetch_add(&next, 1U, __ATOMIC_RELAXED) % std::size(slots);
    return slots[slot].lock;
}

Read_mostly_lock::Read_mostly_lock(Readers readers)
{
    pthread_rwlockattr_t attr;
    if (int error = pthread_rwlockattr_init(&attr))
        fail("Cannot initialize rwlock attributes", error);
    // L4Re の LinuxThreads は attr_init と静的初期化で既定値が異なる。
    if (readers == Readers::Interdependent) {
        if (int error = pthread_rwlockattr_setkind_np(&attr, PTHREAD_RWLOCK_PREFER_READER_NP))
            fail("Cannot permit dependent readers", error);
    } else if (int error = pthread_rwlockattr_setkind_np(&attr, PTHREAD_RWLOCK_PREFER_WRITER_NP))
        fail("Cannot set writer preference", error);
    for (auto &slot : slots)
        if (int error = pthread_rwlock_init(&slot.lock, &attr))
            fail("Cannot initialize shared section", error);
    pthread_rwlockattr_destroy(&attr);
}

Read_mostly_lock::~Read_mostly_lock()
{
    for (auto &slot : slots)
        pthread_rwlock_destroy(&slot.lock);
}

void Read_mostly_lock::lock_shared()
{
    if (int error = pthread_rwlock_rdlock(&local()))
        fail("Cannot enter shared section", error);
}

void Read_mostly_lock::unlock_shared()
{
    if (int error = pthread_rwlock_unlock(&local()))
        fail("Cannot leave shared section", error);
}

void Read_mostly_lock::lock()
{
    // Files を保持する読み手が Process の読み手を待つこともある。
    // 一部の区画を保持したまま他の区画の読み手を待たない。
    for (;;) {
        size_t i = 0;
        for (; i < std::size(slots); ++i) {
            int error = pthread_rwlock_trywrlock(&slots[i].lock);
            if (error == EBUSY) break;
            if (error) fail("Cannot enter exclusive section", error);
        }
        if (i == std::size(slots)) return;
        auto &busy = slots[i].lock;
        while (i) pthread_rwlock_unlock(&slots[--i].lock);
        if (int error = pthread_rwlock_wrlock(&busy))
            fail("Cannot wait for shared section", error);
        pthread_rwlock_unlock(&busy);
    }
}

void Read_mostly_lock::unlock()
{
    for (auto &slot : slots)
        if (int error = pthread_rwlock_unlock(&slot.lock))
            fail("Cannot leave exclusive section", error);
}

long cpu_mask(l4_umword_t &mask)
{
    auto scheduler = L4Re::Env::env()->scheduler();
    if (!scheduler.is_valid())
        return -EACCES;
    auto cpus = l4_sched_cpu_set(0, 0);
    l4_umword_t limit = 0;
    if (l4_error(scheduler->info(&limit, &cpus)) < 0)
        return -EIO;
    if (limit > sizeof(mask) * 8)
        return -EOPNOTSUPP;
    mask = cpus.map;
    return 0;
}

void initialize_scheduling()
{
    l4_umword_t mask;
    // A single CPU still needs the same base quantum as a multi-CPU guest.
    if (cpu_mask(mask) == 0 && mask) {
        guest_cpus = mask;
        set_guest_quantum(pthread_self(), l4_sched_cpu_set(0, 0, mask));
    }
    if (!(guest_cpus & (guest_cpus - 1))) {
        for (auto mutex : {&files_mutex, &process_mutex})
            if (int error = pthread_mutex_init(mutex, nullptr))
                fail("Cannot initialize state lock", error);
        return;
    }

    // 複数CPUで競合するときは、待機列と所有権の移譲をFiascoのPI mutexに任せる。
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    if (int error = pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT))
        fail("Cannot set state lock protocol", error);
    for (auto mutex : {&files_mutex, &process_mutex})
        if (int error = pthread_mutex_init(mutex, &attr))
            fail("Cannot initialize state lock", error);
    pthread_mutexattr_destroy(&attr);
}

long create_native_thread(pthread_t *id, void *(*entry)(void *), void *argument, bool guest_thread)
{
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, 65536);
    if (guest_thread && guest_cpus)
        attributes.affinity = l4_sched_cpu_set(0, 0, guest_cpus);
    int error = pthread_create(id, &attributes, entry, argument);
    // libpthreadはaffinityだけを受け取るため、生成後に同じ配置で時間枠を指定する。
    if (!error && guest_thread && guest_cpus) {
        set_guest_quantum(*id, attributes.affinity);
        // 2 CPU ではロック所有者と待機者だけで両 CPU を使い切る。
        // 競合時はスピンせず PI mutex の待ち列に入る。
        if (__builtin_popcountl(guest_cpus) > 2)
            __atomic_store_n(&spin_before_blocking, true, __ATOMIC_RELEASE);
    }
    pthread_attr_destroy(&attributes);
    return error ? -error : 0;
}

static void acquire(pthread_mutex_t &mutex)
{
    if (__atomic_load_n(&spin_before_blocking, __ATOMIC_RELAXED)) {
        if (pthread_mutex_trylock(&mutex) == 0)
            return;
        // 複数CPUに分散したワーカースレッド間の短いsyscall競合でカーネルPI mutex待機を避ける。
        auto *status = mutex.__m_pi_lock.status;
        unsigned jitter = (reinterpret_cast<uintptr_t>(&jitter) >> 6) & 7U;
        // 長い競合では所有者の実行を妨げないよう短い探索で PI 待ちに移る。
        constexpr unsigned Spin_limit = 16;
        for (unsigned spin = 0, backoff = 2; spin < Spin_limit; ++spin) {
            if (!status || __atomic_load_n(status, __ATOMIC_RELAXED) == 0) {
                if (pthread_mutex_trylock(&mutex) == 0)
                    return;
            }
            for (unsigned k = 0; k < backoff + jitter; ++k)
                __asm__ volatile("pause" ::: "memory");
            if (backoff < 16)
                backoff <<= 1;
        }
    }
    if (int error = pthread_mutex_lock(&mutex))
        fail("Cannot lock state lock", error);
}

static void release(pthread_mutex_t &mutex)
{
    if (int error = pthread_mutex_unlock(&mutex))
        fail("Cannot unlock state lock", error);
}

static bool has_files()
{
    return domain == State_domain::Files
        || domain == State_domain::Both || extra_files;
}

static bool has_process()
{
    return domain == State_domain::Process
        || domain == State_domain::Both || extra_process;
}

static bool shared_execution()
{
    return domain == State_domain::Running || domain == State_domain::Maps
        || domain == State_domain::Device;
}

// Files と Process の既存の処理には、検査後にゲスト番地を直接使うものがある。
// 待機や IPC をまたいで pin しない。再開後の検査には新しい写像を使う。
static void pin_guest()
{
    if (active_syscall && (domain == State_domain::Files || domain == State_domain::Process)) {
        borrowed = &active_syscall->process->address_space->mapping_lock;
        borrowed->pin();
    }
}

static void unpin_guest()
{
    if (borrowed) {
        borrowed->unpin();
        borrowed = nullptr;
    }
}

// lifecycle → 写像変更またはデバイス → Files → Process → ゲスト番地。
// 制御側は個々のオブジェクトを取得せず、共有区間の終了を待つ。
void lock_state()
{
    if (shared_execution()) {
        lifecycle.lock_shared();
        if (domain == State_domain::Device)
            device_mutex->lock();
        if (domain == State_domain::Maps)
            active_syscall->process->address_space->mapping_lock.transaction.lock();
    } else if (domain == State_domain::Both) {
        lifecycle.lock();
    }
    if (has_files()) acquire(files_mutex);
    if (has_process()) acquire(process_mutex);
    pin_guest();
}

void lock_state(State_domain requested)
{
    domain = requested;
    lock_state();
}

static void release_resources()
{
    if (has_files()) release(files_mutex);
    if (domain == State_domain::Device)
        device_mutex->unlock();
    if (domain == State_domain::Maps)
        active_syscall->process->address_space->mapping_lock.transaction.unlock();
    if (domain == State_domain::Both)
        lifecycle.unlock();
    else if (shared_execution())
        lifecycle.unlock_shared();
}

void unlock_state()
{
    unpin_guest();
    if (has_process()) release(process_mutex);
    release_resources();
}

// 共有オブジェクトの借用前に呼ぶ。制御要求で合流済みならそのまま完了する。
void enter_state(State_domain requested)
{
    if (domain == requested || domain == State_domain::Both) return;
    unlock_state();
    lock_state(requested);
}

void lock_both_domains()
{
    enter_state(State_domain::Both);
}

Device_scope::Device_scope(std::mutex &mutex) : previous(domain)
{
    if (previous == State_domain::Running) {
        // lifecycle の共有権を維持したまま対象のロックだけを追加する。
        device_mutex = &mutex;
        domain = State_domain::Device;
        device_mutex->lock();
    } else {
        unlock_state();
        device_mutex = &mutex;
        lock_state(State_domain::Device);
    }
}

Device_scope::~Device_scope()
{
    if (previous == State_domain::Running) {
        device_mutex->unlock();
        domain = previous;
    } else {
        unlock_state();
        lock_state(previous);
    }
    device_mutex = nullptr;
}

Files_guard::Files_guard(bool needed)
: acquired(needed && (domain == State_domain::Device || domain == State_domain::Running || domain == State_domain::Idle) && !extra_files)
{
    if (acquired) {
        acquire(files_mutex);
        extra_files = true;
    }
}

Files_guard::~Files_guard()
{
    if (acquired) {
        extra_files = false;
        release(files_mutex);
    }
}

Process_guard::Process_guard() : acquired(!has_process())
{
    if (acquired) {
        acquire(process_mutex);
        extra_process = true;
    }
}

Process_guard::~Process_guard()
{
    if (acquired) {
        extra_process = false;
        release(process_mutex);
    }
}

// 条件の検査から cond_wait まで Process を保持する。復帰時は取得順を守る。
static int sleep_on(pthread_cond_t &changed, timespec const *deadline = nullptr)
{
    unpin_guest();
    release_resources();
    int result = deadline ? pthread_cond_timedwait(&changed, &process_mutex, deadline)
                          : pthread_cond_wait(&changed, &process_mutex);
    if (domain != State_domain::Process) {
        release(process_mutex);
        lock_state();
    } else
        pin_guest();
    return result;
}

uint32_t current_guest_tid()
{
    return active_syscall ? active_syscall->tid : 0;
}

// fork側と停止側が同じ条件変数を使う。ここでは再びcheckpointを呼ぶ
// wait_state_change()を使わず、各条件が解消するまでゲストへの復帰を止める。
void control_checkpoint(Thread_state &thread)
{
    auto &process = *thread.process;
    if (thread.exited() || (!process.fork_waiting && !process.stopped))
        return;
    thread.phase = Thread_phase::Parked;
    if (process.fork_waiting)
        pthread_cond_broadcast(&state_changed);
    while (process.fork_waiting || (process.stopped && !process.group_exiting))
        sleep_on(state_changed);
    thread.phase.store(Thread_phase::Syscall, std::memory_order_release);
}

bool wait_for_fork_peers(Thread_state &caller)
{
    auto &process = *caller.process;
    // native処理が一時的にロックを外すだけでは、複製可能とは限らない。
    // 待機から復帰するスレッドは、同じロックを再取得してから進む。
    auto ready = [&] {
        return std::all_of(process.threads.begin(), process.threads.end(), [&](auto peer) {
            return peer == &caller || peer->phase == Thread_phase::Waiting
                || peer->phase == Thread_phase::Parked;
        });
    };
    // ロック外で別のforkが準備を終えている場合、そのsnapshotを先に完了させる。
    control_checkpoint(caller);
    if (process.group_exiting)
        return false;
    if (!ready()) {
        process.fork_waiting = true;
        for (auto peer : process.threads)
            peer->refresh_id_cache();
        // native入口途中や例外IPC中なら次の試行で拾う。通知が多くても期限を延長しない。
        timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        while (!ready() && !process.group_exiting && !process.stopped) {
            timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if ((now.tv_sec - start.tv_sec) * 1000000000LL + now.tv_nsec - start.tv_nsec >= 100000000)
                break;
            for (auto peer : process.threads)
                if (peer != &caller && peer->phase == Thread_phase::Guest)
                    request_checkpoint(*peer);
            timespec deadline;
            clock_gettime(CLOCK_REALTIME, &deadline);
            deadline.tv_nsec += 1000000;
            if (deadline.tv_nsec >= 1000000000) {
                ++deadline.tv_sec;
                deadline.tv_nsec -= 1000000000;
            }
            sleep_on(state_changed, &deadline);
        }
        // ここからsnapshot確定までは両ロックを保持する。待機側は再取得まで進めない。
        process.fork_waiting = false;
        for (auto peer : process.threads)
            peer->refresh_id_cache();
        pthread_cond_broadcast(&state_changed);
    }
    return ready() && !process.group_exiting && !process.stopped
        && process.address_space->execution_threads == process.threads.size();
}

namespace {
// 条件変数でもL4 IPCでも、待機の公開と取り消しはロック下で行う。
// ゲストを持たない受信スレッドや終了処理は実行状態を変更しない。
void begin_wait(Thread_state *thread)
{
    if (thread && thread->phase == Thread_phase::Syscall) {
        thread->phase = Thread_phase::Waiting;
        if (thread->process->fork_waiting)
            pthread_cond_broadcast(&state_changed);
    }
}

void end_wait(Thread_state *thread)
{
    if (thread && thread->phase == Thread_phase::Waiting) {
        thread->phase = Thread_phase::Syscall;
        if (thread->process->fork_waiting || thread->process->stopped) {
            Process_guard guard;
            control_checkpoint(*thread);
        }
    }
}

int wait_changed(timespec const *deadline)
{
    Process_guard guard;
    begin_wait(active_syscall);
    int result = sleep_on(state_changed, deadline);
    end_wait(active_syscall);
    return result;
}
}

void wait_for_object_retry()
{
    timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 100000;
    if (deadline.tv_nsec >= 1000000000) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= 1000000000;
    }
    wait_state_change_until(deadline);
}

void wait_state_change()
{
    wait_changed(nullptr);
}

int wait_state_change_until(timespec const &deadline)
{
    return wait_changed(&deadline);
}

// デバイス別と割込み用の2列に同時登録する。起床順にかかわらず解除は定数時間。
struct Ipc_wait {
    Thread_state &thread;
    L4::Cap<L4::Irq> irq;
    Ipc_wait *next;
    Ipc_wait **link;

    Ipc_wait(Ipc_wait *&head, Thread_state &thread, uintptr_t irq)
    : thread(thread), irq(irq), next(head), link(&head)
    {
        if (next) next->link = &next;
        head = this;
    }
    Ipc_wait(Ipc_wait const &) = delete;
    Ipc_wait &operator=(Ipc_wait const &) = delete;
    ~Ipc_wait()
    {
        *link = next;
        if (next) next->link = link;
    }
};

void Wait_queue::notify()
{
    Process_guard guard;
    pthread_cond_broadcast(&changed);
    for (auto waiter = receivers; waiter; waiter = waiter->next)
        waiter->irq->trigger();
}

void Wait_queue::notify_thread(uint32_t tid)
{
    Process_guard guard;
    for (auto waiter = receivers; waiter; waiter = waiter->next)
        if (waiter->thread.tid == tid) {
            waiter->irq->trigger();
            return;
        }
    // 条件変数では起床するスレッドを指定できない。対象が登録済みの場合のみ
    // 同じ条件変数の待機者に再判定を促す。IPC待機者のIRQには触れない。
    for (auto entry : sleeping)
        if (&entry->queue == this && entry->thread.tid == tid) {
            pthread_cond_broadcast(&changed);
            return;
        }
}

void Wait_queue::wait_ipc(Thread_state &thread, uintptr_t irq, void (*receive)(void *), void *arg)
{
    // デバイス別の列と割込み先の両方を Process で保護する。
    // 登録からopen wait開始までの通知はIRQに保留される。UTCBはreceive内で退避する。
    Process_guard guard;
    begin_wait(&thread);
    {
        Ipc_wait device(receivers, thread, irq);
        Ipc_wait interrupt(ipc_waiters, thread, irq);
        if (thread.process->group_exiting || signal_ready(thread))
            interrupt.irq->trigger();
        State_release unlock;
        receive(arg);
    }
    end_wait(&thread);
}

long wait_semaphore(Thread_state &thread, L4::Cap<L4::Semaphore> semaphore, l4_timeout_t timeout)
{
    begin_wait(&thread);
    unlock_state();
    long result = l4_error(semaphore->down(timeout));
    lock_state();
    end_wait(&thread);
    return result;
}

// 登録先の bucket と独立して眠る。待機中は実行権を手放すので、fork や
// シグナル配送も進行できる。復帰時は必ず待機者の mutex を先に手放す。
int Futex_wait::wait(Thread_state &thread, timespec const *deadline)
{
    std::unique_lock lock(mutex);
    while (!awakened) {
        if (thread.process->group_exiting || signal_ready(thread))
            return EINTR;
        begin_wait(&thread);
        unlock_state();
        int error = deadline ? pthread_cond_timedwait(&changed, mutex.native_handle(), deadline)
                             : pthread_cond_wait(&changed, mutex.native_handle());
        lock.unlock();
        lock_state();
        end_wait(&thread);
        if (error) return error;
        lock.lock();
    }
    return 0;
}

void Futex_wait::wake()
{
    std::lock_guard lock(mutex);
    awakened = true;
    pthread_cond_signal(&changed);
}

void Futex_wait::interrupt()
{
    std::lock_guard lock(mutex);
    pthread_cond_signal(&changed);
}

int Wait_queue::wait(Thread_state &thread, timespec const *deadline, uint64_t signals)
{
    Process_guard guard;
    if (thread.process->group_exiting || signal_ready(thread))
        return EINTR;
    Interruptible_wait entry{thread, *this, signals};
    sleeping.push_back(&entry);
    begin_wait(&thread);
    int result = sleep_on(changed, deadline);
    sleeping.erase(std::find(sleeping.begin(), sleeping.end(), &entry));
    end_wait(&thread);
    return result;
}

void notify_state_change()
{
    Process_guard guard;
    pthread_cond_broadcast(&state_changed);
}

// signal・停止・終了を発行する側だけが、両ロック下で割込み先を調べる。
// FDのreadiness通知では無関係なIPC受信者やfutex待機者を走査しない。
void notify_control_change()
{
    pthread_cond_broadcast(&state_changed);
    for (auto waiter = ipc_waiters; waiter; waiter = waiter->next) {
        auto &thread = waiter->thread;
        if (thread.process->group_exiting || thread.process->stopped || signal_ready(thread))
            waiter->irq->trigger();
    }
    for (auto entry : sleeping) {
        auto &thread = entry->thread;
        if (thread.process->group_exiting || thread.process->stopped || signal_ready(thread)
            || ((thread.pending_signals | thread.process->pending_signals) & entry->signals))
            entry->queue.notify();
    }
    notify_futex_interrupts();
}

void copy_guest_fx(void *destination, Execution_context const &execution, Registers const &r)
{
    auto saved = reinterpret_cast<unsigned char const *>(&r) - Fx_state_size;
    if (execution.full_fx || execution.anchor[CAPCOMP_ANCHOR_ASYNC / sizeof(uintptr_t)]) {
        std::memcpy(destination, saved, Fx_state_size);
        return;
    }
    // native処理中もx87はゲストのまま。MXCSRとXMMは入口で保存した値を使う。
    // signal frame内の宛先には16バイト境界を要求しない。
    alignas(16) unsigned char state[Fx_state_size]{};
    asm volatile("fxsave64 %0" : "+m"(state));
    std::memcpy(state + CAPCOMP_FX_MXCSR, saved + CAPCOMP_FX_MXCSR, sizeof(uint32_t));
    std::memcpy(state + CAPCOMP_FX_XMM, saved + CAPCOMP_FX_XMM, 16 * 16);
    std::memcpy(destination, state, sizeof(state));
}

static void restart_interrupted_call(Thread_state &thread, Registers &r, uint64_t number)
{
    // 未転送のI/Oとwaitはhandler復帰後に同じcallqを再実行する。timeout付きfutexとは分ける。
    unsigned signal = ready_signal(thread);
    if (int64_t(r.rax) == -EINTR
        && (number == 0 || number == 1 || number == 19 || number == 20 || number == 61 || number == 247)
        && signal_ready(thread) && (thread.process->signal_actions->entries[signal].flags & 0x10000000)) {
        r.rax = number;
        *reinterpret_cast<uint64_t *>(thread.execution.guest_rsp) -= 2;
    }
}

namespace {
enum class Entry { Syscall, Async_signal };

// 停止・終了・signal の発行と他スレッドの phase の観測は Both で行う。
// 通常入口では lifecycle の共有権だけで、自分の phase を公開できる。
bool needs_control(Thread_state const &thread)
{
    auto const &process = *thread.process;
    return process.fork_waiting || process.group_exiting || process.stopped
        || process.pending_signals || thread.pending_signals || thread.execution.fault_signal
        || (process.process_index && process.process_index->events().generation(process.pid) != process.observed_signal_generation);
}

void check_process(Thread_state &thread)
{
    if (domain != State_domain::Both) {
        if (!needs_control(thread))
            return;
        lock_both_domains();
    }
    sync_control(*thread.process);
    control_checkpoint(thread);
    if (thread.process->group_exiting && !thread.exited())
        exit_thread(thread, thread.process->group_status, false);
}

long handle_entry(Thread_state &thread, Registers &r, Entry entry)
{
    // 読取り専用の時刻取得はIDキャッシュと同様にGuestのまま完了できる。
    // forkはGuestを安全点と見なさず、制御要求時には通常入口へ戻す。
    if (entry == Entry::Syscall && try_read_time(thread, r))
        return r.rax;
    // 実行状態と制御要求だけをここで扱う。FD や写像の同期は各操作が選ぶ。
    lock_state(entry == Entry::Syscall ? State_domain::Running : State_domain::Both);
    active_syscall = &thread;
    thread.phase.store(Thread_phase::Syscall, std::memory_order_release);
    thread.collect_cached_calls();
    check_process(thread);
    if (entry == Entry::Syscall && !thread.exited()) {
        uint64_t number = r.rax;
        r.rax = dispatch_syscall(r, thread);
        check_process(thread);
        if (!thread.exited() && int64_t(r.rax) == -EINTR)
            restart_interrupted_call(thread, r, number);
    }
    // exec確定後のsignalは新しい処分で配送する。旧stackにフレームを作らない。
    if (!thread.exited() && !thread.next_image) {
        if (domain == State_domain::Both)
            deliver_signal(thread, r);
        if (!thread.exited())
            thread.phase.store(Thread_phase::Guest, std::memory_order_release);
    }
    thread.refresh_id_cache();
    unlock_state();
    active_syscall = nullptr;
    domain = State_domain::Both;

    // capcomp_finishはnative入口へ非局所復帰するので、TLSとロックを先に戻す。
    if (thread.next_image)
        capcomp_finish(0, &thread.execution);
    if (thread.exited())
        capcomp_finish(thread.exit_status, &thread.execution);
    return r.rax;
}
}

extern "C" long capcomp_l4_dispatch(Registers *r, Thread_state *current)
{
    return handle_entry(*current, *r, Entry::Syscall);
}

extern "C" long capcomp_l4_async(Registers *r, Thread_state *current)
{
    return handle_entry(*current, *r, Entry::Async_signal);
}
}
