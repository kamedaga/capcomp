#pragma once

#include "../task.h"
#include <l4/sys/types.h>
#include <pthread.h>
#include <ctime>

namespace Capcomp {
// 状態操作はこのmutexで直列化する。futex・wait・生成待ちでは必ず解放してから眠る。
extern pthread_mutex_t runtime_mutex;
extern pthread_cond_t runtime_changed;
void initialize_scheduling();
void runtime_lock();
void runtime_unlock();
void runtime_wait();
int runtime_wait_until(timespec const &deadline);
void runtime_notify();

// runtime mutexを保持して条件を確認し、同じmutexの下で待機・通知する。
// 通常の起床先は対象の待機列に限り、signal・停止・終了は別途割り込ませる。
class Wait_queue {
    pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
public:
    Wait_queue() = default;
    Wait_queue(Wait_queue const &) = delete;
    Wait_queue &operator=(Wait_queue const &) = delete;
    ~Wait_queue() { pthread_cond_destroy(&changed); }
    int wait(Thread_state &thread, timespec const *deadline = nullptr);
    void notify() { pthread_cond_broadcast(&changed); }
};

long cpu_mask(l4_umword_t &mask);
long create_native_thread(pthread_t *id, void *(*entry)(void *), void *argument, uint32_t guest_tid = 0);
void register_thread(Thread_state &thread);
void publish_file_faults(Thread_state &thread);

uint32_t allocate_tid(Process_state &process, long *error, bool same_group = false);
long ensure_family(Process_state &process);
uint32_t native_pid();
L4::Cap<L4::Thread> child_receiver();
void register_child(std::shared_ptr<Process_state> const &process,
                    std::shared_ptr<Child_task> const &child);
void unregister_child(std::shared_ptr<Child_task> const &child);
uint32_t parent_pid(Process_state const &process);
void process_exited(Thread_state &thread);
void release_vfork(Process_state &process);
void drain_native_children();
void child_exited(Process_state &parent, Child_task &child, int status, int signal = 0);
long clone_shared(Thread_state &thread, Registers const &registers);
void exit_thread(Thread_state &thread, int status, bool group);
extern "C" [[noreturn]] void capcomp_abort_thread(Thread_state *thread);
void finish_runtime();
void finish_receiver();

long futex_call(Thread_state &thread, Registers const &registers);
void wake_futex(Thread_state &thread, uintptr_t address);
long wait_child_id(Thread_state &thread, Registers const &registers);

long signal_call(Thread_state &thread, Registers const &registers);
bool signal_ready(Thread_state const &thread);
void deliver_signal(Thread_state &thread, Registers &registers);
long restore_signal(Thread_state &thread, Registers &registers);
}
