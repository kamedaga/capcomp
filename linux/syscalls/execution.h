#pragma once

#include "wait_queue.h"
#include <l4/sys/types.h>
#include <cstdint>
#include <pthread.h>
#include <ctime>

namespace Capcomp {
struct Thread_state;
struct Registers;

// FilesはFD表・VFS・デバイス、Processは実行状態・signal・futexを保護する。
// 両方から読む状態（写像・資格情報・スレッド一覧）の変更はFiles → Process順。
// native受信側は担当を指定する。ゲストの一時解放・復帰では同じ組を取り直す。
enum class State_domain { Both, Process, Files };
State_domain syscall_domain(Registers const &r);
bool try_read_time(Thread_state &thread, Registers &r);
void lock_state(State_domain domain);
void lock_both_domains();

// Filesからsignal判定や待機登録に入る短い区間だけProcessも保持する。
class Process_guard {
    bool acquired;
public:
    Process_guard();
    ~Process_guard();
    Process_guard(Process_guard const &) = delete;
    Process_guard &operator=(Process_guard const &) = delete;
};

uint32_t current_guest_tid();
void control_checkpoint(Thread_state &thread);
bool wait_for_fork_peers(Thread_state &caller);
void initialize_scheduling();
void lock_state();
void unlock_state();

// Syscallのまま未公開の資源を準備する。Waitingと異なりforkの安全点にはしない。
class State_release {
public:
    State_release() { unlock_state(); }
    ~State_release() { lock_state(); }
    State_release(State_release const &) = delete;
    State_release &operator=(State_release const &) = delete;
};
void wait_state_change();
int wait_state_change_until(timespec const &deadline);
void notify_state_change();
void notify_control_change();

long cpu_mask(l4_umword_t &mask);
long create_native_thread(pthread_t *id, void *(*entry)(void *), void *argument, bool guest_thread = false);
}
