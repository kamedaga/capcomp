#pragma once

#include "wait_queue.h"
#include <l4/sys/types.h>
#include <cstdint>
#include <pthread.h>
#include <mutex>
#include <ctime>

namespace Capcomp {
struct Thread_state;
struct Registers;

// Files は従来の VFS と FD 表、Process は signal・待機・スレッド一覧を保護する。
// Device は open ごとに独立。制御処理 (Both) だけは実行中のデバイス操作と合流する。
// Running は実行中のスレッド自身だけを操作し、制御要求とだけ同期する。
enum class State_domain { Both, Running, Process, Files, Device, Maps, Idle };
void enter_state(State_domain requested);
bool try_read_time(Thread_state &thread, Registers &r);
void lock_state(State_domain domain);
void lock_both_domains();

// open の強参照を保持してから切り替える。IPC・条件待ち中は所有権を手放す。
class Device_scope {
    State_domain previous;
public:
    explicit Device_scope(std::mutex &mutex);
    ~Device_scope();
    Device_scope(Device_scope const &) = delete;
    Device_scope &operator=(Device_scope const &) = delete;
};

// デバイス内から FD 表や監視一覧へアクセスする区間だけ取得する。
class Files_guard {
    bool acquired;
public:
    explicit Files_guard(bool needed = true);
    ~Files_guard();
    Files_guard(Files_guard const &) = delete;
    Files_guard &operator=(Files_guard const &) = delete;
};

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
void wait_for_object_retry();
void wait_state_change();
int wait_state_change_until(timespec const &deadline);
void notify_state_change();
void notify_control_change();

long cpu_mask(l4_umword_t &mask);
long create_native_thread(pthread_t *id, void *(*entry)(void *), void *argument, bool guest_thread = false);
}
