#include "lifecycle.h"
#include "control.h"
#include "identity.h"
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
enum Signal_number : unsigned {
    Signal_kill = 9,
    Signal_child = 17,
    Signal_continue = 18,
    Signal_stop = 19,
    Signal_terminal_write = 22,
    Signal_urgent = 23,
    Signal_window_change = 28,
};
constexpr unsigned Max_signal = 64;
constexpr uintptr_t Ignore_handler = 1;
constexpr uint64_t No_child_stop = 1;
constexpr uint64_t No_child_wait = 2;
constexpr uint64_t Signal_info = 4;
constexpr uint64_t Probe_flags = 0x400;
constexpr uint64_t Expose_tagbits = 0x800;
constexpr uint64_t Restorer = 0x04000000;
constexpr uint64_t On_stack = 0x08000000;
constexpr uint64_t Restart = 0x10000000;
constexpr uint64_t No_defer = 0x40000000;
constexpr uint64_t Reset_handler = 0x80000000;
constexpr uint64_t Supported_action_flags = No_child_stop | No_child_wait | Signal_info
    | Restorer | On_stack | Restart | No_defer | Reset_handler;
constexpr uint64_t Signal_set_size = sizeof(uint64_t);
constexpr int64_t Nanoseconds_per_second = 1000000000;
constexpr size_t Red_zone_size = 128;
constexpr unsigned Stack_pointer_register = 15;
constexpr unsigned Instruction_pointer_register = 16;
constexpr uint64_t Direction_flag = 0x400;
constexpr int32_t Alternate_stack_disabled = 2;
constexpr int32_t On_alternate_stack = 1;
constexpr size_t Minimum_alt_stack = 2048;

enum Signal_syscall : uint64_t {
    Set_action = 13,
    Set_mask = 14,
    Pause = 34,
    Pending = 127,
    Timed_wait = 128,
    Suspend = 130,
    Alt_stack = 131,
};

constexpr uint64_t signal_bit(unsigned signal)
{
    return uint64_t(1) << (signal - 1);
}
constexpr uint64_t Unmaskable = signal_bit(Signal_kill) | signal_bit(Signal_stop);

bool ignored_by_default(unsigned signal)
{
    return signal == Signal_child || signal == Signal_continue
        || signal == Signal_urgent || signal == Signal_window_change;
}

Child_info signal_info(Thread_state const &thread, unsigned signal)
{
    auto &process = *thread.process;
    auto &sources = thread.pending_signals & signal_bit(signal) ? thread.signal_sources : process.signal_sources;
    auto it = sources.find(signal);
    if (it != sources.end()) {
        Child_info info{};
        info.signo = signal;
        info.code = it->second.code;
        info.pid = it->second.pid;
        info.uid = it->second.uid;
        return info;
    }
    if (signal == Signal_child)
        return process.child_info;
    Child_info info{};
    info.signo = signal;
    info.pid = process.pid;
    info.uid = Guest_uid;
    return info;
}
struct Guest_stack {
    uint64_t pointer;
    int32_t flags;
    int32_t padding;
    uint64_t size;
};
struct Guest_mcontext {
    uint64_t registers[23];
    uint64_t fpregs;
    uint64_t reserved[8];
};
struct Guest_ucontext {
    uint64_t flags;
    uint64_t link;
    Guest_stack stack;
    Guest_mcontext machine;
    uint64_t mask[16];
};
struct Signal_frame {
    uint64_t restorer;
    Guest_ucontext context;
    Child_info info;
    // frame基点が8 mod 16なので、FXSAVEの内容はコピーで出し入れする。
    unsigned char fx[Fx_state_size];
};
static_assert(offsetof(Guest_ucontext, machine) == 40 && offsetof(Guest_ucontext, mask) == 296,
              "Linux amd64のucontext配置と一致する必要があります。");

void save_registers(Registers const &r, uint64_t *g, uintptr_t rsp, uintptr_t rip)
{
    uint64_t values[] = {r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, rsp, rip, r.flags, 0x33, 0, 0, 0, 0};
    std::memcpy(g, values, sizeof(values));
}
void load_registers(uint64_t const *g, Registers &r)
{
    r.r8 = g[0];
    r.r9 = g[1];
    r.r10 = g[2];
    r.r11 = g[3];
    r.r12 = g[4];
    r.r13 = g[5];
    r.r14 = g[6];
    r.r15 = g[7];
    r.rdi = g[8];
    r.rsi = g[9];
    r.rbp = g[10];
    r.rbx = g[11];
    r.rdx = g[12];
    r.rax = g[13];
    r.rcx = g[14];
    r.flags = g[17];
}
}

unsigned ready_signal(Thread_state const &thread)
{
    uint64_t pending = (thread.process->pending_signals | thread.pending_signals) & (~thread.signal_mask | Unmaskable);
    if (!pending)
        return 0;
    if (pending & signal_bit(Signal_kill))
        return Signal_kill;
    while (pending) {
        unsigned signal = __builtin_ctzll(pending) + 1;
        pending &= pending - 1;
        auto handler = thread.process->signal_actions->entries[signal].handler;
        if (handler == Ignore_handler || (!handler && ignored_by_default(signal)))
            continue;
        return signal;
    }
    return 0;
}

bool signal_ready(Thread_state const &thread) { return ready_signal(thread); }

namespace {
bool on_signal_stack(Thread_state const &thread, uintptr_t rsp)
{
    return thread.signal_stack_size && rsp > thread.signal_stack
        && rsp - thread.signal_stack <= thread.signal_stack_size;
}

Guest_stack signal_stack_state(Thread_state const &thread, uintptr_t rsp)
{
    int32_t flags = !thread.signal_stack_size ? Alternate_stack_disabled
        : on_signal_stack(thread, rsp) ? On_alternate_stack : 0;
    return {thread.signal_stack, flags, 0, thread.signal_stack_size};
}

long alternate_stack(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto previous = signal_stack_state(thread, thread.execution.guest_rsp + 8);
    if (r.rsi && !space.writable(r.rsi, sizeof(previous)))
        return -EFAULT;
    Guest_stack next{};
    if (r.rdi) {
        if (!space.readable(r.rdi, sizeof(next)))
            return -EFAULT;
        if (previous.flags == On_alternate_stack)
            return -EPERM;
        std::memcpy(&next, reinterpret_cast<void const *>(r.rdi), sizeof(next));
        if (next.flags != 0 && next.flags != Alternate_stack_disabled)
            return -EINVAL;
        if (!next.flags) {
            if (next.size < Minimum_alt_stack)
                return -ENOMEM;
            if (!space.writable(next.pointer, next.size))
                return -EFAULT;
        }
    }
    if (r.rsi)
        std::memcpy(reinterpret_cast<void *>(r.rsi), &previous, sizeof(previous));
    if (r.rdi) {
        thread.signal_stack = next.flags ? 0 : next.pointer;
        thread.signal_stack_size = next.flags ? 0 : next.size;
    }
    return 0;
}

long set_action(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    if (!r.rdi || r.rdi > Max_signal || r.rdi == Signal_kill || r.rdi == Signal_stop || r.r10 != Signal_set_size)
        return -EINVAL;
    if (r.rdx && !space.writable(r.rdx, sizeof(Signal_action)))
        return -EFAULT;
    Signal_action next{};
    if (r.rsi) {
        if (!Guest_access(space).load(r.rsi, next))
            return -EFAULT;
        // BionicはSA_EXPOSE_TAGBITSを指定する。amd64のfault番地にはタグがない。
        // SA_UNSUPPORTEDで問い合わせた場合は、対応するフラグだけを読み戻せるようにする。
        if (next.flags & Probe_flags)
            next.flags &= Supported_action_flags;
        next.flags &= ~Expose_tagbits;
        if (next.flags & ~Supported_action_flags)
            return -EOPNOTSUPP;
    }
    auto &action = process.signal_actions->entries[r.rdi];
    if (r.rdx)
        std::memcpy(reinterpret_cast<void *>(r.rdx), &action, sizeof(action));
    if (r.rsi) {
        action = next;
        if (next.handler == Ignore_handler) {
            uint64_t bit = signal_bit(r.rdi);
            process.pending_signals &= ~bit;
            process.signal_sources.erase(r.rdi);
            for (auto current : process.threads) {
                current->pending_signals &= ~bit;
                current->signal_sources.erase(r.rdi);
            }
        }
    }
    return 0;
}

long set_mask(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    if (r.r10 != Signal_set_size)
        return -EINVAL;
    uint64_t previous = thread.signal_mask, mask = 0;
    long result = with_guest_memory(space, [&](Guest_access const &access) -> long {
        if (r.rsi && !access.load(r.rsi, mask))
            return -EFAULT;
        if (r.rsi && r.rdi > 2)
            return -EINVAL;
        return !r.rdx || access.store(r.rdx, previous) ? 0 : -EFAULT;
    });
    if (result < 0)
        return result;
    if (r.rsi) {
        if (r.rdi == 0)
            thread.signal_mask |= mask;
        else if (r.rdi == 1)
            thread.signal_mask &= ~mask;
        else
            thread.signal_mask = mask;
        thread.signal_mask &= ~Unmaskable;
    }
    return 0;
}

long pending_signals(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    if (r.rsi != Signal_set_size)
        return -EINVAL;
    uint64_t pending = (process.pending_signals | thread.pending_signals) & thread.signal_mask;
    return with_guest_memory(space, [&](Guest_access const &access) {
        return access.store(r.rdi, pending) ? 0 : -EFAULT;
    });
}

long suspend_signal(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    uint64_t old_mask = thread.signal_mask;
    if (r.rax == Suspend) {
        if (r.rsi != Signal_set_size)
            return -EINVAL;
        if (!Guest_access(space).load(r.rdi, thread.signal_mask))
            return -EFAULT;
        thread.signal_mask &= ~Unmaskable;
    }
    Wait_queue wake;
    while (!signal_ready(thread) && !process.group_exiting)
        wake.wait(thread);
    if (r.rax == Suspend) {
        // handlerは一時maskで実行し、sigreturnではsigsuspend前のmaskへ戻す。
        thread.saved_signal_mask = old_mask;
        thread.restore_signal_mask = true;
    }
    return -EINTR;
}

// 同じ番号がThread宛とProcess宛に保留されている場合は一方だけを取り出す。
void consume_signal(Thread_state &thread, uint64_t bit)
{
    unsigned signal = __builtin_ctzll(bit) + 1;
    if (thread.pending_signals & bit) {
        thread.pending_signals &= ~bit;
        thread.signal_sources.erase(signal);
    } else {
        thread.process->pending_signals &= ~bit;
        thread.process->signal_sources.erase(signal);
    }
}

long wait_signal(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    auto &space = *process.address_space;
    if (r.r10 != Signal_set_size)
        return -EINVAL;
    if (!space.readable(r.rdi, 8) || (r.rsi && !space.writable(r.rsi, sizeof(Child_info))))
        return -EFAULT;
    uint64_t set;
    std::memcpy(&set, reinterpret_cast<void const *>(r.rdi), 8);
    set &= ~Unmaskable;
    timespec deadline{};
    if (r.rdx) {
        struct Time {
            int64_t seconds;
            int64_t nanoseconds;
        } time;
        if (!Guest_access(space).load(r.rdx, time))
            return -EFAULT;
        if (time.seconds < 0 || time.nanoseconds < 0 || time.nanoseconds >= Nanoseconds_per_second)
            return -EINVAL;
        clock_gettime(CLOCK_REALTIME, &deadline);
        if (time.seconds > INT64_MAX - deadline.tv_sec - 1)
            return -EINVAL;
        deadline.tv_sec += time.seconds;
        deadline.tv_nsec += time.nanoseconds;
        if (deadline.tv_nsec >= Nanoseconds_per_second) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= Nanoseconds_per_second;
        }
    }
    Wait_queue wake;
    while (!((process.pending_signals | thread.pending_signals) & set)) {
        if (process.group_exiting || signal_ready(thread))
            return -EINTR;
        // sigtimedwaitの対象は通常mask済み。配送可能なsignalとは別に待機集合を登録する。
        if (wake.wait(thread, r.rdx ? &deadline : nullptr, set) == ETIMEDOUT
            && !((process.pending_signals | thread.pending_signals) & set))
            return -EAGAIN;
    }
    auto private_set = thread.pending_signals & set;
    unsigned signal = __builtin_ctzll(private_set ? private_set : process.pending_signals & set) + 1;
    Child_info info = signal_info(thread, signal);
    if (r.rsi && !Guest_access(space).store(r.rsi, info))
        return -EFAULT;
    consume_signal(thread, signal_bit(signal));
    return signal;
}
}

long signal_call(Thread_state &thread, Registers const &r)
{
    switch (r.rax) {
    case Set_action:
        return set_action(thread, r);
    case Set_mask:
        return set_mask(thread, r);
    case Pending:
        return pending_signals(thread, r);
    case Pause:
    case Suspend:
        return suspend_signal(thread, r);
    case Timed_wait:
        return wait_signal(thread, r);
    case Alt_stack:
        return alternate_stack(thread, r);
    default:
        return -ENOSYS;
    }
}

void deliver_signal(Thread_state &thread, Registers &r)
{
    auto &process = *thread.process;
    // 無視するsignalを蓄積して高速経路を止め続けない。mask中の非無視signalは保持する。
    uint64_t pending = process.pending_signals | thread.pending_signals;
    if (!pending && !thread.execution.fault_signal)
        return;
    while (pending) {
        unsigned signal = __builtin_ctzll(pending) + 1;
        pending &= pending - 1;
        auto handler = process.signal_actions->entries[signal].handler;
        if (handler == Ignore_handler || (!handler && ignored_by_default(signal))) {
            process.pending_signals &= ~signal_bit(signal);
            thread.pending_signals &= ~signal_bit(signal);
            process.signal_sources.erase(signal);
            thread.signal_sources.erase(signal);
        }
    }
    // 同期例外は保留中の別のsignalより先に、faultを起こしたThread自身へ渡す。
    unsigned fault = thread.execution.fault_signal;
    thread.execution.fault_signal = 0;
    unsigned signal = fault ? fault : ready_signal(thread);
    if (!signal)
        return;
    uint64_t bit = signal_bit(signal);
    auto action = process.signal_actions->entries[signal];
    Child_info sender = fault ? Child_info{} : signal_info(thread, signal);
    if (fault) {
        if (action.handler == Ignore_handler || (thread.signal_mask & bit))
            action.handler = 0;
    } else {
        consume_signal(thread, bit);
    }
    if (action.handler == Ignore_handler)
        return;
    if (!action.handler) {
        if (signal >= Signal_stop && signal <= Signal_terminal_write) {
            process.stopped = true;
            process.stop_signal = signal;
            control_checkpoint(thread);
        } else {
            process.termination_signal = signal;
            exit_thread(thread, 0, true);
        }
        return;
    }
    auto &execution = thread.execution;
    bool asynchronous = execution.anchor[7];
    uintptr_t original_rsp = execution.guest_rsp + (asynchronous ? 0 : 8);
    uintptr_t original_rip = asynchronous ? execution.anchor[6] : *reinterpret_cast<uint64_t const *>(execution.guest_rsp);
    // 既に代替stack上なら入れ子のsignalもその下へ積む。
    uintptr_t stack_top = original_rsp;
    bool switch_stack = (action.flags & On_stack) && thread.signal_stack_size
        && !on_signal_stack(thread, original_rsp);
    if (switch_stack)
        stack_top = thread.signal_stack + thread.signal_stack_size;
    size_t red_zone = switch_stack ? 0 : Red_zone_size;
    if (stack_top < sizeof(Signal_frame) + red_zone + 32)
        fail("Guest signal stack underflow");
    uintptr_t address = ((stack_top - red_zone - sizeof(Signal_frame)) & ~uintptr_t(15)) - 8;
    if ((switch_stack || on_signal_stack(thread, original_rsp)) && address - 8 < thread.signal_stack)
        fail("Guest alternate signal stack overflow");
    if (!process.address_space->writable(address - 8, sizeof(Signal_frame) + 8)
        || !process.address_space->accessible(action.handler, 1, PF_X)
        || !process.address_space->accessible(action.restorer, 1, PF_X))
        fail("Invalid guest signal frame");
    Signal_frame frame{};
    frame.context.stack = signal_stack_state(thread, original_rsp);
    frame.restorer = action.restorer;
    if (fault) {
        // Linuxのsiginfo_tではsi_addrと送信者情報が同じunionに入る。
        frame.info.signo = signal;
        uintptr_t address = 0;
        switch (execution.fault_trap) {
        case 0: // FPE_INTDIV
            frame.info.code = 1;
            address = original_rip;
            break;
        case 6: // ILL_ILLOPN
            frame.info.code = 2;
            address = original_rip;
            break;
        case 14:
            frame.info.code = (execution.fault_error & 1) ? 2 : 1; // SEGV_ACCERR / SEGV_MAPERR
            address = execution.fault_address;
            break;
        default: // #BP, #GP
            frame.info.code = 128; // SI_KERNEL
            break;
        }
        std::memcpy(reinterpret_cast<unsigned char *>(&frame.info) + offsetof(Child_info, pid),
                    &address, sizeof(address));
    } else {
        frame.info = sender;
    }
    frame.context.mask[0] = thread.restore_signal_mask ? thread.saved_signal_mask : thread.signal_mask;
    thread.restore_signal_mask = false;
    save_registers(r, frame.context.machine.registers, original_rsp, original_rip);
    if (fault) {
        frame.context.machine.registers[19] = execution.fault_error; // REG_ERR
        frame.context.machine.registers[20] = execution.fault_trap; // REG_TRAPNO
        frame.context.machine.registers[22] = execution.fault_address; // REG_CR2
    }
    frame.context.machine.fpregs = address + offsetof(Signal_frame, fx);
    copy_guest_fx(frame.fx, thread.execution, r);
    std::memcpy(reinterpret_cast<void *>(address), &frame, sizeof(frame));
    thread.signal_frames.push_back(address);
    thread.signal_mask |= action.mask;
    if (!(action.flags & No_defer))
        thread.signal_mask |= bit;
    if (action.flags & Reset_handler)
        process.signal_actions->entries[signal] = {};
    r.rdi = signal;
    r.rsi = address + offsetof(Signal_frame, info);
    r.rdx = address + offsetof(Signal_frame, context);
    r.rax = 0;
    r.flags &= ~Direction_flag;
    if (asynchronous) {
        execution.guest_rsp = address;
        execution.anchor[6] = action.handler;
    } else {
        execution.guest_rsp = address - 8;
        std::memcpy(reinterpret_cast<void *>(execution.guest_rsp), &action.handler, 8);
    }
}

long restore_signal(Thread_state &thread, Registers &r)
{
    uintptr_t address = thread.execution.guest_rsp;
    auto &space = *thread.process->address_space;
    if (thread.signal_frames.empty() || thread.signal_frames.back() != address)
        return -EFAULT;
    Signal_frame frame;
    auto g = frame.context.machine.registers;
    long error = with_guest_memory(space, [&](Guest_access const &access) -> long {
        if (!access.load(address, frame) || g[Stack_pointer_register] >= User_address_end
            || !space.accessible(g[Instruction_pointer_register], 1, PF_X))
            return -EFAULT;
        return 0;
    });
    if (error < 0)
        return error;
    uint32_t mxcsr;
    std::memcpy(&mxcsr, frame.fx + 24, 4);
    if (mxcsr & ~uint32_t(0xffff))
        return -EINVAL;
    load_registers(g, r);
    thread.execution.guest_rsp = g[Stack_pointer_register];
    thread.execution.anchor[6] = g[Instruction_pointer_register];
    thread.execution.anchor[7] = 1;
    thread.signal_mask = frame.context.mask[0] & ~Unmaskable;
    // カーネルに依存する拡張xstateではなく、現在の入口と同じx87/XMM範囲を復元する。
    std::memcpy(reinterpret_cast<unsigned char *>(&r) - Fx_state_size, frame.fx, Fx_state_size);
    thread.signal_frames.pop_back();
    return r.rax;
}
}
