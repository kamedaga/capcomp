#include "terminal.h"
#include <l4/re/env>
#include <l4/sys/vcon.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
struct Linux_termios {
    uint32_t input = 0400;
    uint32_t output = 5;
    uint32_t control = 0277;
    uint32_t local = 0105073;
    unsigned char line = 0;
    unsigned char characters[19] = {3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26};
};
static_assert(sizeof(Linux_termios) == 36, "Linux amd64のkernel termios配置と一致させます。");
struct Terminal_state {
    uint32_t session = 0, foreground = 0;
    Linux_termios attributes;
    uint32_t head = 0;
    uint32_t used = 0;
    uint32_t ready = 0;
    static constexpr unsigned Eof = 256;
    uint16_t input[4096]{};
    L4::Cap<L4::Vcon> console;
    Family_events *events = nullptr;

    void publish(bool wake = true)
    {
        events->publish_terminal(session, foreground, ready != 0, wake);
        if (wake) notify_state_change();
    }
};

Job_control::Job_control() = default;
Job_control::~Job_control() = default;

namespace {
constexpr uint32_t Isig = 1;
constexpr uint32_t Canonical = 2;
constexpr uint32_t Echo = 8;
constexpr uint32_t No_flush = 0200;
constexpr uint32_t Ignore_cr = 0200;
constexpr uint32_t Cr_to_nl = 0400;
constexpr uint32_t Nl_to_cr = 0100;
constexpr uint32_t Postprocess_output = 1;
constexpr uint32_t Nl_to_crnl = 4;
constexpr unsigned Interrupt_character = 0;
constexpr unsigned Quit_character = 1;
constexpr unsigned Erase_character = 2;
constexpr unsigned Eof_character = 4;
constexpr unsigned Suspend_character = 10;
constexpr unsigned Signal_interrupt = 2;
constexpr unsigned Signal_quit = 3;
constexpr unsigned Signal_terminal_stop = 20;
constexpr unsigned Signal_background_read = 21;
constexpr unsigned Signal_background_write = 22;
constexpr unsigned Stop_output = 0400;
constexpr uintptr_t Ignore_handler = 1;

enum Terminal_request : uint32_t {
    Get_attributes = 0x5401,
    Set_attributes = 0x5402,
    Set_attributes_drain = 0x5403,
    Set_attributes_flush = 0x5404,
    Set_controlling_terminal = 0x540e,
    Get_foreground_group = 0x540f,
    Set_foreground_group = 0x5410,
    Get_window_size = 0x5413,
    Get_session = 0x5429,
};
// Vconの1回の出力中は入力IPCも待たされるため、端末では最大IPC長まで詰め込まない。
constexpr size_t Terminal_write_size = 64;

bool terminal_fd(Thread_state const &thread, uint32_t fd)
{
    auto description = thread.files->get(fd);
    return description && description->object->terminal && thread.process->process_index;
}

void wait_input()
{
    timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 1000000;
    if (deadline.tv_nsec >= 1000000000) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= 1000000000;
    }
    wait_state_change_until(deadline);
}

unsigned input_signal(Linux_termios const &attributes, unsigned char c)
{
    if (!(attributes.local & Isig) || !c)
        return 0;
    if (c == attributes.characters[Interrupt_character])
        return Signal_interrupt;
    if (c == attributes.characters[Quit_character])
        return Signal_quit;
    if (c == attributes.characters[Suspend_character])
        return Signal_terminal_stop;
    return 0;
}

void clear_input(Terminal_state &terminal)
{
    terminal.head = 0;
    terminal.used = 0;
    terminal.ready = 0;
}

void accept_input(Terminal_state &terminal, unsigned char c, char *echo, size_t &echoed,
                  unsigned *signals, size_t &signal_count)
{
    auto const &attr = terminal.attributes;
    unsigned signal = input_signal(attr, c);
    if (signal) {
        signals[signal_count++] = signal;
        if (!(attr.local & No_flush))
            clear_input(terminal);
        if (attr.local & Echo) {
            echo[echoed++] = '^';
            echo[echoed++] = c + '@';
            echo[echoed++] = '\r';
            echo[echoed++] = '\n';
        }
        return;
    }
    if (c == '\r') {
        if (attr.input & Ignore_cr)
            return;
        if (attr.input & Cr_to_nl)
            c = '\n';
    } else if (c == '\n' && (attr.input & Nl_to_cr))
        c = '\r';

    if (attr.local & Canonical) {
        if (c && c == attr.characters[Eof_character]) {
            if (terminal.used < std::size(terminal.input)) {
                terminal.input[(terminal.head + terminal.used++) % std::size(terminal.input)] = Terminal_state::Eof;
                terminal.ready = terminal.used;
            }
            return;
        }
        if ((c && c == attr.characters[Erase_character]) || c == '\b') {
            if (terminal.used > terminal.ready) {
                --terminal.used;
                if (attr.local & Echo) {
                    echo[echoed++] = '\b';
                    echo[echoed++] = ' ';
                    echo[echoed++] = '\b';
                }
            }
            return;
        }
    }
    // canonical 行の末尾には改行または EOF 一つ分を残す。
    if (terminal.used == std::size(terminal.input)
        || ((attr.local & Canonical) && c != '\n' && terminal.used + 1 == std::size(terminal.input)))
        return;
    terminal.input[(terminal.head + terminal.used++) % std::size(terminal.input)] = c;
    if (!(attr.local & Canonical) || c == '\n')
        terminal.ready = terminal.used;
    if (attr.local & Echo) {
        if (c == '\n')
            echo[echoed++] = '\r';
        echo[echoed++] = c;
    }
}
}

void initialize_terminal(Thread_state &thread)
{
    auto tty = L4Re::Env::env()->get_cap<L4::Vcon>("linux_tty");
    if (!tty.is_valid())
        return;
    long error = ensure_process_index(*thread.process);
    if (error < 0)
        fail("Cannot allocate terminal state", error);
    // native Vconの行処理とechoを止め、Ctrl-C等を行末待ちせず取り出す。W権限はkernelが検査する。
    l4_vcon_attr_t attributes{};
    error = l4_error(l4_vcon_set_attr(tty.cap(), &attributes));
    if (error < 0)
        fail("Cannot configure the input console", error);
    thread.process->process_index->jobs().attach(thread.process->pid, tty.cap());
}

void Job_control::attach(uint32_t pid, l4_cap_idx_t console)
{
    tty = std::make_unique<Terminal_state>();
    tty->session = tty->foreground = pid;
    tty->console = L4::Cap<L4::Vcon>(console);
    tty->events = events;
    tty->publish();
}

void Job_control::poll(Process_index &index, uint32_t pid)
{
    if (!tty || pid != tty->session) return;
    unsigned char input[L4_VCON_READ_SIZE];
    int received = l4_vcon_read(tty->console.cap(), reinterpret_cast<char *>(input), sizeof(input));
    if (received < 0)
        fail("Cannot receive terminal input", received);
    size_t count = std::min<size_t>(received, sizeof(input));
    if (!count)
        return;
    char echo[4 * L4_VCON_READ_SIZE];
    unsigned signals[L4_VCON_READ_SIZE];
    size_t echoed = 0, signal_count = 0;
    for (size_t i = 0; i < count; ++i)
        accept_input(*tty, input[i], echo, echoed, signals, signal_count);
    tty->publish();
    for (size_t i = 0; i < signal_count; ++i)
        index.signals().terminal(index, signals[i], tty->foreground, tty->session);
    for (size_t offset = 0; offset < echoed;) {
        size_t chunk = std::min<size_t>(echoed - offset, L4_VCON_WRITE_SIZE);
        l4_vcon_write(tty->console.cap(), echo + offset, chunk);
        offset += chunk;
    }
}

long Job_control::terminal_request(Process_index &index, Job_record const &job, Job_request const &in, Job_reply &out)
{
    if (!tty) return -ENXIO;
    bool controlling = tty->session == job.session;
    if (in.op == Job_op::Open) return controlling ? 0 : -ENXIO;
    bool reading = in.op == Job_op::Read;
    bool writing = in.op == Job_op::Write;
    bool changing = in.op == Job_op::Ioctl && (in.id == Set_foreground_group
        || in.id == Set_attributes || in.id == Set_attributes_drain || in.id == Set_attributes_flush);
    if ((reading || writing) && (!in.id || in.id > sizeof(in.data))) return -EINVAL;
    // SIGTTIN と SIGTTOU の宛先は呼び出し元の所属から確定する。
    if (controlling && job.group != tty->foreground
        && (reading || changing || (writing && (tty->attributes.local & Stop_output)))) {
        if (!in.ignored) {
            unsigned signal = reading ? Signal_background_read : Signal_background_write;
            index.signals().terminal(index, signal, job.group, job.session);
            return -EINPROGRESS;
        }
        if (reading) return -EIO;
    }

    if (reading) {
        if (!tty->ready) return -EAGAIN;
        size_t count = 0;
        while (tty->ready) {
            auto c = tty->input[tty->head];
            if (count == in.id && c != Terminal_state::Eof) break;
            tty->head = (tty->head + 1) % std::size(tty->input);
            --tty->used;
            --tty->ready;
            if (c == Terminal_state::Eof) break;
            out.data[count++] = c;
            if ((tty->attributes.local & Canonical) && c == '\n') break;
        }
        if (!tty->ready) tty->publish(false);
        return count;
    }
    if (writing) {
        constexpr uint32_t Convert_newline = Postprocess_output | Nl_to_crnl;
        bool convert = (tty->attributes.output & Convert_newline) == Convert_newline;
        char bytes[Terminal_write_size];
        static_assert(sizeof(bytes) <= L4_VCON_WRITE_SIZE);
        size_t used = 0, copied = 0;
        while (copied < in.id && used + 2 <= sizeof(bytes)) {
            auto c = in.data[copied++];
            if (convert && c == '\n') bytes[used++] = '\r';
            bytes[used++] = c;
        }
        long result = l4_vcon_write(tty->console.cap(), bytes, used);
        return result == long(used) ? long(copied) : -EIO;
    }
    if (in.op != Job_op::Ioctl) return -EINVAL;
    switch (in.id) {
    case Get_attributes:
        std::memcpy(out.data, &tty->attributes, sizeof(tty->attributes));
        return 0;
    case Set_attributes:
    case Set_attributes_drain:
    case Set_attributes_flush:
        std::memcpy(static_cast<void *>(&tty->attributes), in.data, sizeof(tty->attributes));
        if (in.id == Set_attributes_flush) clear_input(*tty);
        if (!(tty->attributes.local & Canonical)) tty->ready = tty->used;
        tty->publish();
        return 0;
    case Set_foreground_group:
        if (!controlling) return -ENOTTY;
        if (in.value > INT32_MAX) return -EINVAL;
        if (!has_group(job.session, in.value)) return -EPERM;
        tty->foreground = in.value;
        tty->publish();
        return 0;
    case Get_foreground_group:
    case Get_session: {
        if (!controlling) return -ENOTTY;
        uint32_t value = in.id == Get_foreground_group ? tty->foreground : tty->session;
        std::memcpy(out.data, &value, sizeof(value));
        return 0;
    }
    case Set_controlling_terminal:
        return controlling && job.pid == job.session ? 0 : -EPERM;
    case Get_window_size: {
        uint16_t size[] = {24, 80, 0, 0};
        std::memcpy(out.data, size, sizeof(size));
        return 0;
    }
    default:
        return -ENOTTY;
    }
}

namespace {
long request_terminal(Thread_state &thread, Job_request &in, Job_reply *out = nullptr, uintptr_t buffer = 0)
{
    auto &process = *thread.process;
    unsigned signal = in.op == Job_op::Read ? Signal_background_read : Signal_background_write;
    for (;;) {
        in.ignored = (thread.signal_mask & (uint64_t(1) << (signal - 1)))
            || process.signal_actions->entries[signal].handler == Ignore_handler;
        long result;
        if (in.op == Job_op::Read) {
            // 入力を消費する間だけ写像を保持する。SIGTTIN による停止中は保持しない。
            Guest_access access(*process.address_space);
            auto dest = access.output(buffer, in.id);
            if (!dest) return -EFAULT;
            result = job_call(process, in, out);
            if (result > long(in.id)) return -EIO;
            if (result > 0) std::memcpy(dest, out->data, result);
        } else {
            result = job_call(process, in, out);
        }
        if (result != -EINPROGRESS) return result;
        sync_control(process);
        control_checkpoint(thread);
        if (process.group_exiting || signal_ready(thread)) return -EINTR;
    }
}
}

long terminal_read(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size)
{
    Process_guard guard;
    if ((__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_WRONLY)
        return -EBADF;
    if (!size) return 0;
    Job_reply out{};
    Job_request in{Job_op::Read, uint32_t(std::min(size, sizeof(out.data)))};
    for (;;) {
        long result = request_terminal(thread, in, &out, buffer);
        if (result != -EAGAIN || (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK))
            return result;
        sync_control(*thread.process);
        control_checkpoint(thread);
        if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
        wait_input();
    }
}

long terminal_write(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size)
{
    Process_guard guard;
    if ((__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_RDONLY)
        return -EBADF;
    size_t written = 0;
    while (written < size) {
        sync_control(*thread.process);
        control_checkpoint(thread);
        if (thread.process->group_exiting || signal_ready(thread))
            return written ? long(written) : -EINTR;
        Job_request in{Job_op::Write, uint32_t(std::min(size - written, Terminal_write_size))};
        if (!Guest_access(*thread.process->address_space).copy_in(in.data, buffer + written, in.id))
            return written ? long(written) : -EFAULT;
        long result = request_terminal(thread, in);
        if (result <= 0 || result > long(in.id))
            return written ? long(written) : result < 0 ? result : -EIO;
        written += result;
    }
    return written;
}

long terminal_ioctl(Thread_state &thread, Registers const &r)
{
    if (!thread.files->get(uint32_t(r.rdi))) return -EBADF;
    if (!terminal_fd(thread, r.rdi)) return -ENOTTY;
    auto &space = *thread.process->address_space;
    Job_request in{Job_op::Ioctl, uint32_t(r.rsi)};
    size_t size = 0;
    switch (in.id) {
    case Set_foreground_group:
        if (!Guest_access(space).load(r.rdx, in.value)) return -EFAULT;
        break;
    case Set_attributes:
    case Set_attributes_drain:
    case Set_attributes_flush:
        if (!Guest_access(space).copy_in(in.data, r.rdx, sizeof(Linux_termios))) return -EFAULT;
        break;
    case Get_attributes: size = sizeof(Linux_termios); break;
    case Get_foreground_group: case Get_session: size = 4; break;
    case Get_window_size: size = 8; break;
    default: break;
    }
    Job_reply out{};
    long result = request_terminal(thread, in, &out);
    if (result < 0) return result;
    return Guest_access(space).copy_out(r.rdx, out.data, size) ? 0 : -EFAULT;
}
}
