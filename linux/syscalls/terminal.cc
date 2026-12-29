#include "terminal.h"
#include <l4/re/env>
#include <l4/sys/vcon.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
std::weak_ptr<Process_family> terminal_family;
L4::Cap<L4::Vcon> input_console;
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
    return description && description->object->terminal && thread.process->family;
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
    terminal.eof = 0;
}

void accept_input(Family_control &state, unsigned char c, char *echo, size_t &echoed)
{
    auto &terminal = state.terminal;
    auto const &attr = terminal.attributes;
    unsigned signal = input_signal(attr, c);
    if (signal) {
        queue_signal(state, 0, signal, terminal.foreground, terminal.session);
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
            if (terminal.used > terminal.ready)
                terminal.ready = terminal.used;
            else
                ++terminal.eof;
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
    if (terminal.used == sizeof(terminal.input))
        return;
    terminal.input[(terminal.head + terminal.used++) % sizeof(terminal.input)] = c;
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
    long error = ensure_family(*thread.process);
    if (error < 0)
        fail("Cannot allocate terminal state", error);
    // native Vconの行処理とechoを止め、Ctrl-C等を行末待ちせず取り出す。W権限はkernelが検査する。
    l4_vcon_attr_t attributes{};
    error = l4_error(l4_vcon_set_attr(tty.cap(), &attributes));
    if (error < 0)
        fail("Cannot configure the input console", error);
    {
        Family_lock lock(*thread.process->family);
        auto &terminal = lock.get().terminal;
        terminal.enabled = 1;
        terminal.reader = thread.process->pid;
        terminal.foreground = thread.process->pid;
        terminal.session = thread.process->pid;
    }
    terminal_family = thread.process->family;
    input_console = tty;
}

void poll_terminal()
{
    auto family = terminal_family.lock();
    if (!family || !input_console.is_valid())
        return;
    unsigned char input[L4_VCON_READ_SIZE];
    int received = l4_vcon_read(input_console.cap(), reinterpret_cast<char *>(input), sizeof(input));
    if (received < 0)
        fail("Cannot receive terminal input", received);
    size_t count = std::min<size_t>(received, sizeof(input));
    if (!count)
        return;
    char echo[4 * L4_VCON_READ_SIZE];
    size_t echoed = 0;
    {
        Family_lock lock(*family);
        for (size_t i = 0; i < count; ++i)
            accept_input(lock.get(), input[i], echo, echoed);
        __atomic_add_fetch(&lock.get().terminal_generation, 1, __ATOMIC_RELEASE);
    }
    // echoのIPC中に別Taskを共有lockで待たせない。
    for (size_t offset = 0; offset < echoed;) {
        size_t chunk = std::min<size_t>(echoed - offset, L4_VCON_WRITE_SIZE);
        l4_vcon_write(input_console.cap(), echo + offset, chunk);
        offset += chunk;
    }
    notify_state_change();
}

long terminal_read(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size)
{
    Process_guard guard;
    if ((__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_WRONLY)
        return -EBADF;
    if (!size)
        return 0;
    for (;;) {
        {
            Family_lock lock(*thread.process->family);
            auto &terminal = lock.get().terminal;
            auto own = find_record(lock.get(), thread.process->pid);
            if (!own || own->session != terminal.session)
                return -EIO;
            if (own->group != terminal.foreground) {
                uint64_t bit = uint64_t(1) << (Signal_background_read - 1);
                if ((thread.signal_mask & bit) || thread.process->signal_actions->entries[Signal_background_read].handler == Ignore_handler)
                    return -EIO;
                queue_signal(lock.get(), 0, Signal_background_read, own->group, own->session);
            } else {
                size_t available = terminal.attributes.local & Canonical ? terminal.ready : terminal.used;
                size_t bytes = std::min(size, available);
                if (bytes) {
                    Guest_access access(*thread.process->address_space);
                    auto dest = static_cast<unsigned char *>(access.output(buffer, bytes));
                    if (!dest)
                        return -EFAULT;
                    for (size_t i = 0; i < bytes; ++i)
                        dest[i] = terminal.input[(terminal.head + i) % sizeof(terminal.input)];
                    terminal.head = (terminal.head + bytes) % sizeof(terminal.input);
                    terminal.used -= bytes;
                    terminal.ready -= std::min<size_t>(terminal.ready, bytes);
                    return bytes;
                }
                if (terminal.eof) {
                    --terminal.eof;
                    return 0;
                }
                if (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK)
                    return -EAGAIN;
            }
        }
        sync_control(*thread.process);
        control_checkpoint(thread);
        if (thread.process->group_exiting || signal_ready(thread))
            return -EINTR;
        wait_input();
    }
}

long terminal_write(Thread_state &thread, File_description &file, uintptr_t buffer, size_t size)
{
    Process_guard guard;
    if ((__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_ACCMODE) == O_RDONLY)
        return -EBADF;
    uint32_t output;
    {
        Family_lock lock(*thread.process->family);
        output = lock.get().terminal.attributes.output;
    }
    size_t written = 0;
    while (written < size) {
        // 大きいwriteの完了までsignal配送を遅らせない。転送済みなら短いwriteとして返す。
        sync_control(*thread.process);
        control_checkpoint(thread);
        if (thread.process->group_exiting || signal_ready(thread))
            return written ? static_cast<long>(written) : -EINTR;
        char bytes[Terminal_write_size];
        // IPC中に同じアドレス空間の別threadがmunmapできるため、次に読む範囲を再検査する。
        size_t used = 0, copied = 0;
        {
            Guest_access access(*thread.process->address_space);
            auto src = static_cast<char const *>(access.input(buffer + written, std::min(size - written, sizeof(bytes))));
            if (!src)
                return written ? static_cast<long>(written) : -EFAULT;
            while (written + copied < size && used + 2 <= sizeof(bytes)) {
                char c = src[copied++];
                constexpr uint32_t Convert_newline = Postprocess_output | Nl_to_crnl;
                if (c == '\n' && (output & Convert_newline) == Convert_newline)
                    bytes[used++] = '\r';
                bytes[used++] = c;
            }
        }
        // 遅いserial出力中も端末入力・signal制御を進める。IPCには退避済みのbytesだけを渡す。
        unlock_state();
        long result = l4_vcon_write(file.object->console.cap(), bytes, used);
        lock_state();
        if (result != static_cast<long>(used))
            return written ? static_cast<long>(written) : -EIO;
        written += copied;
    }
    return written;
}

long terminal_ioctl(Thread_state &thread, Registers const &r)
{
    if (!thread.files->get(uint32_t(r.rdi)))
        return -EBADF;
    if (!terminal_fd(thread, r.rdi))
        return -ENOTTY;
    auto &space = *thread.process->address_space;
    Family_lock lock(*thread.process->family);
    auto &state = lock.get();
    auto &terminal = state.terminal;
    switch (uint32_t(r.rsi)) {
    case Get_attributes:
        if (!space.writable(r.rdx, sizeof(Linux_termios)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rdx), &terminal.attributes, sizeof(Linux_termios));
        return 0;
    case Set_attributes:
    case Set_attributes_drain:
    case Set_attributes_flush:
        if (!space.readable(r.rdx, sizeof(Linux_termios)))
            return -EFAULT;
        std::memcpy(&terminal.attributes, reinterpret_cast<void const *>(r.rdx), sizeof(Linux_termios));
        if (r.rsi == Set_attributes_flush)
            clear_input(terminal);
        __atomic_add_fetch(&state.terminal_generation, 1, __ATOMIC_RELEASE);
        notify_state_change();
        return 0;
    case Get_foreground_group:
    case Get_session:
        if (!space.writable(r.rdx, 4))
            return -EFAULT;
        *reinterpret_cast<uint32_t *>(r.rdx) = r.rsi == Get_foreground_group ? terminal.foreground : terminal.session;
        return 0;
    case Set_foreground_group: {
        if (!space.readable(r.rdx, 4))
            return -EFAULT;
        uint32_t group = *reinterpret_cast<uint32_t const *>(r.rdx);
        auto own = find_record(state, thread.process->pid);
        if (!own || own->session != terminal.session)
            return -ENOTTY;
        // 短いパイプではgroupの先頭が先に終了する。waitで回収されるまではgroupを残す。
        for (auto const &record : state.processes)
            if (record.pid && !record.reaped && record.group == group && record.session == own->session) {
                terminal.foreground = group;
                return 0;
            }
        return -EPERM;
    }
    case Set_controlling_terminal:
        return find_record(state, thread.process->pid)->session == terminal.session ? 0 : -EPERM;
    case Get_window_size: {
        if (!space.writable(r.rdx, 8))
            return -EFAULT;
        uint16_t size[] = {24, 80, 0, 0};
        std::memcpy(reinterpret_cast<void *>(r.rdx), size, sizeof(size));
        return 0;
    }
    default:
        return -ENOTTY;
    }
}
}
