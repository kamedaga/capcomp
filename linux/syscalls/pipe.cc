#include "pipe.h"
#include "lifecycle.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
namespace {
constexpr unsigned Pipe2 = 293;
constexpr unsigned Poll_readable = 1;
constexpr unsigned Poll_writable = 4;
constexpr unsigned Poll_error = 8;
constexpr unsigned Poll_hangup = 16;
constexpr unsigned Signal_pipe = 13;
constexpr uintptr_t Ignore_handler = 1;

class Pipe_lock {
    Shared_pipe::State &state;
public:
    explicit Pipe_lock(Shared_pipe &pipe) : state(*reinterpret_cast<Shared_pipe::State *>(pipe.page.data))
    {
        // 保持中はIPCも待機も行わず、別Taskへ渡した同じページ上の更新だけを直列化する。
        while (__atomic_exchange_n(&state.locked, 1, __ATOMIC_ACQUIRE))
            __asm__ volatile("pause");
    }
    ~Pipe_lock()
    {
        __atomic_store_n(&state.locked, 0, __ATOMIC_RELEASE);
    }
    Shared_pipe::State &get() { return state; }
};

struct Endpoint_counts {
    uint32_t readers = 0;
    uint32_t writers = 0;
};

static bool owner_dead(Shared_pipe const &pipe, uint32_t pid)
{
    // family内のPIDだけが終了ビットマップの添字になる。
    return pipe.family && pid < Page_size * 8 && pipe.family->task_dead(pid);
}

// 呼出側がPipe_lockを保持し、終了済みTaskの参照をEOF判定へ含めない。
Endpoint_counts live_endpoints(Shared_pipe const &pipe, Shared_pipe::State const &state)
{
    Endpoint_counts counts;
    for (auto const &owner : state.owners) {
        if (!owner.pid || owner_dead(pipe, owner.pid))
            continue;
        counts.readers += owner.readers;
        counts.writers += owner.writers;
    }
    return counts;
}

void copy_pipe_data(Shared_pipe::State &state, Io_vector const *vectors,
                    size_t count, size_t skip, size_t bytes, bool write)
{
    size_t remaining = bytes;
    size_t offset = write ? (state.head + state.used) % Shared_pipe::Capacity : state.head;
    for (size_t i = 0; i < count && remaining; ++i) {
        if (skip >= vectors[i].size) {
            skip -= vectors[i].size;
            continue;
        }
        size_t size = std::min<size_t>(vectors[i].size - skip, remaining);
        size_t copied = 0;
        while (copied < size) {
            size_t chunk = std::min(size - copied, Shared_pipe::Capacity - offset);
            void *guest = reinterpret_cast<void *>(vectors[i].base + skip + copied);
            if (write)
                std::memcpy(state.buffer + offset, guest, chunk);
            else
                std::memcpy(guest, state.buffer + offset, chunk);
            offset = (offset + chunk) % Shared_pipe::Capacity;
            copied += chunk;
        }
        remaining -= size;
        skip = 0;
    }
    if (write)
        state.used += bytes;
    else {
        state.head = offset;
        state.used -= bytes;
    }
}
}

long Shared_pipe::retain(uint32_t pid, bool writer)
{
    Pipe_lock lock(*this);
    Owner *available = nullptr;
    for (auto &owner : lock.get().owners) {
        if (owner.pid == pid) {
            ++(writer ? owner.writers : owner.readers);
            return 0;
        }
        if (!owner.pid || (!owner.readers && !owner.writers) || owner_dead(*this, owner.pid))
            available = &owner;
    }
    if (!available)
        return -EMFILE;
    *available = {pid, uint32_t(!writer), uint32_t(writer)};
    return 0;
}

void Shared_pipe::release(uint32_t pid, bool writer)
{
    uint32_t events = 0;
    {
        Pipe_lock lock(*this);
        for (auto &owner : lock.get().owners)
            if (owner.pid == pid) {
                auto &references = writer ? owner.writers : owner.readers;
                if (references)
                    --references;
                break;
            }
        auto endpoints = live_endpoints(*this, lock.get());
        if (writer && !endpoints.writers)
            events = Poll_hangup;
        if (!writer && !endpoints.readers)
            events = Poll_error;
    }
    readiness.notify(events);
}

unsigned pipe_events(File_description &file)
{
    auto &pipe = *file.object->pipe;
    Pipe_lock lock(pipe);
    auto &state = lock.get();
    auto endpoints = live_endpoints(pipe, state);
    if (file.object->kind == File_object::Kind::Pipe_read)
        return (state.used ? Poll_readable : 0) | (!endpoints.writers ? Poll_hangup : 0);
    return (!endpoints.readers ? Poll_error : 0)
        | (state.used < Shared_pipe::Capacity ? Poll_writable : 0);
}

long create_pipe(Thread_state &thread, Registers const &r)
{
    uint64_t flags = r.rax == Pipe2 ? r.rsi : 0;
    if (flags & ~uint64_t(O_CLOEXEC | O_NONBLOCK))
        return -EINVAL;
    if (!thread.process->address_space->writable(r.rdi, 2 * sizeof(int)))
        return -EFAULT;
    unsigned fds[2];
    if (!thread.files->find_free_fds(fds, 2))
        return -EMFILE;
    auto memory = thread.process->address_space->memory;
    if (!memory.is_valid())
        return -EACCES;
    long error = ensure_family(*thread.process);
    if (error < 0)
        return error;
    auto pipe = std::make_shared<Shared_pipe>();
    pipe->family = thread.process->family;
    error = pipe->page.allocate(Shared_pipe::Bytes, memory);
    if (error < 0)
        return error == -L4_EPERM ? -EACCES : -ENOMEM;
    pipe->readiness.attach(pipe->state().readiness);
    std::shared_ptr<File_description> ends[2];
    for (unsigned i = 0; i < 2; ++i) {
        auto object = std::make_shared<File_object>();
        object->kind = i ? File_object::Kind::Pipe_write : File_object::Kind::Pipe_read;
        object->pipe = pipe;
        ends[i] = std::make_shared<File_description>();
        ends[i]->object = std::move(object);
        ends[i]->flags = flags & O_NONBLOCK;
        error = pipe->retain(native_pid(), i);
        if (error < 0)
            return error;
        ends[i]->pipe_owner = native_pid();
    }
    for (unsigned i = 0; i < 2; ++i)
        thread.files->replace(fds[i], std::move(ends[i]), bool(flags & O_CLOEXEC));
    std::memcpy(reinterpret_cast<void *>(r.rdi), fds, sizeof(fds));
    return 0;
}

long transfer_pipe(Thread_state &thread, File_description &file,
                   Io_vector const *vectors, size_t count, size_t total, bool write)
{
    auto expected_kind = write ? File_object::Kind::Pipe_write : File_object::Kind::Pipe_read;
    if (file.object->kind != expected_kind)
        return -EBADF;
    if (!total)
        return 0;
    auto &pipe = *file.object->pipe;
    size_t transferred = 0;
    Readiness_wait waiting(pipe.readiness);
    for (;;) {
        // mutexを解放している間のmunmapにも対応する。
        auto &space = *thread.process->address_space;
        for (size_t i = 0; i < count; ++i)
            if (vectors[i].size && !(write ? space.readable(vectors[i].base, vectors[i].size)
                                         : space.writable(vectors[i].base, vectors[i].size)))
                return transferred ? static_cast<long>(transferred) : -EFAULT;
        bool progress = false;
        bool complete = false;
        uint32_t events = 0;
        {
            Pipe_lock lock(pipe);
            auto &state = lock.get();
            auto endpoints = live_endpoints(pipe, state);
            if (write && !endpoints.readers) {
                // SIGPIPEはこのwriteをしたthreadへ保留する。無視・mask・handlerはsignal配送で扱う。
                Process_guard guard;
                if (thread.process->signal_actions->entries[Signal_pipe].handler != Ignore_handler)
                    thread.pending_signals |= uint64_t(1) << (Signal_pipe - 1);
                return transferred ? static_cast<long>(transferred) : -EPIPE;
            }
            size_t available = write ? Shared_pipe::Capacity - state.used : state.used;
            // PIPE_BUF以下のwrite/writevは分割しない。大きいblocking writeは空きを待って全量を渡す。
            bool ready = available && (!write || total > Shared_pipe::Capacity || available >= total);
            if (ready) {
                // 空き容量待ちのwriteは毎回起床させるが、ETの出力通知は満杯からの変化に限定する。
                events = write ? Ready_read : (state.used == Shared_pipe::Capacity ? Ready_write : 0);
                size_t bytes = std::min(total - transferred, available);
                copy_pipe_data(state, vectors, count, transferred, bytes, write);
                transferred += bytes;
                complete = !write || transferred == total
                    || (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK);
                progress = true;
            } else if (!write && !endpoints.writers)
                return 0;
        }
        if (progress) {
            pipe.readiness.notify(events);
            if (complete)
                return transferred;
            continue;
        }
        if (thread.process->group_exiting || signal_ready(thread))
            return transferred ? static_cast<long>(transferred) : -EINTR;
        if (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK)
            return transferred ? static_cast<long>(transferred) : -EAGAIN;
        if (!waiting.active) {
            long result = waiting.start();
            if (result < 0)
                return transferred ? static_cast<long>(transferred) : result;
            // 他Taskが準備状態を変えた直後に登録した場合も見落とさない。
            continue;
        }
        wait_state_change();
    }
}
}
