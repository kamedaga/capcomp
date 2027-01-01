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
    Shared_object_lock<uint64_t> lock;
public:
    Pipe_lock(Shared_pipe &pipe, uint64_t token) : state(pipe.state()), lock(state.locked, token) {}
    explicit operator bool() const { return bool(lock); }
    Shared_pipe::State &get() { return state; }
};

struct Endpoint_counts {
    uint32_t readers = 0;
    uint32_t writers = 0;
    bool stable = true;
};

Endpoint_counts live_endpoints(Shared_pipe &pipe)
{
    auto &state = pipe.state();
    // 末尾の端点を走査中に、それより手前の空き枠へ参照が移ることがある。
    // EOF/EPIPE を確定するときだけ、走査中に新しい参照が増えていないことを確認する。
    Endpoint_counts counts;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        uint64_t before = __atomic_load_n(&state.published, __ATOMIC_ACQUIRE);
        counts = {};
        for (auto const &end : pipe.page) {
            auto token = __atomic_load_n(&end, __ATOMIC_ACQUIRE);
            if (!token) continue;
            if (token & Shared_pipe::Writer) ++counts.writers;
            else ++counts.readers;
            if (counts.readers && counts.writers) return counts;
        }
        if (before == __atomic_load_n(&state.published, __ATOMIC_ACQUIRE)) return counts;
    }
    return {0, 0, false}; // 参照が動いている間は EOF を確定しない。
}

void copy_pipe_data(Shared_pipe::State &state, unsigned char *buffer, Io_vector const *vectors,
                    size_t count, size_t skip, size_t bytes, bool write)
{
    size_t remaining = bytes;
    size_t offset = write ? (state.head + state.used) % state.capacity : state.head;
    for (size_t i = 0; i < count && remaining; ++i) {
        if (skip >= vectors[i].size) {
            skip -= vectors[i].size;
            continue;
        }
        size_t size = std::min<size_t>(vectors[i].size - skip, remaining);
        size_t copied = 0;
        while (copied < size) {
            size_t chunk = std::min(size - copied, state.capacity - offset);
            void *guest = reinterpret_cast<void *>(vectors[i].base + skip + copied);
            if (write)
                std::memcpy(buffer + offset, guest, chunk);
            else
                std::memcpy(guest, buffer + offset, chunk);
            offset = (offset + chunk) % state.capacity;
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

long Shared_pipe::reserve(bool writer, uint64_t &token, bool pending)
{
    auto &s = state();
    uint64_t generation = __atomic_add_fetch(&s.generation, 1, __ATOMIC_RELAXED);
    if (!generation || generation >= Pending / (2 * Writer)) return -EOVERFLOW;
    for (size_t i = 0; ; ++i) {
        if (i == page.count()) {
            if (long error = page.extend(i)) return error;
        }
        uint64_t empty = 0;
        uint64_t next = (generation * (2 * Writer)) | (writer ? Writer : 0) | i;
        if (__atomic_compare_exchange_n(&page[i], &empty, next | (pending ? Pending : 0),
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&s.published, 1, __ATOMIC_RELEASE);
            token = next;
            return 0;
        }
    }
}

bool Shared_pipe::accept(uint64_t token, bool writer)
{
    size_t slot = token & Slot_mask;
    if (!token || (token & Pending) || slot >= page.count() || bool(token & Writer) != writer) return false;
    uint64_t expected = token | Pending;
    return __atomic_compare_exchange_n(&page[slot], &expected, token, false,
                                       __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

bool Shared_pipe::active(uint64_t token)
{
    size_t slot = token & Slot_mask;
    return token && slot < page.count()
        && (__atomic_load_n(&page[slot], __ATOMIC_ACQUIRE) & ~Pending) == token;
}

void Shared_pipe::release(uint64_t token, bool pending_only)
{
    size_t slot = token & Slot_mask;
    if (!token || slot >= page.count()) return;
    auto &s = state();
    uint64_t expected = token | Pending;
    if (!__atomic_compare_exchange_n(&page[slot], &expected, 0, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        // 受領後は送信側のロールバックで取り消さない。古い世代の終了通知も無視する。
        if (pending_only || expected != token
            || !__atomic_compare_exchange_n(&page[slot], &expected, 0, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    }
    // 異常終了で残ったロックもその端点に限って解放する。
    expected = token;
    __atomic_compare_exchange_n(&s.locked, &expected, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    auto endpoints = live_endpoints(*this);
    uint32_t events = 0;
    if (!endpoints.stable) events |= Ready_closed;
    if (endpoints.stable && (token & Writer) && !endpoints.writers) events |= Poll_hangup;
    if (endpoints.stable && !(token & Writer) && !endpoints.readers) events |= Poll_error;
    readiness.notify(events);
}

long pipe_size(File_description &file, bool resize, uint32_t bytes)
{
    if (!file.object->pipe) return -EBADF;
    auto &pipe = *file.object->pipe;
    Pipe_lock lock(pipe, file.pipe_owner);
    if (!lock) return -EAGAIN;
    auto &state = lock.get();
    if (!resize) return state.capacity;
    if (bytes > Shared_pipe::Pipe_max_size) return -EPERM;
    unsigned capacity = Page_size;
    while (capacity < bytes) capacity *= 2;
    if (capacity == state.capacity) return capacity;
    if (capacity < state.used) return -EBUSY;
    if (!state.capacity || state.capacity > Shared_pipe::Pipe_max_size
        || state.used > state.capacity || state.head >= state.capacity) return -EIO;
    auto buffer = pipe.page.payload();
    if (state.used && state.head) {
        size_t first = std::min(state.used, state.capacity - state.head);
        std::vector<unsigned char> saved(buffer, buffer + state.used - first);
        std::memmove(buffer, buffer + state.head, first);
        if (!saved.empty()) std::memcpy(buffer + first, saved.data(), saved.size());
    }
    state.head = 0;
    state.capacity = capacity;
    pipe.readiness.notify(Ready_write);
    return capacity;
}

unsigned pipe_events(File_description &file)
{
    auto &pipe = *file.object->pipe;
    Pipe_lock lock(pipe, file.pipe_owner);
    if (!lock) return Ready_retry;
    auto &state = lock.get();
    auto endpoints = live_endpoints(pipe);
    if (!endpoints.stable) return Ready_retry;
    if (file.object->kind == File_object::Kind::Pipe_read)
        return (state.used ? Poll_readable : 0) | (!endpoints.writers ? Poll_hangup : 0);
    return (!endpoints.readers ? Poll_error : 0)
        | (state.used < state.capacity ? Poll_writable : 0);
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
    auto pipe = std::make_shared<Shared_pipe>();
    long error = pipe->page.create(memory);
    if (error < 0)
        return error == -L4_EPERM ? -EACCES : -ENOMEM;
    pipe->state().capacity = Shared_pipe::Default_capacity;
    pipe->readiness.attach(pipe->state().readiness);
    std::shared_ptr<File_description> ends[2];
    for (unsigned i = 0; i < 2; ++i) {
        auto object = std::make_shared<File_object>();
        object->kind = i ? File_object::Kind::Pipe_write : File_object::Kind::Pipe_read;
        object->pipe = pipe;
        ends[i] = std::make_shared<File_description>();
        ends[i]->object = std::move(object);
        ends[i]->flags = flags & O_NONBLOCK;
        error = pipe->reserve(i, ends[i]->pipe_owner);
        if (error < 0)
            return error;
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
        bool retry = false;
        uint32_t events = 0;
        {
            Pipe_lock lock(pipe, file.pipe_owner);
            if (!lock) {
                if (transferred) return transferred;
                if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
                if (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK) return -EAGAIN;
                // ロックを取得していない区間でだけ Task の状態ロックを外して再試行する。
                wait_for_object_retry();
                continue;
            }
            auto &state = lock.get();
            auto endpoints = live_endpoints(pipe);
            if (endpoints.stable && write && !endpoints.readers) {
                // SIGPIPEはこのwriteをしたthreadへ保留する。無視・mask・handlerはsignal配送で扱う。
                Process_guard guard;
                if (thread.process->signal_actions->entries[Signal_pipe].handler != Ignore_handler)
                    thread.pending_signals |= uint64_t(1) << (Signal_pipe - 1);
                return transferred ? static_cast<long>(transferred) : -EPIPE;
            }
            if (!state.capacity || state.capacity > Shared_pipe::Pipe_max_size
                || state.head >= state.capacity || state.used > state.capacity) return -EIO;
            size_t available = write ? state.capacity - state.used : state.used;
            // PIPE_BUF以下のwrite/writevは分割しない。大きいblocking writeは空きを待って全量を渡す。
            bool ready = available && (!write || total > Shared_pipe::Atomic_write || available >= total);
            if (endpoints.stable && ready) {
                // 空き容量待ちのwriteは毎回起床させるが、ETの出力通知は満杯からの変化に限定する。
                events = write ? Ready_read : (state.used == state.capacity ? Ready_write : 0);
                size_t bytes = std::min(total - transferred, available);
                if (write && state.committed < state.capacity) {
                    size_t end = std::min<size_t>(state.capacity, state.head + state.used + bytes);
                    if (end > state.committed) {
                        end = (end + Page_size - 1) & ~(Page_size - 1);
                        if (pipe.page.cap->allocate(pipe.page.Payload_offset + state.committed,
                                                    end - state.committed) < 0)
                            return transferred ? long(transferred) : -ENOMEM;
                        state.committed = end;
                    }
                }
                copy_pipe_data(state, pipe.page.payload(), vectors, count, transferred, bytes, write);
                transferred += bytes;
                complete = !write || transferred == total
                    || (__atomic_load_n(&file.status_flags(), __ATOMIC_RELAXED) & O_NONBLOCK);
                progress = true;
            } else if (endpoints.stable && !write && !endpoints.writers)
                return 0;
            retry = !endpoints.stable;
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
        if (retry) {
            wait_for_object_retry();
            continue;
        }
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
