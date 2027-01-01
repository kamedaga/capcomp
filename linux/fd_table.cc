#include <shared_mutex>
#include "guest.h"
#include "syscalls/temporary.h"
#include "syscalls/eventfd.h"
#include "syscalls/epoll.h"
#include "syscalls/socket.h"
#include "syscalls/pipe.h"
#include "syscalls/readiness.h"
#include "syscalls/lifecycle.h"
#include "syscalls/control.h"

namespace Capcomp {
File_description::~File_description()
{
    Files_guard files;
    epoll_target_closed(*this);
    if (file_locked) release_temporary_lock(*this);
    if (socket_owner) {
        auto socket = object->socket;
        auto owner = socket_owner, side = object->socket_side;
        if (!socket->release(owner, side))
            defer_object_work([socket, owner, side] { return socket->release(owner, side); });
    }
    if (pipe_owner)
        object->pipe->release(pipe_owner);
    // 最後の参照なら epoll の監視解除も Files_guard の内側で行う。
    object.reset();
}

size_t &File_description::position()
{
    return shared_offset ? shared_offset->value().offset : offset;
}
uint32_t &File_description::status_flags()
{
    if (object->eventfd)
        return object->eventfd->counter().flags;
    return shared_offset ? shared_offset->value().flags : flags;
}

Fd_table::Fd_table(Fd_table const &other)
: limit(other.limit), pages(other.pages.size()), next_generation(other.next_generation)
{
    for (size_t i = 0; i < pages.size(); ++i)
        if (other.pages[i]) pages[i] = std::make_unique<Page>(*other.pages[i]);
}

unsigned Fd_table::next_open(unsigned first) const
{
    for (size_t i = first / Width; i < pages.size(); ++i) {
        if (!pages[i]) continue;
        auto mask = pages[i]->used;
        if (i == first / Width) mask &= ~0ULL << (first % Width);
        if (mask) return i * Width + __builtin_ctzll(mask);
    }
    return Nr_open;
}

int Fd_table::find_free_fd(unsigned first) const
{
    while (first < limit) {
        size_t i = first / Width;
        if (i >= pages.size() || !pages[i]) return first;
        auto mask = ~pages[i]->used & (~0ULL << (first % Width));
        if (mask) {
            unsigned fd = i * Width + __builtin_ctzll(mask);
            return fd < limit ? int(fd) : -EMFILE;
        }
        first = (i + 1) * Width;
    }
    return -EMFILE;
}

std::shared_ptr<File_description> Fd_table::share(uint64_t fd) const
{
    std::shared_lock lock(mutex);
    auto slot = lookup(fd);
    return slot ? slot->description : nullptr;
}

bool Fd_table::refers_to(unsigned fd, File_ops const *ops) const
{
    std::shared_lock lock(mutex);
    auto file = get(fd);
    return file && file->object->ops.get() == ops;
}

static void descriptor_closed(std::shared_ptr<File_description> previous)
{
    if (!previous) return;
    auto source = readiness_source(*previous);
    if (source) source->wake_pollers();
    bool wake = source || previous->object->epoll || previous->object->terminal;
    if (previous->object->ops) previous->object->ops->descriptor_closed();
    if (wake) notify_state_change();
}

int Fd_table::install(std::shared_ptr<File_description> file, bool cloexec, unsigned first)
{
    int fd = find_free_fd(first);
    return fd < 0 ? fd : replace(fd, std::move(file), cloexec);
}

int Fd_table::replace(unsigned fd, std::shared_ptr<File_description> file, bool cloexec)
{
    if (fd >= limit || !file) return -EBADF;
    std::shared_ptr<File_description> previous;
    {
        std::lock_guard lock(mutex);
        size_t i = fd / Width;
        if (i >= pages.size()) pages.resize(i + 1);
        if (!pages[i]) pages[i] = std::make_unique<Page>();
        auto &slot = pages[i]->entries[fd % Width];
        previous = std::move(slot.description);
        slot = {std::move(file), cloexec, next_generation++};
        pages[i]->used |= 1ULL << (fd % Width);
    }
    // dup2 は空の中間状態を公開しない。通知と破棄は再入し得る。
    descriptor_closed(std::move(previous));
    return fd;
}

int Fd_table::close(unsigned fd)
{
    std::shared_ptr<File_description> previous;
    {
        std::lock_guard lock(mutex);
        if (!get(fd)) return -EBADF;
        auto &page = pages[fd / Width];
        auto &slot = page->entries[fd % Width];
        previous = std::move(slot.description);
        slot = {};
        page->used &= ~(1ULL << (fd % Width));
        if (!page->used) {
            page.reset();
            while (!pages.empty() && !pages.back()) pages.pop_back();
        }
    }
    descriptor_closed(std::move(previous));
    return 0;
}

void Fd_table::close_if_current(Fd_token t)
{
    if (get(t.number) && entry(t.number).generation == t.generation)
        close(t.number);
}

void Fd_table::close_on_exec()
{
    for (unsigned i = next_open(); i < Nr_open; i = next_open(i + 1))
        if (entry(i).close_on_exec) close(i);
}

bool Fd_table::find_free_fds(unsigned *numbers, size_t count)
{
    unsigned first = 0;
    for (size_t i = 0; i < count; ++i) {
        int fd = find_free_fd(first);
        if (fd < 0) return false;
        numbers[i] = fd;
        first = fd + 1;
    }
    return true;
}
}
