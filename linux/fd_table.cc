#include <shared_mutex>
#include "guest.h"
#include "syscalls/temporary.h"
#include "syscalls/eventfd.h"
#include "syscalls/epoll.h"
#include "syscalls/socket.h"
#include "syscalls/pipe.h"
#include "syscalls/readiness.h"
#include "syscalls/lifecycle.h"

namespace Capcomp {
File_description::~File_description()
{
    Files_guard files;
    epoll_target_closed(*this);
    if (file_locked) lock_temporary(*this, 8);
    if (socket_owner)
        object->socket->release(socket_owner, object->socket_side);
    if (pipe_owner)
        object->pipe->release(pipe_owner, object->kind == File_object::Kind::Pipe_write);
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
: limit(other.limit), slots(other.slots), next_generation(other.next_generation)
{}

std::shared_ptr<File_description> Fd_table::share(uint64_t fd) const
{
    std::shared_lock lock(mutex);
    return fd < slots.size() ? slots[fd].description : nullptr;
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
        if (fd >= slots.size()) slots.resize(fd + 1);
        previous = std::move(slots[fd].description);
        slots[fd] = {std::move(file), cloexec, next_generation++};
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
        previous = std::move(slots[fd].description);
        slots[fd] = {};
    }
    descriptor_closed(std::move(previous));
    return 0;
}

void Fd_table::close_if_current(Fd_token t)
{
    if (get(t.number) && slots[t.number].generation == t.generation)
        close(t.number);
}

void Fd_table::close_on_exec()
{
    for (unsigned i = 0; i < slots.size(); ++i)
        if (slots[i].close_on_exec) close(i);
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
