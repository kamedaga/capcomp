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
    epoll_target_closed(*this);
    if (file_locked) lock_temporary(*this, 8);
    if (socket_owner)
        object->socket->release(socket_owner, object->socket_side);
    if (pipe_owner)
        object->pipe->release(pipe_owner, object->kind == File_object::Kind::Pipe_write);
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

int Fd_table::install(std::shared_ptr<File_description> file, bool cloexec, unsigned first)
{
    int fd = find_free_fd(first);
    return fd < 0 ? fd : replace(fd, std::move(file), cloexec);
}

int Fd_table::replace(unsigned fd, std::shared_ptr<File_description> file, bool cloexec)
{
    if (fd >= limit || !file) return -EBADF;
    if (fd >= slots.size()) slots.resize(fd + 1);
    if (slots[fd].description) close(fd);
    slots[fd] = {std::move(file), cloexec, next_generation++};
    return fd;
}

int Fd_table::close(unsigned fd)
{
    auto file = get(fd);
    if (!file) return -EBADF;
    bool wake = readiness_source(*file) || file->object->epoll || file->object->terminal;
    if (file->object->ops) file->object->ops->descriptor_closed();
    slots[fd] = {};
    if (wake) notify_state_change();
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
