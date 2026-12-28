#include "guest.h"
#include <fcntl.h>

namespace Capcomp {
static Device_driver *drivers;

void register_driver(Device_driver &driver)
{
    driver.next = drivers;
    drivers = &driver;
}

Device_driver *device_driver(std::string const &path)
{
    for (auto d = drivers; d; d = d->next)
        if (d->matches(path)) return d;
    return nullptr;
}

long open_device(Device_driver &driver, Thread_state &thread, std::string const &name, unsigned flags)
{
    if (!driver.available()) return -EACCES;
    int fd = thread.files->find_free_fd();
    if (fd < 0) return fd;
    auto file = std::make_shared<File_object>();
    file->kind = File_object::Kind::External;
    long error = driver.open(thread, name, flags, file->ops);
    if (error < 0) return error;
    if (!file->ops) return -ENODEV;
    auto description = std::make_shared<File_description>();
    description->object = std::move(file);
    description->flags = flags & (O_ACCMODE | O_NONBLOCK);
    return thread.files->replace(fd, std::move(description), flags & O_CLOEXEC);
}

void device_thread_exit(uint32_t tid)
{
    for (auto d = drivers; d; d = d->next)
        if (d->thread_exit) d->thread_exit(tid);
}

void finish_devices()
{
    for (auto d = drivers; d; d = d->next)
        if (d->finish) d->finish();
}
}
