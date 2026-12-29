#include "evdev.h"
#include "lifecycle.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace Capcomp {
using namespace Input;

bool evdev_available()
{
    return L4Re::Env::env()->get_cap<void>("input_events").is_valid();
}

int evdev_index(std::string const &name)
{
    if (name != "dev/input/event0" && name != "dev/input/event1") return -1;
    return evdev_available() ? name.back() - '0' : -1;
}

long open_evdev(Thread_state &thread, unsigned index, unsigned flags)
{
    if (flags & O_DIRECTORY) return -ENOTDIR;
    int fd = thread.files->find_free_fd();
    if (fd < 0) return fd;

    // 同じデバイスを複数回開いてもIRQの受信先は一つにする。
    static L4Re::Rm::Unique_region<Ring *> rings;
    static Evdev devices[Devices];
    auto env = L4Re::Env::env();
    if (!rings.get()) {
        auto ds = env->get_cap<L4Re::Dataspace>("input_events");
        using F = L4Re::Rm::F;
        if (env->rm()->attach(&rings, l4_round_page(sizeof(Ring) * Devices), F::Search_addr | F::R,
                              L4::Ipc::make_cap(ds, L4_CAP_FPAGE_R)) < 0)
            return -ENOMEM;
    }
    auto &device = devices[index];
    if (!device.ring) {
        auto irq = env->get_cap<L4::Irq>(index == Touch ? "touch_irq" : "key_irq");
        if (!irq.is_valid()) return -ENODEV;
        device.touch = index == Touch;
        device.ring = rings.get() + index;
        device.readiness.attach(irq);
    }
    auto file = std::make_shared<File_description>();
    file->object = std::make_shared<File_object>();
    file->object->kind = File_object::Kind::Evdev;
    file->object->evdev = &device;
    file->object->inode = evdev_number(index);
    file->offset = device.end();
    file->flags = flags & (O_ACCMODE | O_NONBLOCK);
    thread.files->replace(fd, std::move(file), bool(flags & O_CLOEXEC));
    return fd;
}

long Evdev::read(Thread_state &thread, File_description &file, Registers const &r)
{
    if ((file.flags & O_ACCMODE) == O_WRONLY) return -EBADF;
    if (!r.rdx) return 0;
    if (r.rdx < sizeof(Record)) return -EINVAL;
    Readiness_wait waiter(readiness);
    while (file.offset == end()) {
        if (file.flags & O_NONBLOCK) return -EAGAIN;
        if (thread.process->group_exiting || signal_ready(thread)) return -EINTR;
        long result = waiter.start();
        if (result < 0) return result;
        if (file.offset == end()) wait_state_change();
    }
    auto limit = end();
    auto count = std::min<uint64_t>(limit - file.offset, r.rdx / sizeof(Record));
    count = std::min<uint64_t>(count, Ring::Count);
    Guest_access access(*thread.process->address_space);
    auto out = static_cast<Record *>(access.output(r.rsi, count * sizeof(Record)));
    if (!out) return -EFAULT;
    for (size_t i = 0; i < count; ++i)
        out[i] = ring->records[(file.offset + i) % Ring::Count];
    // 読取り中に追い越された場合も、別フレームの一部を混ぜて返さない。
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ring->written, __ATOMIC_ACQUIRE) - file.offset > Ring::Count) {
        file.offset = end();
        out[0].event = {Syn, 3, 0}; // SYN_DROPPED
        return sizeof(Record);
    }
    file.offset += count;
    return count * sizeof(Record);
}

long Evdev::ioctl(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto out = reinterpret_cast<void *>(r.rdx);
    if (uint32_t(r.rsi) == 0x40084503 && !touch) { // EVIOCSREP
        // リピートの生成はユーザー側に任せる。周期指定には対応しない。
        uint32_t repeat[2];
        if (!space.readable(r.rdx, sizeof(repeat))) return -EFAULT;
        std::memcpy(repeat, out, sizeof(repeat));
        return !repeat[0] || !repeat[1] ? 0 : -EOPNOTSUPP;
    }
    if (uint32_t(r.rsi) == 0x400445a0) { // EVIOCSCLOCKID
        if (!space.readable(r.rdx, sizeof(int))) return -EFAULT;
        int clock;
        std::memcpy(&clock, out, sizeof(clock));
        return clock == CLOCK_MONOTONIC ? 0 : -EINVAL;
    }
    if ((r.rsi & 0xc000ff00) != 0x80004500) return -ENOTTY;
    size_t size = (r.rsi >> 16) & 0x3fff;
    unsigned nr = r.rsi & 255;
    auto copy = [&](void const *src, size_t bytes, bool fixed = false) -> long {
        if (fixed && size != bytes) return -EINVAL;
        bytes = std::min(bytes, size);
        if (!space.writable(r.rdx, bytes)) return -EFAULT;
        std::memcpy(out, src, bytes);
        return fixed ? 0 : long(bytes);
    };
    uint32_t version = 0x10001;
    uint16_t id[] = {0x06, 0x1af4, 0x1052, 1};
    char const *name = touch ? "Virtio Touchscreen" : "Virtio Keyboard";
    uint64_t bits = 0;
    switch (nr) {
    case 1: return copy(&version, sizeof(version), true);
    case 2: return copy(id, sizeof(id), true);
    case 6: return copy(name, std::strlen(name) + 1);
    case 7: {
        // EVIOCGPHYSが空だとInputReaderが同一PCI IDの2台を一つの複合機器にまとめる。
        char const *path = touch ? "virtio-input/tablet" : "virtio-input/keyboard";
        return copy(path, std::strlen(path) + 1);
    }
    case 8: return -ENOENT;
    case 9: bits = touch ? 2 : 0; break; // INPUT_PROP_DIRECT
    case 0x18: return copy(ring->pressed, sizeof(ring->pressed));
    case 0x19: case 0x1a: case 0x1b: break;
    case 0x20: bits = (1 << Syn) | (1 << Key) | (touch ? 1 << Abs : 0); break;
    case 0x21: return copy(ring->keys, sizeof(ring->keys));
    case 0x23: bits = touch ? 3 : 0; break;
    case 0x40: case 0x41: {
        if (!touch) return -EINVAL;
        int32_t axis[] = {ring->position[nr - 0x40], 0, 32767, 0, 0, 0};
        return copy(axis, sizeof(axis), true);
    }
    default:
        if (nr < 0x20 || nr >= 0x40) return -EINVAL;
    }
    return copy(&bits, sizeof(bits));
}
}
