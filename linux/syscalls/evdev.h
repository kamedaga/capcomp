#pragma once

#include "readiness.h"
#include "../input_protocol.h"

namespace Capcomp {
struct Evdev {
    Input::Ring const *ring = nullptr;
    Readiness_source readiness;
    bool touch;

    uint64_t end() const { return __atomic_load_n(&ring->committed, __ATOMIC_ACQUIRE); }
    long read(Thread_state &thread, File_description &file, Registers const &r);
    long ioctl(Thread_state &thread, Registers const &r);
};

bool evdev_available();
int evdev_index(std::string const &name);
constexpr unsigned evdev_number(unsigned index) { return (13 << 8) | (64 + index); }
long open_evdev(Thread_state &thread, unsigned index, unsigned flags);
}
