#pragma once
#include "identity.h"
#include <array>
#include <cstddef>
#include <cstdint>

namespace Capcomp {
struct Process_record {
    enum {
        Running = 1,
        Stopped = 2,
        Exited = 3,
    };
    uint32_t pid = 0;
    uint32_t parent = 0;
    uint32_t group = 0;
    uint32_t session = 0;
    uint32_t native_task = 0;
    uint32_t state = Running;
    uint32_t stop_signal = 0;
    uint32_t executed = 0;
    uint32_t reaped = 0;
    Ids uid{}, gid{};
    std::array<char, 16> comm{};
    uint64_t pending = 0;
    uint64_t stops = 0;
    uint64_t continues = 0;
};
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
    uint32_t enabled = 0;
    uint32_t reader = 0;
    uint32_t session = 1;
    uint32_t foreground = 1;
    Linux_termios attributes;
    uint32_t head = 0;
    uint32_t used = 0;
    uint32_t ready = 0;
    uint32_t eof = 0;
    unsigned char input[4096]{};
};
struct Family_control {
    static constexpr size_t Max_processes = 128;
    uint32_t locked = 0;
    uint32_t terminal_generation = 0;
    uint32_t death_generation = 0;
    uint64_t signal_generation = 0;
    Process_record processes[Max_processes];
    Terminal_state terminal;
};
}
