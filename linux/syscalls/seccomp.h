#pragma once
#include <cstdint>
#include <vector>

namespace Capcomp {
struct Thread_state;
struct Registers;

// ここで扱うフィルタはarch、syscall番号と引数で判定するclassic BPF。
struct Filter_instruction {
    uint16_t code;
    uint8_t yes, no;
    uint32_t value;
};
constexpr unsigned Max_filter_instructions = 4096;
using Syscall_filter = std::vector<Filter_instruction>;
long install_filter(Thread_state &thread, Registers const &r);
bool permits(Syscall_filter const &filter, Registers const &r);
}
