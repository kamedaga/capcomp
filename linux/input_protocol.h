#pragma once
#include <cstdint>

namespace Input {
enum : unsigned { Touch, Keyboard, Devices };
enum : unsigned { Syn = 0, Key = 1, Abs = 3, Btn_left = 0x110, Btn_touch = 0x14a };
struct Event {
    uint16_t type, code;
    int32_t value;
};
struct Record {
    int64_t seconds, micros;
    Event event;
};

// DMA領域とは分離し、読取り側には書込み権を渡さない。読取り位置はopenごとに持つ。
struct Ring {
    static constexpr unsigned Count = 256;
    uint64_t written, committed;
    uint8_t keys[96], pressed[96];
    int32_t position[2];
    Record records[Count];
};
static_assert(sizeof(Record) == 24 && sizeof(Ring) <= 8192);
}
