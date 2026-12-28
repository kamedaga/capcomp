#pragma once

#include "readiness.h"

namespace Capcomp {
struct Io_vector {
    uint64_t base;
    uint64_t size;
};
static_assert(sizeof(Io_vector) == 16, "Linux x86-64のiovecは16バイトです。");

// 実行中の別Taskからも参照するため、ポインタを共有ページへ保存しない。
struct Shared_pipe {
    static constexpr size_t Capacity = 4096;
    static constexpr size_t Bytes = 2 * Page_size;
    struct Owner {
        uint32_t pid;
        uint32_t readers;
        uint32_t writers;
    };
    struct State {
        uint32_t locked;
        uint32_t head;
        uint32_t used;
        Owner owners[32];
        Readiness_state readiness;
        unsigned char buffer[Capacity];
    };
    static_assert(sizeof(State) <= Bytes, "パイプの管理情報とバッファは割当内に収めます。");
    Local_dataspace page;
    std::shared_ptr<Process_family> family;
    Readiness_source readiness;
    State &state() { return *reinterpret_cast<State *>(page.data); }
    long retain(uint32_t owner, bool writer);
    void release(uint32_t owner, bool writer);
};

long create_pipe(Thread_state &thread, Registers const &registers);
unsigned pipe_events(File_description &file);
long transfer_pipe(Thread_state &thread, File_description &file,
                   Io_vector const *vectors, size_t count, size_t total, bool write);
}
