#pragma once

#include "readiness.h"
#include "../shared_records.h"

namespace Capcomp {
struct Io_vector {
    uint64_t base;
    uint64_t size;
};
static_assert(sizeof(Io_vector) == 16, "Linux x86-64のiovecは16バイトです。");

// 実行中の別Taskからも参照するため、ポインタを共有ページへ保存しない。
struct Shared_pipe {
    static constexpr size_t Atomic_write = 4096; // PIPE_BUF
    static constexpr size_t Default_capacity = 16 * Page_size;
    static constexpr size_t Pipe_max_size = 1U << 20; // Linux pipe-max-size の既定値
    // 端点ごとの世代とスロットを組にする。dup は同じ File_description を共有する。
    static constexpr uint64_t Slot_mask = Id_limit - 1, Writer = Id_limit, Pending = 1ULL << 63;
    struct State {
        uint64_t locked;
        uint64_t generation;
        uint64_t published;
        uint32_t head;
        uint32_t used;
        uint32_t extent;
        Readiness_state readiness;
        uint32_t capacity, committed;
    };
    Shared_records<State, uint64_t, Pipe_max_size> page;
    Readiness_source readiness;
    State &state() { return *reinterpret_cast<State *>(page.data); }
    long reserve(bool writer, uint64_t &token, bool pending = false);
    bool accept(uint64_t token, bool writer);
    bool active(uint64_t token);
    void release(uint64_t token, bool pending_only = false);
};

long create_pipe(Thread_state &thread, Registers const &registers);
long pipe_size(File_description &file, bool resize, uint32_t bytes);
unsigned pipe_events(File_description &file);
long transfer_pipe(Thread_state &thread, File_description &file,
                   Io_vector const *vectors, size_t count, size_t total, bool write);
}
