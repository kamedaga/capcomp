#pragma once
#include <cstdint>

// 1つのgateと共有Dataspaceを1つのDRMセッションに割り当てる。
// 最初の領域の先頭だけをコマンドとcapsetに予約する。追加のDMA領域は必要時に取得。
namespace Gpu_ipc {
constexpr long Protocol = 0x5a70;
constexpr unsigned Command_bytes = 256 * 1024;
constexpr unsigned Buffer_bytes = 32 * 1024 * 1024;
// 通常の GEM の ID はセッション内の先頭ページ。枚数は DMA 領域の容量で決まる。
// 他の Task と共有する画像には独立した ID 範囲を割り当てる。
constexpr unsigned Page_bytes = 4096;
constexpr unsigned Pool_pages = Buffer_bytes / Page_bytes;
// The low range contains per-session page indices. Shared handles also
// identify image gates; shifting them by two must stay below the IRQ label.
constexpr unsigned Shared_begin = 1u << 28;
constexpr unsigned Shared_end = 1u << 29;
constexpr unsigned pool_index(unsigned handle) { return handle / Pool_pages; }
constexpr unsigned pool_offset(unsigned handle) { return (handle % Pool_pages) * Page_bytes; }
constexpr unsigned Max_dimension = 4096;
constexpr unsigned Max_image_bytes = Max_dimension * Max_dimension * 4;

// Create returns the global VirGL ID. All other private requests use the
// session-local handle, never a client-supplied global ID.
enum class Op : uint32_t { Caps, Create, Close, Upload, Download, Submit, Display, Allocate, Import, Open, Buffers, Release_pool };
struct Resource {
    uint32_t target, format, bind, width, height, depth, layers, last_level, samples, flags;
};
struct Box { uint32_t x, y, z, width, height, depth; };
struct Transfer {
    Box box;
    uint32_t level, offset, stride, layer_stride;
};
struct Request {
    Op op;
    uint32_t id, offset, size;
    union {
        Resource resource;
        Transfer transfer;
    };
};
constexpr unsigned Words = sizeof(Request) / sizeof(uint64_t);
static_assert(Words * sizeof(uint64_t) == sizeof(Request));
}
