#pragma once
#include <cstdint>

// 1つのgateと共有Dataspaceを1つのDRMセッションに割り当てる。
// 先頭部分をコマンドとcapsetの受け渡しに、残りをGEMのページに使う。
namespace Gpu_ipc {
constexpr long Protocol = 0x5a70;
constexpr unsigned Command_bytes = 256 * 1024;
constexpr unsigned Buffer_bytes = 32 * 1024 * 1024;
constexpr unsigned Slots = 512;
// 同じVirgl context内で、通常のGEMとドライバが発行する共有画像のIDを分ける。
constexpr unsigned Shared_begin = 224;
constexpr unsigned Shared_slots = Slots - Shared_begin;
constexpr unsigned Max_image_bytes = 8 * 1024 * 1024;

// MesaはRESOURCE_INFOのIDをVirglコマンドに直接埋め込む。共有画像のIDは全Taskで共通。
constexpr unsigned resource_id(unsigned session, unsigned handle)
{
    return handle < Shared_begin ? session * Slots + handle : handle;
}

enum class Op : uint32_t { Caps, Create, Close, Upload, Download, Submit, Display, Allocate, Import, Open, Buffers };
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
