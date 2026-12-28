#include "kms.h"
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
// Linux x86-64 drm_mode.h のうち、仮想ディスプレイ1台の列挙に使う構造体。
using U = uint32_t;
using Ptr = uint64_t;
struct Mode {
    U clock;
    uint16_t w, hs, he, ht, skew, h, vs, ve, vt, scan;
    U refresh, flags, type;
    char name[32];
};
constexpr Mode mode{38400, 960, 976, 1008, 1120, 0, 540, 544, 548, 571, 0, 60, 0, 72, "960x540"};
struct Resources { Ptr fbs, crtcs, connectors, encoders; U nf, nc, nd, ne, minw, maxw, minh, maxh; };
struct Connector { Ptr encoders, modes, props, values; U nm, np, ne, encoder, id, type, index, state, w, h, subpixel, pad; };
struct Plane { U id, crtc, fb, possible, gamma, count; Ptr formats; };
struct Planes { Ptr ids; U count; };
struct Props { Ptr ids, values; U count, id, type; };
struct Property { Ptr values, enums; U id, flags; char name[32]; U count, enum_count; };
struct Blob { Ptr data; U size, id; };
struct Atomic { U flags, count; Ptr objects, counts, props, values, reserved, user; };
enum : U { Crtc = 1, Output, Encoder, Primary, Mode_id };
struct Entry { U object; const char *name; Ptr value; U flags = 2; };
constexpr Entry properties[] = {
    {Output, "CRTC_ID", Crtc, 64}, {Output, "EDID", 0, 20}, {Output, "DPMS", 0},
    {Crtc, "ACTIVE", 1}, {Crtc, "MODE_ID", 0, 16}, {Crtc, "OUT_FENCE_PTR", 0},
    {Primary, "type", 1, 12}, {Primary, "CRTC_ID", Crtc, 64}, {Primary, "FB_ID", 0, 64},
    {Primary, "IN_FENCE_FD", UINT64_MAX}, {Primary, "CRTC_X", 0}, {Primary, "CRTC_Y", 0},
    {Primary, "CRTC_W", mode.w}, {Primary, "CRTC_H", mode.h}, {Primary, "SRC_X", 0},
    {Primary, "SRC_Y", 0}, {Primary, "SRC_W", mode.w << 16}, {Primary, "SRC_H", mode.h << 16}
};
constexpr U First = 16, Count = sizeof properties / sizeof *properties;

template<typename T>
T *arg(Address_space const &space, Registers const &r)
{
    if (((r.rsi >> 16) & 0x3fff) != sizeof(T) || !space.readable(r.rdx, sizeof(T)) ||
        !space.writable(r.rdx, sizeof(T))) return nullptr;
    return reinterpret_cast<T *>(r.rdx);
}
}

long Kms::ioctl(Address_space const &space, Registers const &r, U &frame, int32_t *&fence)
{
    auto put = [&](Ptr dest, auto value) {
        if (!space.writable(dest, sizeof(value))) return false;
        memcpy(reinterpret_cast<void *>(dest), &value, sizeof(value));
        return true;
    };
    // libdrmは先に要素数だけを問い合わせ、配列確保後に同じioctlを再実行する。
    auto list = [&](U obj, Ptr ids, Ptr values, U &size) {
        U n = 0;
        for (U i = 0; i < Count; ++i) {
            auto &e = properties[i];
            if (obj != e.object) continue;
            if (n < size && (!put(ids + n*4, First+i) || !put(values + n*8, e.value))) return -EFAULT;
            ++n;
        }
        size = n;
        return n ? 0 : -ENOENT;
    };
    switch (r.rsi & 255) {
    case 0x0d: {
        struct Cap { Ptr key, value; };
        auto cap = arg<Cap>(space,r);
        return cap && (cap->key == 2 || cap->key == 3) && cap->value <= 1 ? 0 : -EINVAL;
    }
    case 0x11: return master ? -EINVAL : -EACCES;
    case 0x1e: master = true; return 0;
    case 0x1f: master = false; return 0;
    case 0xa0: {
        auto p = arg<Resources>(space,r);
        if (!p || (p->nc && !put(p->crtcs, U(Crtc))) || (p->nd && !put(p->connectors, U(Output))) ||
            (p->ne && !put(p->encoders, U(Encoder)))) return -EFAULT;
        p->nf = 0;
        p->nc = p->nd = p->ne = 1;
        p->minw = p->maxw = mode.w;
        p->minh = p->maxh = mode.h;
        return 0;
    }
    case 0xa6: {
        struct Enc { U id, type, crtc, possible, clones; };
        auto p = arg<Enc>(space,r);
        if (!p || p->id != Encoder) return -EINVAL;
        *p = {Encoder,5,Crtc,1,0};
        return 0;
    }
    case 0xa7: {
        auto p = arg<Connector>(space,r);
        if (!p || p->id != Output) return -EINVAL;
        if ((p->ne && !put(p->encoders, U(Encoder))) || (p->nm && !put(p->modes, mode))) return -EFAULT;
        p->nm = p->ne = 1;
        p->encoder = Encoder;
        p->type = 15;
        p->index = p->state = 1;
        p->w = 152; p->h = 86;
        return list(Output, p->props, p->values, p->np);
    }
    case 0xb5: {
        auto p = arg<Planes>(space,r);
        if (!p || (p->count && !put(p->ids, U(Primary)))) return -EFAULT;
        p->count = 1;
        return 0;
    }
    case 0xb6: {
        auto p = arg<Plane>(space,r);
        if (!p || p->id != Primary) return -EINVAL;
        if (p->count && !put(p->formats, 0x34324241u)) return -EFAULT;
        p->crtc = Crtc;
        p->count = p->possible = 1;
        return 0;
    }
    case 0xb9: {
        auto p = arg<Props>(space,r);
        return p ? list(p->id, p->ids, p->values, p->count) : -EFAULT;
    }
    case 0xaa: {
        auto p = arg<Property>(space,r);
        if (!p || p->id - First >= Count) return -EINVAL;
        auto &e = properties[p->id - First];
        p->flags = e.flags;
        strcpy(p->name, e.name);
        p->count = p->enum_count = 0;
        return 0;
    }
    case 0xbd: {
        auto p = arg<Blob>(space,r);
        if (!p || p->size != sizeof mode || !space.readable(p->data, p->size) ||
            memcmp(reinterpret_cast<void *>(p->data), &mode, sizeof mode)) return -EINVAL;
        p->id = Mode_id;
        mode_blob = true;
        return 0;
    }
    case 0xbe: {
        auto p = arg<U>(space,r);
        if (!p || !mode_blob || *p != Mode_id) return -ENOENT;
        mode_blob = false;
        return 0;
    }
    case 0xbc: {
        auto p = arg<Atomic>(space,r);
        if (!master) return -EACCES;
        if (!p || p->count > 3 || p->reserved || p->flags & ~0x700u) return -EINVAL;
        if (!space.readable(p->objects, p->count*4) || !space.readable(p->counts, p->count*4)) return -EFAULT;
        U index = 0;
        for (U i = 0; i < p->count; ++i) {
            U n = reinterpret_cast<U *>(p->counts)[i], obj = reinterpret_cast<U *>(p->objects)[i];
            if (n > Count-index || !space.readable(p->props, (index+n)*4) ||
                !space.readable(p->values, (index+n)*8)) return -EINVAL;
            for (U j = 0; j < n; ++j, ++index) {
                U id = reinterpret_cast<U *>(p->props)[index] - First;
                Ptr value = reinterpret_cast<Ptr *>(p->values)[index];
                if (id >= Count || properties[id].object != obj) return -EINVAL;
                auto &e = properties[id];
                if (!strcmp(e.name, "FB_ID")) {
                    if (value > UINT32_MAX) return -EINVAL;
                    frame = value;
                } else if (!strcmp(e.name, "OUT_FENCE_PTR")) {
                    if (value && !space.writable(value, 4)) return -EFAULT;
                    fence = reinterpret_cast<int32_t *>(value);
                } else if (!strcmp(e.name, "MODE_ID")) {
                    if (!mode_blob || value != Mode_id) return -EINVAL;
                } else if (value != e.value) return -ENOTSUP;
            }
        }
        return (p->flags & 0x100) ? 1 : 0;
    }
    default: return -ENOTTY;
    }
}
}
