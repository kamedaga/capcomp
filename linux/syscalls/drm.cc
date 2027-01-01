#include "drm.h"
#include "kms.h"
#include "../gpu_protocol.h"
#include <l4/re/env>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>

namespace Capcomp {
namespace {
using namespace Gpu_ipc;

// Linux x86-64のDRM UAPI。ゲスト内のポインタはこのTaskだけで解決する。
struct Version {
    int major, minor, patch, pad;
    uint64_t name_len, name, date_len, date, desc_len, desc;
};
struct Prime { uint32_t handle, flags; int fd; };
struct Param { uint64_t key, value; };
struct Caps { uint32_t id, version; uint64_t address; uint32_t size, pad; };
struct Create { Resource resource; uint32_t handle, id, size, stride; };
struct Info { uint32_t handle, id, size, blob; };
struct Map { uint64_t offset; uint32_t handle, pad; };
struct Exec {
    uint32_t flags, size;
    uint64_t commands, handles;
    uint32_t count;
    int32_t fence;
    uint32_t ring, stride, inputs, outputs;
    uint64_t in, out;
};
struct Move { uint32_t handle; Transfer transfer; };
struct Framebuffer {
    uint32_t id, width, height, format, flags, handles[4], pitches[4], offsets[4];
    uint64_t modifiers[4];
};
struct Crtc {
    uint64_t connectors;
    uint32_t count, id, fb, x, y, gamma, valid;
    uint8_t mode[68];
};

auto endpoint(char const *name) { return L4Re::Env::env()->get_cap<L4::Ipc_gate>(name); }
auto allocator() { return endpoint("linux_drm_alloc"); }
auto display_gate() { return endpoint("linux_scanout"); }
// 複数のDRM fdで一つのTask専用セッションを使う。fork先は新規のnative環境から始まる。
L4Re::Util::Unique_cap<L4::Ipc_gate> render;
L4Re::Util::Unique_cap<L4Re::Dataspace> pool;

auto gate()
{
    if (auto cap = allocator(); cap.is_valid()) return cap;
    if (auto cap = display_gate(); cap.is_valid()) return cap;
    return render.is_valid() ? render.get() : endpoint("linux_drm");
}
auto buffers()
{
    return pool.is_valid() ? pool.get() : L4Re::Env::env()->get_cap<L4Re::Dataspace>("gpu_buffers");
}

long call(Request const &request, L4::Cap<void> send = L4::Cap<void>(), L4::Cap<void> receive = L4::Cap<void>())
{
    memcpy(l4_utcb_mr()->mr, &request, sizeof request);
    if (send.is_valid()) {
        auto mr = l4_utcb_mr()->mr;
        mr[Words] = l4_map_obj_control(0, L4_MAP_ITEM_MAP);
        mr[Words+1] = send.fpage(L4_CAP_FPAGE_R).raw;
    }
    auto br = l4_utcb_br();
    br->bdr = 0;
    br->br[0] = receive.is_valid() ? receive.cap() | L4_RCV_ITEM_SINGLE_CAP : 0;
    br->br[1] = 0;
    auto target = request.op == Op::Open ? endpoint("gpu_open") : gate();
    auto tag = l4_ipc_call(target.cap(), l4_utcb(), l4_msgtag(Protocol, Words, send.is_valid(), 0), L4_IPC_NEVER);
    br->br[0] = 0;
    if (l4_msgtag_has_error(tag)) return -EIO;
    long result = l4_msgtag_label(tag);
    if (result < 0) return result;
    if (request.op == Op::Import && l4_msgtag_words(tag) != 2) return -EIO;
    if (receive.is_valid()) {
        auto mr = l4_utcb_mr()->mr;
        if (l4_msgtag_words(tag) || l4_msgtag_items(tag) != 1 || !L4::Ipc::Snd_fpage(mr[0], mr[1]).cap_received())
            return -EIO;
    }
    return result;
}

long connect_renderer()
{
    if (render.is_valid() || !endpoint("gpu_open").is_valid())
        return 0;
    auto channel = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    auto ds = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    if (!channel.is_valid() || !ds.is_valid())
        return -ENOMEM;
    Request request{};
    request.op = Op::Open;
    long id = call(request, L4::Cap<void>(), channel.get());
    if (id <= 0)
        return id < 0 ? id : -EIO;
    render = std::move(channel);
    request.op = Op::Buffers;
    long result = call(request, L4::Cap<void>(), ds.get());
    if (result < 0) {
        render.reset();
        return result;
    }
    pool = std::move(ds);
    return 0;
}

bool copy_buffers(L4::Cap<L4Re::Dataspace> destination)
{
    auto task = L4Re::Env::env()->task();
    return destination.is_valid() &&
        l4_error(task->map(task, buffers().fpage(L4_CAP_FPAGE_RW), destination.snd_base())) >= 0;
}

// 全DRM fdで同一のページ表を使う。munmapで最後の参照を落とす経路は
// Filesの排他外でも動くため、割当と返却はこの表のロックで同期する。
static_assert(Page_size == Page_bytes && Buffer_bytes <= Memory_slab::Large_bytes);
std::mutex gem_mutex;
std::vector<std::shared_ptr<Memory_slab>> gem_pools(1);

long open_pool(unsigned index)
{
    auto slab = std::make_shared<Memory_slab>();
    slab->size = Buffer_bytes;
    slab->cap = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
    if (!slab->cap.is_valid()) return -ENOMEM;
    if (!index) {
        size_t reserved;
        if (!copy_buffers(slab->cap.get()) || !slab->take(Command_bytes, reserved))
            return -ENOMEM;
    } else {
        Request req{};
        req.op = Op::Buffers;
        req.id = index;
        long error = call(req, L4::Cap<void>(), slab->cap.get());
        if (error < 0) return error;
    }
    gem_pools[index] = std::move(slab);
    return 0;
}

void release_pages(unsigned index, size_t offset, size_t size)
{
    auto &slab = gem_pools[index];
    slab->release(offset, size);
    if (index && slab->empty()) {
        Request req{};
        req.op = Op::Release_pool;
        req.id = index;
        if (call(req) == 0) slab.reset();
    }
}

struct Gem : Memory_backing {
    uint32_t resource = 0, handle = 0, width = 0, height = 0;
    // GPU専用の共有画像の寿命は各Taskが持つgate参照で決まる。
    L4Re::Util::Unique_cap<void> token;
    ~Gem()
    {
        if (handle && !token.is_valid()) {
            std::lock_guard lock(gem_mutex);
            Request req{};
            req.op = Op::Close;
            req.id = handle;
            if (call(req) == 0)
                release_pages(pool_index(handle), pool_offset, size);
        }
    }
};

std::shared_ptr<Gem> scanout;

template<class T>
T *argument(Address_space const &space, Registers const &r)
{
    if (!r.rdx || ((r.rsi >> 16) & 0x3fff) != sizeof(T) || !space.readable(r.rdx, sizeof(T))
        || !space.writable(r.rdx, sizeof(T)))
        return nullptr;
    return reinterpret_cast<T *>(r.rdx);
}
}

L4::Cap<void> dma_buf_token(File_object const &file)
{
    if (file.kind != File_object::Kind::Drm || !file.shared_backing)
        return L4::Cap<void>();
    return std::static_pointer_cast<Gem>(file.shared_backing)->token.get();
}

bool receive_dma_buf(File_object &file, L4Re::Util::Unique_cap<void> token)
{
    auto gem = std::make_shared<Gem>();
    if (!token.is_valid() || !file.size || file.size > Max_image_bytes)
        return false;
    gem->size = file.size;
    gem->token = std::move(token);
    file.shared_backing = gem;
    return true;
}

struct Drm_file {
    Kms kms;
    Local_dataspace exchange;
    std::map<unsigned, std::shared_ptr<Gem>> handles, frames;
    bool display = false;

    Gem *get(unsigned id) const
    {
        auto it = handles.find(id);
        return it == handles.end() ? nullptr : it->second.get();
    }

    long create(Create &c)
    {
        if (c.handle || c.size > (allocator().is_valid() ? Max_image_bytes : Buffer_bytes) || !c.resource.width || !c.resource.height)
            return -EINVAL;
        if (allocator().is_valid()) {
            auto image = std::make_shared<Gem>();
            image->token = L4Re::Util::make_unique_cap<void>();
            if (!image->token.is_valid()) return -ENOMEM;
            Request req{};
            req.op = Op::Allocate;
            req.resource = c.resource;
            req.size = c.size;
            long id = call(req, L4::Cap<void>(), image->token.get());
            if (id < 0) return id;
            if (id < Shared_begin || id >= Shared_end) return -EIO;
            image->width = c.resource.width;
            image->height = c.resource.height;
            image->size = c.size;
            image->handle = c.handle = c.id = id;
            handles[id] = image;
            return 0;
        }
        if (!exchange.data) return -EACCES;
        auto gem = std::make_shared<Gem>();
        gem->size = std::max<size_t>(Page_size, l4_round_page(c.size));
        gem->width = c.resource.width;
        gem->height = c.resource.height;
        std::lock_guard lock(gem_mutex);
        // 既存の領域の隙間を優先する。連続した空きがなければ別の
        // Dataspace を追加する。従来の固定セッションは先頭領域だけを使う。
        unsigned limit = gem_pools.size();
        unsigned index = 0, free_index = limit;
        size_t offset = 0;
        for (; index < limit; ++index) {
            auto &slab = gem_pools[index];
            if (slab) {
                if (slab->take(gem->size, offset)) break;
                continue;
            }
            size_t available = index ? Buffer_bytes : Buffer_bytes - Command_bytes;
            if (free_index == limit && gem->size <= available)
                free_index = index;
        }
        if (index == limit) {
            if (free_index == limit) {
                if (!render.is_valid() || limit == Shared_begin / Pool_pages) return -ENOMEM;
                gem_pools.emplace_back();
            }
            index = free_index;
            long result = open_pool(index);
            if (result < 0) return result;
            if (!gem_pools[index]->take(gem->size, offset)) return -ENOMEM;
        }

        Request req{};
        req.op = Op::Create;
        req.id = index * Pool_pages + offset / Page_size;
        req.offset = offset;
        req.size = gem->size;
        req.resource = c.resource;
        auto &slab = gem_pools[index];
        // 追加領域は必要な範囲だけをゲストにmmapする。
        long result = 0;
        if (!index)
            memset(exchange.data + offset, 0, gem->size);
        else if (slab->cap->clear(offset, gem->size) < 0)
            result = -EIO;
        if (!result) result = call(req);
        if (result < 0) {
            release_pages(index, offset, gem->size);
            return result;
        }
        gem->slab = slab;
        gem->pool_offset = offset;
        gem->handle = c.handle = req.id;
        gem->resource = c.id = result;
        handles[c.handle] = gem;
        return 0;
    }
};

bool drm_available()
{
    return allocator().is_valid() || display_gate().is_valid() || endpoint("gpu_open").is_valid() ||
           (endpoint("linux_drm").is_valid() && buffers().is_valid());
}

long open_drm(Thread_state &thread, std::string const &name, unsigned flags)
{
    if (!drm_available())
        return -ENOENT;
    int fd = thread.files->find_free_fd();
    if (fd < 0)
        return fd;
    auto desc = std::make_shared<File_description>();
    auto file = std::make_shared<File_object>();
    if (name == "dev/dri") {
        file->kind = File_object::Kind::Directory;
        file->directory_entries = {"card0", "renderD128"};
    } else {
        if (flags & O_DIRECTORY)
            return -ENOTDIR;
        long result = connect_renderer();
        if (result < 0) return result;
        file->kind = File_object::Kind::Drm;
        file->drm = std::make_shared<Drm_file>();
        file->drm->display = name == "dev/dri/card0";
        file->inode = (226 << 8) | (file->drm->display ? 0 : 128);
        auto &view = file->drm->exchange;
        if (buffers().is_valid() && (!copy_buffers(view.cap.get()) || view.attach(Buffer_bytes, L4Re::Rm::F::RW) < 0))
            return -ENOMEM;
    }
    desc->object = file;
    desc->flags = flags & (O_ACCMODE | O_NONBLOCK);
    thread.files->replace(fd, desc, bool(flags & O_CLOEXEC));
    return fd;
}

std::shared_ptr<Memory_backing> drm_mapping(File_object &file, uint64_t offset, size_t size)
{
    if (!file.drm)
        return !dma_buf_token(file).is_valid() && !offset && size <= file.size ? file.shared_backing : nullptr;
    if (offset >= uint64_t(Shared_begin) * Page_size || offset % Page_size) return {};
    auto it = file.drm->handles.find(offset / Page_size);
    if (it != file.drm->handles.end() && size <= it->second->size)
        return it->second;
    return {};
}

long drm_ioctl(Thread_state &thread, Registers const &r)
{
    auto &drm = *thread.files->get(uint32_t(r.rdi))->object->drm;
    auto &space = *thread.process->address_space;
    Request req{};
    if ((r.rsi & 0xff00) != 0x6400)
        return -ENOTTY;
    switch (r.rsi & 255) {
    case 0: { // VERSION。同期実行だけを提供し、fence fd対応は通知しない。
        auto v = argument<Version>(space, r);
        if (!v) return -EFAULT;
        // libdrmは初回の長さで領域を確保し、2回目の取得後に3項目すべてをstrdupする。
        auto copy = [&](uint64_t dst, uint64_t &length, char const *text) {
            size_t full = std::strlen(text);
            size_t bytes = std::min<size_t>(length, full);
            if (bytes && !space.writable(dst, bytes)) return false;
            if (bytes) std::memcpy(reinterpret_cast<void *>(dst), text, bytes);
            length = full;
            return true;
        };
        if (!copy(v->name, v->name_len, "virtio_gpu") ||
            !copy(v->date, v->date_len, "20261227") ||
            !copy(v->desc, v->desc_len, "capcomp VirtIO GPU"))
            return -EFAULT;
        v->major = v->minor = v->patch = 0;
        return 0;
    }
    case 0x0c: { // GET_CAP
        auto p = argument<Param>(space, r);
        if (!p || p->key != 5) return -EINVAL;
        p->value = 3; // DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
        return 0;
    }
    case 0x09: { // GEM_CLOSE
        auto p = argument<uint64_t>(space, r);
        if (!p || !drm.get(uint32_t(*p))) return -EINVAL;
        drm.handles.erase(uint32_t(*p));
        return 0;
    }
    case 0x2d: { // PRIME_HANDLE_TO_FD
        auto p = argument<Prime>(space, r);
        if (!p || !drm.get(p->handle) || (p->flags & ~(O_RDWR | O_CLOEXEC))) return -EINVAL;
        int fd = thread.files->find_free_fd();
        if (fd < 0)
            return fd;
        // 元のGEMハンドルを閉じても、出力したfdから同じページを参照できる。
        auto desc = std::make_shared<File_description>();
        auto file = std::make_shared<File_object>();
        file->kind = File_object::Kind::Drm;
        file->shared_backing = drm.handles[p->handle];
        file->size = file->shared_backing->size;
        desc->object = file;
        desc->flags = p->flags & O_RDWR;
        thread.files->replace(fd, desc, bool(p->flags & O_CLOEXEC));
        p->fd = fd;
        return 0;
    }
    case 0x2e: { // PRIME_FD_TO_HANDLE
        auto p = argument<Prime>(space, r);
        if (!p || p->flags) return -EINVAL;
        auto desc = thread.files->get(p->fd);
        if (!desc || desc->object->kind != File_object::Kind::Drm ||
            !desc->object->shared_backing) return -EBADF;
        // 同じセッションの別のDRM fdでも元のGEMと同じVirglリソースを使う。
        auto gem = std::static_pointer_cast<Gem>(desc->object->shared_backing);
        if (gem->token.is_valid()) {
            // fd番号や送信元のhandleに依存せず、ドライバで画像の同一性を確認する。
            req.op = Op::Import;
            req.size = gem->size;
            long id = call(req, gem->token.get());
            if (id < 0) return id;
            if (id < Shared_begin || id >= Shared_end) return -EIO;
            gem->width = l4_utcb_mr()->mr[0];
            gem->height = l4_utcb_mr()->mr[1];
            gem->handle = id;
        }
        drm.handles[gem->handle] = gem;
        p->handle = gem->handle;
        return 0;
    }
    case 0x45: { // RESOURCE_INFO
        auto p = argument<Info>(space, r);
        auto gem = p ? drm.get(p->handle) : nullptr;
        if (!gem) return -EINVAL;
        // RESOURCE_INFO の size はゲスト側のバッキング長。GPU 専用画像には
        // MAP できる領域がなく、Mesa はこの値を見てステージング転送を選ぶ。
        // dma-buf の論理サイズは fstat とインポート時の検証用に保持する。
        p->size = gem->token.is_valid() ? 0 : gem->size;
        p->id = gem->token.is_valid() ? gem->handle : gem->resource;
        p->blob = 0;
        return 0;
    }
    case 0x43: { // GETPARAM
        auto p = argument<Param>(space, r);
        if (!p || !space.writable(p->value, 8)) return -EFAULT;
        if (p->key != 1 && p->key != 2) return -EINVAL;
        *reinterpret_cast<uint64_t *>(p->value) = 1;
        return 0;
    }
    case 0x49: { // GET_CAPS
        auto caps = argument<Caps>(space, r);
        if (!caps || !space.writable(caps->address, caps->size)) return -EFAULT;
        if (!drm.exchange.data) return -EACCES;
        req.op = Op::Caps;
        req.id = caps->id;
        req.offset = caps->version;
        long size = call(req);
        if (size < 0) return size;
        memcpy(reinterpret_cast<void *>(caps->address), drm.exchange.data, std::min<long>(caps->size, size));
        return 0;
    }
    case 0x44: { // RESOURCE_CREATE
        auto c = argument<Create>(space, r);
        return c ? drm.create(*c) : -EFAULT;
    }
    case 0x41: { // MAP
        auto m = argument<Map>(space, r);
        if (!m || !drm.get(m->handle)) return -EINVAL;
        if (drm.get(m->handle)->token.is_valid()) return -ENOTSUP;
        m->offset = uint64_t(m->handle) * Page_size;
        return 0;
    }
    case 0x46: // TRANSFER_FROM_HOST
    case 0x47: { // TRANSFER_TO_HOST
        auto m = argument<Move>(space, r);
        if (!m || !drm.get(m->handle)) return -EINVAL;
        req.op = (r.rsi & 255) == 0x46 ? Op::Download : Op::Upload;
        req.id = m->handle;
        req.transfer = m->transfer;
        return call(req);
    }
    case 0x48: { // WAIT。各コマンドの応答でGPUフェンスを確認済み。
        auto p = argument<uint64_t>(space, r);
        return p && drm.get(uint32_t(*p)) ? 0 : -EINVAL;
    }
    case 0x42: { // EXECBUFFER
        if (!drm.exchange.data) return -EACCES;
        auto e = argument<Exec>(space, r);
        if (!e || e->flags || e->inputs || e->outputs || e->size > Command_bytes) return -EINVAL;
        if (!space.readable(e->commands, e->size) ||
            (e->count && !space.readable(e->handles, size_t(e->count)*4))) return -EFAULT;
        for (unsigned i = 0; i < e->count; ++i)
            if (!drm.get(reinterpret_cast<uint32_t *>(e->handles)[i])) return -ENOENT;
        memcpy(drm.exchange.data, reinterpret_cast<void const *>(e->commands), e->size);
        req.op = Op::Submit;
        req.size = e->size;
        return call(req);
    }
    case 0xb8: { // MODE_ADDFB2
        if (!drm.display) return -EACCES;
        auto fb = argument<Framebuffer>(space, r);
        if (!fb || !drm.get(fb->handles[0])) return -EINVAL;
        auto gem = drm.handles[fb->handles[0]];
        constexpr uint32_t Xrgb8888 = 0x34325258, Abgr8888 = 0x34324241, Xbgr8888 = 0x34324258;
        if ((fb->format != Xrgb8888 && fb->format != Abgr8888 && fb->format != Xbgr8888) || fb->flags ||
            fb->width != gem->width || fb->height != gem->height ||
            fb->offsets[0] || fb->pitches[0] != 4*fb->width) return -EINVAL;
        drm.frames[gem->handle] = gem;
        fb->id = gem->handle;
        return 0;
    }
    case 0xaf: { // MODE_RMFB
        if (!drm.display) return -EACCES;
        if (!space.readable(r.rdx, 4)) return -EFAULT;
        uint32_t id = *reinterpret_cast<uint32_t *>(r.rdx);
        if (id >= Shared_end || !drm.frames.count(id)) return -ENOENT;
        if (scanout == drm.frames[id]) return -EBUSY;
        drm.frames.erase(id);
        return 0;
    }
    case 0xa2: { // MODE_SETCRTC
        if (!drm.display) return -EACCES;
        auto crtc = argument<Crtc>(space, r);
        if (!crtc || crtc->fb >= Shared_end || !drm.frames.count(crtc->fb) || crtc->id != 1 ||
            crtc->x || crtc->y || !crtc->valid || crtc->count != 1 ||
            !space.readable(crtc->connectors, 4) ||
            *reinterpret_cast<uint32_t *>(crtc->connectors) != 1) return -EINVAL;
        req.op = Op::Display;
        req.id = crtc->fb;
        long result = call(req, drm.frames[crtc->fb]->token.get());
        if (!result)
            scanout = drm.frames[crtc->fb];
        return result;
    }
    default: {
        if (!drm.display || !display_gate().is_valid()) return -ENOTTY;
        uint32_t frame = 0;
        int32_t *fence = nullptr;
        long status = drm.kms.ioctl(space, r, frame, fence);
        if (status < 0) return status;
        if (frame >= Shared_end || (frame && !drm.frames.count(frame))) return -ENOENT;
        if (status == 1) return 0;
        if (frame) {
            req.op = Op::Display;
            req.id = frame;
            long result = call(req, drm.frames[frame]->token.get());
            if (result < 0) return result;
            scanout = drm.frames[frame];
        }
        // VirtIOの完了を待って返信するため、非同期のrelease fenceは不要。
        if (fence) *fence = -1;
        return 0;
    }
    }
}
}
