#include "resources.h"
#include "guest.h"
#include "task.h"
#include "../include/page_pool.h"
#include <l4/re/env>
#include <l4/sys/pf_trampoline.h>
#include <l4/sys/thread>
#include <pthread-l4.h>
#include <algorithm>
#include <atomic>
#include <cstring>

namespace Capcomp {
namespace {
using namespace Pool;
using Word = l4_umword_t;
constexpr Word Base = Word(1) << Window_order;
constexpr uint32_t Shared = 1U << 31, Missing = 1U << 30;
constexpr uint32_t Frame = Chunk_range * Count - 1;

struct Spin {
    std::atomic_flag busy = ATOMIC_FLAG_INIT;
    void lock() { while (busy.test_and_set(std::memory_order_acquire)) asm volatile("pause"); }
    void unlock() { busy.clear(std::memory_order_release); }
};
struct Guard {
    Spin &lock;
    explicit Guard(Spin &s) : lock(s) { lock.lock(); }
    ~Guard() { lock.unlock(); }
};

struct View {
    Word start, end;
    uint32_t *frames;
    Local_pages *owner;
    unsigned flags;
};

// Invisible to the guest VM layout. Faults pin the view index, then only
// serialize against another fault on the same stripe or a pool refill.
struct State {
    L4Re::Util::Unique_cap<void> owned_session;
    Word gate = L4_INVALID_CAP;
    Word task = 0;
    Spin writer, supply, ku;
    std::atomic<unsigned> readers{0};
    std::atomic<bool> editing{false};
    std::vector<View> views;
    struct alignas(64) Stripe { Spin lock; };
    Stripe stripes[256];
    // Each private chunk appears at most once in the ready list. The
    // metadata is initialized only when a chunk is granted to this task.
    struct Free_pages {
        uint64_t bits[4];
        unsigned virgin;
        unsigned used, frozen;
    };
    // 予約するのは仮想領域だけ。各 Task が使用したチャンクのページだけを
    // 実体化する。フォルト処理内ではヒープの確保も配列の再配置も行わない。
    struct alignas(128) Chunk {
        Free_pages pages;
        std::atomic<unsigned> interval;
        Mask returned;
        unsigned previous, next, pending;
    };
    Local_dataspace metadata;
    Chunk *chunks = nullptr;
    unsigned ready = 0, pending = 0;

    void push(unsigned id)
    {
        auto &entry = chunks[id];
        entry.previous = 0;
        entry.next = ready;
        if (ready) chunks[ready].previous = id;
        ready = id;
    }

    void remove(unsigned id)
    {
        auto &entry = chunks[id];
        if (entry.previous) chunks[entry.previous].next = entry.next;
        else ready = entry.next;
        if (entry.next) chunks[entry.next].previous = entry.previous;
    }

    Mask &returns(unsigned id)
    {
        auto &entry = chunks[id];
        if (entry.returned.empty()) {
            entry.pending = pending;
            pending = id;
        }
        return entry.returned;
    }
    l4_pf_trampoline_t *free = nullptr;
};
State *pool;

struct Edit {
    Guard guard{pool->writer};
    Edit()
    {
        pool->editing.store(true);
        while (pool->readers.load()) asm volatile("pause");
    }
    ~Edit() { pool->editing.store(false); }
};
struct Read {
    Read()
    {
        for (;;) {
            while (pool->editing.load()) asm volatile("pause");
            ++pool->readers;
            if (!pool->editing.load()) break;
            --pool->readers;
        }
    }
    ~Read() { --pool->readers; }
};

long open_session(Word endpoint, Word slot, Word *child = nullptr, bool inherit = true)
{
    auto u = l4_utcb();
    auto br = l4_utcb_br_u(u);
    br->bdr = 0;
    br->br[0] = slot | L4_RCV_ITEM_SINGLE_CAP;
    br->br[1] = 0;
    auto mr = l4_utcb_mr_u(u)->mr;
    mr[0] = child ? Clone : Open;
    mr[1] = inherit;
    auto t = l4_ipc_call(endpoint, u, l4_msgtag(Protocol, child ? 2 : 1, 0, 0), L4_IPC_NEVER);
    if (l4_error(t) < 0) return l4_error(t);
    if (l4_msgtag_items(t) != 1 || l4_msgtag_words(t) != 1 || (mr[1] & 0x3e) != 0x38)
        return -L4_EIO;
    if (child) *child = mr[0];
    return 0;
}

Word alias(uint32_t id) { return Base + Word(id & Frame) * Page_size; }

void window(l4_utcb_t *u, Word base, unsigned order)
{
    auto br = l4_utcb_br_u(u);
    br->bdr = 0;
    br->br[0] = L4_ITEM_MAP;
    br->br[1] = l4_fpage(base, order, 0).raw;
    br->br[2] = 0;
}

long send_mask(l4_utcb_t *u, Operation op, unsigned chunk, Word child, Mask const &mask)
{
    auto mr = l4_utcb_mr_u(u)->mr;
    mr[0] = op;
    mr[1] = chunk;
    mr[2] = child;
    for (unsigned i = 0; i < 4; ++i) mr[3+i] = mask.bits[i];
    l4_utcb_br_u(u)->bdr = 0;
    l4_utcb_br_u(u)->br[0] = 0;
    return l4_error_u(l4_ipc_call(pool->gate, u, l4_msgtag(Protocol, 7, 0, 0), L4_IPC_NEVER), u);
}

// Frozen slots can never enter the private free list again. When the last
// private page leaves a chunk, return its remaining holes as a single mask.
void retire_holes(unsigned id)
{
    auto &free = pool->chunks[id].pages;
    if (free.used != free.frozen || free.used == Count) return;
    pool->remove(id);
    auto &mask = pool->returns(id);
    for (unsigned i = 0; i < 4; ++i) mask.bits[i] |= free.bits[i];
}

void release(uint32_t page)
{
    unsigned id = (page & Frame) / Count;
    if (!(page & Shared)) {
        auto &free = pool->chunks[id].pages;
        unsigned slot = page % Count;
        if (free.used == Count) pool->push(id);
        free.bits[slot / 64] |= 1ULL << (slot % 64);
        --free.used;
        retire_holes(id);
        return;
    }
    pool->returns(id).set(page % Count);
}

long flush(l4_utcb_t *u)
{
    while (auto i = pool->pending) {
        auto &mask = pool->chunks[i].returned;
        long rc = send_mask(u, Drop, i, 0, mask);
        if (rc < 0) return rc;
        pool->chunks[i].interval = 0;
        mask = {};
        pool->pending = pool->chunks[i].pending;
    }
    return 0;
}

// A thread waiting for a new 1 MiB extent must not hold up other faults.
// Multiple simultaneous refills may finish in any order. Publish every tail.
uint32_t fresh_page(l4_utcb_t *u)
{
    unsigned page = 0;
    bool zero = false;
    {
        Guard guard(pool->supply);
        if (unsigned chunk = pool->ready) {
            auto &free = pool->chunks[chunk].pages;
            unsigned word = 0;
            while (!free.bits[word]) ++word;
            unsigned slot = word * 64 + __builtin_ctzll(free.bits[word]);
            free.bits[word] &= free.bits[word]-1;
            zero = slot < free.virgin;
            if (!zero) free.virgin = slot + 1;
            if (++free.used == Count) pool->remove(chunk);
            page = chunk * Count + slot;
        }
    }
    if (page) {
        if (zero) {
            auto dst = reinterpret_cast<Word *>(alias(page));
            size_t words = Page_size / sizeof(Word);
            asm volatile("rep stosq" : "+D"(dst), "+c"(words) : "a"(0UL) : "memory");
        }
        return page;
    }
    auto mr = l4_utcb_mr_u(u)->mr;
    for (unsigned attempt = 0; ; ++attempt) {
        window(u, Base, Window_order);
        mr[0] = Take;
        auto t = l4_ipc_call(pool->gate, u, l4_msgtag(Protocol, 1, 0, 0), L4_IPC_NEVER);
        long rc = l4_error_u(t, u);
        if (rc >= 0) {
            if (l4_msgtag_words(t) != 1 || l4_msgtag_items(t) != 1 ||
                !mr[0] || mr[0] >= Chunk_range || ((mr[1] >> 6) & 63) != Order)
                return 0;
            break;
        }
        if (attempt || (rc != -L4_ENOMEM && rc != -L4_ENOSPC)) return 0;
        // A CoW writer may itself be the last holder of an old chunk.
        // Drain deferred returns before reflecting an allocation failure.
        Guard guard(pool->supply);
        if (!pool->pending || flush(u) < 0) return 0;
    }
    uint32_t first = mr[0] * Count;
    Guard guard(pool->supply);
    unsigned chunk = first / Count;
    pool->chunks[chunk].pages = {{~1ULL,~0ULL,~0ULL,~0ULL},1,1,0};
    pool->push(chunk);
    return first;
}

uint32_t take(l4_utcb_t *u, uint32_t old)
{
    auto page = fresh_page(u);
    if (page && old) {
        auto src = reinterpret_cast<Word const *>(alias(old));
        auto dst = reinterpret_cast<Word *>(alias(page));
        size_t words = Page_size / sizeof(Word);
        asm volatile("rep movsq" : "+S"(src), "+D"(dst), "+c"(words) :: "memory");
        Guard guard(pool->supply);
        release(old);
    }
    return page;
}

bool fetch(l4_utcb_t *u, uint32_t &id)
{
    if (!(id & Missing)) return true;
    unsigned chunk = (id & Frame) / Count;
    unsigned page = id % Count;
    auto &known = pool->chunks[chunk].interval;
    unsigned span = known.load(std::memory_order_acquire);
    if (page < (span >> 16) || page >= (span & 0xffff)) {
        window(u, alias(chunk * Count), Order);
        auto mr = l4_utcb_mr_u(u)->mr;
        mr[0] = Fetch;
        mr[1] = chunk;
        mr[2] = page;
        auto t = l4_ipc_call(pool->gate, u, l4_msgtag(Protocol, 3, 0, 0), L4_IPC_NEVER);
        unsigned n = mr[0];
        if (l4_error_u(t,u) < 0 || l4_msgtag_items(t) != 1 || !n || n > Count ||
            (n & (n-1)) || ((mr[1] >> 6) & 63) != L4_PAGESHIFT + unsigned(__builtin_ctz(n)))
            return false;
        unsigned first = page & ~(n-1);
        known.store((first << 16) | (first + n), std::memory_order_release);
    }
    id &= ~Missing;
    return true;
}

// No libc, TLS or implicit UTCB accesses are permitted on the trampoline.
int resolve(l4_utcb_t *u, Word fault)
{
    Word va = fault & ~(Page_size - 1);
    if (va < Lowest_mmap_start || va >= Mmap_large_end) return 0;
    Read read;
    size_t lo = 0, hi = pool->views.size();
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (pool->views[mid].end <= va) lo = mid + 1;
        else hi = mid;
    }
    if (lo == pool->views.size()) return 0;
    auto const &view = pool->views[lo];
    if (va < view.start) return 0;
    bool write = fault & 2;
    if ((fault & 4) || !(view.flags & (write ? PF_W : PF_R))) return -1;
    auto &id = view.frames[(va - view.start) / Page_size];
    Guard guard(pool->stripes[(uintptr_t(&id) >> 2) % 256].lock);
    if (view.owner->touched) view.owner->touch(&id - view.owner->ids);
    if (!fetch(u,id)) return -1;
    if (!id || (write && (id & Shared))) {
        auto fresh = take(u, id);
        if (!fresh) return -1;
        id = fresh;
    }
    unsigned rights = (view.flags & PF_W) && !(id & Shared) ? L4_FPAGE_RW : L4_FPAGE_RO;
    auto fp = l4_fpage(alias(id), L4_PAGESHIFT, rights);
    auto t = l4_task_map_u(pool->task, pool->task, fp, l4_map_control(va,0,0), u);
    return l4_error_u(t,u) < 0 ? -1 : 1;
}

struct alignas(16) Handler {
    l4_utcb_t *utcb;
    Word pager;
    l4_pf_trampoline_t *state;
    alignas(16) char stack[8192];
};

extern "C" void capcomp_fault_entry();
static_assert(offsetof(l4_pf_trampoline_t, user_data) == 8);

l4_pf_trampoline_t *acquire_state()
{
    Guard guard(pool->ku);
    if (!pool->free) {
        auto env = L4Re::Env::env();
        Word addr = 0;
        if (env->rm()->reserve_area(&addr, Page_size, L4Re::Rm::F::Search_addr) < 0)
            fail("Cannot reserve trampoline state");
        auto area = l4_fpage(addr, L4_PAGESHIFT, L4_FPAGE_RW);
        if (l4_error(env->task()->add_ku_mem(&area)) < 0)
            fail("Cannot create trampoline state");
        auto slots = reinterpret_cast<l4_pf_trampoline_t *>(addr);
        for (unsigned i = 0; i < Page_size / sizeof(*slots); ++i) {
            slots[i].user_data[0] = Word(pool->free);
            pool->free = &slots[i];
        }
    }
    auto slot = pool->free;
    pool->free = reinterpret_cast<l4_pf_trampoline_t *>(slot->user_data[0]);
    return slot;
}
}

extern "C" [[noreturn]] void capcomp_resolve_fault(l4_pf_trampoline_t *, Word);
extern "C" [[noreturn]] void capcomp_resolve_fault(l4_pf_trampoline_t *state, Word fault)
{
    auto h = reinterpret_cast<Handler *>(state->user_data[1]);
    auto u = h->utcb;
    auto mr = l4_utcb_mr_u(u)->mr;
    // The local handler only sends TASK_MAP and pool messages. Neither
    // exchange uses more than seven MRs or three BRs. The fallback pager
    // uses an unrestricted message, so preserve all of its remaining MRs.
    auto br = l4_utcb_br_u(u);
    Word saved[7] = {mr[0], mr[1], mr[2], mr[3], mr[4], mr[5], mr[6]};
    Word saved_br[4] = {br->bdr, br->br[0], br->br[1], br->br[2]};
    auto error = l4_utcb_tcr_u(u)->error;
    int handled = resolve(u, fault);
    if (!handled) {
        Word tail[L4_UTCB_GENERIC_DATA_SIZE - 7];
        for (unsigned i = 7; i < L4_UTCB_GENERIC_DATA_SIZE; ++i)
            tail[i-7] = static_cast<volatile Word *>(mr)[i];
        window(u, 0, L4_WHOLE_ADDRESS_SPACE);
        mr[0] = fault;
        mr[1] = state->state.ip;
        auto result = l4_ipc_call(h->pager, u, l4_msgtag(L4_PROTO_PAGE_FAULT, 2, 0, 0), L4_IPC_NEVER);
        handled = l4_error_u(result,u) < 0 ? -1 : 1;
        for (unsigned i = 7; i < L4_UTCB_GENERIC_DATA_SIZE; ++i)
            static_cast<volatile Word *>(mr)[i] = tail[i-7];
    }
    for (unsigned i = 0; i < 7; ++i) mr[i] = saved[i];
    br->bdr = saved_br[0];
    for (unsigned i = 0; i < 3; ++i) br->br[i] = saved_br[i+1];
    l4_utcb_tcr_u(u)->error = error;
    if (handled > 0) l4_thread_pf_trampoline_resume_u(L4_INVALID_CAP, u);
    else l4_thread_pf_trampoline_reflect_u(L4_INVALID_CAP, u);
    __builtin_trap();
}

void bind_pager(Execution_context &context)
{
    if (!pool || context.pager) return;
    auto h = new Handler{};
    auto t = acquire_state();
    h->state = t;
    h->utcb = l4_utcb();
    auto self = L4::Cap<L4::Thread>(pthread_l4_cap(pthread_self()));
    L4::Thread::Attr attr;
    if (l4_error(self->control(attr)) < 0) fail("Cannot read pager");
    h->pager = attr.pager().cap();
    t->user_data[0] = Word(h->stack + sizeof(h->stack));
    t->user_data[1] = Word(h);
    t->handler_ip = Word(capcomp_fault_entry);
    context.pager = h;
    long rc = l4_error(self->pf_trampoline_setup(Word(t)));
    if (rc < 0) fail("Cannot install local pager", rc);
}

bool fault_in_progress(Execution_context const &context)
{
    auto h = static_cast<Handler *>(context.pager);
    return h && (__atomic_load_n(&h->state->flags, __ATOMIC_ACQUIRE) & Page_fault_in_progress);
}

void unbind_pager(Execution_context &context)
{
    auto h = static_cast<Handler *>(context.pager);
    if (!h) return;
    if (l4_error(l4_thread_pf_trampoline_disable(L4_INVALID_CAP, nullptr)) < 0)
        fail("Cannot disable local pager");
    Guard guard(pool->ku);
    h->state->user_data[0] = Word(pool->free);
    pool->free = h->state;
    context.pager = nullptr;
    delete h;
}

void init_page_pool(bool inherited)
{
    auto env = L4Re::Env::env();
    auto account = resource_caps().pool;
    auto session = env->get_cap<void>("pool_session");
    if (!account.is_valid() && !session.is_valid()) return;
    L4Re::Util::Unique_cap<void> owned;
    if (!inherited || !session.is_valid()) {
        owned = L4Re::Util::make_unique_cap<void>();
        session = owned.get();
        if (!session.is_valid() || open_session(account.cap(), session.cap()) < 0)
            fail("Cannot open memory session");
    } else if (account.is_valid() && send_cap(account.cap(), Bind, session.cap()) < 0)
        fail("Cannot bind memory budget");
    Word base = Base;
    long rc = env->rm()->reserve_area(&base, Word(1) << Window_order);
    if (rc < 0 || base != Base) fail("Cannot reserve local pool", rc);
    pool = new State;
    rc = pool->metadata.allocate_sparse(sizeof(State::Chunk) * Chunk_range, Page_size,
                                        resource_caps().startup);
    if (rc < 0) fail("Cannot reserve pool metadata", rc);
    pool->chunks = reinterpret_cast<State::Chunk *>(pool->metadata.data);
    pool->task = env->task().cap();
    pool->owned_session = std::move(owned);
    pool->gate = session.cap();
}

bool use_page_pool(size_t bytes) { return pool && bytes && bytes / Page_size <= UINT32_MAX; }

static constexpr size_t Ids_per_block = Page_size / sizeof(uint32_t);

Local_pages::Local_pages(size_t bytes) : count(bytes / Page_size)
{
    size_t length = count * sizeof(uint32_t);
    if (length <= Pool::Bytes) {
        small.reset(new uint32_t[count]{});
        ids = small.get();
        return;
    }
    // 巨大な予約を fork / discard するだけでは未使用のフレーム表を実体化しない。
    size_t blocks = (count + Ids_per_block - 1) / Ids_per_block;
    sparse = std::make_unique<Local_dataspace>();
    if (sparse->allocate_sparse(blocks * Page_size, 0, resource_caps().startup) < 0) return;
    ids = reinterpret_cast<uint32_t *>(sparse->data);
    touched.reset(new unsigned char[blocks]{});
}

Local_pages::~Local_pages()
{
    if (ids) discard(0, count * Page_size);
}

void Local_pages::touch(size_t index)
{
    if (touched) __atomic_store_n(&touched[index / Ids_per_block], 1, __ATOMIC_RELEASE);
}

size_t Local_pages::next_block(size_t index, size_t end) const
{
    if (!touched) return index;
    while (index < end && !__atomic_load_n(&touched[index / Ids_per_block], __ATOMIC_ACQUIRE))
        index += Ids_per_block - index % Ids_per_block;
    return std::min(index, end);
}

bool Local_pages::resident(size_t offset) const
{
    Read read;
    auto index = offset / Page_size;
    if (next_block(index, index + 1) != index) return false;
    const auto &id = ids[index];
    Guard guard(pool->stripes[(uintptr_t(&id) >> 2) % 256].lock);
    return id != 0;
}

bool populate_local_pages(Word va, size_t size, unsigned flags)
{
    if (!flags) return true;
    auto u = l4_utcb();
    Word access = (flags & PF_W) ? 2 : 0;
    for (size_t i = 0; i < size; i += Page_size)
        if (resolve(u, (va + i) | access) != 1) return false;
    return true;
}

long Local_pages::attach(Word va, size_t offset, size_t length, unsigned flags)
{
    Edit edit;
    View v{va, va + length, ids + offset / Page_size, this, flags};
    auto &views = pool->views;
    auto it = std::lower_bound(views.begin(), views.end(), va, [](View a, Word b){return a.start < b;});
    if ((it != views.end() && it->start < v.end) || (it != views.begin() && it[-1].end > va))
        return -L4_EINVAL;
    views.insert(it, v);
    return 0;
}

namespace {
long unmap(Word va, size_t size)
{
    for (Word end = va + size; va < end;) {
        unsigned order = std::min<unsigned>(__builtin_ctzl(va), 63 - __builtin_clzl(end - va));
        long rc = l4_error(l4_task_unmap(pool->task, l4_fpage(va, order, L4_FPAGE_RWX), L4_FP_ALL_SPACES));
        if (rc < 0) return rc;
        va += 1UL << order;
    }
    return 0;
}
}

long Local_pages::detach(Word va, size_t length)
{
    Edit edit;
    long rc = unmap(va, length);
    if (rc < 0) return rc;
    auto &views = pool->views;
    Word end = va + length;
    for (size_t i = 0; i < views.size();) {
        View v = views[i];
        if (v.end <= va || v.start >= end) { ++i; continue; }
        views.erase(views.begin() + i);
        if (v.start < va) {
            views.insert(views.begin()+i, {v.start,va,v.frames,this,v.flags});
            ++i;
        }
        if (v.end > end) {
            views.insert(views.begin()+i, {end,v.end,v.frames+(end-v.start)/Page_size,this,v.flags});
            break;
        }
    }
    return 0;
}

void Local_pages::discard(size_t offset, size_t length)
{
    Edit edit;
    for (auto v : pool->views) {
        if (v.owner != this) continue;
        auto first = ids + offset / Page_size;
        auto last = first + length / Page_size;
        auto start = std::max(first, v.frames);
        auto end = std::min(last, v.frames + (v.end - v.start)/Page_size);
        if (start < end && unmap(v.start + (start - v.frames)*Page_size, (end-start)*Page_size) < 0)
            fail("Cannot invalidate discarded pages");
    }
    size_t end = (offset + length) / Page_size;
    for (size_t i = next_block(offset / Page_size, end); i < end; i = next_block(i + 1, end)) {
        if (ids[i]) release(ids[i]);
        ids[i] = 0;
    }
    if (flush(l4_utcb()) < 0) fail("Cannot return local pages");
}

long Local_pages::copy(void *dst, size_t offset, size_t length)
{
    Edit edit;
    auto out = static_cast<char *>(dst);
    for (size_t i = 0; i < length; i += Page_size) {
        auto &id = ids[(offset+i)/Page_size];
        if (!fetch(l4_utcb(),id)) return -L4_EIO;
        if (id) std::memcpy(out+i, reinterpret_cast<void *>(alias(id)), Page_size);
        else std::memset(out+i, 0, Page_size);
    }
    return 0;
}

size_t page_records(Local_pages const &pages, size_t offset, size_t length, char *out, size_t capacity)
{
    size_t n = 0;
    size_t end = (offset + length) / Page_size;
    for (size_t i = pages.next_block(offset / Page_size, end); i < end; i = pages.next_block(i + 1, end)) {
        if (!pages.ids[i]) continue;
        if (out) {
            if (n >= capacity) return SIZE_MAX;
            Page_record r{uint32_t(i), pages.ids[i] & Frame};
            std::memcpy(out + n*sizeof(r), &r, sizeof(r));
        }
        ++n;
    }
    return n;
}

bool import_pages(Local_pages &pages, size_t offset, size_t length, char const *data, size_t count)
{
    if (!pool || count > length / Page_size) return false;
    for (size_t i = 0; i < count; ++i) {
        Page_record r;
        std::memcpy(&r, data + i*sizeof(r), sizeof(r));
        if (r.index < offset / Page_size || r.index >= (offset + length) / Page_size ||
            r.index >= pages.count || pages.ids[r.index] || r.frame < Count || r.frame > Frame)
            return false;
        pages.touch(r.index);
        pages.ids[r.index] = r.frame | Shared | Missing;
    }
    return true;
}

long fork_pool(Address_space &space, Native_task &child, bool inherit_account, bool vfork)
{
    if (!pool) return 0;
    // vfork shares a writable address space. Materialize its anonymous views
    // as ordinary shared dataspaces before the child can execute.
    auto &layout = space.mappings;
    if (vfork) {
        for (;;) {
            auto it = std::find_if(layout.spans.begin(), layout.spans.end(),
                                   [](auto const &v) { return bool(v.backing->local); });
            if (it == layout.spans.end()) break;
            auto next = *it;
            long rc = copy_private_mapping(space, next, false);
            if (rc < 0) return rc;
            rc = change_mappings(space, next.address, next.size,
                                 layout.replace(next.address, next.size, &next));
            if (rc < 0) return rc;
        }
    }
    auto gate = L4Re::Util::make_unique_cap<void>();
    if (!gate.is_valid()) return -L4_ENOMEM;
    Word child_id;
    long rc = open_session(pool->gate, gate.get().cap(), &child_id, inherit_account);
    if (rc < 0) return rc;
    rc = child.add_named("pool_session", gate.get(), L4_CAP_FPAGE_RS);
    if (rc < 0) return rc;
    Edit edit;
    rc = flush(l4_utcb());
    if (rc < 0) return rc;
    std::map<unsigned, Mask> masks;
    for (auto const &v : layout.spans) {
        if (!v.backing->local || v.dont_fork) continue;
        auto &pages = *v.backing->local;
        size_t end = (v.offset + v.size) / Page_size;
        for (size_t i = pages.next_block(v.offset / Page_size, end); i < end; i = pages.next_block(i + 1, end)) {
            auto &id = pages.ids[i];
            if (!id) continue;
            masks[(id & Frame)/Count].set(id % Count);
            // Conservative on failure. If a later batch fails, pages which
            // have already lost W must still fault through the CoW path.
            if (!(id & Shared)) {
                ++pool->chunks[id/Count].pages.frozen;
                retire_holes(id/Count);
                id |= Shared;
            }
        }
    }
    rc = flush(l4_utcb());
    if (rc < 0) return rc;
    for (auto const &item : masks) {
        rc = send_mask(l4_utcb(), Share, item.first, child_id, item.second);
        if (rc < 0) return rc;
    }
    return 0;
}
}
