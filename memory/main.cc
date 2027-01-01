#include "../include/page_pool.h"
#include <l4/re/env>
#include <l4/re/util/unique_cap>
#include <l4/sys/ipc_gate>
#include <l4/sys/thread>
#include <l4/sys/factory>
#include <algorithm>
#include <array>
#include <vector>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>

namespace {
using namespace Capcomp::Pool;
using namespace L4Re::Util;
using Word = l4_umword_t;
using Budget = std::shared_ptr<Unique_cap<L4Re::Mem_alloc>>;
constexpr Word Control = 4;

struct Chunk {
    Budget budget;
    Unique_cap<L4Re::Dataspace> data;
    Word base = 0;
    std::map<Word, Mask> holders;
    ~Chunk()
    {
        if (base && L4Re::Env::env()->rm()->detach(base, nullptr) < 0)
            __builtin_trap();
    }

    long allocate(Budget const &owner)
    {
        budget = owner;
        data = make_unique_cap<L4Re::Dataspace>();
        if (!data.is_valid()) return -L4_ENOMEM;
        long rc = budget->get()->alloc(Bytes, data.get(), L4Re::Mem_alloc::Continuous, Order);
        if (rc < 0) return rc;
        using F = L4Re::Rm::F;
        Word address = 0;
        rc = L4Re::Env::env()->rm()->attach(&address, Bytes, F::RW | F::Search_addr,
                                              data.get(), 0, Order);
        if (rc < 0) return rc;
        base = address;
        return data->map_region(0, L4Re::Dataspace::F::RW, base, base + Bytes);
    }

    // The server retains the only dataspace cap and the root mapping.
    // Revoke all descendants, including the borrower's pool and guest aliases.
    long revoke(Mask const &pages, unsigned rights)
    {
        auto task = L4Re::Env::env()->task();
        for (unsigned i = 0; i < Count;) {
            if (!pages.has(i)) { ++i; continue; }
            unsigned n = 1;
            while (n < Count && !(i & (2 * n - 1))) {
                unsigned j = n;
                while (j < 2 * n && pages.has(i + j)) ++j;
                if (j != 2 * n) break;
                n *= 2;
            }
            auto fp = l4_fpage(base + i * L4_PAGESIZE, L4_PAGESHIFT + __builtin_ctz(n), rights);
            long rc = l4_error(task->unmap(fp, L4_FP_OTHER_SPACES));
            if (rc < 0) return rc;
            i += n;
        }
        return 0;
    }
};

struct Session {
    Unique_cap<L4::Ipc_gate> gate;
    Budget budget;
    Word parent = 0;
    bool account = false;
};

struct Reply {
    Word words[3]{};
    unsigned count = 0, items = 0;
    void mapping(Word id, l4_fpage_t fp, bool object = false)
    {
        words[0] = id;
        words[1] = object ? l4_map_obj_control(0, 0) : l4_map_control(id << Order, 0, 0);
        words[2] = fp.raw;
        count = items = 1;
    }
};

class Server {
    L4Re::Env const *env = L4Re::Env::env();
    std::vector<std::unique_ptr<Chunk>> chunks{1};
    std::map<Word, Session> sessions;
    Word serial = Control;
    unsigned first_free = 1;
    void release(unsigned id)
    {
        chunks[id].reset();
        first_free = std::min(first_free, id);
    }
    Unique_cap<L4Re::Mem_alloc> input;

    long create(Budget const &budget, Word parent, bool account, Reply &reply)
    {
        if (serial > ~Word(0) - 4) return -L4_ENOMEM;
        auto gate = make_unique_cap<L4::Ipc_gate>();
        Word id = serial += 4;
        if (!gate.is_valid()) return -L4_ENOMEM;
        long rc = l4_error(env->factory()->create_gate(gate.get(), env->main_thread(), id));
        if (rc < 0) return rc;
        // As in the L4Re server object model, the server's observer slot
        // must not keep the client's gate alive after task destruction.
        L4::cap_cast<L4::Kobject>(gate.get())->dec_refcnt(1);
        reply.mapping(id, gate.get().fpage(L4_CAP_FPAGE_RS), true);
        sessions.emplace(id, Session{std::move(gate), budget, parent, account});
        return 0;
    }

    void collect(Word active = 0)
    {
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->first == active || it->first == Control || l4_error(env->task()->cap_valid(it->second.gate.get())) != 0) {
                ++it;
                continue;
            }
            for (unsigned i = 1; i < chunks.size(); ++i)
                if (chunks[i] && chunks[i]->holders.erase(it->first) && chunks[i]->holders.empty())
                    release(i);
            it = sessions.erase(it);
        }
    }

    long request(Word id, Word const *args, unsigned n, unsigned items, Reply &reply)
    {
        if (!n) return -L4_EINVAL;
        if (id == Control && args[0] == Account && !sessions.count(Control)
            && n == 1 && items == 1 && (args[1] & 0x3e) == 0x38) {
            auto budget = std::make_shared<Unique_cap<L4Re::Mem_alloc>>(std::move(input));
            return create(budget, 0, true, reply);
        }
        auto s = sessions.find(id);
        if (s == sessions.end()) return -L4_EPERM;
        auto &current = s->second;
        if (current.account) {
            if (args[0] == Open && n == 1 && !items)
                return create(current.budget, 0, false, reply);
            if (args[0] != Bind || n != 1 || items != 1 || (args[1] & 0x3e) != 0x3c)
                return -L4_EINVAL;
            auto target = sessions.find(args[2] & ~3UL);
            if (target == sessions.end() || target->second.budget) return -L4_EPERM;
            target->second.budget = current.budget;
            return 0;
        }
        if (items || !current.budget) return -L4_EPERM;
        if (args[0] == Clone && n == 2)
            return create(args[1] ? current.budget : Budget{}, id, false, reply);
        if (args[0] == Take && n == 1) {
            if (first_free == Chunk_range) collect(id);
            if (first_free == Chunk_range) return -L4_ENOMEM;
            auto chunk = std::make_unique<Chunk>();
            long rc = chunk->allocate(current.budget);
            // A child can exit and its parent can fault again before our
            // periodic collection. Reclaim dead gates before reporting OOM.
            if (rc == -L4_ENOMEM || rc == -L4_ENOSPC) {
                chunk.reset();
                collect(id);
                chunk = std::make_unique<Chunk>();
                rc = chunk->allocate(current.budget);
            }
            if (rc < 0) return rc;
            for (auto &bits : chunk->holders[id].bits) bits = ~0ULL;
            auto i = first_free;
            if (i == chunks.size()) chunks.emplace_back();
            reply.mapping(i, l4_fpage(chunk->base, Order, L4_FPAGE_RW));
            chunks[i] = std::move(chunk);
            while (first_free < chunks.size() && chunks[first_free]) ++first_free;
            return 0;
        }
        if (n < 2 || args[1] >= chunks.size() || !chunks[args[1]]) return -L4_EINVAL;
        auto &chunk = *chunks[args[1]];
        auto held = chunk.holders.find(id);
        if (held == chunk.holders.end()) return -L4_EPERM;
        if (args[0] == Fetch && n == 3 && args[2] < Count && held->second.has(args[2])) {
            // Grow the requested page only through aligned, wholly owned
            // buddies. A hole (including DONTFORK) always ends the mapping.
            unsigned first = args[2], n = 1;
            while (n < Count) {
                unsigned sibling = first ^ n;
                unsigned j = 0;
                while (j < n && held->second.has(sibling + j)) ++j;
                if (j != n) break;
                first = std::min(first, sibling);
                n *= 2;
            }
            reply.mapping(n, l4_fpage(chunk.base + first * L4_PAGESIZE,
                                      L4_PAGESHIFT + __builtin_ctz(n), L4_FPAGE_RO));
            reply.words[1] = l4_map_control(first * L4_PAGESIZE, 0, 0);
            return 0;
        }
        if (n != 7) return -L4_EINVAL;
        Mask mask{{args[3], args[4], args[5], args[6]}};
        if (mask.empty() || !held->second.contains(mask)) return -L4_EPERM;
        if (args[0] == Share) {
            auto child = sessions.find(args[2]);
            if (child == sessions.end() || child->second.parent != id ||
                chunk.holders.count(args[2])) return -L4_EPERM;
            long rc = chunk.revoke(mask, L4_FPAGE_W);
            if (!rc) chunk.holders.emplace(args[2], mask);
            return rc;
        }
        if (args[0] != Drop) return -L4_EINVAL;
        held->second.subtract(mask);
        if (held->second.empty()) chunk.holders.erase(held);
        // Never lend holes from a live chunk to a different task. Destruction
        // detaches the root before the allocator may reuse its physical pages.
        if (chunk.holders.empty()) release(args[1]);
        return 0;
    }

public:
    int run()
    {
        auto gate = env->get_cap<L4::Ipc_gate>("control");
        auto budget = env->get_cap<L4Re::Mem_alloc>("budget");
        if (budget.is_valid())
            sessions[Control] = Session{{}, std::make_shared<Unique_cap<L4Re::Mem_alloc>>(budget), 0, true};
        if (!gate.is_valid() || l4_error(gate->bind_thread(
                L4::Ipc::make_cap(env->main_thread(), L4_CAP_FPAGE_RS), Control))) return 2;
        auto u = l4_utcb();
        unsigned calls = 0;
        for (;;) {
            if (!input.is_valid()) input = make_unique_cap<L4Re::Mem_alloc>();
            if (!input.is_valid()) return 3;
            auto br = l4_utcb_br_u(u);
            br->bdr = 0;
            br->br[0] = input.get().cap() | L4_RCV_ITEM_SINGLE_CAP | L4_RCV_ITEM_LOCAL_ID;
            br->br[1] = 0;
            Word label = 0;
            auto tag = l4_ipc_wait(u, &label, l4_timeout(L4_IPC_TIMEOUT_NEVER, l4_timeout_from_us(100000)));
            if (l4_msgtag_has_error(tag)) { collect(); continue; }
            Word args[7];
            std::memcpy(args, l4_utcb_mr_u(u)->mr, sizeof(args));
            Reply reply;
            long rc = -L4_EINVAL;
            if (l4_msgtag_label(tag) == Protocol)
                rc = request(label & ~3UL, args, l4_msgtag_words(tag), l4_msgtag_items(tag), reply);
            if (l4_msgtag_items(tag)) input.reset();
            std::memcpy(l4_utcb_mr_u(u)->mr, reply.words, sizeof(reply.words));
            l4_ipc_reply(L4_INVALID_CAP, u, l4_msgtag(rc, reply.count, reply.items, 0), L4_IPC_BOTH_TIMEOUT_0);
            if (++calls % 128 == 0) collect();
        }
    }
};
}

int main()
{
    static Server server;
    return server.run();
}
