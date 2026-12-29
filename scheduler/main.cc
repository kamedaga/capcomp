// A single owner handles scheduler IPC, sampling and migration. No client
// callbacks or shared locks on the scheduling path.
#include "policy.h"
#include <l4/re/env>
#include <l4/re/util/unique_cap>
#include <l4/sys/ipc_gate>
#include <l4/sys/kip.h>
#include <l4/sys/scheduler>
#include <l4/sys/task.h>
#include <l4/sys/thread>
#include <cstdio>
#include <cstring>
#include <list>

namespace {
using namespace Scheduler;
using Clock = l4_kernel_clock_t;
using Thread = L4::Cap<L4::Thread>;
using Slot = L4Re::Util::Unique_cap<L4::Thread>;
constexpr unsigned Stats_samples = 5'000'000 / Sample_us;
constexpr unsigned Prio_limit = 2;

struct Worker {
    Slot cap;
    l4_sched_param_t param;
    Mask allowed;
    unsigned cpu;
    Usage runtime{};
};

class Proxy {
    L4Re::Env const *env = L4Re::Env::env();
    L4::Cap<L4::Scheduler> backend = env->scheduler();
    Slot slot = L4Re::Util::make_unique_cap<L4::Thread>();
    std::list<Worker> workers;
    Mask online = 0;
    Usage idle[Max_cpus]{};
    Policy policy;
    unsigned launches = 0, updates = 0, retired = 0, migrations = 0, errors = 0;
    unsigned rounds = 0, vanished = 0;
    Mask initial_cpus = 0;
    unsigned reassignments = 0;
    Clock move_cycles = 0, elapsed_us = 0;
    bool dynamic, stats;
    static constexpr Mask Control = 4;
    static Clock ticks()
    {
        unsigned lo, hi;
        asm volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
        return (Clock(hi) << 32) | lo;
    }

    Clock now() const { return l4_kip_clock(l4re_kip()); }

    long apply(Thread thread, l4_sched_param_t param, unsigned cpu)
    {
        param.affinity = l4_sched_cpu_set(0, 0, bit(cpu));
        return l4_error(backend->run_thread(thread, param));
    }

    long schedule(l4_sched_param_t param)
    {
        auto affinity = param.affinity;
        Mask allowed = expand(online, affinity.offset(), affinity.granularity(), affinity.map);
        if (!allowed) return -L4_EINVAL;
        if (param.prio > Prio_limit) param.prio = Prio_limit;
        auto thread = slot.get();
        // pthread creation and later quantum/affinity updates can send the
        // same thread on different slots. Compare objects, never slot numbers.
        for (auto it = workers.begin(); it != workers.end(); ++it) {
            auto &w = *it;
            auto equal = l4_task_cap_equal(env->task().cap(), thread.cap(), w.cap.get().cap());
            if (l4_msgtag_label(equal) != 1) continue;
            unsigned cpu = policy.choose(allowed, w.cpu);
            long result = apply(thread, param, cpu);
            if (!result) {
                if (cpu != w.cpu) {
                    policy.assigned(cpu);
                    w.runtime.reset();
                    ++reassignments;
                }
                w.param = param;
                w.allowed = allowed;
                w.cpu = cpu;
                // A synchronous call commonly changes and restores the same
                // thread's priority. Keep recently updated objects near the
                // front, still verifying capability identity on every hit.
                workers.splice(workers.begin(), workers, it);
                ++updates;
            }
            return result;
        }
        auto next = L4Re::Util::make_unique_cap<L4::Thread>();
        if (!next.is_valid()) return -L4_ENOMEM;
        unsigned cpu = policy.choose(allowed);
        long result = apply(thread, param, cpu);
        if (result) return result;
        policy.assigned(cpu);
        initial_cpus |= bit(cpu);
        workers.push_front({std::move(slot), param, allowed, cpu});
        slot = std::move(next);
        ++launches;
        return 0;
    }

    long request(l4_msgtag_t tag, unsigned &out)
    {
        if (l4_msgtag_label(tag) != L4_PROTO_SCHEDULER) return -L4_ENOSYS;
        auto mr = l4_utcb_mr()->mr;
        auto n = l4_msgtag_words(tag);
        auto items = l4_msgtag_items(tag);
        if (!n) return -L4_EINVAL;
        switch (mr[0]) {
        case L4_SCHEDULER_INFO_OP: {
            if (n != 2 || items) return -L4_EINVAL;
            l4_sched_cpu_set_t cpus{mr[1], 0};
            Mask limit = 0, classes = 0;
            long error = l4_error(backend->info(&limit, &cpus, &classes));
            if (error) return error;
            mr[0] = cpus.map;
            mr[1] = limit;
            mr[2] = classes;
            out = 3;
            return 0;
        }
        case L4_SCHEDULER_RUN_THREAD_OP: {
            if (n != 5 || items != 1 || !(mr[5] & L4_ITEM_MAP)) return -L4_EINVAL;
            auto param = l4_sched_param(mr[3], mr[4]);
            param.affinity = {mr[1], mr[2]};
            return schedule(param);
        }
        case L4_SCHEDULER_IDLE_TIME_OP: {
            if (n != 3 || items) return -L4_EINVAL;
            l4_sched_cpu_set_t cpus{mr[1], mr[2]};
            Clock value = 0;
            long error = l4_error(backend->idle_time(cpus, &value));
            if (error) return error;
            mr[0] = value;
            out = 1;
            return 0;
        }
        default: return -L4_ENOSYS;
        }
    }

    Mask sample_cpus(Clock period)
    {
        Mask measured = 0;
        for (Mask mask = online; mask; mask &= mask - 1) {
            unsigned c = __builtin_ctzl(mask);
            policy.pending[c] = 0;
            Clock value = 0;
            long error = l4_error(backend->idle_time(l4_sched_cpu_set(0, 0, bit(c)), &value));
            if (error) {
                idle[c].reset();
                if (stats) std::printf("sched idle cpu=%u error=%ld\n", c, error);
                ++errors;
                continue;
            }
            unsigned percent;
            if (idle[c].sample(value, period, percent)) {
                policy.load[c] = 100 - percent;
                measured |= bit(c);
            }
        }
        return measured;
    }

    bool gone(Worker const &worker) const
    {
        return l4_error(env->task()->cap_valid(worker.cap.get())) == 0;
    }

    void rebalance(Clock period, Mask measured)
    {
        auto target = workers.end();
        Policy::Move best;
        for (auto it = workers.begin(); it != workers.end();) {
            auto current = it++;
            auto &w = *current;
            Clock value = 0;
            long error = l4_error(w.cap.get()->stats_time(&value));
            if (error) {
                if (gone(w)) {
                    workers.erase(current);
                    ++retired;
                } else {
                    w.runtime.reset();
                    if (stats) std::printf("sched runtime error=%ld\n", error);
                    ++errors;
                }
                continue;
            }
            unsigned usage;
            if (!dynamic || !w.runtime.sample(value, period, usage)
                || !(measured & bit(w.cpu))) continue;
            if (usage && current != workers.begin())
                workers.splice(workers.begin(), workers, current);
            auto move = policy.candidate(w.cpu, w.allowed & measured, usage);
            if (move.gain > best.gain) {
                best = move;
                target = current;
            }
        }
        // Limit churn to one migration per interval. Every move is based
        // on new measurements, including work outside this proxy.
        if (target != workers.end()) {
            auto start = ticks();
            long error = apply(target->cap.get(), target->param, best.cpu);
            move_cycles += ticks() - start;
            if (!error) {
                target->cpu = best.cpu;
                target->runtime.migrated();
                ++migrations;
            } else if (gone(*target)) {
                // Deletion can race with migration after stats_time succeeded.
                // Only retire a worker when the kernel confirms its cap is void.
                workers.erase(target);
                ++retired;
                ++vanished;
            } else {
                if (stats) std::printf("sched migration from=%u to=%u error=%ld\n",
                                       target->cpu, best.cpu, error);
                ++errors;
            }
        }
    }

    void sample(Clock period)
    {
        auto measured = sample_cpus(period);
        if (!period) return;
        rebalance(period, measured);
        elapsed_us += period;
        if (++rounds % Stats_samples == 0 && stats) {
            std::printf("sched initial_cpus=%lx reassigned=%u samples=%u elapsed_us=%llu\n",
                        initial_cpus, reassignments, rounds, (unsigned long long)elapsed_us);
            Clock cost = 0;
            env->main_thread()->stats_time(&cost);
            std::printf("sched live=%zu new=%u update=%u retired=%u moves=%u errors=%u cpu_us=%llu move_us=%llu vanished=%u\n",
                        workers.size(), launches, updates, retired, migrations, errors,
                        (unsigned long long)cost, (unsigned long long)(move_cycles * 1000 / l4re_kip()->frequency_cpu), vanished);
        }
    }

public:
    Proxy(bool balance, bool log) : dynamic(balance), stats(log) {}
    int serve()
    {
        auto gate = env->get_cap<L4::Ipc_gate>("control");
        l4_sched_cpu_set_t cpus = l4_sched_cpu_set(0, 0);
        Mask limit = 0;
        if (!gate.is_valid() || !slot.is_valid() || l4_error(backend->info(&limit, &cpus))
            || !cpus.map || limit > Max_cpus) return 1;
        online = cpus.map;
        sample(0);
        if (l4_error(gate->bind_thread(L4::Ipc::make_cap(env->main_thread(), L4_CAP_FPAGE_RS), Control))) return 2;
        std::printf("sched online=%lx mode=%s\n", online, dynamic ? "balance" : "place");
        Clock last = now();
        for (;;) {
            Clock t = now();
            if (t - last >= Sample_us) {
                sample(t - last);
                last = t;
                continue;
            }
            auto br = l4_utcb_br();
            br->bdr = 0;
            br->br[0] = slot.get().cap() | L4_RCV_ITEM_SINGLE_CAP;
            br->br[1] = 0;
            l4_umword_t label = 0;
            auto tag = l4_ipc_wait(l4_utcb(), &label, l4_timeout(L4_IPC_TIMEOUT_NEVER,
                                   l4_timeout_from_us(Sample_us - (t - last))));
            if (l4_msgtag_has_error(tag)) continue;
            unsigned words = 0;
            long status = request(tag, words);
            // Drop unused mappings, including duplicate registrations.
            if (l4_msgtag_items(tag))
                l4_task_unmap(env->task().cap(), slot.get().fpage(L4_CAP_FPAGE_RWSD), L4_FP_ALL_SPACES);
            l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(status, words, 0, 0), L4_IPC_BOTH_TIMEOUT_0);
        }
    }
};
}

int main(int argc, char **argv)
{
    bool dynamic = true, log = false;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--balance")) dynamic = true;
        else if (!std::strcmp(argv[i], "--place")) dynamic = false;
        else if (!std::strcmp(argv[i], "--stats")) log = true;
        else return 2;
    }
    return Proxy(dynamic, log).serve();
}
