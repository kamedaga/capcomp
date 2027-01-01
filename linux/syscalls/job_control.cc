#include "control.h"
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
constexpr unsigned Request_words = sizeof(Job_request) / sizeof(l4_umword_t);
constexpr unsigned Reply_words = sizeof(Job_reply) / sizeof(l4_umword_t);
static_assert(Request_words * sizeof(l4_umword_t) == sizeof(Job_request) && Request_words <= L4_UTCB_GENERIC_DATA_SIZE);
static_assert(Reply_words * sizeof(l4_umword_t) == sizeof(Job_reply) && Reply_words <= L4_UTCB_GENERIC_DATA_SIZE);
}

Job_record const &Job_control::initialize(Family_events &page, uint32_t pid, uint32_t parent)
{
    events = &page;
    auto &record = jobs[pid].record;
    record.pid = record.group = pid;
    record.session = parent ? parent : pid;
    return record;
}

Job_record const &Job_control::start(uint32_t pid, uint32_t parent)
{
    auto it = jobs.find(parent);
    if (it == jobs.end()) fail("Missing parent job");
    auto &record = jobs[pid].record;
    record.pid = pid;
    record.group = it->second.record.group;
    record.session = it->second.record.session;
    return record;
}

bool Job_control::has_group(uint32_t session, uint32_t group) const
{
    for (auto const &entry : jobs) {
        auto const &record = entry.second.record;
        if (record.group == group && (!session || record.session == session)) return true;
    }
    return false;
}

long Job_control::dispatch(Process_index &index, uint32_t sender, Job_request const &in, Job_reply &out)
{
    auto from = jobs.find(sender);
    if (from == jobs.end() || !index.lookup(sender).live()) return -ESRCH;
    auto &job = from->second.record;
    switch (in.op) {
    case Job_op::Exec:
        from->second.executed = true;
        return 0;
    case Job_op::Stop:
        if (in.id < 19 || in.id > 22) return -EINVAL;
        if (job.state != Job_record::Stopped) {
            job.state = Job_record::Stopped;
            job.stop_signal = in.id;
            ++job.stops;
            index.signals().publish_job(job);
        }
        return 0;
    case Job_op::Resume:
        if (job.state == Job_record::Stopped) {
            job.state = Job_record::Running;
            if (in.id) ++job.continues;
            index.signals().publish_job(job);
        }
        return 0;
    case Job_op::New_session:
        if (has_group(0, sender)) return -EPERM;
        job.group = job.session = sender;
        index.signals().publish_job(job);
        return sender;
    case Job_op::Set_group: {
        if (in.value > INT32_MAX) return -EINVAL;
        auto target = jobs.find(in.id);
        auto view = index.lookup(in.id);
        if (target == jobs.end() || (!view.live() && view.kind != Process_view::Zombie)
            || (in.id != sender && view.parent != sender)) return -ESRCH;
        if (in.id != sender && target->second.executed) return -EACCES;
        auto &record = target->second.record;
        if (record.session != job.session || record.session == in.id) return -EPERM;
        auto group = in.value ? in.value : in.id;
        if (group != in.id && !has_group(job.session, group)) return -EPERM;
        record.group = group;
        index.signals().publish_job(record);
        return 0;
    }
    default:
        return terminal_request(index, job, in, out);
    }
}

void Job_control::reply(Process_index &index, uint32_t sender, l4_msgtag_t tag, l4_umword_t const *words)
{
    Job_reply out{};
    out.result = -EINVAL;
    if (l4_msgtag_words(tag) == Request_words && !l4_msgtag_items(tag)) {
        Job_request in{};
        std::memcpy(static_cast<void *>(&in), words, sizeof(in));
        out.result = dispatch(index, sender, in, out);
    }
    std::memcpy(l4_utcb_mr()->mr, &out, sizeof(out));
    l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, Reply_words, 0, 0), L4_IPC_NEVER);
}

long job_call(Process_state const &process, Job_request const &request, Job_reply *reply)
{
    auto &index = *process.process_index;
    Job_reply out{};
    if (index.is_root()) {
        out.result = index.jobs().dispatch(index, process.pid, request, out);
    } else {
        if (!process.signal_endpoint || !process.signal_endpoint->gate.is_valid()) return -EPERM;
        auto mr = l4_utcb_mr()->mr;
        auto br = l4_utcb_br();
        br->bdr = br->br[0] = 0;
        std::memcpy(mr, &request, sizeof(request));
        auto tag = l4_ipc_call(process.signal_endpoint->gate.cap(), l4_utcb(),
                               l4_msgtag(Job_control::Protocol, Request_words, 0, 0), L4_IPC_NEVER);
        if (l4_msgtag_has_error(tag) || l4_msgtag_words(tag) != Reply_words || l4_msgtag_items(tag))
            return -EIO;
        std::memcpy(static_cast<void *>(&out), mr, sizeof(out));
    }
    if (reply) *reply = out;
    return out.result;
}

void record_exec(Process_state &process)
{
    if (!process.process_index) return;
    long error = job_call(process, {Job_op::Exec});
    if (error < 0) fail("Cannot record exec", error);
}

void report_stop(Process_state &process, unsigned signal)
{
    long result = job_call(process, {Job_op::Stop, signal});
    if (result < 0) fail("Cannot publish stopped job", result);
    process.stop_reported = true;
}

void report_resume(Process_state &process, bool continued)
{
    long result = job_call(process, {Job_op::Resume, continued});
    if (result < 0) fail("Cannot resume job", result);
    process.stop_reported = false;
}

long process_group_call(Thread_state &thread, Registers const &r)
{
    auto &process = *thread.process;
    if (long error = ensure_process_index(process)) return error;
    uint32_t pid = r.rdi ? uint32_t(r.rdi) : process.pid;
    switch (r.rax) {
    case 109: return job_call(process, {Job_op::Set_group, pid, uint32_t(r.rsi)});
    case 112: return job_call(process, {Job_op::New_session});
    case 111: pid = process.pid; break;
    case 121: case 124: break;
    default: return -ENOSYS;
    }
    auto info = process.process_index->events().process(pid);
    if (!info.view.live() && info.view.kind != Process_view::Zombie) return -ESRCH;
    return r.rax == 124 ? info.job.session : info.job.group;
}
}
