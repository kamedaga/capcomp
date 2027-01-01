#pragma once
#include "process_snapshot.h"
#include <l4/sys/ipc.h>
#include <map>
#include <memory>

namespace Capcomp {
class Process_index;
struct Process_state;

struct Terminal_state;

enum class Job_op : uint32_t {
    Exec, Stop, Resume, Set_group, New_session, Open, Read, Write, Ioctl,
};

// プロセス別 gate の label が呼び出し元を特定する。ゲストアドレスは渡さない。
struct Job_request {
    Job_op op;
    uint32_t id = 0, value = 0, ignored = 0;
    unsigned char data[128]{};
};
struct Job_reply {
    long result = 0;
    unsigned char data[128]{};
};
long job_call(Process_state const &process, Job_request const &request, Job_reply *reply = nullptr);
void report_stop(Process_state &process, unsigned signal);
void report_resume(Process_state &process, bool continued);

// 起点 Task の state lock で直列化する。短命な pipeline の先頭も wait で回収されるまで所属を保つ。
class Job_control {
    struct Job {
        Job_record record;
        bool executed = false;
    };
    std::map<uint32_t, Job> jobs;
    std::unique_ptr<Terminal_state> tty;
    Family_events *events = nullptr;
    bool has_group(uint32_t session, uint32_t group) const;
    long terminal_request(Process_index &index, Job_record const &job, Job_request const &in, Job_reply &out);
    long dispatch(Process_index &index, uint32_t sender, Job_request const &in, Job_reply &out);
    friend long job_call(Process_state const &, Job_request const &, Job_reply *);
public:
    Job_control();
    ~Job_control();
    static constexpr long Protocol = 0x5a4c;
    Job_record const &initialize(Family_events &page, uint32_t pid, uint32_t parent);
    Job_record const &start(uint32_t pid, uint32_t parent);
    bool references(uint32_t id) const
    {
        for (auto const &entry : jobs) {
            auto const &job = entry.second.record;
            if (job.group == id || job.session == id) return true;
        }
        return false;
    }
    void reap(uint32_t pid) { jobs.erase(pid); }
    void reply(Process_index &index, uint32_t sender, l4_msgtag_t tag, l4_umword_t const *words);
    void attach(uint32_t pid, l4_cap_idx_t console);
    void poll(Process_index &index, uint32_t pid);
};
}
