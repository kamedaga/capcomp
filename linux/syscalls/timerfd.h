#pragma once

#include "readiness.h"

namespace Capcomp {
// CLOCK_MONOTONICの絶対時刻。未設定のtimerは待機期限を短縮しない。
struct Timer_fd {
    Readiness_source readiness;
    bool realtime = false;
    int64_t deadline = INT64_MAX;
    int64_t interval = 0;
    bool ready() const;
};

long timer_call(Thread_state &thread, Registers const &r);
long read_timer(Thread_state &thread, File_description &file, Registers const &r);
}
