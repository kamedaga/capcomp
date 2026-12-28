#pragma once

#include "readiness.h"
#include "lifecycle.h"
#include <deque>

namespace Capcomp {
struct Epoll_set;
struct Epoll_watch {
    std::weak_ptr<Epoll_set> epoll;
    std::weak_ptr<File_description> file;
    Readiness_source *source = nullptr;
    uint32_t fd = 0;
    uint32_t events = 0;
    uint64_t data = 0;
    bool queued = false;
    int64_t last_timer = INT64_MAX;
    bool active = true;
    bool armed = true;
};

struct Epoll_set {
    ~Epoll_set();
    Wait_queue changed;
    std::vector<std::shared_ptr<Epoll_watch>> watches;
    std::vector<std::shared_ptr<Epoll_watch>> scheduled;
    std::deque<std::shared_ptr<Epoll_watch>> ready;
    void queue(std::shared_ptr<Epoll_watch> const &watch);
    void remove(std::shared_ptr<Epoll_watch> const &watch);
};

void epoll_notify(std::shared_ptr<Epoll_watch> const &watch, uint32_t events);
void epoll_queue(std::shared_ptr<Epoll_watch> const &watch);
void epoll_target_closed(File_description &file);
long epoll_move_source(File_description &file, Readiness_source &source);
unsigned epoll_events(Epoll_set const &epoll);
long create_epoll(Thread_state &thread, Registers const &r);
long control_epoll(Thread_state &thread, Registers const &r);
long wait_epoll(Thread_state &thread, Registers const &r);
}
