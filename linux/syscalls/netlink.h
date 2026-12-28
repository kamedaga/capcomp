#pragma once
#include "readiness.h"
#include <deque>
#include <map>

namespace Capcomp {
struct Nl_address { uint16_t family = 16, pad = 0; uint32_t pid = 0, groups = 0; };
struct Netlink {
    Readiness_source source;
    unsigned protocol;
    Nl_address address;
    std::map<unsigned, int> options;
    std::deque<std::vector<unsigned char>> queue;
};
long create_netlink(Thread_state &, Registers const &);
long netlink_io(Thread_state &, Registers const &, std::shared_ptr<Netlink>);
}
