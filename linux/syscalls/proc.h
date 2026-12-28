#pragma once

#include "../guest.h"

namespace Capcomp {
long proc_file(Thread_state &thread, std::string const &name, std::shared_ptr<File_object> &file);
long proc_link(Thread_state &thread, std::string const &name, std::string &target);
}
