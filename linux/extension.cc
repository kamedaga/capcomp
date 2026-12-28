#include "extension.h"
#include "guest.h"
#include <cstring>

namespace Capcomp {
static Guest_setup *setups;

long module_proc_text(Thread_state &thread, std::string const &name, std::string &text)
{
    for (auto s = setups; s; s = s->next)
        if (s->proc_text)
            if (long status = s->proc_text(thread, name, text)) return status;
    return 0;
}

long module_stat(Thread_state &thread, std::string const &name, Linux_stat &stat)
{
    for (auto s = setups; s; s = s->next)
        if (s->stat)
            if (long status = s->stat(thread, name, stat)) return status;
    return 0;
}

std::shared_ptr<File_ops> restore_file(unsigned module, l4_cap_idx_t cap)
{
    for (auto s = setups; s; s = s->next)
        if (s->index == module && s->restore_file) return s->restore_file(cap);
    return {};
}

void register_setup(Guest_setup &setup)
{
    auto tail = &setups;
    while (*tail) {
        ++setup.index;
        tail = &(*tail)->next;
    }
    if (setup.index >= std::size(Module_caps)) fail("Too many module initializers");
    *tail = &setup;
}

int module_option(int argc, char **argv, bool &verbose)
{
    for (auto setup = setups; setup; setup = setup->next)
        if (setup->option)
            if (int used = setup->option(argc, argv, verbose)) return used;
    return 0;
}

Module_settings module_settings()
{
    Module_settings saved{};
    for (auto setup = setups; setup; setup = setup->next)
        saved[setup->index] = setup->settings;
    return saved;
}

void setup_guest(Thread_state &thread, Environment *environment, Module_settings const *saved)
{
    for (auto setup = setups; setup; setup = setup->next) {
        if (saved) setup->settings = (*saved)[setup->index];
        setup->initialize(thread, environment);
    }
}

L4_cap_fpage_rights inherited_rights(char const *name)
{
    for (auto setup = setups; setup; setup = setup->next)
        for (auto const &cap : setup->inherited)
            if (!std::strcmp(cap.name, name)) return cap.rights;
    return L4_cap_fpage_rights(0);
}
}
