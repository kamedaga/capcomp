#include "extension.h"
#include "guest.h"
#include <cstring>

namespace Capcomp {
static Guest_setup *setups;
static Guest_setup const *id_setup;

Id_provider const *module_ids()
{
    return id_setup ? id_setup->ids : nullptr;
}

unsigned id_provider_index()
{
    return id_setup ? id_setup->index + 1 : 0;
}

long module_proc_text(Thread_state &thread, std::string const &name, std::string &text)
{
    for (auto s = setups; s; s = s->next)
        if (s->proc_text)
            if (long status = s->proc_text(thread, name, text)) return status;
    return 0;
}

long module_stat(Thread_state &thread, std::string const &name, Linux_stat &stat, bool nofollow)
{
    for (auto s = setups; s; s = s->next)
        if (s->stat)
            if (long status = s->stat(thread, name, stat, nofollow)) return status;
    return 0;
}

std::shared_ptr<File_ops> restore_file(unsigned module, L4Re::Util::Unique_cap<void> cap, std::string const *directory)
{
    for (auto s = setups; s; s = s->next)
        if (s->index == module && s->restore_file) return s->restore_file(std::move(cap), directory);
    return {};
}

bool accepts_scm_rights(uint32_t protocol)
{
    for (auto s = setups; s; s = s->next)
        for (auto const &receiver : s->file_receivers)
            if (receiver.protocol == protocol)
                return receiver.scm_rights;
    return false;
}

long receive_file(uint32_t protocol, File_description &file, l4_cap_idx_t cap, uint32_t pid)
{
    for (auto s = setups; s; s = s->next)
        for (auto const &receiver : s->file_receivers)
            if (receiver.protocol == protocol)
                return receiver.receive(file, cap, pid);
    return -EOPNOTSUPP;
}

long restore_mapping(uint32_t protocol, Memory_backing &backing, L4Re::Util::Unique_cap<void> cap)
{
    for (auto s = setups; s; s = s->next)
        if (s->file_protocol == protocol && s->restore_mapping)
            return s->restore_mapping(backing, std::move(cap));
    return -EOPNOTSUPP;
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
        if (setup->ids) {
            if (id_setup || !setup->ids->allocate || !setup->ids->retire)
                fail("Invalid or duplicate process ID provider");
            id_setup = setup;
        }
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
