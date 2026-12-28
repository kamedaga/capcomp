#pragma once
#include "../guest.h"

namespace Capcomp {
struct Ram_files {
    std::string root;
    bool contains(std::string const &path) const
    {
        return path == root || (!path.compare(0, root.size(), root) && path[root.size()] == '/');
    }
    std::map<std::string, std::shared_ptr<File_object>> data;
    std::shared_ptr<struct Local_dataspace> shared;
    uint32_t version = 0;
    std::map<std::string, std::string> links; // 正規化済みのリンク名と参照先
    std::vector<std::string> extra_roots;
};

std::shared_ptr<File_object> ram_make_directory(std::string const &name, unsigned mode, unsigned uid = 0);
long refresh_dirs(Fs_context &fs);
long publish_dirs(Fs_context &fs);
void init_ram_files(Fs_context &fs, std::string const &root, char const *list_path);
bool valid_default_acl(std::string const &value);
bool ram_path(Thread_state &thread, std::string const &name);
long ram_open(Thread_state &thread, std::string const &name, unsigned flags, unsigned mode,
              std::shared_ptr<File_object> &file);
long ram_chown(Thread_state &thread, File_object &file, uint32_t uid, uint32_t gid);
long ram_change(Thread_state &thread, std::string const &name, std::string const &dest,
                Registers const &r, bool at);
std::shared_ptr<File_object> ram_directory(Thread_state &thread, std::shared_ptr<File_object> const &file);
}
