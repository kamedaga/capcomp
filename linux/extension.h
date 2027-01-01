#pragma once
#include <l4/sys/types.h>
#include <l4/re/util/unique_cap>
#include "../include/capcomp.h"
#include "../include/process_ids.h"
#include "syscalls/execution.h"
#include <array>
#include <memory>
#include <cstdint>
#include <string>
#include <vector>

namespace Capcomp {
struct Thread_state;
struct Registers;
struct Linux_stat;
struct File_ops;
struct File_description;
struct Memory_backing;
using Environment = std::vector<std::string>;
using Syscall = long (*)(Thread_state &, Registers &);

// コンストラクタで登録する。同じ番号を複数のモジュールが所有することはできない。
void register_syscall(unsigned number, Syscall handler, State_domain state = State_domain::Both);
// 検査済みの呼出しを標準実装へ渡す。再ディスパッチはしない。
long linux_syscall(Thread_state &thread, Registers &r);
Process_view published_process(Thread_state const &thread, uint32_t id);

// forkの際はモジュールごとに設定値だけを渡す。nativeのアドレスや関数は渡さない。
using Module_settings = std::array<uint64_t, std::size(Module_caps)>;
struct Guest_setup {
    // forkでは既存の環境とFDを引き継ぐため、環境の構築は初回のみ。
    void (*initialize)(Thread_state &, Environment *);
    struct Inherited_cap {
        char const *name;
        L4_cap_fpage_rights rights;
    };
    std::vector<Inherited_cap> inherited;
    int (*option)(int argc, char **argv, bool &verbose) = nullptr;
    uint64_t settings = 0;
    size_t index = 0;
    Guest_setup *next = nullptr;
    std::shared_ptr<File_ops> (*restore_file)(L4Re::Util::Unique_cap<void>, std::string const *directory) = nullptr;
    uint32_t file_protocol = 0;
    long (*restore_mapping)(Memory_backing &, L4Re::Util::Unique_cap<void>) = nullptr;
    struct File_receiver {
        uint32_t protocol;
        long (*receive)(File_description &, l4_cap_idx_t, uint32_t pid);
        bool scm_rights = false;
    };
    std::vector<File_receiver> file_receivers{};
    // 0 は標準処理に委譲、1 は取得済み、負数は errno。
    long (*stat)(Thread_state &, std::string const &, Linux_stat &, bool nofollow) = nullptr;
    long (*proc_text)(Thread_state &, std::string const &, std::string &) = nullptr;
    // initialize でこの Task の発行元を選ぶ。fork 先ではモジュール番号だけを照合する。
    Id_provider const *ids = nullptr;
};
Id_provider const *module_ids();
unsigned id_provider_index();
long module_proc_text(Thread_state &, std::string const &, std::string &);
long module_stat(Thread_state &, std::string const &, Linux_stat &, bool nofollow);
std::shared_ptr<File_ops> restore_file(unsigned module, L4Re::Util::Unique_cap<void>, std::string const *directory = nullptr);
long restore_mapping(uint32_t protocol, Memory_backing &, L4Re::Util::Unique_cap<void>);
bool accepts_scm_rights(uint32_t protocol);
long receive_file(uint32_t protocol, File_description &, l4_cap_idx_t, uint32_t pid);
void register_setup(Guest_setup &setup);
int module_option(int argc, char **argv, bool &verbose);
Module_settings module_settings();
void setup_guest(Thread_state &thread, Environment *environment, Module_settings const *saved = nullptr);
L4_cap_fpage_rights inherited_rights(char const *name);
}
