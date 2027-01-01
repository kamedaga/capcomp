#pragma once

#include <l4/sys/types.h>
#include <cstddef>
#include <cstdint>
#include <string>

namespace Capcomp {
struct File_object;
struct Native_task;

// 大きな共有ライブラリを含むアーカイブも mmap する。ELF ロードとは別に通常ファイルの上限を設ける。
constexpr size_t Max_file_bytes = 512 * 1024 * 1024;
unsigned file_alignment(size_t size);
uint64_t archive_directory_mtime(std::string const &name);
long archive_file(std::string const &name, File_object &file);
bool same_file_namespace(Native_task const &child);
l4_cap_idx_t share_archive_index(Native_task &child);
void inherit_archive_index(l4_cap_idx_t slot);
}
