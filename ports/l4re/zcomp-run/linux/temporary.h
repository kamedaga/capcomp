#pragma once

#include "pipe.h"

namespace Zcomp {
// 書込み先をROMから分離する。明示されたDataspaceの容量内だけで、同じ家族が/tmpを共有する。
struct Temporary_files {
    static constexpr size_t Count = 8;
    static constexpr size_t File_bytes = 64 * 1024;
    static constexpr size_t Bytes = Page_size + Count * File_bytes;
    struct Entry {
        char name[128];
        uint32_t size;
        uint32_t mode;
    };
    struct Header {
        uint32_t locked;
        Entry entries[Count];
    };
    static_assert(sizeof(Header) <= Page_size, "一時ファイルの管理情報は先頭ページに収めます。");
    Local_dataspace page;
};

std::shared_ptr<Temporary_files> open_temporary_files();
bool temporary_path(std::string const &name);
long lookup_temporary(Fs_context &fs, std::string const &name, uint32_t flags, uint32_t mode,
                      std::shared_ptr<File_object> &file);
size_t temporary_size(File_object const &file);
uint32_t temporary_mode(File_object const &file);
long seek_temporary(File_description &file, uint64_t delta, uint32_t whence);
long transfer_temporary(File_description &file, Io_vector const *vectors, size_t count,
                        size_t total, bool write, size_t *position = nullptr);
}
