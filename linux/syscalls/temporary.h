#pragma once

#include "pipe.h"


namespace Capcomp {
// 共有版は親子で領域全体を使い、Task専用版は転送するファイルだけを切り離せるようにする。
struct Temporary_storage {
    static constexpr size_t Count = 8;
    static constexpr size_t File_bytes = 64 * 1024;
    static constexpr size_t Bytes = Page_size + Count * File_bytes;
    struct Entry {
        char name[128];
        uint32_t size;
        uint32_t mode;
        uint32_t exclusive;
    };
    struct Header {
        uint32_t locked;
        Entry entries[Count];
    };
    static_assert(sizeof(Header) <= Page_size, "一時ファイルの管理情報は先頭ページに収めます。");
    Local_dataspace page;
    // 1ページのディレクトリではファイルごとに独立したDataspaceを割り当てる。
    static constexpr size_t Single_bytes = Page_size + File_bytes;
    bool single_file() const { return page.size == Single_bytes; }
};

// fdは実体のみを保持し、unlink後も読み書きできる。名前と実体の対応はディレクトリが持つ。
struct Temporary_directory : Temporary_storage {
    bool private_directory() const { return page.size == Page_size; }
    std::shared_ptr<Temporary_storage> slots[Count];
};

std::shared_ptr<Temporary_directory> open_temporary_files();
long lock_temporary(File_description &file, unsigned op);
bool temporary_path(std::string const &name);
long lookup_temporary(Fs_context &fs, std::string const &name, uint32_t flags, uint32_t mode,
                      std::shared_ptr<File_object> &file);
long unlink_temporary(Temporary_directory &files, std::string const &name);
size_t temporary_size(File_object const &file);
uint32_t temporary_mode(File_object const &file);
long seek_temporary(File_description &file, uint64_t delta, uint32_t whence);
long transfer_temporary(File_description &file, Io_vector const *vectors, size_t count,
                        size_t total, bool write, size_t *position = nullptr);
}
