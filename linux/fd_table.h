#pragma once

#include "read_mostly.h"
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>
#include <string>

namespace Capcomp {
// Linux の既定の fs.nr_open。各プロセスの soft/hard limit は別に管理する。
constexpr unsigned Nr_open = 1U << 20;
struct File_object;
struct Shared_offset;

// 別々のopenは別記述を作る。fd表を複製した場合は同じ記述を参照し、位置を共有する。
constexpr uint32_t Linux_o_path = 010000000;
struct File_description {
    File_description() = default;
    ~File_description();
    File_description(File_description const &) = delete;
    File_description &operator=(File_description const &) = delete;
    std::shared_ptr<File_object> object;
    std::mutex position_mutex;
    size_t offset = 0;
    uint32_t flags = 0;
    bool file_locked = false;
    // open した bind mount を記録し、同じ inode への別経路を区別する。
    std::unique_ptr<std::pair<std::string, std::string>> bind_mount;
    std::shared_ptr<Shared_offset> shared_offset;
    std::vector<std::weak_ptr<struct Epoll_watch>> epoll_watches;
    uint64_t pipe_owner = 0;
    uint32_t socket_owner = 0;
    size_t &position();
    uint32_t &status_flags();
};

// CLOEXECはファイル記述ではなくfdの属性なので、表の複製後は独立して変更できる。
struct Fd_entry {
    std::shared_ptr<File_description> description;
    bool close_on_exec = false;
    uint64_t generation = 0;
};

// 同じ番号に同じopen file descriptionをdup2し直しても、新しい登録として区別する。
struct Fd_token {
    unsigned number;
    uint64_t generation;
};

struct Fd_table {
    Fd_table() = default;
    Fd_table(Fd_table const &other);
    Fd_table &operator=(Fd_table const &) = delete;

    // 上限と確保済みの長さを分け、小さなプロセスに上限分を課さない。
    unsigned limit = 1024;
    // 64 個の FD ごとに使用ビットと記述をまとめる。高番号への dup2 で
    // 空の記述をすべて生成しない。next_open の終端は Nr_open。
    unsigned next_open(unsigned first = 0) const;
    Fd_entry const &entry(unsigned fd) const { return pages[fd / Width]->entries[fd % Width]; }
    void set_cloexec(unsigned fd, bool enabled) { pages[fd / Width]->entries[fd % Width].close_on_exec = enabled; }
    int install(std::shared_ptr<File_description> file, bool cloexec, unsigned first = 0);
    int replace(unsigned fd, std::shared_ptr<File_description> file, bool cloexec);
    int close(unsigned fd);
    void close_on_exec();
    Fd_token token(unsigned fd) const { return {fd, entry(fd).generation}; }
    void close_if_current(Fd_token token);
    // Filesロックを保持したまま番号を選び、受信に成功してからreplaceで公開する。
    bool find_free_fds(unsigned *numbers, size_t count);


    // 強参照の取得と照合は VFS ロックなしでも可能。get/entries は借用なので
    // VFS ロック内だけで使う。複数 FD の予約から公開までの排他も VFS が担う。
    std::shared_ptr<File_description> share(uint64_t fd) const;
    bool refers_to(unsigned fd, struct File_ops const *ops) const;

    int find_free_fd(unsigned first = 0) const;

    File_description *get(uint32_t fd) const
    {
        auto slot = lookup(fd);
        return slot ? slot->description.get() : nullptr;
    }
private:
    static constexpr unsigned Width = 64;
    struct Page {
        uint64_t used = 0;
        Fd_entry entries[Width];
    };
    Fd_entry const *lookup(uint64_t fd) const
    {
        size_t i = fd / Width;
        return i < pages.size() && pages[i] ? &pages[i]->entries[fd % Width] : nullptr;
    }
    mutable Read_mostly_lock mutex;
    std::vector<std::unique_ptr<Page>> pages;
    uint64_t next_generation = 1;
};
}
