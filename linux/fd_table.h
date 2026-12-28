#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace Capcomp {
constexpr size_t Max_fds = 32768;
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
    size_t offset = 0;
    uint32_t flags = 0;
    bool file_locked = false;
    std::shared_ptr<Shared_offset> shared_offset;
    std::vector<std::weak_ptr<struct Epoll_watch>> epoll_watches;
    uint32_t pipe_owner = 0;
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
    // 上限と確保済みの長さを分け、小さなプロセスに上限分を課さない。
    unsigned limit = 1024;
    std::vector<Fd_entry> const &entries() const { return slots; }
    void set_cloexec(unsigned fd, bool enabled) { slots[fd].close_on_exec = enabled; }
    int install(std::shared_ptr<File_description> file, bool cloexec, unsigned first = 0);
    int replace(unsigned fd, std::shared_ptr<File_description> file, bool cloexec);
    int close(unsigned fd);
    void close_on_exec();
    Fd_token token(unsigned fd) const { return {fd, slots[fd].generation}; }
    void close_if_current(Fd_token token);
    // runtime_lockを保持したまま番号を選び、受信に成功してからreplaceで公開する。
    bool find_free_fds(unsigned *numbers, size_t count);


    // 参照だけでは表を拡張しない。待機中に別スレッドがcloseしても記述を保持できる。
    std::shared_ptr<File_description> share(uint64_t fd) const
    {
        return fd < slots.size() ? slots[fd].description : nullptr;
    }

    int find_free_fd(unsigned first = 0)
    {
        while (first < slots.size() && slots[first].description)
            ++first;
        if (first >= limit)
            return -EMFILE;
        if (first >= slots.size())
            slots.resize(first + 1);
        return first;
    }

    File_description *get(uint32_t fd) const
    {
        return fd < slots.size() ? slots[fd].description.get() : nullptr;
    }
private:
    std::vector<Fd_entry> slots = std::vector<Fd_entry>(3);
    uint64_t next_generation = 1;
};
}
