#pragma once
#include <cstdint>
#include <cstddef>
#include <memory>

namespace Capcomp {
struct Execution_context;
struct Native_task;
struct Address_space;
struct Memory_backing;
struct Local_dataspace;
struct Local_pages {
    explicit Local_pages(size_t size);
    ~Local_pages();
    size_t count;
    uint32_t *ids = nullptr;
    std::unique_ptr<uint32_t[]> small;
    std::unique_ptr<Local_dataspace> sparse;
    std::unique_ptr<unsigned char[]> touched;
    void touch(size_t index);
    size_t next_block(size_t index, size_t end) const;
    bool resident(size_t offset) const;
    void discard(size_t offset, size_t length);
    long attach(uintptr_t va, size_t offset, size_t length, unsigned flags);
    long detach(uintptr_t va, size_t length);
    long copy(void *dst, size_t offset, size_t length);
};
struct Page_record {
    uint32_t index, frame;
};
void init_page_pool(bool inherited = false);
bool populate_local_pages(uintptr_t va, size_t size, unsigned flags);
bool use_page_pool(size_t bytes);
void bind_pager(Execution_context &context);
void unbind_pager(Execution_context &context);
bool fault_in_progress(Execution_context const &context);
long fork_pool(Address_space &, Native_task &, bool inherit_account, bool vfork);
size_t page_records(Local_pages const &, size_t offset, size_t length, char *out, size_t capacity = SIZE_MAX);
bool import_pages(Local_pages &, size_t offset, size_t length, char const *data, size_t count);
}
