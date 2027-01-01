#pragma once
#include "resources.h"
#include "local_dataspace.h"
#include <l4/re/namespace>
#include <memory>
#include <string>
#include <vector>

namespace Capcomp {
// オブジェクトごとに独立した名前空間。通知先の生成は、呼出側が
// 対応する待機枠を取得してから行う。別 Task は同じ名前で参照する。
using Shared_directory = L4Re::Util::Unique_cap<L4Re::Namespace>;

inline long create_directory(Shared_directory &out)
{
    auto memory = resource_caps().guest;
    if (!memory.is_valid()) return -L4_EACCESS;
    auto names = L4Re::Util::make_unique_cap<L4Re::Namespace>();
    if (!names.is_valid()) return -L4_ENOMEM;
    long rc = l4_error(L4::cap_cast<L4::Factory>(memory)->create(names.get()));
    if (rc >= 0) out = std::move(names);
    return rc;
}

template<class T>
long notification_cap(L4::Cap<L4Re::Namespace> names, size_t slot, bool create,
                      L4Re::Util::Unique_cap<T> &out)
{
    if (out.is_valid()) return 0;
    auto cap = L4Re::Util::make_unique_cap<T>();
    if (!cap.is_valid()) return -L4_ENOMEM;
    auto key = "n" + std::to_string(slot);
    long rc = names->query(key.c_str(), cap.get(), L4Re::Namespace::To_non_blocking);
    if (rc == -L4_ENOENT && create) {
        rc = l4_error(resource_caps().kernel->create(cap.get()));
        if (rc >= 0)
            rc = names->register_obj(key.c_str(), L4::Ipc::make_cap(cap.get(), L4_CAP_FPAGE_RWS),
                                     L4Re::Namespace::Rws);
    }
    if (rc >= 0) out = std::move(cap);
    return rc;
}

template<class T>
class Shared_pages {
    static constexpr size_t Per_page = L4_PAGESIZE / sizeof(T);
    std::vector<std::unique_ptr<Local_dataspace>> pages;
public:
    long ensure(L4::Cap<L4Re::Namespace> names, size_t count, bool create)
    {
        while (pages.size() * Per_page < count) {
            auto block = std::make_unique<Local_dataspace>();
            if (!block->cap.is_valid()) return -L4_ENOMEM;
            auto key = "p" + std::to_string(pages.size());
            long rc = names->query(key.c_str(), block->cap.get(), L4Re::Namespace::To_non_blocking);
            if (rc == -L4_ENOENT && create) {
                rc = block->allocate(L4_PAGESIZE, resource_caps().guest);
                if (rc >= 0)
                    rc = names->register_obj(key.c_str(), L4::Ipc::make_cap(block->cap.get(), L4_CAP_FPAGE_RWS),
                                             L4Re::Namespace::Rws);
                if (rc == -L4_EEXIST) continue;
            } else if (rc >= 0) {
                rc = block->attach(L4_PAGESIZE, L4Re::Rm::F::RW);
            }
            if (rc < 0) return rc;
            pages.push_back(std::move(block));
        }
        return 0;
    }

    T &operator[](size_t slot)
    {
        auto block = reinterpret_cast<T *>(pages[slot / Per_page]->data);
        return block[slot % Per_page];
    }
};
}
