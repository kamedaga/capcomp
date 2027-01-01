#pragma once
#include "process_ids.h"
#include <cerrno>

namespace Capcomp {
// Linux の通常の PID 範囲を巡回する。空きがない場合だけ名前空間を広げる。
// 使用中の判定には発行元の予約と、終了後も残る参照を含める。
class Id_allocator {
    uint32_t first, next, end;
public:
    explicit Id_allocator(uint32_t first = 2, uint32_t initial = 32768)
    : first(first), next(first), end(initial) {}

    template<class Busy>
    long allocate(Busy busy)
    {
        for (;;) {
            for (auto count = end - first; count; --count) {
                auto id = next++;
                if (next == end) next = first;
                if (!busy(id)) return id;
            }
            if (end == Id_limit) return -EAGAIN;
            next = end;
            end = end > Id_limit / 2 ? Id_limit : end * 2;
        }
    }
};
}
