#pragma once
#include <algorithm>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <utility>

namespace Capcomp {
// 既存の制御スレッドが回収を一度ずつ試す。失敗した実体は次の巡回に回し、
// 他の実体を先に回収できるようにする。キューのmutex内では処理を行わない。
class Object_work_queue {
    std::mutex mutex;
    std::deque<std::function<bool()>> pending;
public:
    void defer(std::function<bool()> work)
    {
        std::lock_guard lock(mutex);
        pending.push_back(std::move(work));
    }

    // 消費側は制御スレッド一つだけ。
    void retry(size_t budget)
    {
        size_t count;
        {
            std::lock_guard lock(mutex);
            count = std::min(budget, pending.size());
        }
        while (count--) {
            std::function<bool()> work;
            {
                std::lock_guard lock(mutex);
                work = std::move(pending.front());
                pending.pop_front();
            }
            if (!work()) defer(std::move(work));
        }
    }
};
}
