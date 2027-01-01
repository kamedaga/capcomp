#include "shared_object_lock.h"
#include "object_work_queue.h"
#include <atomic>
#include <cassert>
#include <cstdio>
#include <thread>

using Capcomp::Shared_object_lock;

template<typename Word>
void check()
{
    Word first = 0, second = 0;
    std::atomic<bool> entered{false}, checked{false};
    std::thread owner([&] {
        Shared_object_lock<Word> lock(first, Word(1));
        assert(lock);
        entered = true;
        while (!checked) std::this_thread::yield();
    });
    while (!entered) std::this_thread::yield();
    {
        Shared_object_lock<Word> busy(first, Word(2));
        assert(!busy);
        Shared_object_lock<Word> independent(second, Word(3));
        assert(independent);
    }
    checked = true;
    owner.join();
    Shared_object_lock<Word> acquired(first, Word(2));
    assert(acquired);
}

void check_deferred_work()
{
    Capcomp::Object_work_queue queue;
    uint32_t first = 0, second = 0;
    unsigned count = 0;
    {
        Shared_object_lock<uint32_t> held(first, 1);
        assert(held);
        queue.defer([&] {
            Shared_object_lock<uint32_t> lock(first, 2);
            if (!lock) return false;
            ++count;
            return true;
        });
        queue.defer([&] {
            Shared_object_lock<uint32_t> lock(second, 1);
            if (!lock) return false;
            ++count;
            return true;
        });
        queue.retry(32);
        assert(count == 1);
        queue.retry(32);
        assert(count == 1);
    }
    queue.retry(32);
    assert(count == 2);
    queue.retry(32);
    assert(count == 2);
}

int main()
{
    check<uint32_t>();
    check<uint64_t>();
    check_deferred_work();
    std::puts("PASS: Shared object contention leaves independent locks available and permits deferred cleanup.");
}
