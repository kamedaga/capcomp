#include "syscalls/process_snapshot.h"
#include "../include/id_allocator.h"
#include <sys/mman.h>
#include <new>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <thread>

using namespace Capcomp;

static Process_snapshot make_record(uint32_t pid, uint32_t value)
{
    Process_snapshot info{};
    info.job.pid = pid;
    info.job.group = value;
    info.job.session = value + 1;
    info.view = {Process_view::Running, value + 2, 1};
    info.uid = {value, value + 1, value + 2};
    info.gid = {value + 3, value + 4, value + 5};
    info.comm.fill(char('a' + value % 26));
    info.comm.back() = 0;
    return info;
}

int main()
{
    Id_allocator ids(2, 5);
    auto busy = [](uint32_t id) { return id == 3; };
    assert(ids.allocate(busy) == 2);
    assert(ids.allocate(busy) == 4);
    assert(ids.allocate(busy) == 2);
    assert(ids.allocate([](uint32_t id) { return id < 5; }) == 5);

    constexpr size_t offset = offsetof(Family_events, table);
    constexpr size_t bytes = offset + Family_events::Table::Bytes;
    void *base = mmap(nullptr, bytes, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    assert(base != MAP_FAILED);
    struct Pages {
        void *base;
        long allocate(size_t start, size_t size) {
            return mprotect(static_cast<char *>(base) + start, size, PROT_READ | PROT_WRITE);
        }
    } pages{base};
    assert(!pages.allocate(0, sizeof(Family_events)));
    auto &events = *new (base) Family_events{};
    Family_events const &reader = events;
    assert(!reader.terminal() && reader.foreground(0) == -1);
    events.publish_terminal(1, Id_limit - 1, true, true);
    auto input_event = reader.terminal();
    assert(reader.terminal_readable() && reader.foreground(1) == int(Id_limit - 1));
    assert(reader.foreground(2) == -1);
    events.publish_terminal(1, Id_limit - 1, false, false);
    assert(!reader.terminal_readable() && (reader.terminal() ^ input_event) == 1);
    events.publish_terminal(1, 1, false, true);
    assert(reader.foreground(1) == 1 && reader.terminal() != input_event);
    constexpr uint32_t pid = 42, tid = Id_limit - 1;
    assert(!events.table.ensure(pid, &pages, offset));
    assert(!events.table.ensure(tid, &pages, offset));
    auto &slot = events.table.at(pid);
    assert(reader.lookup(65536).kind == Process_view::Missing);
    assert(reader.lookup(0).kind == Process_view::Missing);
    assert(reader.lookup(Id_limit).kind == Process_view::Missing);
    slot.publish(make_record(pid, 0));
    Process_snapshot thread{};
    thread.view = {Process_view::Thread, pid, 2};
    thread.owner_instance = 1;
    events.table.at(tid).publish(thread);
    assert(reader.lookup(tid).kind == Process_view::Thread && reader.lookup(tid).parent == pid);

    std::atomic<bool> started{}, done{};
    std::thread observer([&] {
        do {
            auto got = reader.process(pid);
            auto expected = make_record(pid, got.job.group);
            assert(got.job.pid == pid && got.view.kind == expected.view.kind);
            assert(got.job.session == expected.job.session && got.view.parent == expected.view.parent);
            assert(got.uid.real == expected.uid.real && got.uid.effective == expected.uid.effective
                   && got.uid.saved == expected.uid.saved);
            assert(got.gid.real == expected.gid.real && got.gid.effective == expected.gid.effective
                   && got.gid.saved == expected.gid.saved && got.comm == expected.comm);
            started = true;
        } while (!done);
    });
    while (!started) std::this_thread::yield();
    for (unsigned i = 1; i <= 50000; ++i) slot.publish(make_record(pid, i));
    done = true;
    observer.join();

    auto zombie = reader.process(pid);
    zombie.view.kind = Process_view::Zombie;
    slot.publish(zombie);
    assert(reader.lookup(pid).kind == Process_view::Zombie);
    assert(reader.lookup(tid).kind == Process_view::Missing);
    slot.publish({});
    assert(reader.lookup(pid).kind == Process_view::Missing);
    auto replacement = make_record(pid, 1);
    replacement.view.instance = 3;
    slot.publish(replacement);
    assert(reader.lookup(tid).kind == Process_view::Missing);
    slot.publish({});
    events.table.at(pid + 1).publish(make_record(pid + 1, 1));
    assert(reader.lookup(tid).kind == Process_view::Missing);
    assert(reader.lookup(pid).kind == Process_view::Missing);
    assert(reader.lookup(pid + 1).live());
    assert(!munmap(base, bytes));
    std::puts("PASS: process snapshot consistency, thread ownership and slot reuse.");
}
