#include "mapping_layout.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <random>

namespace {
struct Backing { size_t size; };
using Layout = Capcomp::Mapping_layout<Backing>;
using Span = Layout::Span;

void boundaries()
{
    Layout layout;
    auto obj = std::make_shared<Backing>(Backing{8});
    Span whole{16, 12, 0, 3, obj};
    auto install = [&](Layout::Edit edit) {
        assert(layout.prepare(edit));
        layout.commit(edit);
    };
    install(layout.replace(16, 12, &whole));
    assert(layout.covers(16, 12, 3));
    assert(layout.covers(16, 8, 3, true));
    assert(!layout.covers(16, 9, 3, true));
    assert(!layout.covers(UINTPTR_MAX - 1, 4));
    auto split = layout.modify(18, 4, [](Span &s) { s.flags = 1; });
    assert(layout.prepare(split));
    assert(layout.covers(16, 12, 3)); // native変更に失敗したときは公開しない。
    layout.commit(split);
    assert(layout.spans.size() == 3 && !layout.covers(16, 12, 3));
    install(layout.modify(18, 4, [](Span &s) { s.flags = 3; }));
    assert(layout.spans.size() == 1 && layout.spans.front().size == 12);
    install(layout.replace(19, 6));
    assert(layout.find_free(16, 28, 6) == 19 && !layout.find_free(16, 28, 7));
    assert(layout.spans.back().offset == 9);
    layout.spans.clear();
    for (size_t i = 0; i < 16384; ++i)
        layout.spans.push_back({4 * i, 3, 0, 3, obj});
    auto full = layout.replace(1, 1);
    install(std::move(full));
    assert(!layout.covers(0, 3) && layout.spans.size() == 16385);
    assert(layout.covers(2, 1) && layout.covers(4 * 16383, 3));
}

// 区間の分割・結合とは独立したページごとの参照モデルと照合する。
void compare_pages()
{
    constexpr size_t Pages = 128;
    struct Page { Backing *obj; size_t offset; unsigned flags; };
    std::array<Page, Pages> pages{};
    Layout layout;
    std::mt19937 random(42);
    for (unsigned step = 0; step < 10000; ++step) {
        size_t first = random() % Pages;
        size_t size = 1 + random() % (Pages - first);
        unsigned flags = random() % 4;
        unsigned op = random() % 3;
        Span span{first, size, 0, flags, std::make_shared<Backing>(Backing{size})};
        auto edit = op == 2
            ? layout.modify(first, size, [flags](Span &s) { s.flags = flags; })
            : layout.replace(first, size, op ? &span : nullptr);
        assert(layout.prepare(edit));
        layout.commit(edit);
        for (size_t i = first; i < first + size; ++i) {
            if (op == 2) pages[i].flags = flags;
            else pages[i] = {op ? span.backing.get() : nullptr, i - first, flags};
        }
        size_t last = 0;
        for (auto const &s : layout.spans) {
            assert(last <= s.address && s.size && s.end() <= Pages);
            last = s.end();
            for (size_t i = s.address; i < last; ++i) {
                assert(pages[i].obj == s.backing.get() && pages[i].flags == s.flags);
                assert(pages[i].offset == s.offset + i - s.address);
            }
        }
        for (size_t i = 0; i < Pages; ++i)
            assert(layout.covers(i, 1, 0, true) == bool(pages[i].obj));
    }
}
}

int main()
{
    boundaries();
    compare_pages();
    std::puts("PASS: mapping edits, coalescing, limits and page model");
}
