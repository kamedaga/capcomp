#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <iterator>
#include <vector>
#include <string>

namespace Capcomp {
// SystemServerはサービス起動中に4,096区間を超える。上限は実メモリの割当枠とは独立。
constexpr size_t Max_mappings = 16384;

struct File_fault_range {
    uintptr_t first;
    uintptr_t last;
    unsigned flags;
    bool operator==(File_fault_range const &other) const
    {
        return first == other.first && last == other.last && flags == other.flags;
    }
};

template<typename Backing>
struct Mapping_span {
    uintptr_t address;
    size_t size;
    size_t offset;
    unsigned flags;
    std::shared_ptr<Backing> backing;
    bool prepared = false;
    // privateコピーではDataspaceのoffsetと元ファイル上のoffsetが異なる。
    std::string label{};
    size_t file_base = 0;
    bool dont_fork = false;
    bool locked = false;
    // MAP_PRIVATE の不変ROMファイル写像。書込み/実行へ変更するときにだけ複製する。
    bool private_rom = false;

    uintptr_t end() const { return address + size; }
    size_t mapped_size() const
    {
        // ファイル末尾を完全に越すページは、論理的な写像の中でも物理ページを供給しない。
        return offset < backing->size ? std::min(size, backing->size - offset) : 0;
    }
    Mapping_span slice(uintptr_t first, uintptr_t last) const
    {
        auto part = *this;
        part.offset += first - address;
        part.address = first;
        part.size = last - first;
        return part;
    }
};

// OSに依存しない区間操作。変更する区間だけを準備し、native写像の成功後に公開する。
template<typename Backing>
struct Mapping_layout {
    using Span = Mapping_span<Backing>;
    // 範囲走査は開始番地順の表を前提とする。replace/protectもこの順序を維持する。
    std::vector<Span> spans;
    // ロック外で準備した編集が、今も同じ区間表を指すか検査する。
    uint64_t revision = 0;

    size_t first_overlap(uintptr_t address) const
    {
        return std::partition_point(spans.begin(), spans.end(),
            [address](Span const &span) { return span.end() <= address; }) - spans.begin();
    }

    bool covers(uintptr_t first, size_t size, unsigned flags = 0, bool physical = false) const
    {
        if (size > UINTPTR_MAX - first)
            return false;
        uintptr_t last = first + size;
        uintptr_t cursor = first;
        for (size_t i = first_overlap(cursor); i < spans.size(); ++i) {
            auto const &span = spans[i];
            if (span.address > cursor || (span.flags & flags) != flags)
                return false;
            uintptr_t end = physical ? span.address + span.mapped_size() : span.end();
            if (end <= cursor)
                return false;
            cursor = std::min(last, end);
            if (cursor == last)
                return true;
        }
        return false;
    }

    uintptr_t find_free(uintptr_t first, uintptr_t limit, size_t size,
                        size_t alignment = 1, uintptr_t bias_origin = 0) const
    {
        if (!alignment || (alignment & (alignment - 1)))
            return 0;
        first = std::max(first, bias_origin);
        auto align = [&](uintptr_t start) {
            // ELFのp_vaddr先頭が0でなくても、配置番地ではなくload biasをalignmentへ揃える。
            uintptr_t padding = (bias_origin - start) & (alignment - 1);
            return start <= limit && padding <= limit - start ? start + padding : limit;
        };
        first = align(first);
        for (size_t i = first_overlap(first); i < spans.size(); ++i) {
            auto const &span = spans[i];
            if (span.address >= first && size <= span.address - first)
                break;
            first = align(span.end());
        }
        return first <= limit && size <= limit - first ? first : 0;
    }

    // [first,last) は旧表の添字。境界をまたぐ区間の端も next に含める。
    struct Edit {
        size_t first, last;
        std::vector<Span> next;
    };

    Edit replace(uintptr_t first, size_t size, Span const *replacement = nullptr) const
    {
        return edit(first, size, [replacement](Edit &e, uintptr_t, uintptr_t) {
            if (replacement)
                e.next.push_back(*replacement);
        });
    }

    template<class Update>
    Edit modify(uintptr_t first, size_t size, Update update) const
    {
        return edit(first, size, [&](Edit &e, uintptr_t start, uintptr_t end) {
            for (size_t i = e.first; i < e.last; ++i) {
                auto const &span = spans[i];
                auto part = span.slice(std::max(start, span.address), std::min(end, span.end()));
                update(part);
                e.next.push_back(std::move(part));
            }
        });
    }

    // 実体や属性を確定してから隣接区間と結合し、native側の変更前に格納領域を確保する。
    bool prepare(Edit &e)
    {
        auto &next = e.next;
        size_t n = 0;
        for (size_t i = 0; i < next.size(); ++i) {
            if (n && adjacent(next[n - 1], next[i]))
                next[n - 1].size += next[i].size;
            else {
                if (n != i)
                    next[n] = std::move(next[i]);
                ++n;
            }
        }
        next.resize(n);
        if (n && e.first && adjacent(spans[e.first - 1], next.front())) {
            auto const &left = spans[--e.first];
            next.front().address = left.address;
            next.front().offset = left.offset;
            next.front().size += left.size;
        }
        if (n && e.last < spans.size() && adjacent(next.back(), spans[e.last]))
            next.back().size += spans[e.last++].size;
        size_t needed = spans.size() - (e.last - e.first) + n;
        if (needed > Max_mappings)
            return false;
        if (needed > spans.capacity())
            spans.reserve(std::min(Max_mappings, std::max(needed, spans.capacity() * 2)));
        return true;
    }

    void commit(Edit &e)
    {
        ++revision;
        size_t common = std::min(e.last - e.first, e.next.size());
        auto pos = spans.begin() + e.first;
        std::move(e.next.begin(), e.next.begin() + common, pos);
        if (common < e.next.size())
            spans.insert(pos + common, std::make_move_iterator(e.next.begin() + common),
                         std::make_move_iterator(e.next.end()));
        else if (e.first + common < e.last)
            spans.erase(pos + common, spans.begin() + e.last);
    }

private:
    static bool adjacent(Span const &a, Span const &b)
    {
        return a.end() == b.address && a.backing == b.backing && a.flags == b.flags
            && a.file_base == b.file_base && a.label == b.label && a.dont_fork == b.dont_fork
            && a.locked == b.locked && a.prepared == b.prepared && a.private_rom == b.private_rom
            && a.offset + a.size == b.offset;
    }

    template<class Fill>
    Edit edit(uintptr_t first, size_t size, Fill fill) const
    {
        uintptr_t end = first + size;
        size_t start = first_overlap(first);
        Edit e{start, start, {}};
        while (e.last < spans.size() && spans[e.last].address < end)
            ++e.last;
        if (start < e.last && spans[start].address < first)
            e.next.push_back(spans[start].slice(spans[start].address, first));
        fill(e, first, end);
        if (start < e.last && spans[e.last - 1].end() > end)
            e.next.push_back(spans[e.last - 1].slice(end, spans[e.last - 1].end()));
        return e;
    }
};
}
