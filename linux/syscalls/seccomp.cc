#include "seccomp.h"
#include "../guest.h"
#include <cerrno>
#include <cstring>

namespace Capcomp {
namespace {
constexpr uint16_t Load = 0x20, Jump = 0x05, Equal = 0x15, Greater = 0x25, At_least = 0x35, Return = 0x06;
constexpr uint32_t Allow = 0x7fff0000, Trap = 0x30000, Arch_x86_64 = 0xc000003e;
}

long install_filter(Thread_state &thread, Registers const &r)
{
    if (r.rsi != 2)
        return -EOPNOTSUPP;
    struct Program { uint16_t count; uintptr_t data; } program;
    auto &space = *thread.process->address_space;
    if (!space.readable(r.rdx, sizeof(program)))
        return -EFAULT;
    std::memcpy(&program, reinterpret_cast<void *>(r.rdx), sizeof(program));
    if (!program.count || program.count > Max_filter_instructions)
        return -EINVAL;
    auto bytes = program.count * sizeof(Filter_instruction);
    if (!space.readable(program.data, bytes))
        return -EFAULT;
    auto filter = std::make_shared<Syscall_filter>(program.count);
    std::memcpy(filter->data(), reinterpret_cast<void *>(program.data), bytes);
    // 検査したコピーだけを使う。前方分岐と末尾のreturnで終了を保証する。
    for (size_t i = 0; i < filter->size(); ++i) {
        auto &op = (*filter)[i];
        size_t remaining = filter->size() - i - 1;
        switch (op.code) {
        case Load:
            if (op.value != 0 && op.value != 4 && (op.value < 16 || op.value >= 64 || op.value % 4))
                return -EINVAL;
            break;
        case Jump:
            if (op.value >= remaining)
                return -EINVAL;
            break;
        case Equal: case Greater: case At_least:
            if (op.yes >= remaining || op.no >= remaining)
                return -EINVAL;
            break;
        case Return:
            if (op.value != Allow && op.value != Trap)
                return -EOPNOTSUPP;
            break;
        default: return -EOPNOTSUPP;
        }
    }
    if (filter->back().code != Return)
        return -EINVAL;
    // 以前の条件を保持する。ALLOW だけを次のプログラムへの前方分岐に変える。
    // 次の判定に前のアキュムレータを持ち込まない。
    if (thread.filter) {
        auto count = thread.filter->size();
        if (count + filter->size() > Max_filter_instructions) return -ENOMEM;
        if (filter->front().code != Load && filter->front().code != Return) return -EOPNOTSUPP;
        filter->insert(filter->begin(), thread.filter->begin(), thread.filter->end());
        for (size_t i = 0; i < count; ++i) {
            auto &op = (*filter)[i];
            if (op.code == Return && op.value == Allow)
                op = {Jump, 0, 0, uint32_t(count - i - 1)};
        }
    }
    thread.filter = std::move(filter);
    return 0;
}

bool permits(Syscall_filter const &filter, Registers const &r)
{
    uint32_t value = 0;
    for (size_t i = 0; i < filter.size();) {
        auto &op = filter[i++];
        switch (op.code) {
        case Load:
            if (op.value == 0) value = r.rax;
            else if (op.value == 4) value = Arch_x86_64;
            else {
                uint64_t args[] = {r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9};
                unsigned offset = op.value - 16;
                if (offset >= sizeof args || offset % 4) return false;
                value = args[offset / 8] >> (offset % 8 * 8);
            }
            break;
        case Jump: i += op.value; break;
        case Equal: i += value == op.value ? op.yes : op.no; break;
        case Greater: i += value > op.value ? op.yes : op.no; break;
        case At_least: i += value >= op.value ? op.yes : op.no; break;
        case Return: return op.value == Allow;
        default: return false;
        }
    }
    return false;
}
}
