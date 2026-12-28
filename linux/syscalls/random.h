#pragma once
#include <cpuid.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace Capcomp {
inline long hardware_random(void *buffer, size_t size)
{
    unsigned eax, ebx, ecx, edx;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx) || !(ecx & bit_RDRND))
        return -ENOSYS;

    // 未提供の乱数を時刻や固定値で代用しない。RDRANDが一時的に失敗した場合も成功済みの長さだけを返す。
    auto *bytes = static_cast<unsigned char *>(buffer);
    size_t done = 0;
    while (done < size) {
        uint64_t value;
        unsigned char ok = 0;
        for (unsigned attempt = 0; attempt < 10 && !ok; ++attempt)
            asm volatile("rdrand %0; setc %1" : "=r"(value), "=qm"(ok) :: "cc");
        if (!ok)
            return done ? static_cast<long>(done) : -EAGAIN;
        size_t count = size - done < sizeof(value) ? size - done : sizeof(value);
        std::memcpy(bytes + done, &value, count);
        done += count;
    }
    return static_cast<long>(done);
}
}
