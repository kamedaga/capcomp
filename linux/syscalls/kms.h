#pragma once
#include "../task.h"

namespace Capcomp {
// 単一出力のKMS。Atomic要求をすべて検査した後でDRM側が表示を切り替える。
struct Kms {
    bool master = true, mode_blob = false;
    long ioctl(Address_space const &, Registers const &, uint32_t &frame, int32_t *&fence);
};
}
