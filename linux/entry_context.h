#pragma once

// アセンブリとC++で配置を共有し、片側だけの変更による保存領域の破壊を検出する。
#define CAPCOMP_IBT_COUNT 512
#define CAPCOMP_IBT_STRIDE 16
#define CAPCOMP_CTX_NATIVE_RSP 0
#define CAPCOMP_CTX_NATIVE_FS 8
#define CAPCOMP_CTX_GUEST_RSP 16
#define CAPCOMP_CTX_GUEST_FS 24
#define CAPCOMP_CTX_THREAD 32
#define CAPCOMP_CTX_FULL_FX 40
#define CAPCOMP_CTX_NATIVE_FX 48
#define CAPCOMP_FX_SIZE 512
#define CAPCOMP_REGISTERS_SIZE 128
#define CAPCOMP_FX_MXCSR 24
#define CAPCOMP_FX_XMM 160
#define CAPCOMP_CTX_STACK 560
#define CAPCOMP_CTX_STACK_END 66096
#define CAPCOMP_ANCHOR_CONTEXT 8
#define CAPCOMP_ANCHOR_TOP 16
#define CAPCOMP_ANCHOR_RSP 24
#define CAPCOMP_ANCHOR_PID 32
#define CAPCOMP_ANCHOR_CACHED_CALLS 40
#define CAPCOMP_ANCHOR_ASYNC_IP 48
#define CAPCOMP_ANCHOR_ASYNC 56
#define CAPCOMP_ANCHOR_TID 64
#define CAPCOMP_ANCHOR_CACHED_TIDS 72
#define CAPCOMP_CTX_IRET 66192
#define CAPCOMP_CTX_NATIVE_FS_SELECTOR 66176
#define CAPCOMP_CTX_GUEST_FS_SELECTOR 66178

#ifndef __ASSEMBLER__
#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace Capcomp {
struct Thread_state;
inline constexpr size_t Fx_state_size = CAPCOMP_FX_SIZE;

struct alignas(16) Execution_context {
    uintptr_t native_rsp = 0;
    uintptr_t native_fs = 0;
    uintptr_t guest_rsp = 0;
    uintptr_t guest_fs = 0;
    Thread_state *thread = nullptr;
    bool full_fx = true;
    alignas(16) unsigned char native_fx[CAPCOMP_FX_SIZE]{};
    alignas(16) unsigned char stack[65536];
    // 先頭はUTCB。通常はGS、ゲストがGSを使う場合は入口で一時的にFSから参照する。
    // PID=0は通常経路への復帰要求。fork先には親の入口をコピーせず、新PIDで初期化する。
    uintptr_t anchor[10]{};
    // GDTの登録はnative Thread固有。fork先や共有VMのworkerへ親の値をコピーしない。
    uint16_t native_fs_selector = 0;
    uint16_t guest_fs_selector = 0;
    uint16_t original_fs_selector = 0;
    uintptr_t guest_gs = 0;
    uintptr_t interrupt_return[5]{};
    uintptr_t fault_address = 0;
    uintptr_t fault_error = 0;
    uint8_t fault_signal = 0;
    uint8_t fault_trap = 0;
    void *pager = nullptr;

    Execution_context() noexcept
    {
        // 最上部の保存フレームはFXSAVEが書かない予約領域も含めて初期化する。
        // それより下はnativeの作業スタックで、使用前に全ページを触る必要はない。
        constexpr size_t frame = CAPCOMP_REGISTERS_SIZE + CAPCOMP_FX_SIZE;
        __builtin_memset(stack + sizeof(stack) - frame, 0, frame);
    }
};

static_assert(std::is_standard_layout_v<Execution_context>, "入口の状態は固定配置である必要があります。");
#define CAPCOMP_CHECK_CONTEXT(member, offset) \
    static_assert(offsetof(Execution_context, member) == offset, "入口の保存位置がアセンブリと一致する必要があります。")
CAPCOMP_CHECK_CONTEXT(native_rsp, CAPCOMP_CTX_NATIVE_RSP);
CAPCOMP_CHECK_CONTEXT(native_fs, CAPCOMP_CTX_NATIVE_FS);
CAPCOMP_CHECK_CONTEXT(guest_rsp, CAPCOMP_CTX_GUEST_RSP);
CAPCOMP_CHECK_CONTEXT(guest_fs, CAPCOMP_CTX_GUEST_FS);
CAPCOMP_CHECK_CONTEXT(thread, CAPCOMP_CTX_THREAD);
CAPCOMP_CHECK_CONTEXT(full_fx, CAPCOMP_CTX_FULL_FX);
CAPCOMP_CHECK_CONTEXT(native_fx, CAPCOMP_CTX_NATIVE_FX);
CAPCOMP_CHECK_CONTEXT(stack, CAPCOMP_CTX_STACK);
CAPCOMP_CHECK_CONTEXT(native_fs_selector, CAPCOMP_CTX_NATIVE_FS_SELECTOR);
CAPCOMP_CHECK_CONTEXT(guest_fs_selector, CAPCOMP_CTX_GUEST_FS_SELECTOR);
CAPCOMP_CHECK_CONTEXT(interrupt_return, CAPCOMP_CTX_IRET);
#undef CAPCOMP_CHECK_CONTEXT
inline bool switch_guest_gs = false;
inline bool use_ibtpoline = false;
static_assert(offsetof(Execution_context, anchor) == CAPCOMP_CTX_STACK_END, "入口のスタック終端と一致する必要があります。");
static_assert(CAPCOMP_ANCHOR_TOP == 2 * sizeof(uintptr_t)
              && CAPCOMP_ANCHOR_PID == 4 * sizeof(uintptr_t)
              && CAPCOMP_ANCHOR_CACHED_CALLS == 5 * sizeof(uintptr_t)
              && CAPCOMP_ANCHOR_TID == 8 * sizeof(uintptr_t)
              && CAPCOMP_ANCHOR_CACHED_TIDS == 9 * sizeof(uintptr_t),
              "キャッシュのanchor相対位置がアセンブリと一致する必要があります。");
}
#endif
