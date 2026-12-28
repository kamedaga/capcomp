#pragma once

// アセンブリとC++で配置を共有し、片側だけの変更による保存領域の破壊を検出する。
#define CAPCOMP_IBT_COUNT 512
#define CAPCOMP_IBT_STRIDE 16
#define CAPCOMP_CTX_NATIVE_RSP 0
#define CAPCOMP_CTX_NATIVE_FS 8
#define CAPCOMP_CTX_GUEST_RSP 16
#define CAPCOMP_CTX_GUEST_FS 24
#define CAPCOMP_CTX_SAVED_RAX 32
#define CAPCOMP_CTX_THREAD 40
#define CAPCOMP_CTX_NATIVE_FX 48
#define CAPCOMP_CTX_STACK 560
#define CAPCOMP_CTX_STACK_END 66096
#define CAPCOMP_ANCHOR_CONTEXT 8
#define CAPCOMP_ANCHOR_RAX 16
#define CAPCOMP_ANCHOR_RSP 24
#define CAPCOMP_ANCHOR_PID 32
#define CAPCOMP_ANCHOR_CACHED_CALLS 40
#define CAPCOMP_ANCHOR_ASYNC_IP 48
#define CAPCOMP_ANCHOR_ASYNC 56
#define CAPCOMP_CTX_GUEST_GS 66168
#define CAPCOMP_CTX_IRET 66176
#define CAPCOMP_CTX_NATIVE_FS_SELECTOR 66160
#define CAPCOMP_CTX_GUEST_FS_SELECTOR 66162

#ifndef __ASSEMBLER__
#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace Capcomp {
struct Thread_state;

struct alignas(16) Execution_context {
    uintptr_t native_rsp = 0;
    uintptr_t native_fs = 0;
    uintptr_t guest_rsp = 0;
    uintptr_t guest_fs = 0;
    uint64_t saved_rax = 0;
    Thread_state *thread = nullptr;
    alignas(16) unsigned char native_fx[512]{};
    alignas(16) unsigned char stack[65536]{};
    // GS:0のUTCB取得ABIを保ちつつ、libpthread所有のUTCB.userを変更せず入口を選ぶ。
    // PID=0は通常経路への復帰要求。fork先には親の入口をコピーせず、新PIDで初期化する。
    uintptr_t anchor[8]{};
    // GDTの登録はnative Thread固有。fork先や共有VMのworkerへ親の値をコピーしない。
    uint16_t native_fs_selector = 0;
    uint16_t guest_fs_selector = 0;
    uint16_t original_fs_selector = 0;
    uintptr_t guest_gs = 0;
    uintptr_t interrupt_return[5]{};
    uintptr_t fault_address = 0;
    uintptr_t fault_error = 0;
    bool page_fault = false;

};

static_assert(std::is_standard_layout_v<Execution_context>, "入口の状態は固定配置である必要があります。");
#define CAPCOMP_CHECK_CONTEXT(member, offset) \
    static_assert(offsetof(Execution_context, member) == offset, "入口の保存位置がアセンブリと一致する必要があります。")
CAPCOMP_CHECK_CONTEXT(native_rsp, CAPCOMP_CTX_NATIVE_RSP);
CAPCOMP_CHECK_CONTEXT(native_fs, CAPCOMP_CTX_NATIVE_FS);
CAPCOMP_CHECK_CONTEXT(guest_rsp, CAPCOMP_CTX_GUEST_RSP);
CAPCOMP_CHECK_CONTEXT(guest_fs, CAPCOMP_CTX_GUEST_FS);
CAPCOMP_CHECK_CONTEXT(saved_rax, CAPCOMP_CTX_SAVED_RAX);
CAPCOMP_CHECK_CONTEXT(thread, CAPCOMP_CTX_THREAD);
CAPCOMP_CHECK_CONTEXT(native_fx, CAPCOMP_CTX_NATIVE_FX);
CAPCOMP_CHECK_CONTEXT(stack, CAPCOMP_CTX_STACK);
CAPCOMP_CHECK_CONTEXT(native_fs_selector, CAPCOMP_CTX_NATIVE_FS_SELECTOR);
CAPCOMP_CHECK_CONTEXT(guest_fs_selector, CAPCOMP_CTX_GUEST_FS_SELECTOR);
CAPCOMP_CHECK_CONTEXT(guest_gs, CAPCOMP_CTX_GUEST_GS);
CAPCOMP_CHECK_CONTEXT(interrupt_return, CAPCOMP_CTX_IRET);
#undef CAPCOMP_CHECK_CONTEXT
inline bool switch_guest_gs = false;
inline bool use_ibtpoline = false;
static_assert(offsetof(Execution_context, anchor) == CAPCOMP_CTX_STACK_END, "入口のスタック終端と一致する必要があります。");
static_assert(CAPCOMP_ANCHOR_PID == 4 * sizeof(uintptr_t)
              && CAPCOMP_ANCHOR_CACHED_CALLS == 5 * sizeof(uintptr_t),
              "キャッシュのGS相対位置がアセンブリと一致する必要があります。");
}
#endif
