#include "../guest.h"
#include "../../include/capcomp.h"
#include <l4/sys/segment.h>
#include <l4/sys/utcb.h>
#include <pthread-l4.h>
#include <cerrno>
#include <cstring>

namespace Capcomp {
extern "C" {
uint16_t capcomp_anchor_selector = 0;
}
namespace {
constexpr unsigned Anchor_slot = 1;
constexpr unsigned Native_gdt_slot = 2;
constexpr unsigned Guest_gdt_slot = Native_gdt_slot + 1;

uint64_t tls_descriptor(uintptr_t base)
{
    return 0x00cff2000000ffffULL | ((base & 0xffff) << 16)
        | (((base >> 16) & 0xff) << 32) | (((base >> 24) & 0xff) << 56);
}

long set_gs(uintptr_t base, l4_utcb_t *utcb)
{
    return fiasco_amd64_set_segment_base(L4_INVALID_CAP, L4_AMD64_SEGMENT_GS, base, utcb);
}

long set_guest_fs(Execution_context &context, uintptr_t base)
{
    uint16_t selector = 0;
    if (context.native_fs_selector && base <= UINT32_MAX) {
        uint64_t descriptor = tls_descriptor(base);
        long result = fiasco_gdt_set(L4_INVALID_CAP, &descriptor, sizeof(descriptor),
                                    Guest_gdt_slot, l4_utcb());
        if (result < 0)
            return -EIO;
        selector = static_cast<uint16_t>(result);
    }
    // 4 GiB以上の基点も受理し、その場合だけ従来の64-bit APIへ戻す。
    // 登録失敗時はguestの論理値も変えず、古いTLSで安全に復帰できるようにする。
    context.guest_fs = base;
    context.guest_fs_selector = selector;
    return 0;
}

void prepare_fs_selectors(Execution_context &context, l4_utcb_t *utcb)
{
    context.native_fs_selector = 0;
    context.guest_fs_selector = 0;
    // 非ゼロselectorのnative TLSは既存GDTの利用者とみなし、登録を上書きしない。
    if (context.original_fs_selector || context.native_fs > UINT32_MAX)
        return;
    uint64_t descriptors[] = {tls_descriptor(context.native_fs), tls_descriptor(0)};
    long selector = fiasco_gdt_set(L4_INVALID_CAP, descriptors, sizeof(descriptors),
                                   Native_gdt_slot, utcb);
    if (selector < 0)
        return;
    context.native_fs_selector = static_cast<uint16_t>(selector);
    if (set_guest_fs(context, context.guest_fs) < 0) {
        context.native_fs_selector = 0;
        context.guest_fs_selector = 0;
    }
}
}

void bind_execution(Execution_context &context)
{
    if (use_ibtpoline)
        bind_child_fault_handler(context);
    auto utcb = l4_utcb();
    __asm__ volatile("mov %%fs:0,%0; mov %%fs,%1"
                     : "=r"(context.native_fs), "=r"(context.original_fs_selector));
    context.full_fx = !capcomp_preserves_x87_state();
    prepare_fs_selectors(context, utcb);
    if (switch_guest_gs) {
        // GDTの同じslotに各Thread固有の入口を設定する。入口ではGPRやflagsを使う前にFSで参照する。
        auto base = reinterpret_cast<uintptr_t>(context.anchor);
        if (base > UINT32_MAX)
            fail("syscall anchor is outside the GDT address range");
        auto descriptor = tls_descriptor(base);
        long selector = fiasco_gdt_set(L4_INVALID_CAP, &descriptor, sizeof(descriptor), Anchor_slot, utcb);
        if (selector <= 0)
            fail("Cannot prepare the syscall anchor", selector);
        uint16_t expected = 0;
        if (!__atomic_compare_exchange_n(&capcomp_anchor_selector, &expected, selector, false,
                                         __ATOMIC_RELEASE, __ATOMIC_RELAXED) && expected != selector)
            fail("Inconsistent anchor selector");
    }
    context.anchor[0] = reinterpret_cast<uintptr_t>(utcb);
    context.anchor[1] = reinterpret_cast<uintptr_t>(&context);
    context.anchor[2] = reinterpret_cast<uintptr_t>(context.anchor);
    uintptr_t gs = context.anchor[2];
    if (switch_guest_gs && context.native_fs_selector) {
        // ここからunbindまでnativeはFSのTLSからUTCBを取得する。
        capcomp_bind_utcb(utcb);
        asm volatile("mov %0,%%fs" :: "rm"(context.native_fs_selector) : "memory");
        gs = context.guest_gs;
    }
    long result = set_gs(gs, utcb);
    if (result < 0)
        fail("Cannot bind the per-thread syscall entry", result);
    // 初期化途中のworkerも生成元から見えるため、UTCBとGSの準備後にだけ操作先を公開する。
    __atomic_store_n(&context.thread->native_thread, pthread_l4_cap(pthread_self()), __ATOMIC_RELEASE);
}

void unbind_execution(Execution_context &context)
{
    auto utcb = reinterpret_cast<l4_utcb_t *>(context.anchor[0]);
    // FSを元に戻す前に、libpthreadの標準GS:0を復元する。
    auto native_anchor = reinterpret_cast<uintptr_t *>(utcb) + L4_UTCB_GENERIC_DATA_SIZE;
    if (*native_anchor != reinterpret_cast<uintptr_t>(utcb))
        fail("Invalid native UTCB anchor");
    if (set_gs(reinterpret_cast<uintptr_t>(native_anchor), utcb) < 0)
        __builtin_trap();
    if (switch_guest_gs && context.native_fs_selector)
        capcomp_bind_utcb(nullptr);
    asm volatile("mov %w0,%%fs" :: "r"(context.original_fs_selector) : "memory");
    if (!context.original_fs_selector
        && fiasco_amd64_set_fs(L4_INVALID_CAP, context.native_fs, utcb) < 0)
        __builtin_trap();
}

extern "C" long capcomp_set_fs(Execution_context *context, bool native)
{
    // FSの切替途中はTLSを参照できない。UTCBを入口の保存領域から直接渡す。
    auto utcb = reinterpret_cast<l4_utcb_t *>(context->anchor[0]);
    // native FS自体がGDTに収まらない場合だけ、従来通りGSも往復させる。
    if (switch_guest_gs && !context->native_fs_selector) {
        auto gs = native ? context->anchor[2] : context->guest_gs;
        if (set_gs(gs, utcb) < 0)
            return -EIO;
    }
    return fiasco_amd64_set_fs(L4_INVALID_CAP,
                                native ? context->native_fs : context->guest_fs, utcb);
}

long arch_prctl(Thread_state &thread, Registers const &r)
{
    auto &space = *thread.process->address_space;
    auto &guest_fs = thread.execution.guest_fs;
    constexpr uint64_t Arch_set_fs = 0x1002;
    constexpr uint64_t Arch_get_fs = 0x1003;
    if (r.rdi == Arch_set_fs) {
        // 未写像の基点もLinuxと同様に設定できるが、カーネル側のアドレスは受理しない。
        if (r.rsi >= 0x0000800000000000ULL)
            return -EPERM;
        // C++ shimの実行途中ではFSを変更せず、アセンブリの復帰経路で適用する。
        return set_guest_fs(thread.execution, r.rsi);
    }
    if (r.rdi == Arch_get_fs) {
        if (!space.writable(r.rsi, sizeof(guest_fs)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rsi), &guest_fs, sizeof(guest_fs));
        return 0;
    }
    if (switch_guest_gs && r.rdi == 0x1001) { // ARCH_SET_GS
        if (r.rsi >= User_address_end)
            return -EPERM;
        if (thread.execution.native_fs_selector && set_gs(r.rsi, l4_utcb()) < 0)
            return -EIO;
        thread.execution.guest_gs = r.rsi;
        return 0;
    }
    if (switch_guest_gs && r.rdi == 0x1004) { // ARCH_GET_GS
        if (!space.writable(r.rsi, sizeof(uintptr_t)))
            return -EFAULT;
        std::memcpy(reinterpret_cast<void *>(r.rsi), &thread.execution.guest_gs, sizeof(uintptr_t));
        return 0;
    }
    return -EOPNOTSUPP;
}
}
