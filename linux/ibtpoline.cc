#include "resources.h"
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "guest.h"
#include "state.h"
#include "syscalls/lifecycle.h"
#include <pthread-l4.h>
#include <l4/sys/ipc.h>
#include <Zydis/Zydis.h>
extern "C" {
#include "scan.h"
}
#include <l4/re/env>
#include <l4/re/itas>
#include <signal.h>
#include <ucontext.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace Capcomp {
namespace {
extern "C" unsigned char const capcomp_ibt_stubs[], capcomp_ibt_dynamic[];

extern "C" unsigned char const capcomp_ibt_vector[], capcomp_ibt_saved_arg[];

extern "C" uint16_t capcomp_anchor_selector;

// ITASから呼ばれた時点ではFS/GSはARTのもの。ここではlibcやmutexを使わず、
// nativeのsigreturn後に既存の非同期入口でGPRとFP状態を保存する。
void null_fault(int, siginfo_t *info, void *frame)
{
    auto &regs = static_cast<ucontext_t *>(frame)->uc_mcontext.gregs;
    auto ip = uintptr_t(regs[REG_RIP]);
    auto address = uintptr_t(info->si_addr);
    if (address >= Page_size || ip < Lowest_mmap_start || ip >= Mmap_end
        || regs[REG_TRAPNO] != 14)
        __builtin_trap();
    Execution_context *ctx;
    asm volatile("movw %1, %%fs; movq %%fs:8, %0"
                 : "=r"(ctx) : "m"(capcomp_anchor_selector) : "memory");
    ctx->anchor[6] = ip;
    ctx->fault_address = address;
    ctx->fault_error = regs[REG_ERR];
    ctx->fault_trap = 14;
    ctx->fault_signal = SIGSEGV;
    regs[REG_RIP] = reinterpret_cast<uintptr_t>(capcomp_gs_async_entry);
}

enum class Source { Immediate, Zero, Dynamic };

struct Patch {
    size_t start;
    size_t length;
    uint32_t target;
    Source source;
};

// 番号を設定してからsyscallまで、RAXを読み書きしない引数設定だけを許す。
bool argument(unsigned char const *p, size_t n)
{
    unsigned rex = 0;
    if ((*p & 0xf0) == 0x40) {
        rex = *p++;
        --n;
    }
    // mov reg,imm32ではREX.B、レジスタ間のmov/xorではREX.Rも区別する。
    if (n == 5 && (*p & 0xf8) == 0xb8)
        return (*p & 7) || (rex & 1);
    if (n == 6 && *p == 0xc7 && (p[1] & 0xf8) == 0xc0)
        return (p[1] & 7) || (rex & 1);
    if (n != 2 || (*p != 0x89 && *p != 0x31) || (p[1] & 0xc0) != 0xc0)
        return false;
    return ((p[1] & 7) || (rex & 1)) && ((p[1] & 0x38) || (rex & 4));
}

bool plan_site(ZydisDecoder const &decoder, unsigned char const *code, size_t site,
               size_t first, Patch &patch)
{
    // 後方の短い窓で候補を探し、途中の命令はZydisで長さを確認する。
    constexpr unsigned char sixth[] = {0x4c, 0x8b, 0x4c, 0x24, 8};
    if (site - first >= sizeof(sixth) && !std::memcmp(code + site - 5, sixth, 5)
        && capcomp_instruction_boundary(code, site, site - 5)) {
        patch = {site - 5, 7, uint32_t(uintptr_t(capcomp_ibt_dynamic)), Source::Dynamic};
        return true;
    }
    // 引数配列から最後に r9 と rsi を読むラッパ。退避した読み込みはスタブで行う。
    constexpr unsigned char vector_args[] = {0x4c, 0x8b, 0x4e, 0x28, 0x48, 0x8b, 0x76, 0x08};
    if (site - first >= sizeof(vector_args) &&
        !std::memcmp(code + site - sizeof(vector_args), vector_args, sizeof(vector_args)) &&
        capcomp_instruction_boundary(code, site, site - sizeof(vector_args))) {
        patch = {site - sizeof(vector_args), sizeof(vector_args) + 2,
                 uint32_t(uintptr_t(capcomp_ibt_vector)), Source::Dynamic};
        return true;
    }
    // mov rdi,rbx; push imm8; pop rax は番号だけでは call の幅に足りない。
    if (site - first >= 6 && !std::memcmp(code + site - 6, "\x48\x89\xfb\x6a", 4)
        && code[site - 2] < 128 && code[site - 1] == 0x58
        && capcomp_instruction_boundary(code, site, site - 6)) {
        auto slot = capcomp_ibt_saved_arg + sizeof(uintptr_t) * code[site - 2];
        patch = {site - 6, 8, uint32_t(uintptr_t(slot)), Source::Dynamic};
        return true;
    }
    for (size_t start = first; start < site; ++start) {
        auto p = code + start;
        size_t n = site - start;
        Source source = Source::Immediate;
        size_t length = 0;
        uint32_t number = 0;
        if (n >= 5 && *p == 0xb8)
            length = 5;
        else if (n >= 7 && !std::memcmp(p, "\x48\xc7\xc0", 3))
            length = 7;
        if (length) {
            std::memcpy(&number, p + length - 4, 4);
            if (number >= Syscall_limit)
                continue;
        } else {
            // readのxor eax,eaxには即値の余地がない。直前のNOPも使う。
            ZydisDecodedInstruction ins;
            if (n < 7 || code[site - 2] != 0x31 || code[site - 1] != 0xc0
                || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, p, n, &ins))
                || ins.mnemonic != ZYDIS_MNEMONIC_NOP || ins.length != n - 2)
                continue;
            source = Source::Zero;
            length = n;
        }
        size_t pos = length;
        while (pos < n) {
            ZydisDecodedInstruction ins;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, p + pos, n - pos, &ins))
                || !argument(p + pos, ins.length))
                break;
            pos += ins.length;
        }
        if (pos == n && capcomp_instruction_boundary(code, site, start)) {
            auto stub = capcomp_ibt_stubs + CAPCOMP_IBT_STRIDE * number;
            patch = {start, length, uint32_t(uintptr_t(stub)), source};
            return true;
        }
    }
    return false;
}

// fork先はMoeのRMを直接使うためITASがない。例外IPCから元のPCを取り出し、
// ゲストの同期例外を発生元のスレッドで配送する。
unsigned guest_signal(unsigned long trap)
{
    switch (trap) {
    case 0: return SIGFPE;  // #DE
    case 3: return SIGTRAP; // #BP
    case 6: return SIGILL;  // #UD
    case 13:               // #GP
    case 14: return SIGSEGV;
    default: return 0;
    }
}

void *receive_faults(void *)
{
    for (;;) {
        l4_umword_t label = 0;
        auto tag = l4_ipc_wait(l4_utcb(), &label, L4_IPC_NEVER);
        if (l4_msgtag_has_error(tag) || l4_msgtag_label(tag) != L4_PROTO_EXCEPTION
            || l4_msgtag_words(tag) != L4_UTCB_EXCEPTION_REGS_SIZE || !(label & ~3UL))
            continue;
        auto &ctx = *reinterpret_cast<Execution_context *>(label & ~3UL);
        auto regs = l4_utcb_exc();
        auto pc = l4_utcb_exc_pc(regs);
        unsigned signal = guest_signal(regs->trapno);
        if (!signal || pc < Lowest_mmap_start || pc >= Mmap_large_end) {
            // forkやシグナル配送中は高速入口のPID/TIDキャッシュが無効になる。
            // 例外IPC中は送信元が停止しているので、実際のスレッド情報を使う。
            auto const &thread = *ctx.thread;
            std::printf("[linux-comp] exception pid=%u tid=%u trap=%lu pc=%#lx address=%#lx error=%#lx "
                        "sp=%#lx bp=%#lx ax=%#lx r13=%#lx r14=%#lx r15=%#lx\n",
                        thread.process->pid, thread.tid, regs->trapno, pc, regs->pfa, regs->err,
                        regs->sp, regs->rbp, regs->rax, regs->r13, regs->r14, regs->r15);
            fail("Unexpected native thread exception");
        }
        ctx.anchor[6] = pc;
        ctx.fault_address = regs->trapno == 14 ? regs->pfa : 0;
        ctx.fault_error = regs->err;
        ctx.fault_trap = regs->trapno;
        ctx.fault_signal = signal;
        l4_utcb_exc_pc_set(regs, reinterpret_cast<uintptr_t>(capcomp_gs_async_entry));
        l4_ipc_reply(L4_INVALID_CAP, l4_utcb(), l4_msgtag(0, L4_UTCB_EXCEPTION_REGS_SIZE, 0, 0),
                     L4_IPC_NEVER);
    }
}
}

void bind_child_fault_handler(Execution_context &context)
{
    if (L4Re::Env::env()->itas().is_valid())
        return;
    // forkの復帰時に主Threadが先に初期化し、以後のpthreadと受信先を共有する。
    static L4::Cap<L4::Thread> receiver;
    if (!receiver.is_valid()) {
        pthread_t worker;
        if (create_native_thread(&worker, receive_faults, nullptr) < 0)
            fail("Cannot start exception receiver");
        receiver = L4::Cap<L4::Thread>(pthread_l4_cap(worker));
    }
    // 例外を起こしたThreadは返信まで停止している。gateのラベルで復帰先を識別する。
    thread_local auto gate = L4Re::Util::make_unique_cap<L4::Ipc_gate>();
    auto factory = resource_caps().kernel;
    if (!gate.is_valid() || l4_error(factory->create_gate(gate.get(), receiver,
        reinterpret_cast<uintptr_t>(&context))) < 0)
        fail("Cannot create exception gate");
    L4::Thread::Attr attr;
    attr.exc_handler(gate.get());
    if (l4_error(L4::Cap<L4::Thread>(pthread_l4_cap(pthread_self()))->control(attr)) < 0)
        fail("Cannot bind exception gate");
}

void install_fault_handler()
{
    auto itas = L4Re::Env::env()->itas();
    // ゲストGSでITASのインラインpage-inを実行すると、UTCBを取得できない。
    // このtaskのfaultだけを通常のpager IPCに戻して元のPCを受け取る。
    if (!itas.is_valid() || itas->disable_pf_tramp() < 0)
        fail("Cannot select pager IPC for guest GS");
    if (!use_ibtpoline)
        return;
    struct sigaction action{}, old{};
    action.sa_flags = SA_SIGINFO;
    action.sa_sigaction = null_fault;
    if (itas->sigaction(SIGSEGV, &action, &old) < 0)
        fail("Cannot install the guest page fault handler");
}

long rewrite_ibt(unsigned char *code, std::vector<size_t> const &sites)
{
    if (uintptr_t(capcomp_ibt_dynamic) > INT32_MAX || uintptr_t(capcomp_ibt_vector) > INT32_MAX
        || uintptr_t(capcomp_ibt_saved_arg) + 128 * sizeof(uintptr_t) > INT32_MAX
        || uintptr_t(capcomp_ibt_stubs) + CAPCOMP_IBT_STRIDE * Syscall_limit > UINT32_MAX)
        return -EOVERFLOW;
    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return -EIO;
    std::vector<Patch> patches;
    size_t first = 0;
    for (size_t site : sites) {
        Patch patch;
        if (!plan_site(decoder, code, site, std::max(first, site > 32 ? site - 32 : 0), patch)) {
            std::printf("[linux-comp] Unsupported IBTpoline site at offset %#zx\n", site);
            return -ENOEXEC;
        }
        patches.push_back(patch);
        first = site + 2;
    }
    // 変換できない箇所があれば、部分的に書き換えたコードを残さない。
    for (size_t i = 0; i < sites.size(); ++i) {
        auto const &patch = patches[i];
        auto p = code + patch.start;
        if (patch.source == Source::Dynamic) {
            // 戻り先は必ず元の syscall 直後に揃える。
            std::memset(p, 0x90, patch.length - 7);
            p += patch.length - 7;
            std::memcpy(p, "\xff\x14\x25", 3); // call *disp32
            std::memcpy(p + 3, &patch.target, 4);
        } else {
            // xorで設定されるフラグも残す。スタブ内のmovはフラグを変えない。
            size_t padding = patch.length - 5;
            if (patch.source == Source::Zero) {
                std::memcpy(p, "\x31\xc0", 2);
                p += 2;
                padding -= 2;
            }
            *p = 0xb8;
            std::memcpy(p + 1, &patch.target, 4);
            std::memset(p + 5, 0x90, padding);
            std::memcpy(code + sites[i], "\xff\xd0", 2);
        }
    }
    return 0;
}
}
