#include "entry_context.h"
.text

/* 保存順序はruntime.hのRegistersと一致させる。命令列を変えず、復元位置を明示する。 */
.equ Fx_state_size, 512
.equ Registers_size, 128
.equ Register_rcx, 104
.equ Register_r11, 112
.equ Register_flags, 120
.equ Trampoline_jump, 512
.equ Trampoline_target, 518
.equ Linux_getpid, 39

/* 基点がGDTに収まるときは両方向をselectorで切り替える。
 * API経路へ戻る際は実際のselectorも0にする。MSRだけ更新すると、次の
 * context switchで古いGDT基点が復元されてしまうため。 */
.macro load_tls context, base, selector
    cmpw $0, CAPCOMP_CTX_GUEST_FS_SELECTOR(\context)
    je .Ltls_kernel\@
    movw \selector(\context), %ax
    mov %ax, %fs
    jmp .Ltls_ready\@
.Ltls_kernel\@:
    xor %eax, %eax
    mov %ax, %fs
    mov \base(\context), %rdi
    call capcomp_set_fs
    test %rax, %rax
    js .Ltls_error
.Ltls_ready\@:
.endm

.macro restore_registers async=0
    pop %rax
    pop %rdi
    pop %rsi
    pop %rdx
    pop %r10
    pop %r8
    pop %r9
    pop %rbx
    pop %rbp
    pop %r12
    pop %r13
    pop %r14
    pop %r15
    pop %rcx
    pop %r11
.if \async
    /* guest GSを復元した後はGS相対jmpを使えない。元のred zoneには触れずに戻る。 */
    lea CAPCOMP_CTX_IRET-CAPCOMP_CTX_STACK_END+8(%rsp), %rsp
    iretq
.else
    popfq
    mov CAPCOMP_ANCHOR_RSP(%rsp), %rsp
.endif
.endm

.globl capcomp_check_trampoline
.type capcomp_check_trampoline,@function
capcomp_check_trampoline:
    /* CのNULL参照は未定義動作なので、0番地の確認はアセンブリで行う。 */
    xor %eax, %eax
    cmpb $0x90, 0
    jne .Lchecked
    cmpw $0x25ff, Trampoline_jump
    jne .Lchecked
    cmp %rdi, Trampoline_target
    jne .Lchecked
    mov $1, %eax
.Lchecked:
    ret
.size capcomp_check_trampoline, .-capcomp_check_trampoline

.globl capcomp_enter
.type capcomp_enter,@function
capcomp_enter:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp, CAPCOMP_CTX_NATIVE_RSP(%rdi)
    fxsave64 CAPCOMP_CTX_NATIVE_FX(%rdi)
    /* L4Re側のTCBはFS:0に自身の基点を持つ。ゲストとTCBを共有しない。 */
    mov %fs:0, %rax
    mov %rax, CAPCOMP_CTX_NATIVE_FS(%rdi)
    mov %rsi, %r12
    mov %rdx, %r13
    mov %rdi, %rbx
    movq $0, CAPCOMP_CTX_GUEST_FS(%rdi)
    /* C関数の呼出し境界を16バイトに揃え、ゲスト初期化前はFS=0とする。 */
    sub $8, %rsp
    load_tls %rbx, CAPCOMP_CTX_GUEST_FS, CAPCOMP_CTX_GUEST_FS_SELECTOR
    add $8, %rsp
    mov %r12, %rax
    mov %r13, %rsp
    /* LinuxのエントリポイントはC関数ではないため、戻り番地を積まずに移る。 */
    xor %edx, %edx
    jmp *%rax
.size capcomp_enter, .-capcomp_enter

.globl capcomp_resume
.type capcomp_resume,@function
capcomp_resume:
    /* 保存元は子のCRT。親のnativeスタックやTLSへ戻る経路は作らない。 */
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp, CAPCOMP_CTX_NATIVE_RSP(%rdi)
    fxsave64 CAPCOMP_CTX_NATIVE_FX(%rdi)
    mov %fs:0, %rax
    mov %rax, CAPCOMP_CTX_NATIVE_FS(%rdi)
    mov %rdi, %r13
    mov CAPCOMP_CTX_GUEST_RSP(%r13), %rax
    mov %rax, %gs:CAPCOMP_ANCHOR_RSP
    sub $8, %rsp
    load_tls %r13, CAPCOMP_CTX_GUEST_FS, CAPCOMP_CTX_GUEST_FS_SELECTOR
    add $8, %rsp
    lea CAPCOMP_CTX_STACK_END-Fx_state_size-Registers_size(%r13), %rsp
    mov CAPCOMP_CTX_GUEST_GS(%r13), %rdi
    test %rdi, %rdi
    jz 1f
    call capcomp_set_guest_gs
    test %rax, %rax
    js .Ltls_error
1:  fxrstor64 (%rsp)
    add $Fx_state_size, %rsp
    jmp .Lrestore_registers
.size capcomp_resume, .-capcomp_resume

/* ARTなどがGSを占有するときだけ、この入口をtrampolineから選択する。 */
/* 入口をnativeの低位テキストに置く。番号ごとに同じ幅を使い、
 * 元のmov eax,imm32だけで間接callの行き先を指定できるようにする。 */
.balign CAPCOMP_IBT_STRIDE
.globl capcomp_ibt_stubs
capcomp_ibt_stubs:
.set nr, 0
.rept CAPCOMP_IBT_COUNT
    endbr64
    mov $nr, %eax
    jmp capcomp_gs_entry
    .balign CAPCOMP_IBT_STRIDE, 0xcc
    .set nr, nr+1
.endr

/* Bionicのsyscall(long, ...)では番号が実行時に決まる。
 * callで積んだ戻り番地の分だけ、第6引数の位置を補正する。 */
.Ldynamic:
    endbr64
    mov 16(%rsp), %r9
    jmp capcomp_gs_entry
.pushsection .data.rel.ro,"aw"
.balign 8
.globl capcomp_ibt_dynamic
capcomp_ibt_dynamic:
    .quad .Ldynamic
.popsection

.globl capcomp_gs_entry
capcomp_gs_entry:
    movw capcomp_anchor_selector(%rip), %gs
.globl capcomp_entry
.type capcomp_entry,@function
capcomp_entry:
    /* callが既にred zoneの上端8バイトを壊している。この制約はスタック切替では解消しない。 */
    /* GSの入口領域はnative Threadごとに独立している。ゲストのFSや共有変数に依存しない。
     * scratchもゲストスタックへpushせず、既知のred zone制約を広げない。 */
    mov %rax, %gs:CAPCOMP_ANCHOR_RAX
    mov %rsp, %gs:CAPCOMP_ANCHOR_RSP
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %rsp
    mov %gs:CAPCOMP_ANCHOR_RAX, %rax
    mov %rax, CAPCOMP_CTX_SAVED_RAX(%rsp)
    mov %gs:CAPCOMP_ANCHOR_RSP, %rax
    mov %rax, CAPCOMP_CTX_GUEST_RSP(%rsp)
    mov %rsp, %rax
    lea CAPCOMP_CTX_STACK_END(%rsp), %rsp
    pushfq
    movq $0, %gs:CAPCOMP_ANCHOR_ASYNC
    /* PIDだけならguest FSのまま返せる。判定で変わるフラグも専用スタックで退避する。
     * 通知・終了待ちでPIDが0なら、配送と後始末のある通常経路を必ず通す。 */
    cmpq $Linux_getpid, CAPCOMP_CTX_SAVED_RAX(%rax)
    jne .Ldispatch
    mov %gs:CAPCOMP_ANCHOR_PID, %rax
    test %rax, %rax
    jz .Ldispatch
    /* 統計はThread専用領域へ貯め、通常経路で集計する。共有counterのlockを持ち込まない。 */
    incq %gs:CAPCOMP_ANCHOR_CACHED_CALLS
    mov (%rsp), %r11
    popfq
    mov %gs:CAPCOMP_ANCHOR_RSP, %rsp
    mov (%rsp), %rcx
    ret
.Ldispatch:
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %rax
    push %r11
    push %rcx
    push %r15
    push %r14
    push %r13
    push %r12
    push %rbp
    push %rbx
    push %r9
    push %r8
    push %r10
    push %rdx
    push %rsi
    push %rdi
    push CAPCOMP_CTX_SAVED_RAX(%rax)
    mov %rsp, %r12
    mov %rax, %r13
    /* libcやIPCの補助処理がSSEを使っても、対象のx87/XMM状態を壊さないため。 */
    sub $Fx_state_size, %rsp
    fxsave64 (%rsp)
    cld
    /* レジスタとフラグの保存後、TLSに依存するC++へ入る前に基点を戻す。 */
    load_tls %r13, CAPCOMP_CTX_NATIVE_FS, CAPCOMP_CTX_NATIVE_FS_SELECTOR
    mov %r12, %rdi
    mov CAPCOMP_CTX_THREAD(%r13), %rsi
    cmpq $0, %gs:CAPCOMP_ANCHOR_ASYNC
    jne .Lasync_call
    call capcomp_l4_dispatch
    jmp .Ldispatch_return
.Lasync_call:
    call capcomp_l4_async
.Ldispatch_return:
    mov %rax, (%r12)
    /* ARCH_SET_FSが更新した新しい基点も、ゲストへの復帰時にだけ適用する。 */
    load_tls %r13, CAPCOMP_CTX_GUEST_FS, CAPCOMP_CTX_GUEST_FS_SELECTOR
    mov CAPCOMP_CTX_GUEST_GS(%r13), %rdi
    test %rdi, %rdi
    jz 1f
    call capcomp_set_guest_gs
    test %rax, %rax
    js .Ltls_error
1:  fxrstor64 (%rsp)
    mov CAPCOMP_CTX_GUEST_RSP(%r13), %rax
    mov %rax, CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_RSP(%r13)
    cmpq $0, CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_ASYNC(%r13)
    jne .Lasync_restore
    mov (%rax), %rax
    mov %rax, Register_rcx(%r12)
    mov Register_flags(%r12), %rax
    mov %rax, Register_r11(%r12)
    mov %r12, %rsp
.Lrestore_registers:
    /* pop後のRSPはanchorの先頭を指す。ゲストGSに依存せず元のRSPを取り出せる。 */
    restore_registers
    ret
.Lasync_restore:
    cmpq $0, CAPCOMP_CTX_GUEST_GS(%r13)
    jne .Lasync_gs
    mov %r12, %rsp
    restore_registers
    jmp *%gs:CAPCOMP_ANCHOR_ASYNC_IP
.Lasync_gs:
    mov %rax, CAPCOMP_CTX_IRET+24(%r13)
    mov CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_ASYNC_IP(%r13), %rax
    mov %rax, CAPCOMP_CTX_IRET(%r13)
    mov %cs, CAPCOMP_CTX_IRET+8(%r13)
    mov Register_flags(%r12), %rax
    mov %rax, CAPCOMP_CTX_IRET+16(%r13)
    mov %ss, CAPCOMP_CTX_IRET+32(%r13)
    mov %r12, %rsp
    restore_registers 1
.size capcomp_entry, .-capcomp_entry

.globl capcomp_gs_async_entry
capcomp_gs_async_entry:
    movw capcomp_anchor_selector(%rip), %gs
.globl capcomp_async_entry
.type capcomp_async_entry,@function
capcomp_async_entry:
    /* ex_regsはIPだけを変更した。flagsやguest stackへ触れる前に全状態を専用領域へ移す。 */
    mov %rax, %gs:CAPCOMP_ANCHOR_RAX
    mov %rsp, %gs:CAPCOMP_ANCHOR_RSP
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %rsp
    mov %gs:CAPCOMP_ANCHOR_RAX, %rax
    mov %rax, CAPCOMP_CTX_SAVED_RAX(%rsp)
    mov %gs:CAPCOMP_ANCHOR_RSP, %rax
    mov %rax, CAPCOMP_CTX_GUEST_RSP(%rsp)
    lea CAPCOMP_CTX_STACK_END(%rsp), %rsp
    pushfq
    movq $1, %gs:CAPCOMP_ANCHOR_ASYNC
    jmp .Ldispatch
.size capcomp_async_entry, .-capcomp_async_entry

.globl capcomp_finish
.type capcomp_finish,@function
capcomp_finish:
    mov %rdi, %rax
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %rdx
    fxrstor64 CAPCOMP_CTX_NATIVE_FX(%rdx)
    mov CAPCOMP_CTX_NATIVE_RSP(%rdx), %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
.size capcomp_finish, .-capcomp_finish

.globl capcomp_park
.type capcomp_park,@function
capcomp_park:
    /* ex_regsで戻せるよう、GPR・フラグ・スタック・TLSを一切変更せず待つ。 */
    jmp capcomp_park
.size capcomp_park, .-capcomp_park

.globl capcomp_gs_abort
capcomp_gs_abort:
    movw capcomp_anchor_selector(%rip), %gs
.globl capcomp_abort
.type capcomp_abort,@function
capcomp_abort:
    /* ゲスト実行中からだけ移される。破棄するguestスタックやguest TLSでC++を呼ばない。 */
    cld
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %r13
    lea CAPCOMP_CTX_STACK_END(%r13), %rsp
    load_tls %r13, CAPCOMP_CTX_NATIVE_FS, CAPCOMP_CTX_NATIVE_FS_SELECTOR
    fxrstor64 CAPCOMP_CTX_NATIVE_FX(%r13)
    mov CAPCOMP_CTX_THREAD(%r13), %rdi
    call capcomp_abort_thread
    ud2
.size capcomp_abort, .-capcomp_abort

.Ltls_error:
    /* TLSの状態が不明なまま診断用libcやゲストを動かさず、明示的に停止する。 */
    ud2
    jmp .Ltls_error

.section .note.GNU-stack,"",@progbits
