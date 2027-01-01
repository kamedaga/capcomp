#include "entry_context.h"
.text

/* 保存順序はruntime.hのRegistersと一致させる。命令列を変えず、復元位置を明示する。 */
.equ Fx_state_size, CAPCOMP_FX_SIZE
.equ Registers_size, CAPCOMP_REGISTERS_SIZE
.equ Register_rcx, 104
.equ Register_r11, 112
.equ Register_flags, 120
.equ Trampoline_jump, 512
.equ Trampoline_target, 518
.equ Linux_getpid, 39
.equ Linux_gettid, 186

/* 切替先の基点ごとにselectorの有無を判定する。
 * API経路へ戻る際は実際のselectorも0にする。MSRだけ更新すると、次の
 * context switchで古いGDT基点が復元されてしまうため。 */
.macro load_tls context, selector, native=0
    movw \selector(\context), %ax
    test %ax, %ax
    jz .Ltls_kernel\@
    mov %ax, %fs
    jmp .Ltls_ready\@
.Ltls_kernel\@:
    xor %eax, %eax
    mov %ax, %fs
    mov \context, %rdi
    mov $\native, %esi
    call capcomp_set_fs
    test %rax, %rax
    js .Ltls_error
.Ltls_ready\@:
.endm

/* anchor先頭が専用スタックの上端。GPRを一切変更せずに切り替える。 */
.macro enter_stack segment, async
    mov %rsp, %\segment:CAPCOMP_ANCHOR_RSP
    mov %\segment:CAPCOMP_ANCHOR_TOP, %rsp
    pushfq
    movq $\async, %\segment:CAPCOMP_ANCHOR_ASYNC
.endm

/* x87非使用のモジュールだけならレジスタスタックをそのまま残す。
 * XMMとMXCSRはFXSAVE64と同じ位置に置き、必要な時点で完全な状態を作る。
 * 非同期入口とsigreturnからの復帰は常に完全なフレームを使う。 */
.macro guest_fx op, mxcsr_op
    cmpq $0, CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_ASYNC(%r13)
    jne .Lfull_fx\@
    cmpb $0, CAPCOMP_CTX_FULL_FX(%r13)
    jne .Lfull_fx\@
    \mxcsr_op CAPCOMP_FX_MXCSR(%rsp)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        .ifc \op,fxsave64
            movdqa %xmm\n, CAPCOMP_FX_XMM+16*\n(%rsp)
        .else
            movdqa CAPCOMP_FX_XMM+16*\n(%rsp), %xmm\n
        .endif
    .endr
    jmp .Lfx_done\@
.Lfull_fx\@:
    \op (%rsp)
.Lfx_done\@:
.endm

.macro save_registers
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
    push %rax
    mov %rsp, %r12
    mov Registers_size+CAPCOMP_ANCHOR_CONTEXT(%r12), %r13
    mov Registers_size+CAPCOMP_ANCHOR_RSP(%r12), %rax
    mov %rax, CAPCOMP_CTX_GUEST_RSP(%r13)
    /* libcやIPCの補助処理がSSEを使っても、対象のx87/XMM状態を壊さないため。 */
    sub $Fx_state_size, %rsp
    guest_fx fxsave64, stmxcsr
    cld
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
    /* ゲストGS使用中も、元のred zoneには触れずに戻る。 */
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
    load_tls %rbx, CAPCOMP_CTX_GUEST_FS_SELECTOR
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
    mov %rax, CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_RSP(%r13)
    sub $8, %rsp
    load_tls %r13, CAPCOMP_CTX_GUEST_FS_SELECTOR
    add $8, %rsp
    lea CAPCOMP_CTX_STACK_END-Fx_state_size-Registers_size(%r13), %rsp
    fxrstor64 (%rsp)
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

/* 配列を受け取るラッパでは、rsi の上書き前に第6引数を読む。 */
.Lvector:
    endbr64
    mov 40(%rsi), %r9
    mov 8(%rsi), %rsi
    jmp capcomp_gs_entry
.pushsection .data.rel.ro,"aw"
.balign 8
.globl capcomp_ibt_vector
capcomp_ibt_vector:
    .quad .Lvector
.globl capcomp_ibt_saved_arg
capcomp_ibt_saved_arg:
.popsection

/* push imm8 / pop rax と直前の退避を再現する。 */
.set nr, 0
.rept 128
.pushsection .data.rel.ro,"aw"
    .quad 1f
.popsection
1:  endbr64
    mov %rdi, %rbx
    mov $nr, %eax
    jmp capcomp_gs_entry
    .set nr, nr+1
.endr

.globl capcomp_gs_entry
capcomp_gs_entry:
    /* ゲストGSには触れない。FSを一時的にanchorへ向け、専用stackへ切り替える。 */
    movw capcomp_anchor_selector(%rip), %fs
    enter_stack fs, 0
    /* syscallで破棄されるr11に復帰先を保持する。0は64-bit FS、-1は切替不要。 */
    movzwl CAPCOMP_CTX_GUEST_FS_SELECTOR-CAPCOMP_CTX_STACK_END+8(%rsp), %r11d
    jmp .Lcheck_tid
.globl capcomp_entry
.type capcomp_entry,@function
capcomp_entry:
    /* GSがanchorならゲストFSのままPID/TIDを返せる。 */
    enter_stack gs, 0
    mov $-1, %r11d
.Lcheck_tid:
    /* 通知・停止・終了待ちで値が0なら、配送と後始末のある通常経路を必ず通す。 */
    cmpq $Linux_gettid, %rax
    jne .Lcheck_pid
    mov CAPCOMP_ANCHOR_TID+8(%rsp), %rcx
    test %rcx, %rcx
    jz .Ldispatch
    incq CAPCOMP_ANCHOR_CACHED_TIDS+8(%rsp)
    jmp .Lcached_id
.Lcheck_pid:
    cmpq $Linux_getpid, %rax
    jne .Ldispatch
    mov CAPCOMP_ANCHOR_PID+8(%rsp), %rcx
    test %rcx, %rcx
    jz .Ldispatch
    /* 統計はThread専用領域へ貯め、通常経路で集計する。共有counterのlockを持ち込まない。 */
    incq CAPCOMP_ANCHOR_CACHED_CALLS+8(%rsp)
.Lcached_id:
    mov %rcx, %rax
    test %r11d, %r11d
    js .Lcached_return
    jz .Lcached_fs
    mov %r11w, %fs
.Lcached_return:
    mov (%rsp), %r11
    popfq
    mov CAPCOMP_ANCHOR_RSP(%rsp), %rsp
    mov (%rsp), %rcx
    ret
.Lcached_fs:
    /* 64-bit FSもIDキャッシュを使える。native TLSやdispatcherを経由せず復帰する。 */
    save_registers
    jmp .Lrestore_fs
.Ldispatch:
    save_registers
    /* レジスタとフラグの保存後、TLSに依存するC++へ入る前に基点を戻す。 */
    load_tls %r13, CAPCOMP_CTX_NATIVE_FS_SELECTOR, 1
    mov %r12, %rdi
    mov CAPCOMP_CTX_THREAD(%r13), %rsi
    cmpq $0, CAPCOMP_CTX_STACK_END+CAPCOMP_ANCHOR_ASYNC(%r13)
    jne .Lasync_call
    call capcomp_l4_dispatch
    jmp .Ldispatch_return
.Lasync_call:
    call capcomp_l4_async
.Ldispatch_return:
    mov %rax, (%r12)
.Lrestore_fs:
    /* ARCH_SET_FSが更新した新しい基点も、ゲストへの復帰時にだけ適用する。 */
    load_tls %r13, CAPCOMP_CTX_GUEST_FS_SELECTOR
    guest_fx fxrstor64, ldmxcsr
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
    movw capcomp_anchor_selector(%rip), %fs
    enter_stack fs, 1
    jmp .Ldispatch
.globl capcomp_async_entry
.type capcomp_async_entry,@function
capcomp_async_entry:
    /* ex_regsはIPだけを変更した。flagsやguest stackへ触れる前に全状態を専用領域へ移す。 */
    enter_stack gs, 1
    jmp .Ldispatch
.size capcomp_async_entry, .-capcomp_async_entry

.globl capcomp_finish
.type capcomp_finish,@function
capcomp_finish:
    mov %rdi, %rax
    fxrstor64 CAPCOMP_CTX_NATIVE_FX(%rsi)
    mov CAPCOMP_CTX_NATIVE_RSP(%rsi), %rsp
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
    movw capcomp_anchor_selector(%rip), %fs
    mov %fs:CAPCOMP_ANCHOR_CONTEXT, %r13
    jmp .Labort
.globl capcomp_abort
.type capcomp_abort,@function
capcomp_abort:
    /* ゲスト実行中からだけ移される。破棄するguestスタックやguest TLSでC++を呼ばない。 */
    mov %gs:CAPCOMP_ANCHOR_CONTEXT, %r13
.Labort:
    cld
    lea CAPCOMP_CTX_STACK_END(%r13), %rsp
    load_tls %r13, CAPCOMP_CTX_NATIVE_FS_SELECTOR, 1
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
