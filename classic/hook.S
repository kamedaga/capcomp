/*
 * R = 元のコードが syscall (書き換え後は call *%rax) を実行する直前の rsp
 *
 * 入口でのスタック:
 *   R-0x08        : リターンアドレス (call *%rax が push したもの)
 *   R-0x88..R-0x08: red zone 保護のための隙間 (トランポリンの sub $0x80)
 *   rsp = R-0x88  : ここから下を自由に使える
 *
 * R の 16 バイトアラインは保証されていないので、
 * 「push の個数を数えて合わせる」のではなく and $-16 で絶対的にアラインする。
 */
.text
.globl asm_syscall_hook
.type asm_syscall_hook, @function
asm_syscall_hook:
    cmp $15, %rax
    je .Ldo_rt_sigreturn

    push %rbp                 # rsp = R-0x90
    mov  %rsp, %rbp           # rbp = R-0x90  → リターンアドレスは 0x88(%rbp)
    and  $-16, %rsp           # ここで rsp ≡ 0 (mod 16)。R が何であっても成り立つ

    push 0x88(%rbp)           # [1] リターンアドレスのコピー (red zone の外に置く)
    push %rdi                 # [2] arg1
    push %rsi                 # [3] arg2
    push %rdx                 # [4] arg3
    push %r10                 # [5] arg4
    push %r8                  # [6] arg5
    push %r9                  # [7] arg6

    mov  %r10, %rcx           # syscall の第4引数 r10 → C の第4引数 rcx
    push $0
    push 0x88(%rbp)
    push %rax                 # [8] 第7引数 sysno
                              # push 8 個 = 64 バイト → rsp ≡ 0 のまま call できる
    call c_syscall_hook       # 戻り値は rax に入る (= syscall の戻り値)

    add  $24, %rsp             # sysno, retaddr,  パディング を捨てる
    pop  %r9
    pop  %r8
    pop  %r10
    pop  %rdx
    pop  %rsi
    pop  %rdi
    pop  %rcx                 # リターンアドレスのコピー → rcx (本物の syscall と同じ)

    mov  %rbp, %rsp           # and で削った分も含めて元に戻す: rsp = R-0x90
    pop  %rbp                 # rsp = R-0x88
    add  $0x88, %rsp          # rsp = R
    jmp  *%rcx

.Ldo_rt_sigreturn:
    add $0x88, %rsp
    syscall
    ud2                       # 到達しない  

.size asm_syscall_hook, .-asm_syscall_hook
.section .note.GNU-stack,"",@progbits
