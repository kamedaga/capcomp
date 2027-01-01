// fork 後の例外 IPC と rt_sigreturn を Linux と同じ ELF で検証する。
// 先頭の NOP は syscall の直前で命令境界を確定させるために置く。
.macro linux_call number
    .fill 32,1,0x90
    mov $\number,%eax
    syscall
.endm

.global _start
_start:
    linux_call 57                // fork
    test %rax,%rax
    jz child
    js fail
    mov %rax,%rdi
    sub $16,%rsp
    mov %rsp,%rsi
    xor %edx,%edx
    xor %r10d,%r10d
    linux_call 61                // wait4
    test %rax,%rax
    js fail
    cmpl $0,(%rsp)
    jne fail
    jmp success

child:
    mov $5,%edi                  // SIGTRAP
    call install
    mov $4,%edi                  // SIGILL
    call install
    mov $8,%edi                  // SIGFPE
    call install
    int3
    cmpl $5,seen(%rip)
    jne fail
    ud2
    cmpl $4,seen(%rip)
    jne fail
    xor %ecx,%ecx
    div %ecx
    cmpl $8,seen(%rip)
    jne fail
    jmp success

install:
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    linux_call 13                // rt_sigaction
    test %rax,%rax
    jnz fail
    ret

// x86-64 ucontext の gregs は 40 バイト目から始まる。
.set rip_slot, 40 + 16*8
.set trap_slot, 40 + 20*8
handler:
    mov %edi,seen(%rip)
    cmp $5,%edi
    jne check_fault
    cmpq $3,trap_slot(%rdx)
    jne fail
    cmpl $128,8(%rsi)            // SI_KERNEL
    jne fail
    ret                          // int3 の RIP はすでに次の命令
check_fault:
    mov 16(%rsi),%rax            // si_addr
    cmp %rax,rip_slot(%rdx)
    jne fail
    cmp $4,%edi
    jne check_div
    cmpq $6,trap_slot(%rdx)
    jne fail
    cmpl $2,8(%rsi)              // ILL_ILLOPN
    jne fail
    jmp advance
check_div:
    cmpq $0,trap_slot(%rdx)
    jne fail
    cmpl $1,8(%rsi)              // FPE_INTDIV
    jne fail
advance:
    addq $2,rip_slot(%rdx)       // ud2 と div %ecx はともに 2 バイト
    ret
restore:
    linux_call 15                // rt_sigreturn
fail:
    mov $1,%edi
    jmp done
success:
    xor %edi,%edi
done:
    linux_call 60                // exit
.data
action: .quad handler,0x4000004,restore,0
seen: .long 0
