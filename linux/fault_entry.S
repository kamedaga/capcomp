    .text
    .globl capcomp_fault_entry
    .hidden capcomp_fault_entry
    .type capcomp_fault_entry,@function
capcomp_fault_entry:
    // The fault may be a first touch of the guest stack itself.
    cld
    mov 8(%rdi),%rsp
    call capcomp_resolve_fault
    ud2
    .size capcomp_fault_entry,.-capcomp_fault_entry
    .section .note.GNU-stack,"",@progbits
