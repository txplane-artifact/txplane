/* Nested pool-native handler for mini-kernel prelink (T8 service demo).
 *
 * Host trampoline (riscv32_vm prelink/minikernel.rs):
 *   - guest ecall with a7 in 0xF20..0xF3E → save PC/SP, jump here
 *   - registers on entry: a7=pool op, a0/a1=args, a2/a3=ret or ty_args
 *
 * Exit: ecall a7=0xF1E (POOL_KCALL_HANDLER_RETURN), a0=status/length.
 */
    .section .rodata
msg_fresh_id:
    .ascii "kcall_handler: FreshId (a7=0xF26)\n"
    .set msg_fresh_id_len, . - msg_fresh_id
msg_unsupported:
    .ascii "kcall_handler: unsupported pool native\n"
    .set msg_unsupported_len, . - msg_unsupported

    .section .text.start
    .globl _start
_start:
    addi    sp, sp, -16
    sw      ra, 12(sp)
    mv      a0, a7
    mv      a1, a2
    mv      a2, a3
    jal     ra, dispatch
    li      a7, 0xF1E
    ecall
1:  j       1b

dispatch:
    addi    sp, sp, -16
    sw      ra, 12(sp)
    sw      a1, 8(sp)
    sw      a2, 4(sp)
    li      t0, 0xF26
    bne     a0, t0, .Lunsupported
    la      a0, msg_fresh_id
    li      a1, msg_fresh_id_len
    li      a7, 0xF00
    ecall
    lw      a1, 8(sp)
    lw      a2, 4(sp)
    beqz    a1, .Lfail
    li      t1, 32
    bltu    a2, t1, .Lfail
    li      t2, 'M'
    sb      t2, 0(a1)
    li      t2, 'K'
    sb      t2, 1(a1)
    li      t2, 30
    addi    t3, a1, 2
.Lzero:
    sb      zero, 0(t3)
    addi    t3, t3, 1
    addi    t2, t2, -1
    bgtz    t2, .Lzero
    li      a0, 32
    lw      ra, 12(sp)
    addi    sp, sp, 16
    ret

.Lunsupported:
    la      a0, msg_unsupported
    li      a1, msg_unsupported_len
    li      a7, 0xF00
    ecall
    lw      ra, 12(sp)
    addi    sp, sp, 16
    li      a0, -1
    ret

.Lfail:
    lw      ra, 12(sp)
    addi    sp, sp, 16
    li      a0, -1
    ret
