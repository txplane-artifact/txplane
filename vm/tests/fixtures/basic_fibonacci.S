/* Deployment verifier fixture. Return F(12) as a four-byte little-endian
 * result using KCALL_RETURN. Execution cannot fall off the RX segment. */
.section .text
.globl _start
.hidden _start
_start:
    addi sp, sp, -16
    li   a1, 144
    li   a7, 2
    addi a0, sp, 12
    sw   a1, 12(sp)
    li   a1, 4
    li   a2, 0
    li   a3, 0
    ecall
1:  j    1b
