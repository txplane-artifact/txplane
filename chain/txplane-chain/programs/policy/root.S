/* A real user contract returning through the canonical KCALL_RETURN. */
.option norvc
.section .text
.globl _start
.type _start, @function
_start:
.if CROSS_DOMAIN
    /* Root includes a dynamic entry selector; the sole typed argument is
     * the trailing 24-byte ObjectValueSlotV1, followed by no scalar bytes. */
    add t0, a0, a1
    /* Selector strings are byte-sized; the typed payload need not be aligned. */
    lbu t1, -20(t0)            /* VIEW.word0 = GrantID, never ObjectID */
    lbu t2, -19(t0)
    slli t2, t2, 8
    or t1, t1, t2
    lbu t2, -18(t0)
    slli t2, t2, 16
    or t1, t1, t2
    lbu t2, -17(t0)
    slli t2, t2, 24
    or t0, t1, t2
    addi sp, sp, -32
    sw zero, 0(sp)             /* CallImportID 0 */
    li t1, 1
    sw t1, 4(sp)               /* OBJECT_VALUE_REQUEST */
    sw t0, 8(sp)
    sw t1, 12(sp)              /* requested READ */
    sw zero, 16(sp)
    sw zero, 20(sp)
    sw zero, 24(sp)
    mv a0, sp
    li a1, 28
    li a2, 0
    li a3, 0
    li a7, 1                   /* KCALL_CALL */
    ecall
    addi sp, sp, 32
.endif
    li a0, 0
    li a1, 0
    li a2, 0
    li a3, 0
    li a7, 2
    ecall
    unimp

/* Host-bound member runtime: zero-initialized and transaction-private. */
.section .data
.balign 4
.globl __txplane_member_runtime_v1
.type __txplane_member_runtime_v1, @object
__txplane_member_runtime_v1:
    .space 12
.size __txplane_member_runtime_v1, .-__txplane_member_runtime_v1
