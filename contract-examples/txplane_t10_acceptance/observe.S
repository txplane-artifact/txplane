/* Real SECURITY ELF. Calls the Suite 5 inherited Helper V2 twice.
 * GK caches the actual HCALL across both calls and across module invocations.
 * No writable globals, no guest-provided ObjectID list, no synthetic evidence.
 */
.option norvc
.include "observe-layout.inc"
.ifndef OBSERVE_CAPACITY
.set OBSERVE_CAPACITY, OBSERVE_MAX_BYTES
.endif
.ifndef EXPECT_ERROR
.set EXPECT_ERROR, 0
.endif
.ifndef EXPECT_LENGTH_XOR
.set EXPECT_LENGTH_XOR, 0
.endif
.ifndef EXPECT_BITMAP_XOR
.set EXPECT_BITMAP_XOR, 0
.endif
.ifndef EXPECT_NO_WRITES
.set EXPECT_NO_WRITES, 0
.endif
/* Keep a tail canary even when every ABI candidate bit is in use. The
 * leading/trailing word guards and saved registers sit outside this buffer. */
.set OBSERVE_BUFFER_BYTES, ((OBSERVE_MAX_BYTES + 1 + 3) / 4) * 4
.set OBSERVE_TRAILING_GUARD, 4 + OBSERVE_BUFFER_BYTES
.set OBSERVE_FRAME_BYTES, ((OBSERVE_BUFFER_BYTES + 8 + 24 + 15) / 16) * 16
.section .text
.globl observe_entry
.type observe_entry, @function
observe_entry:
    addi sp, sp, -OBSERVE_FRAME_BYTES
    sw ra, OBSERVE_FRAME_BYTES-4(sp)
    sw s0, OBSERVE_FRAME_BYTES-8(sp)
    sw s1, OBSERVE_FRAME_BYTES-12(sp)
    sw s2, OBSERVE_FRAME_BYTES-16(sp)
    sw s3, OBSERVE_FRAME_BYTES-20(sp)
    sw s4, OBSERVE_FRAME_BYTES-24(sp)
    mv s0, a1
    lw s1, SECURITY_HELPER_OBSERVE_SLOT(a2)
    li t0, SELECTED_KERNEL_BASE
    add s1, s1, t0
.if !EXPECT_ERROR
    /* Derive expected output from the actual frozen effect material, never
     * from the helper's reported length or the bytes it happened to write.
     * This controlled fixture uses only LEDGER_UPDATE objects. In general,
     * object_material_count also includes non-candidates and is NOT the
     * helper's filtered observe count. */
    lw t0, INPUT_PAYLOAD_OFFSET(a0)
    add t0, a0, t0
    lw t0, EFFECT_MATERIAL_OFFSET(t0)
    add t0, a0, t0
    lw t1, EFFECT_OBJECT_COUNT_OFFSET(t0)
    li t2, OBSERVE_MAX_CANDIDATES
    bltu t2, t1, failed
    addi s3, t1, 7
    srli s3, s3, 3
    mv s4, t1               /* preserve count independently of helper output */
.if EXPECT_LENGTH_XOR
    li t0, EXPECT_LENGTH_XOR
    xor s3, s3, t0
.endif
.endif
    li s2, 2
again:
    addi t0, sp, 4
    li t1, OBSERVE_BUFFER_BYTES
    li t2, 0x5a
init_buffer:
    sb t2, 0(t0)
    addi t0, t0, 1
    addi t1, t1, -1
    bnez t1, init_buffer
    li t0, 0xa55a3cc3
    sw t0, 0(sp)
    sw t0, OBSERVE_TRAILING_GUARD(sp)
    addi a0, sp, 4
    li a1, OBSERVE_CAPACITY
    jalr ra, s1, 0
.if EXPECT_ERROR
    beqz a0, failed
.else
    bnez a0, failed
    bne a1, s3, failed
.endif
    li t0, 0                /* byte index, independent of returned length */
check_buffer:
    li t1, 0x5a             /* unused capacity and extra tail stay untouched */
.if !EXPECT_ERROR
    slli t2, t0, 3
    bgeu t2, s4, expected_byte
    sub t2, s4, t2
    li t3, 8
    bgeu t2, t3, full_byte
    li t1, 1
    sll t1, t1, t2           /* shift only 1..7 bits, never an RV32 word */
    addi t1, t1, -1
    andi t1, t1, 0x55
    j written_byte
full_byte:
    li t1, 0x55             /* even-indexed objects in canonical ID order */
written_byte:
.if EXPECT_NO_WRITES
    li t1, 0
.endif
expected_byte:
.if EXPECT_BITMAP_XOR
    bnez t0, compare_byte
    xori t1, t1, EXPECT_BITMAP_XOR
.endif
.endif
compare_byte:
    add t2, sp, t0
    lbu t2, 4(t2)
    bne t1, t2, failed
    addi t0, t0, 1
    li t1, OBSERVE_BUFFER_BYTES
    bltu t0, t1, check_buffer
    li t1, 0xa55a3cc3
    lw t0, 0(sp)
    bne t0, t1, failed
    lw t0, OBSERVE_TRAILING_GUARD(sp)
    bne t0, t1, failed
    addi s2, s2, -1
    bnez s2, again
    li a0, 0                 /* successful SECURITY module invocation */
    li t0, 1                 /* SecurityDecision::ALLOW */
    sw t0, 0(s0)
    sw zero, 4(s0)
    j done
failed:
    li a0, 1                 /* observable module ABI failure, never ALLOW */
done:
    lw s4, OBSERVE_FRAME_BYTES-24(sp)
    lw s3, OBSERVE_FRAME_BYTES-20(sp)
    lw s2, OBSERVE_FRAME_BYTES-16(sp)
    lw s1, OBSERVE_FRAME_BYTES-12(sp)
    lw s0, OBSERVE_FRAME_BYTES-8(sp)
    lw ra, OBSERVE_FRAME_BYTES-4(sp)
    addi sp, sp, OBSERVE_FRAME_BYTES
    ret
