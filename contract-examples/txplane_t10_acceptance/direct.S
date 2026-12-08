/* FUNCTION export: forward only the current KCALL's user byte buffers. */
.option norvc
.section .text
.global direct_entry
direct_entry:
    /* The actual call length establishes USER address provenance. A declared maximum cannot replace path facts.
     * Construct negative cases such as capacity 31 after validation and exercise the actual Host service boundary. */
    li t1, 4
    bltu a1, t1, invalid_input
    li t1, 32
    bltu a3, t1, invalid_input
    lbu t0, 0(a0)
    addi a0, a0, 1
    li a1, 3
    li a7, 0x83000001 /* HCALL_COMPUTE_SHA256 */
    li t1, 1
    beq t0, t1, capacity_error
    li t1, 2
    beq t0, t1, outside
    li t1, 3
    beq t0, t1, overlap
    li t1, 5
    beq t0, t1, ledger
    li t1, 6
    beq t0, t1, object
    li t1, 7
    beq t0, t1, terminal
    j invoke
capacity_error:
    li a3, 31
    j invoke
outside:
    addi a2, a2, 1
    j invoke
overlap:
    mv a0, a2
    j invoke
ledger:
    li a7, 0x82000001 /* STATE_IMPORT_TX */
    j invoke
object:
    li a7, 0x81000001 /* MEMORY_BATCH cannot write a user output range */
    j invoke
terminal:
    li a7, 0x84000001 /* EFFECT_STAGE */
invoke:
    ecall
    beqz a0, done
    /* Expected service errors return no bytes; the caller verifies canaries. */
    li a0, 0
    li a1, 0
done:
    ret
invalid_input:
    li a0, 0
    li a1, 0
    ret
