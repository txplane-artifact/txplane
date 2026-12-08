/* Controlled counterfactual: writable Frame child while retaining its parent.
 * It is a real POLICY output, not a fabricated kernel termination. */
.option norvc
.section .text
.globl policy_entry
.type policy_entry, @function
policy_entry:
    li t0, 3
    sw t0, 0(a1)
    sw zero, 4(a1)
    li t0, 1
    sw t0, 8(a1)
    li a0, 0
    ret
