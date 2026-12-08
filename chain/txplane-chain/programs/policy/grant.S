/* Suite 4 GrantPolicyInputV1 -> GrantPolicyOutputV1. No writable globals.
 * MODE 0: allow READ; 1: deny; 2: illegally escalate READ to READ|WRITE.
 * Check source kind and the canonical empty config supplied by GK.
 */
.option norvc
.section .text
.globl policy_entry
.type policy_entry, @function
policy_entry:
    lw t0, 24(a0)               /* requested_rights */
    li t1, 1
    bne t0, t1, deny
    lw t0, 44(a0)               /* config_ptr */
    lw t2, 48(a0)               /* config_len */
    bnez t0, deny
    bnez t2, deny
    lw t0, 0(a0)                /* root = 2; existing Grant = 1 */
    li t2, 2
    beq t0, t2, root
    bne t0, t1, deny
    li t0, 1                   /* ParentKeep */
    j output
root:
    li t0, 0                   /* ParentNone */
output:
.if MODE == 1
    j deny
.endif
.if MODE == 2
    li t1, 3                   /* deliberately violates rights ceiling */
.endif
    sw t1, 0(a1)
    sw zero, 4(a1)             /* ReceiverFrame */
    sw t0, 8(a1)
    li a0, 0
    ret
deny:
    li a0, 1
    ret
