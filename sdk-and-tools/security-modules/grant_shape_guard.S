/* Suite 4 CALL_ENTER: enforce exact proposed Grant cardinality and presence. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_grant_shape_guard
	.type security_hook_grant_shape_guard, @function
security_hook_grant_shape_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_CALL_ENTER, TXP_S4_CALL_ENTER_PAYLOAD_SIZE, .Ldeny
	lw	t0, TXP_S4_CALL_ENTER_PROPOSED_GRANT_COUNT(t2)
	li	t1, TXPLANE_EXPECTED_GRANT_COUNT
	bne	t0, t1, .Ldeny
	lw	t2, TXP_S4_CALL_ENTER_PROPOSED_GRANTS_OFFSET(t2)
	beq	t1, zero, .Lexpect_empty
	beq	t2, zero, .Ldeny
	j	.Lallow
.Lexpect_empty:
	bne	t2, zero, .Ldeny
.Lallow:
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
