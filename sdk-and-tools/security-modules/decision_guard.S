/* Suite 4 Hook V4 decision fixture. Runtime config migration remains tracked. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_decision_guard
	.type security_hook_decision_guard, @function
security_hook_decision_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	li	t0, TXPLANE_DECISION_GUARD_RESULT
	beq	t0, zero, .Lallow
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Lallow:
	TXP_S4_RETURN_ALLOW
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
