/* Suite 4 CALL_ENTER: enforce projected PUBLIC/ROOT_ONLY entry visibility. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_entry_form_guard
	.type security_hook_entry_form_guard, @function
security_hook_entry_form_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_CALL_ENTER, TXP_S4_CALL_ENTER_PAYLOAD_SIZE, .Ldeny
	lw	t0, TXP_S4_CALL_ENTER_ENTRY_VISIBILITY(t2)
	li	t1, TXP_S4_ENTRY_VISIBILITY_PUBLIC
	beq	t0, t1, .Lallow
	li	t1, TXP_S4_ENTRY_VISIBILITY_ROOT_ONLY
	bne	t0, t1, .Ldeny
	lw	t0, TXP_S4_CALL_ENTER_ANCESTOR_COUNT(t2)
	bne	t0, zero, .Ldeny
.Lallow:
	TXP_S4_RETURN_ALLOW
.Ldeny:
	# CALLER_SET needs a checked caller-set projection; deny until it is added.
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
