/* Suite 4 KCALL_REQUEST: enforce KCallID and authoritative caller identity. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_kcall_caller_guard
	.type security_hook_kcall_caller_guard, @function
security_hook_kcall_caller_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_KCALL_REQUEST, TXP_S4_KCALL_PAYLOAD_SIZE, .Ldeny
	lw	t0, TXP_S4_KCALL_KCALL_ID(t2)
	li	t1, TXPLANE_ALLOWED_KCALL_ID
	bne	t0, t1, .Ldeny
	lw	t0, TXP_S4_KCALL_CALLER_DOMAIN_ID(t2)
	li	t1, TXPLANE_ALLOWED_CALLER_DOMAIN_ID
	bne	t0, t1, .Ldeny
	lw	t0, TXP_S4_KCALL_CALLER_CONTRACT_HANDLE(t2)
	beq	t0, zero, .Ldeny
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
