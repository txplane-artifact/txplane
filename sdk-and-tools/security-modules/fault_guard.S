/* Negative SECURITY V3 fixtures: well-formed modules, invalid execution. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_fault_guard
security_hook_fault_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	.if TXPLANE_FAULT_KIND == 1
	li	t0, 2
	sw	t0, TXP_S4_OUTPUT_DECISION(a1)
	sw	zero, TXP_S4_OUTPUT_ERROR_CODE(a1)
	li	a0, 0
	ret
	.elseif TXPLANE_FAULT_KIND == 2
	TXP_S4_RETURN_DENY 65535
	.elseif TXPLANE_FAULT_KIND == 3
	# The admitted stack budget is 512 bytes. Touch outside the private stack.
	li	t0, 65536
	sub	sp, sp, t0
	sw	zero, 0(sp)
	TXP_S4_RETURN_ALLOW
	.else
.Lspin:
	j	.Lspin
	.endif
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
