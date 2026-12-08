/* Suite 4 CALL_ENTER: constrain the first ABI-validated u32 argument. */
	.include "security_hook_v4_asm.inc"
	.ifdef TXPLANE_ARGUMENT_SELECTOR
	.section .rodata
.Lselector:
	.if TXPLANE_ARGUMENT_SELECTOR == 1
	.asciz "entryprobe"
	.asciz "guarded_value"
	.else
	.asciz "fib"
	.asciz "fib_boot_with_params"
	.endif
.Lselector_end:
	.endif
	.section .text
	.globl security_hook_argument_constraint_guard
	.type security_hook_argument_constraint_guard, @function
security_hook_argument_constraint_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_CALL_ENTER, TXP_S4_CALL_ENTER_PAYLOAD_SIZE, .Ldeny
	lw	t3, TXP_S4_CALL_ENTER_ARGUMENT_LENGTH(t2)
	li	t4, TXP_S4_WIRE_U32_SIZE
	.ifdef TXPLANE_ARGUMENT_SELECTOR
	lla	t5, .Lselector_end
	lla	t6, .Lselector
	sub	t5, t5, t6
	add	t4, t4, t5
	.endif
	bne	t3, t4, .Ldeny
	lw	t3, TXP_S4_CALL_ENTER_ARGUMENT_OFFSET(t2)
	beq	t3, zero, .Ldeny
	add	t3, a0, t3
	.ifdef TXPLANE_ARGUMENT_SELECTOR
	# Dynamic-entry selectors belong to this contract's argument ABI, not the
	# Security wire format. Match the complete declared selector; never guess
	# a version from the length or silently skip arbitrary strings.
	lla	t4, .Lselector
.Lselector_start:
.Lselector_next:
	lbu	t0, TXP_U32_BYTE_0(t3)
	lbu	t1, TXP_U32_BYTE_0(t4)
	bne	t0, t1, .Ldeny
	addi	t3, t3, 1
	addi	t4, t4, 1
	addi	t5, t5, -1
	bnez	t5, .Lselector_next
	.endif
	# The selector can leave the u32 unaligned.
	lbu	t0, TXP_U32_BYTE_0(t3)
	lbu	t4, TXP_U32_BYTE_1(t3)
	slli	t4, t4, 8
	or	t0, t0, t4
	lbu	t4, TXP_U32_BYTE_2(t3)
	slli	t4, t4, 16
	or	t0, t0, t4
	lbu	t4, TXP_U32_BYTE_3(t3)
	slli	t4, t4, 24
	or	t0, t0, t4
	li	t1, TXPLANE_ARGUMENT_MIN
	bltu	t0, t1, .Ldeny
	li	t1, TXPLANE_ARGUMENT_MAX
	bltu	t1, t0, .Ldeny
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
