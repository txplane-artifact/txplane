/* Stable KCALL_REQUEST: event type 3 carries a nonzero u32 recipient + amount.
 * Other event types (including runtime print) retain their own schemas. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_event_schema_guard
	.type security_hook_event_schema_guard, @function
security_hook_event_schema_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_KCALL_REQUEST, TXP_S4_KCALL_PAYLOAD_SIZE, .Ldeny
	lw	t0, TXP_S4_KCALL_KCALL_ID(t2)
	li	t1, TXP_S4_KCALL_EVENT
	bne	t0, t1, .Ldeny
	lw	t0, TXP_S4_KCALL_INPUT_LENGTH(t2)
	li	t1, TXP_EVENT_SIZE
	bltu	t0, t1, .Ldeny
	lw	t3, TXP_S4_KCALL_INPUT_OFFSET(t2)
	beq	t3, zero, .Ldeny
	add	t3, a0, t3
	lw	t4, TXP_EVENT_EVENT_TYPE(t3)
	li	t5, 3
	bne	t4, t5, .Lallow
	lw	t4, TXP_EVENT_PAYLOAD_LEN(t3)
	li	t5, 8
	bne	t4, t5, .Ldeny
	lw	t4, TXP_EVENT_TOPICS_LEN(t3)
	# Checked subtraction proves the payload lies within the validated input.
	sub	t0, t0, t1
	bltu	t0, t4, .Ldeny
	sub	t0, t0, t4
	bne	t0, t5, .Ldeny
	add	t3, t3, t1
	add	t3, t3, t4
	# topics can make the payload unaligned; never use lw here.
	lbu	t0, TXP_U32_BYTE_0(t3)
	lbu	t1, TXP_U32_BYTE_1(t3)
	or	t0, t0, t1
	lbu	t1, TXP_U32_BYTE_2(t3)
	or	t0, t0, t1
	lbu	t1, TXP_U32_BYTE_3(t3)
	or	t0, t0, t1
	beq	t0, zero, .Ldeny
.Lallow:
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
