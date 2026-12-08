# Suite 4 Hook V4 assembly helpers. Layout values come only from the generated
# Rust ABI include; this file contains control-flow macros, not wire offsets.

	.include "generated/security_hook_abi_v4.inc"

	# Reject an invalid output/helper carrier as an ABI fault. The kernel also
	# validates these values; checking here keeps standalone module execution
	# fail-closed and makes the a2 requirement explicit.
	.macro TXP_S4_VALIDATE_CARRIERS fail
	beq	a0, zero, \fail
	beq	a1, zero, \fail
	beq	a2, zero, \fail
	lw	t0, TXP_S4_HELPER_V2_MAGIC(a2)
	li	t1, TXP_S4_HELPER_V2_MAGIC_VALUE
	bne	t0, t1, \fail
	lw	t0, TXP_S4_HELPER_V2_VERSION(a2)
	li	t1, TXP_S4_HELPER_V2_VERSION_VALUE
	bne	t0, t1, \fail
	lw	t0, TXP_S4_HELPER_V2_BYTE_LEN(a2)
	li	t1, TXP_S4_HELPER_V2_SIZE
	bne	t0, t1, \fail
	lw	t0, TXP_S4_HELPER_V2_FLAGS(a2)
	bne	t0, zero, \fail
	.endm

	# Resolve a typed payload and reject a wrong event or undersized fixed part.
	# payload_reg must not alias scratch_reg.
	.macro TXP_S4_LOAD_PAYLOAD payload_reg, scratch_reg, event, size, fail
	lw	\scratch_reg, TXP_S4_INPUT_EVENT_KIND(a0)
	li	\payload_reg, \event
	bne	\scratch_reg, \payload_reg, \fail
	lw	\scratch_reg, TXP_S4_INPUT_PAYLOAD_LENGTH(a0)
	li	\payload_reg, \size
	bltu	\scratch_reg, \payload_reg, \fail
	lw	\payload_reg, TXP_S4_INPUT_PAYLOAD_OFFSET(a0)
	add	\payload_reg, a0, \payload_reg
	.endm

	.macro TXP_S4_RETURN_ALLOW
	li	t0, TXP_S4_DECISION_ALLOW
	sw	t0, TXP_S4_OUTPUT_DECISION(a1)
	sw	zero, TXP_S4_OUTPUT_ERROR_CODE(a1)
	li	a0, 0
	jalr	zero, ra, 0
	.endm

	.macro TXP_S4_RETURN_DENY error
	li	t0, TXP_S4_DECISION_DENY
	sw	t0, TXP_S4_OUTPUT_DECISION(a1)
	li	t0, \error
	sw	t0, TXP_S4_OUTPUT_ERROR_CODE(a1)
	li	a0, 0
	jalr	zero, ra, 0
	.endm

	.macro TXP_S4_RETURN_ABI_FAULT
	li	a0, 1
	jalr	zero, ra, 0
	.endm
