/* Suite 4 CALL_ENTER: reject a repeated <ContractHandle, EntryID>. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_no_reentry
	.type security_hook_no_reentry, @function
security_hook_no_reentry:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_CALL_ENTER, TXP_S4_CALL_ENTER_PAYLOAD_SIZE, .Ldeny
	lw	t3, TXP_S4_CALL_ENTER_ANCESTOR_COUNT(t2)
	li	t4, TXP_S4_CALL_ENTER_MAX_ANCESTORS
	bltu	t4, t3, .Ldeny
	beq	t3, zero, .Lallow
	lw	t4, TXP_S4_CALL_ENTER_CALLEE_CONTRACT_HANDLE(t2)
	lw	t5, TXP_S4_CALL_ENTER_ENTRY_ID(t2)
	lw	t6, TXP_S4_CALL_ENTER_ANCESTORS_OFFSET(t2)
	beq	t6, zero, .Ldeny
	add	t6, a0, t6
.Lloop:
	lw	t0, TXP_S4_CALL_ANCESTOR_ENTRY_CONTRACT_HANDLE(t6)
	bne	t0, t4, .Lnext
	lw	t0, TXP_S4_CALL_ANCESTOR_ENTRY_ID(t6)
	beq	t0, t5, .Ldeny
.Lnext:
	addi	t6, t6, TXP_S4_CALL_ANCESTOR_SIZE
	addi	t3, t3, -1
	bne	t3, zero, .Lloop
.Lallow:
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
