/* Suite 4 CALL_ENTER: bound the frozen ancestor projection depth. */
	.include "security_hook_v4_asm.inc"
	.section .text
	.globl security_hook_callback_topology_guard
	.type security_hook_callback_topology_guard, @function
security_hook_callback_topology_guard:
	TXP_S4_VALIDATE_CARRIERS .Labi_fault
	TXP_S4_LOAD_PAYLOAD t2, t3, TXP_S4_EVENT_CALL_ENTER, TXP_S4_CALL_ENTER_PAYLOAD_SIZE, .Ldeny
	lw	t0, TXP_S4_CALL_ENTER_ANCESTOR_COUNT(t2)
	li	t1, TXPLANE_MAX_CALLBACK_ANCESTORS
	bltu	t1, t0, .Ldeny
	TXP_S4_RETURN_ALLOW
.Ldeny:
	TXP_S4_RETURN_DENY TXP_S4_ERROR_POLICY_DENIED
.Labi_fault:
	TXP_S4_RETURN_ABI_FAULT
