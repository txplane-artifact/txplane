/* T7 negative fixture: returns a non-canonical hook decision/status. */
	.section .text
	.globl security_hook_invalid_decision
	.type security_hook_invalid_decision, @function
security_hook_invalid_decision:
	addi	a0, zero, 2
	jalr	zero, ra, 0
