/* T7 negative fixture: moves SP outside the fixed security hook stack window. */
	.section .text
	.globl security_hook_stack_overflow
	.type security_hook_stack_overflow, @function
security_hook_stack_overflow:
	li	t0, -4096
	add	sp, sp, t0
	addi	a0, zero, 0
	jalr	zero, ra, 0
