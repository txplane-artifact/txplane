/* T7 negative fixture: returns an out-of-range security hook status code. */
	.section .text
	.globl security_hook_invalid_error_code
	.type security_hook_invalid_error_code, @function
security_hook_invalid_error_code:
	li	a0, 65535
	jalr	zero, ra, 0
