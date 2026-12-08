/* T7 CALL_ENTER security module entry — DENY when `grant_set_ref` > 20.
 *
 * Demo convention: host stamps `fib(n)` into
 * `CallEnterContext.grant_set_ref` (offset 44) before module entry.
 *
 * Verdict: `a0 == 0` → ALLOW, `a0 == 1` → DENY.
 */
	.section .text
	.globl security_hook_fib_n_max_20
	.type security_hook_fib_n_max_20, @function
security_hook_fib_n_max_20:
	lw	t0, 44(a0)
	li	t1, 20
	bltu	t1, t0, .Ldeny
	addi	a0, zero, 0
	jalr	zero, ra, 0
.Ldeny:
	addi	a0, zero, 1
	jalr	zero, ra, 0
