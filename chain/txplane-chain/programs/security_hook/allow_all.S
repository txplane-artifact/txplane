/* T7 CALL_ENTER security module entry — unconditional ALLOW (`a0 = 0`).
 *
 * Packaged as an origin-zero RV32 ELF; riscv32_vm loads its PT_LOAD image.
 *   a0 = Security ABI V3 invocation header VA; ra → kernel trampoline.
 * Verdict: `a0 == 0` → ALLOW, non-zero → DENY.
 *
 * CALL_ENTER uses `txplane_abi::suite::stable_v1::hook::CallEnterPayloadV2`.
 */
	.section .text
	.globl security_hook_allow_all
	.type security_hook_allow_all, @function
security_hook_allow_all:
	addi	a0, zero, 0
	jalr	zero, ra, 0
