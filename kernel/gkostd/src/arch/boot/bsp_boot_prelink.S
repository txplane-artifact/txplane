/* SPDX-License-Identifier: MPL-2.0 */
/* Flat boot for TxPlane prelink (no satp; IMStandardIsaConfig has no standard CSR path). */
/* Boot stack size is frozen at 0x1000 and checked by `check-kernel-layout.sh`. */
/* `mtvec` → `guest_kernel_ecall_entry` @ POOL_KERNEL_BASE+0x2000 (T2-ASP). */
/* T1-B1: SoftTrap entry (not this _start) resets gp/tp=0 after saving user GPRs.
 * Boot first enter: resume_boot_user / context_from_new_slot also forces gp/tp=0
 * (host-stamped gp/tp args are ignored; no boot-root "keep host gp" path). */

.section ".boot", "ax", @progbits
.global _start
.option push
.option norvc
.extern guest_kernel_ecall_entry
_start:
    la     sp, boot_stack_top
    la     t0, guest_kernel_ecall_entry
    csrw   mtvec, t0
    la     t0, riscv_boot
    jalr   zero, t0, 0
.option pop

.section ".boot.stack", "aw", @nobits
.balign 16
.global boot_stack_bottom
boot_stack_bottom:
    .skip {kernel_stack_bytes}
.global boot_stack_top
boot_stack_top:
