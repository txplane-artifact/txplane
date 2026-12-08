/* SPDX-License-Identifier: MPL-2.0 */
/* TxPlane guest kernel linked at the active FC00 profile (KernelReserve=64MiB).
 * See docs/kernel-address-space-layouts.md for the complete 4 GiB map. */

ENTRY(_start)
OUTPUT_ARCH(riscv)
OUTPUT_FORMAT("elf32-littleriscv", "elf32-littleriscv", "elf32-littleriscv")

/* T1-B2 / G8 SSOT — must match abi_boot_common::gate:
 *   GATE_DEFAULT_ENTRY_PC  = POOL_KERNEL_BASE + 0x2000
 *   GATE_DEFAULT_STACK_TOP = POOL_KERNEL_BASE + 0xe40000  (boot_stack_top)
 * Boot, stack and entry use separate pages so no PT_LOAD is both W and X. */
INCLUDE kernel_layout.ld

PHDRS
{
    boot         PT_LOAD FLAGS(5); /* R E */
    stack        PT_LOAD FLAGS(6); /* R W */
    entry        PT_LOAD FLAGS(5); /* fixed machine entry R E */
    hook_helpers PT_LOAD FLAGS(5); /* R E */
    call_pin     PT_LOAD FLAGS(6); /* R W */
    data         PT_LOAD FLAGS(6); /* R W */
    rodata       PT_LOAD FLAGS(4); /* R   */
    text         PT_LOAD FLAGS(5); /* ordinary private implementation R E */
    capacity     PT_LOAD FLAGS(6); /* demand-backed authority/facts, R W */
}

SECTIONS
{
    /* Capacity is a virtual bound. Keep all-zero authority/facts out of the
     * file-backed mutable template; the loader materializes only written pages. */
    .capacity_state (POOL_KERNEL_BASE + 0x90000) (NOLOAD) : {
        KEEP(*(.capacity_state))
    } :capacity
    ASSERT(SIZEOF(.capacity_state) <= 0x70000, "capacity state overlaps CALL-private window")
    . = POOL_KERNEL_BASE;

    __kernel_start = .;

    .boot : {
        KEEP(*(.boot))
    } :boot
    ASSERT(. <= GUEST_KERNEL_STACK_BASE, "boot code exceeds RX page")

    . = GUEST_KERNEL_STACK_BASE;
    .boot.stack (NOLOAD) : {
        __boot_stack_bottom = .;
        KEEP(*(.boot.stack))
        __boot_stack_top = .;
    } :stack
    ASSERT(__boot_stack_bottom == GUEST_KERNEL_STACK_BASE, "boot stack base drift")
    ASSERT(__boot_stack_top == GUEST_KERNEL_STACK_TOP, "boot stack size/top drift")

    /* SoftTrap @ POOL_KERNEL_BASE+0x2000. */
    . = GUEST_KERNEL_ENTRY;

    .text.guest_kernel : {
        KEEP(*(.text.guest_kernel))
        PROVIDE(__kernel_entry = .);
        /* Small gkOSTD service bridges stay near their frozen four-byte
         * FUNCTION gates. Ordinary Rust code is not part of this page. */
        KEEP(*(.text.kernel_boundary))
    } :entry
    ASSERT(. <= GUEST_KERNEL_ENTRY + 0x1000, "machine entry exceeds its RX page")

    /* P4 SECURITY helper gates.  The VM admits a module→kernel transition only
     * at these frozen PCs; each tiny trampoline jumps into trusted Rust
     * and returns to the VM-captured module RA. */
    . = POOL_KERNEL_BASE + 0x40000;
    .hook_helper.ref_len : {
        KEEP(*(.hook_helper.ref_len))
    } :hook_helpers
    ASSERT(. <= POOL_KERNEL_BASE + 0x40040, "ref_len helper exceeds slot")
    . = POOL_KERNEL_BASE + 0x40040;
    .hook_helper.ref_read : {
        KEEP(*(.hook_helper.ref_read))
    } :hook_helpers
    ASSERT(. <= POOL_KERNEL_BASE + 0x40080, "ref_read helper exceeds slot")
    . = POOL_KERNEL_BASE + 0x40080;
    .hook_helper.authority_lookup : {
        KEEP(*(.hook_helper.authority_lookup))
    } :hook_helpers
    ASSERT(. <= POOL_KERNEL_BASE + 0x400C0, "authority helper exceeds slot")
    . = POOL_KERNEL_BASE + 0x400C0;
    .hook_helper.observe_effect_writes : {
        KEEP(*(.hook_helper.observe_effect_writes))
    } :hook_helpers
    ASSERT(. <= POOL_KERNEL_BASE + 0x400E0, "observe helper exceeds slot")
    . = POOL_KERNEL_BASE + 0x400E0;
    .function_service.gate : {
        KEEP(*(.function_service.gate))
        KEEP(*(.function_service.bindings_abi))
    } :hook_helpers
    ASSERT(. <= POOL_KERNEL_BASE + 0x40100, "FUNCTION service gate exceeds slot")

    /* Kernel-private CALL candidate bytes.  Keep the full frozen argument
     * capacity out of ordinary .data so instrumentation cannot grow across
     * the fixed SECURITY helper PCs above.  This region is never USER-mapped. */
    . = POOL_KERNEL_BASE + 0x100000;
    .call_pin : {
        KEEP(*(.call_pin))
    } :call_pin
    ASSERT(. <= POOL_KERNEL_BASE + 0x105000, "CALL pin buffer overlaps facts scratch")

    /* One-shot typed CALL_ENTER input. The address is implementation-private;
     * modules receive it in a0 and Host tests only observe it read-only. */
    . = POOL_KERNEL_BASE + 0x105000;
    .call_facts : {
        KEEP(*(.call_facts))
    } :call_pin
    ASSERT(. <= POOL_KERNEL_BASE + 0x10f000, "CALL facts scratch overlaps KCALL facts")

    /* One-shot typed KCALL_REQUEST input. Kept separate so Host E3 tests can
     * prove the handler does not run before the Profile-owned hook chain. */
    . = POOL_KERNEL_BASE + 0x10f000;
    .kcall_facts : {
        KEEP(*(.kcall_facts))
    } :call_pin
    ASSERT(. <= POOL_KERNEL_BASE + 0x110000, "KCALL facts scratch exceeds private window")

    /* Ordinary mutable kernel state follows the fixed helper and CALL-private
     * windows. Keeping it here prevents feature-dependent RX/RO growth from
     * shifting .data across the frozen helper PCs. */
    /* KCALL scratch can live in demand-backed .capacity_state, leaving its
     * legacy section empty. Keep ordinary mutable state at its fixed base. */
    . = POOL_KERNEL_BASE + 0x110000;
    .data : {
        *(.data .data.* .sdata .sdata.*)
        __cpu_local_start = .;
        KEEP(*(SORT(.cpu_local)))
        __cpu_local_end = .;
        __sinit_array = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __einit_array = .;
        __bss = .;
    } :data
    /* Zero initialization is a memory extent, not ELF payload. Keep the same
     * RW PT_LOAD and addresses; the loader zero-fills p_memsz - p_filesz. */
    .bss __bss (NOLOAD) : {
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        __bss_end = .;
    } :data
    ASSERT(. <= POOL_KERNEL_BASE + 0x600000, "kernel mutable state exceeds reserved window")

    /* General constants can grow independently of the frozen helper PCs.
     * Keep them in their own R/NX segment after mutable state, without moving
     * boot, helper, CALL-private or mutable-state reservation addresses. */
    . = ALIGN(0x1000);
    .rodata : { KEEP(*(.rodata.txplane_diagnostics)) *(.rodata .rodata.*) } :rodata
    .txplane.security_abi : { KEEP(*(.txplane.security_abi)) } :rodata
    .txplane.builtin_security_exports : { KEEP(*(.txplane.builtin_security_exports)) } :rodata
    .txplane.builtin_security_errors : { KEEP(*(.txplane.builtin_security_errors)) } :rodata
    ASSERT(. <= POOL_KERNEL_BASE + 0x700000, "kernel constants exceed reserved window")

    /* One private RX arena for all Rust implementations, including SECURITY,
     * Coin and optional observers. Its 7 MiB bound is virtual capacity, not
     * padding: only actual .text bytes belong to this separate PT_LOAD.
     * No function-name routing and no segment spanning the fixed helper/data
     * windows. Public PCs, writable reservations and Layout V2 stay unchanged. */
    . = POOL_KERNEL_BASE + 0x700000;
    .text : {
        *(.text .text.*)
        PROVIDE(__etext = .);
    } :text
    ASSERT(. <= GUEST_KERNEL_STACK_BASE, "private kernel text overlaps boot stack")
    __kernel_end = MAX(., ADDR(.capacity_state) + SIZEOF(.capacity_state));
}
