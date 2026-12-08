// SPDX-License-Identifier: MPL-2.0

//! Fixed hook-helper entry trampolines owned by the gkOSTD machine boundary.

// The VM admits transitions from a SECURITY PIC only to these exact fixed
// trampolines. The Rust implementations are exported by the minikernel and
// linked by their stable ABI names below.
// `tail` uses AUIPC/JALR (caller-saved t1), preserving the module RA while
// reaching the private RX arena beyond JAL's range. Public offsets do not move.
#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    r#"
    .option push
    .option norvc

    .section .hook_helper.ref_len,"ax",@progbits
    .globl hook_helper_ref_len
    .type hook_helper_ref_len,@function
hook_helper_ref_len:
    tail hook_helper_ref_len_rust
    .size hook_helper_ref_len, .-hook_helper_ref_len

    .section .hook_helper.ref_read,"ax",@progbits
    .globl hook_helper_ref_read
    .type hook_helper_ref_read,@function
hook_helper_ref_read:
    tail hook_helper_ref_read_rust
    .size hook_helper_ref_read, .-hook_helper_ref_read

    .section .hook_helper.authority_lookup,"ax",@progbits
    .globl hook_helper_authority_lookup
    .type hook_helper_authority_lookup,@function
hook_helper_authority_lookup:
    tail hook_helper_authority_lookup_rust
    .size hook_helper_authority_lookup, .-hook_helper_authority_lookup

    .section .hook_helper.observe_effect_writes,"ax",@progbits
    .globl hook_helper_observe_effect_writes
    .type hook_helper_observe_effect_writes,@function
hook_helper_observe_effect_writes:
    tail hook_helper_observe_effect_writes_rust
    .size hook_helper_observe_effect_writes, .-hook_helper_observe_effect_writes

    .section .function_service.gate,"ax",@progbits
    .globl function_service_gate
    .type function_service_gate,@function
function_service_gate:
    j function_service_enter
    .size function_service_gate, .-function_service_gate
    .globl function_service_gate_v2
    .type function_service_gate_v2,@function
function_service_gate_v2:
    j function_service_enter_v2
    .size function_service_gate_v2, .-function_service_gate_v2
    # The two public FUNCTION gates must remain four bytes each. Keep their
    # machine bridges in the nearby entry page, then call the private Rust RX.
    .section .text.kernel_boundary,"ax",@progbits
    .type function_service_enter,@function
function_service_enter:
    la t0, FUNCTION_SERVICE_SAVED
    sw sp, 0(t0)
    sw ra, 4(t0)
    la t1, MODULE_SAVED_SP
    lw sp, 0(t1)
    sw sp, 8(t0)
    call function_service_call_rust
    la t0, FUNCTION_SERVICE_SAVED
    lw t2, 8(t0)
    la t1, MODULE_SAVED_SP
    sw t2, 0(t1)
    lw sp, 0(t0)
    lw ra, 4(t0)
    ret
    .size function_service_enter, .-function_service_enter
    .type function_service_enter_v2,@function
function_service_enter_v2:
    la t0, FUNCTION_SERVICE_SAVED
    sw sp, 0(t0)
    sw ra, 4(t0)
    la t1, MODULE_SAVED_SP
    lw sp, 0(t1)
    sw sp, 8(t0)
    call function_service_call_typed_rust
    la t0, FUNCTION_SERVICE_SAVED
    lw t2, 8(t0)
    la t1, MODULE_SAVED_SP
    sw t2, 0(t1)
    lw sp, 0(t0)
    lw ra, 4(t0)
    ret
    .size function_service_enter_v2, .-function_service_enter_v2
    .option pop
"#
);

// Machine-boundary storage; module code has no writable reference to it.
#[cfg(target_arch = "riscv32")]
#[unsafe(no_mangle)]
static mut FUNCTION_SERVICE_SAVED: [u32; 3] = [0; 3];

// Only C declares the private carrier. Keep these words aligned with
// kernel_abi::l2::{service_bindings,function_entries} (covered by the Coin matrix).
#[cfg(all(target_arch = "riscv32", feature = "coin-bound-imports"))]
core::arch::global_asm!(
    r#"
    .section .function_service.bindings_abi,"ax",@progbits
    .word 0x31424953, 2, 656, 2256
    .word 0x31424945, 2
"#
);
