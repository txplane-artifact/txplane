// SPDX-License-Identifier: MPL-2.0

//! RV32 SoftTrap entry, register snapshot, and CSR boundary.

/// User GPR snapshot taken before the Rust trap handler runs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftTrapUserGprs {
    pub sp: u32,
    pub gp: u32,
    pub tp: u32,
    pub ra: u32,
    pub a0: u32,
    pub a1: u32,
    pub a2: u32,
    pub a3: u32,
    pub a4: u32,
    pub a5: u32,
    pub a6: u32,
    pub a7: u32,
    pub callee_saved: [u32; 12],
    pub temps: [u32; 7],
}

#[unsafe(no_mangle)]
static mut SOFT_TRAP_USER_GPRS: SoftTrapUserGprs = SoftTrapUserGprs {
    sp: 0,
    gp: 0,
    tp: 0,
    ra: 0,
    a0: 0,
    a1: 0,
    a2: 0,
    a3: 0,
    a4: 0,
    a5: 0,
    a6: 0,
    a7: 0,
    callee_saved: [0; 12],
    temps: [0; 7],
};

#[unsafe(no_mangle)]
static mut SOFT_TRAP_RESUME_PC: u32 = 0;

#[unsafe(no_mangle)]
static mut ORCH_TRAP_A5_STASH: u32 = 0;

/// Copies the current assembly-owned snapshot.
pub fn snapshot() -> SoftTrapUserGprs {
    // SAFETY: The single guest hart reaches Rust only after entry assembly has
    // finished writing the complete record.
    unsafe { core::ptr::read_volatile(&raw const SOFT_TRAP_USER_GPRS) }
}

/// Replaces the snapshot from the interpreter-owned formal TrapRecord.
pub fn replace_snapshot(snapshot: SoftTrapUserGprs) {
    // SAFETY: Single-hart trap handling; no assembly reader runs concurrently.
    unsafe { core::ptr::write_volatile(&raw mut SOFT_TRAP_USER_GPRS, snapshot) }
}

pub fn set_resume_pc(pc: u32) {
    // SAFETY: Single-hart trap handling owns the resume word.
    unsafe { core::ptr::write_volatile(&raw mut SOFT_TRAP_RESUME_PC, pc) }
}

pub fn resume_pc() -> u32 {
    // SAFETY: Single-hart trap handling owns the resume word.
    unsafe { core::ptr::read_volatile(&raw const SOFT_TRAP_RESUME_PC) }
}

/// Reads `mcause` and `mepc` at the SoftTrap boundary.
#[inline(never)]
pub fn read_csrs() -> (u32, u32) {
    #[cfg(not(target_arch = "riscv32"))]
    {
        (0, 0)
    }
    #[cfg(target_arch = "riscv32")]
    {
        let mcause: u32;
        let mepc: u32;
        // SAFETY: This is the architecture-owned CSR read boundary.
        unsafe {
            core::arch::asm!(
                "csrr {mcause}, 0x342",
                "csrr {mepc}, 0x341",
                mcause = out(reg) mcause,
                mepc = out(reg) mepc,
                options(nomem, nostack),
            );
        }
        (mcause, mepc)
    }
}

#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    r#"
    .section .text.guest_kernel, "ax", @progbits
    .globl guest_kernel_ecall_entry
    .globl KERNEL_ENTRY
    .align 4
    .extern SOFT_TRAP_USER_GPRS
    .extern ORCH_TRAP_A5_STASH
    .extern boot_stack_top
    guest_kernel_ecall_entry:
    KERNEL_ENTRY:
        csrw mscratch, t6
        la t6, SOFT_TRAP_USER_GPRS
        sw t0, 96(t6)
        sw t1, 100(t6)
        sw t2, 104(t6)
        sw t3, 108(t6)
        sw t4, 112(t6)
        sw t5, 116(t6)
        csrr t0, mscratch
        sw t0, 120(t6)
        mv t0, sp
        mv t1, gp
        mv t2, tp
        sw t0, 0(t6)
        sw t1, 4(t6)
        sw t2, 8(t6)
        sw ra, 12(t6)
        sw a0, 16(t6)
        sw a1, 20(t6)
        sw a2, 24(t6)
        sw a3, 28(t6)
        sw a4, 32(t6)
        sw a5, 36(t6)
        la t4, ORCH_TRAP_A5_STASH
        sw a5, 0(t4)
        sw a6, 40(t6)
        sw a7, 44(t6)
        sw s0, 48(t6)
        sw s1, 52(t6)
        sw s2, 56(t6)
        sw s3, 60(t6)
        sw s4, 64(t6)
        sw s5, 68(t6)
        sw s6, 72(t6)
        sw s7, 76(t6)
        sw s8, 80(t6)
        sw s9, 84(t6)
        sw s10, 88(t6)
        sw s11, 92(t6)
        li t0, 0x40000000
        bltu sp, t0, 2f
        la sp, boot_stack_top
    2:
        addi gp, zero, 0
        addi tp, zero, 0
        call guest_soft_trap_rust_impl
    1:
        j 1b
    "#
);
