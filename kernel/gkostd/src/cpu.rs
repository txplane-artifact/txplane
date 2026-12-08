// SPDX-License-Identifier: MPL-2.0

//! Guest CPU terminal primitives.

/// Stops execution through the VM-owned KernelFault path.
///
/// Selector zero is deliberately outside the Kernel HCALL registry. The VM
/// consumes the diagnostic registers and never returns to this function.
#[inline(never)]
// SAFETY: Stable symbol used by the linked terminal disassembly gate.
#[unsafe(no_mangle)]
pub fn kernel_fault(code: i32, reason: &'static str) -> ! {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (code, reason);
        panic!("kernel_fault is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    // SAFETY: This is the gkostd-owned terminal machine boundary. `a7=0` is
    // invalid in KERNEL mode and the VM guarantees a non-returning fault.
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a7") 0u32,
            in("a0") code as u32,
            in("a1") reason.as_ptr() as u32,
            in("a2") reason.len() as u32,
            options(noreturn, nostack),
        );
    }
}
