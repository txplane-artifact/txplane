#![no_std]
#![no_main]
extern crate alloc;

mod instruction {
    /// Mini-kernel reserved window (~`0x10000`), below the user mapping.
    /// Guest contracts load at `0x7000_0000`; this low range is reserved for kernel.
    const KERNEL_RESERVED_VA: u32 = 0x0001_0000;

    /// Privileged CSR: publish-time `E-ISA-003` (RV32I allows `ecall` only).
    #[allow(dead_code)]
    #[inline(never)]
    fn illegal_csrrw_mcause() {
        #[cfg(target_arch = "riscv32")]
        unsafe {
            core::arch::asm!("csrrw a0, mcause, a1", options(nomem, nostack));
        }
    }

    /// Jump to a VM-reserved low kernel address.
    ///
    /// `lui`+`jalr` is legal RV32I, so ISA checks will not catch it. Publish-time
    /// CFI (`E-CFI-003`) must reject the statically-resolved absolute target
    /// inside `[0, 0x7000_0000)`.
    #[inline(never)]
    fn illegal_jump_kernel_reserved() {
        #[cfg(target_arch = "riscv32")]
        unsafe {
            core::arch::asm!(
                "lui t0, {hi}",
                "jalr x0, t0, 0",
                hi = const KERNEL_RESERVED_VA >> 12,
                out("t0") _,
                options(nomem, nostack),
            );
        }
    }

    /// Direct `PrelinkRustCall` ABI v1 entry.
    ///
    /// The `lui`+`jalr` sequence stays in the ELF so deploy verification can
    /// reject it (`E-CFI-003`) before any VM execution.
    #[txplane_runtime::entry(module = instruction)]
    // The current on-chain Prelink ABI v1 accepts u32 business arguments;
    // this selector is intentionally unused by the negative fixture.
    fn boot_test(_mode: u32) {
        txplane_runtime::println!("In boot_test");
        illegal_jump_kernel_reserved();
        illegal_csrrw_mcause();
        txplane_runtime::println!("return from boot_test");
    }

    txplane_runtime::txplane_domain_entry!(
        module = "instruction",
        entries {
            0 => boot_test(u32),
        }
    );
}
