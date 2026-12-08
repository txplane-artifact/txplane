// SPDX-License-Identifier: MPL-2.0

//! Access to the optional Pool floor device. Only its staging registers can
//! be written separately. A control write and its status read stay together.

pub const CONTROL_CSR: u32 = 0x7c2;
pub const STATUS_CSR: u32 = 0x7c7;

#[repr(u32)]
#[derive(Clone, Copy)]
pub enum Operand {
    Pid = 0x7c3,
    RangeStart = 0x7c4,
    RangeEnd = 0x7c5,
    Permissions = 0x7c6,
}

impl Operand {
    #[inline(always)]
    pub fn stage(self, value: u32) {
        #[cfg(target_arch = "riscv32")]
        match self {
            Self::Pid => write::<{ Self::Pid as u32 }>(value),
            Self::RangeStart => write::<{ Self::RangeStart as u32 }>(value),
            Self::RangeEnd => write::<{ Self::RangeEnd as u32 }>(value),
            Self::Permissions => write::<{ Self::Permissions as u32 }>(value),
        }
        #[cfg(not(target_arch = "riscv32"))]
        let _ = (self, value);
    }
}

// The immediate is selected exclusively by this device's register definitions.
#[cfg(target_arch = "riscv32")]
#[inline(always)]
fn write<const CSR: u32>(value: u32) {
    // SAFETY: the interpreter owns this fixed Pool CSR and validates the operation.
    unsafe {
        core::arch::asm!("csrw {csr}, {value}", csr = const CSR, value = in(reg) value,
            options(nomem, nostack));
    }
}

/// Commits the staged operands and reads the VM status. Native builds report ENOSYS.
#[inline(always)]
pub fn commit(control: u32) -> u32 {
    #[cfg(target_arch = "riscv32")]
    {
        write::<CONTROL_CSR>(control);
        let status: u32;
        // SAFETY: the fixed status CSR is read using the guest's CSRRW encoding.
        unsafe {
            core::arch::asm!("csrrw {status}, {csr}, zero", status = out(reg) status,
                csr = const STATUS_CSR, options(nomem, nostack));
        }
        status
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = control;
        (-38_i32) as u32
    }
}
