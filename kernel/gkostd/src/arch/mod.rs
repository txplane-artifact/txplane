// SPDX-License-Identifier: MPL-2.0

//! RV32 arch support for the pool guest kernel.

#[cfg(target_arch = "riscv32")]
pub mod boot;

pub(crate) fn enable_cpu_features() {
    cpu::extension::init();
}

mod cpu {
    pub mod extension;
}
