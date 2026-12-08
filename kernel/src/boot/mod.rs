// SPDX-License-Identifier: MPL-2.0

//! Guest kernel boot through `txplane::run` (import → CTT0 → Slot0 → USER).

mod entry_config;
pub(crate) mod oprs;
pub(crate) mod txplane;

pub use entry_config::{verify_kernel_entry_config_ssot, verify_txplane_geometry_seal};
