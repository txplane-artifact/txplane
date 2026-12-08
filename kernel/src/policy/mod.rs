// SPDX-License-Identifier: MPL-2.0

//! TxPlane kernel admission policy: L1 method A + L2 method C (check hooks).
//!
//! Security hook authority and failure boundaries: `docs/specification/kernel.md`.
//! The current Kernel specification is `docs/specification/kernel.md`.

pub mod hook;
pub mod module;
pub mod system;
pub(crate) mod type_authority;
