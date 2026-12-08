// SPDX-License-Identifier: MPL-2.0

//! Fixed offsets shared by the Guest runtime and its Stable V1 mapping records.

/// Offset from the configured Kernel base to the ABI reservation.
pub const ABI_FROM_KERNEL: u32 = 0x0100_0000;
/// Offset of the immutable profile inside the ABI reservation.
pub const ACTIVE_PROFILE: u32 = 0x0004_0000;
/// Offset of the transaction input inside the ABI reservation.
pub const EXECUTION_INPUT: u32 = 0x0010_0000;
