//! SoftTrap **unified entry** (asm @ `0x2000`, `SoftTrapView` ← TrapRecord).
//!
//! Cause dispatch + [`crate::kcall`] table; handlers live in [`crate::syscall`].

mod entry;
pub(crate) mod kcall_ret;
pub(crate) mod trap;
mod unified;

pub(crate) use entry::SoftTrapUserGprs;
pub(crate) use kcall_ret::{clear_output_len, set_output_len, take_output_len};
pub use trap::SoftTrapView;

pub use crate::syscall::CopySpawnGprs;
