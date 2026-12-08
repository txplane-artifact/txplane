//! KCALL **handlers** + spawn/exit handoff helpers.
//!
//! Entry: [`crate::softtrap::unified`] → [`crate::kcall`] → [`orch_trap`] entries.
//! Exit and spawn-enter helpers live in [`trap`].

pub mod candidate;
mod checked_return;
pub mod orch_trap;
pub mod spawn_handoff;
pub mod trap;

pub use spawn_handoff::CopySpawnGprs;
