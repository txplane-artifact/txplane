//! Stable V1 KCallTable dispatch (ExecutionProfile-frozen for this build).
//!
//! Interpreter traps any non-zero KCALL-namespace id; [`active_table`] decides
//! whether a handler exists. Unknown ids → [`STATUS_UNKNOWN_KCALL`].
//!
//! Boot is always `txplane::run`; the only built-in table is Stable V1's
//! CALL/RETURN/PANIC/EVENT/OBJECT set. Function KCALLs remain Profile-owned.

mod outcome;
mod table;
pub(crate) mod wire;

pub(crate) use outcome::{CompletedKcall, check_status};
pub use table::active_table;
