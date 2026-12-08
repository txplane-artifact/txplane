//! Dynamic-prelink preparation shared by the `TxPlaneRv32` target.
//!
//! Linking is a package-preparation step. Execution remains owned by the one
//! mini-kernel/Call-Gate backend; this module registers no VM kind.

mod common;

pub use common::{encode_prelink_call_arguments, prelink_entry_symbol};
