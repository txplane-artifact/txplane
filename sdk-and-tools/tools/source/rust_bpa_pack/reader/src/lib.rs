#![allow(dead_code)]

//! Read-only BPA bundle access for tools that need to verify packaged modules.
//!
//! The CLI remains in `main.rs`; this library exposes the canonical parser so
//! consumers do not duplicate the BPA wire format.

mod artifacts;
mod bundle;
mod codec;
mod format;
mod provenance;
#[cfg(feature = "reports")]
mod report_output;

#[cfg(feature = "reports")]
pub mod capacity_handoff;
#[cfg(feature = "reports")]
pub mod composition;
pub mod reader;
#[cfg(feature = "reports")]
pub mod preflight;
