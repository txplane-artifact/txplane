//! The chain's own model: transactions, ledger objects, execution packages, receipts,
//! and the error type they all report through.
//!
//! Not to be confused with `common/txplane_abi`. That one is the frozen wire format the
//! guest sees, shared with the kernel and the interpreter, and changing a byte of it
//! breaks three repositories. This one is the chain's native representation, which the
//! chain is free to change on its own as long as it still encodes to that wire format.
//!
//! It sits in its own crate so that writing a VM backend costs a dependency on the model
//! and the seam, rather than on the whole chain.

pub mod abi;
pub mod error;
