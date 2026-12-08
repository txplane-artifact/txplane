#![no_std]

//! TxPlane runtime ABI single source of truth.
//!
//! Shared by the kernel, chain, interpreter, SDK and contract tooling.
//!
//! Consumers select an explicit composition from [`suite`] and import protocol
//! families through that suite. Protocol authors work in [`protocol`]; non-wire
//! encoders, ELF helpers and test injection live in [`support`]. There are no root,
//! `gate`, `domain`, `layout`, `pool` or `slot` compatibility paths.
//!
//! Stable V1 (Suite 7) is the only runtime suite and remains a release candidate. Records retain their individual
//! format versions. The public version does not change wire bytes, fees or digest prefixes.

#[cfg(any(test, feature = "alloc"))]
extern crate alloc;

#[cfg(any(test, feature = "host-cost-observation"))]
extern crate std;

pub mod configuration;
pub mod protocol;
pub mod suite;
pub mod support;
