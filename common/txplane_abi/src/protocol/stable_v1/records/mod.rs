//! Canonical protocol-family exports.
//!
//! Each family owns its version independently and has a physical directory under
//! `protocol/<family>/`. Suite selection composes one version from every family; it
//! does not rewrite an already frozen family. Runtime consumers select a composition
//! from [`crate::protocol::stable_v1::baseline_suite`]; direct family-version paths are for protocol authors,
//! conformance tests and deliberately version-specific tooling.

pub mod abi_image;

pub mod artifact;
pub mod buffer;
pub mod call_id;
pub mod capacity_observation;
pub mod coin;
pub mod compute;
pub mod context;
pub mod contract_table;
pub mod core;
pub mod domain;
pub mod domain_image;
pub mod domain_table;
pub mod effect;
pub mod entry;
pub mod entry_abi;
pub mod envelope;

pub mod execution_profile;
pub mod frame_history;
pub mod hcall;
pub mod hook;
pub mod hrac;
pub mod kcall;

pub mod kernel_config;

pub mod kernel_module;
pub mod layout;
pub mod ledger;
pub mod memory;

pub mod pool;
pub mod resource_ledger;
pub mod resource_budget;
pub mod saved_context;
pub mod service_cap;
pub mod settle;
pub mod slot;
pub mod slot_user_views;
pub mod status;
pub mod term;
pub mod trap;

pub mod trust_group;
pub mod view;
