//! Non-protocol implementation support built on frozen protocol families.

pub mod compact_event;
pub mod demo;
#[cfg(feature = "domain-load-key")]
pub mod domain_load_key;
pub mod elf;
/// Build provenance for Host drivers; this does not add any guest instrumentation.
pub const HOST_COST_OBSERVATION_COMPILED: bool = cfg!(feature = "host-cost-observation");
#[cfg(feature = "host-cost-observation")]
pub mod host_cost;
pub mod pool;
/// Proposed OPT-009 quota arithmetic; not a selected wire Profile.
pub mod opt009_budget;
#[cfg(any(test, feature = "alloc"))]
pub mod rv32_module;
pub mod rv32_verify;
pub mod test_inject;
