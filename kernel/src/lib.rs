// SPDX-License-Identifier: MPL-2.0

//! TxPlane RV32 guest kernel. The boot entry is `txplane::run`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![feature(allocator_api)]
#![forbid(unsafe_code)]
#![deny(dead_code)]
#![cfg_attr(test, allow(dead_code))]

#[cfg(any(
    all(feature = "coin-host", feature = "coin-builtin"),
    all(feature = "coin-host", feature = "coin-module"),
    all(feature = "coin-builtin", feature = "coin-module"),
    not(any(feature = "coin-host", feature = "coin-builtin", feature = "coin-module"))
))]
compile_error!("select exactly one Coin implementation: coin-host, coin-builtin or coin-module");

mod abi_suite;
mod active_tx_policy;
mod alloc_stubs;
mod boot;
#[cfg(feature = "opt011-borrowed-audit")]
mod borrowed_facts_audit;
mod call_enter_facts;
mod call_frame;
#[cfg_attr(
    not(any(test, feature = "capacity-observation")),
    path = "capacity_observation_off.rs"
)]
mod capacity_observation;
mod context;
mod context_ref;
mod contract_table;
mod domain;
mod domain_table;
#[cfg(any(feature = "e07-function-builtin", feature = "e07-function-host"))]
mod e07_function;
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
mod e07_grant_shape;
#[cfg(any(
    feature = "e07-mixed-builtin",
    feature = "e07-mixed-host",
    feature = "e07-mixed-static"
))]
mod e07_mixed;
#[cfg(any(feature = "e07-static", feature = "e07-nr-static"))]
mod e07_security;
#[cfg(feature = "e07-synth-static")]
mod e07_synthetic;
#[cfg(all(feature = "e07-function-builtin", feature = "e07-function-host"))]
compile_error!("R05 FUNCTION location must be fixed to exactly one provider per build");
const _: () = assert!(
    (cfg!(feature = "e07-mixed-builtin") as u32
        + cfg!(feature = "e07-mixed-module") as u32
        + cfg!(feature = "e07-mixed-host") as u32
        + cfg!(feature = "e07-mixed-static") as u32)
        <= 1,
    "select exactly one G3 mixed-state placement per experiment Kernel"
);
mod effect_check_facts;
mod entry_abi;
mod event_log;
#[path = "execution_profile_v4.rs"]
mod execution_profile;
mod frame_table;
mod gate_error;
mod grant;
mod hcall;
mod hook;
#[cfg(all(feature = "e07-host", feature = "e07-static"))]
compile_error!("E07 security locations are mutually exclusive");
mod coin;
mod ipc;
mod kcall;
mod kcall_request_facts;
mod kernel_state;
mod loader;
mod object_table;
mod pcb;
mod pmp;
mod policy;
mod pool_probe;
mod resource_ledger;
#[cfg_attr(not(feature = "security-evidence"), path = "security_evidence_off.rs")]
mod security_evidence;
mod slot_alloc;
mod slot_context;
mod slot_frame_commit;
mod softtrap;
mod syscall;
mod write_epoch;

/// Minimal panic path: no `fmt`/`Debug` for [`core::panic::PanicInfo`].
#[cfg(not(test))]
#[gkostd::panic_handler]
fn guest_panic(_info: &core::panic::PanicInfo) -> ! {
    gate_error::terminate_internal(gate_error::exit::PANIC, "minikernel: panic\n");
}

/// Guest kernel entry. Host deploy maps this image at high kernel VA.
#[cfg(not(test))]
#[gkostd::main]
fn main() -> ! {
    boot::txplane::run();
}

#[cfg(any(
    all(feature = "e07-nr-builtin", feature = "e07-gs-builtin"),
    all(feature = "e07-nr-builtin", feature = "e07-host"),
    all(feature = "e07-nr-builtin", feature = "e07-static"),
    all(feature = "e07-nr-builtin", feature = "e07-nr-host"),
    all(feature = "e07-nr-builtin", feature = "e07-gs-host"),
    all(feature = "e07-nr-builtin", feature = "e07-nr-static"),
    all(feature = "e07-nr-builtin", feature = "e07-gs-static"),
    all(feature = "e07-nr-builtin", feature = "e07-synth-builtin"),
    all(feature = "e07-nr-builtin", feature = "e07-synth-module"),
    all(feature = "e07-nr-builtin", feature = "e07-synth-host"),
    all(feature = "e07-nr-builtin", feature = "e07-synth-static"),
    all(feature = "e07-gs-builtin", feature = "e07-host"),
    all(feature = "e07-gs-builtin", feature = "e07-static"),
    all(feature = "e07-gs-builtin", feature = "e07-nr-host"),
    all(feature = "e07-gs-builtin", feature = "e07-gs-host"),
    all(feature = "e07-gs-builtin", feature = "e07-nr-static"),
    all(feature = "e07-gs-builtin", feature = "e07-gs-static"),
    all(feature = "e07-gs-builtin", feature = "e07-synth-builtin"),
    all(feature = "e07-gs-builtin", feature = "e07-synth-module"),
    all(feature = "e07-gs-builtin", feature = "e07-synth-host"),
    all(feature = "e07-gs-builtin", feature = "e07-synth-static"),
    all(feature = "e07-host", feature = "e07-static"),
    all(feature = "e07-host", feature = "e07-nr-host"),
    all(feature = "e07-host", feature = "e07-gs-host"),
    all(feature = "e07-host", feature = "e07-nr-static"),
    all(feature = "e07-host", feature = "e07-gs-static"),
    all(feature = "e07-host", feature = "e07-synth-builtin"),
    all(feature = "e07-host", feature = "e07-synth-module"),
    all(feature = "e07-host", feature = "e07-synth-host"),
    all(feature = "e07-host", feature = "e07-synth-static"),
    all(feature = "e07-static", feature = "e07-nr-host"),
    all(feature = "e07-static", feature = "e07-gs-host"),
    all(feature = "e07-static", feature = "e07-nr-static"),
    all(feature = "e07-static", feature = "e07-gs-static"),
    all(feature = "e07-static", feature = "e07-synth-builtin"),
    all(feature = "e07-static", feature = "e07-synth-module"),
    all(feature = "e07-static", feature = "e07-synth-host"),
    all(feature = "e07-static", feature = "e07-synth-static"),
    all(feature = "e07-nr-host", feature = "e07-gs-host"),
    all(feature = "e07-nr-host", feature = "e07-nr-static"),
    all(feature = "e07-nr-host", feature = "e07-gs-static"),
    all(feature = "e07-nr-host", feature = "e07-synth-builtin"),
    all(feature = "e07-nr-host", feature = "e07-synth-module"),
    all(feature = "e07-nr-host", feature = "e07-synth-host"),
    all(feature = "e07-nr-host", feature = "e07-synth-static"),
    all(feature = "e07-gs-host", feature = "e07-nr-static"),
    all(feature = "e07-gs-host", feature = "e07-gs-static"),
    all(feature = "e07-gs-host", feature = "e07-synth-builtin"),
    all(feature = "e07-gs-host", feature = "e07-synth-module"),
    all(feature = "e07-gs-host", feature = "e07-synth-host"),
    all(feature = "e07-gs-host", feature = "e07-synth-static"),
    all(feature = "e07-nr-static", feature = "e07-gs-static"),
    all(feature = "e07-nr-static", feature = "e07-synth-builtin"),
    all(feature = "e07-nr-static", feature = "e07-synth-module"),
    all(feature = "e07-nr-static", feature = "e07-synth-host"),
    all(feature = "e07-nr-static", feature = "e07-synth-static"),
    all(feature = "e07-gs-static", feature = "e07-synth-builtin"),
    all(feature = "e07-gs-static", feature = "e07-synth-module"),
    all(feature = "e07-gs-static", feature = "e07-synth-host"),
    all(feature = "e07-gs-static", feature = "e07-synth-static"),
    all(feature = "e07-synth-builtin", feature = "e07-synth-module"),
    all(feature = "e07-synth-builtin", feature = "e07-synth-host"),
    all(feature = "e07-synth-builtin", feature = "e07-synth-static"),
    all(feature = "e07-synth-module", feature = "e07-synth-host"),
    all(feature = "e07-synth-module", feature = "e07-synth-static"),
    all(feature = "e07-synth-host", feature = "e07-synth-static")
))]
compile_error!("G3 rule/placement features are mutually exclusive");

#[cfg(all(
    any(
        feature = "e07-context-missing",
        feature = "e07-context-corrupt",
        feature = "e07-context-stale"
    ),
    not(any(feature = "e07-gs-static", feature = "e07-synth-static"))
))]
compile_error!("G3 snapshot faults require a GS or Synthetic static experiment");
#[cfg(any(
    all(feature = "e07-context-missing", feature = "e07-context-corrupt"),
    all(feature = "e07-context-missing", feature = "e07-context-stale"),
    all(feature = "e07-context-corrupt", feature = "e07-context-stale")
))]
compile_error!("select only one G3 snapshot fault");

mod borrowed_dispatch;
mod security_provider;
