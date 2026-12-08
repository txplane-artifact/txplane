//! RISC-V RV32IM interpreter library (TxPlane / chain integration surface).
//!
//! Execution is available only through the formal TxPlane kernel-mediated CallGate.

#[cfg(all(feature = "host-mmu-only", feature = "software-mmu-only"))]
compile_error!("host-mmu-only cannot be combined with software-mmu-only");

// Cargo features are additive, including transitive diagnostic features.
// A Software-only build must never silently become dual-capability.
#[cfg(all(feature = "software-mmu-only", feature = "host-mmu"))]
compile_error!("software-mmu-only cannot include host-mmu capability; build S and H separately");

#[cfg(all(
    feature = "host-mmu-only",
    not(all(target_os = "linux", target_arch = "x86_64"))
))]
compile_error!("host-mmu-only requires Linux/x86-64");

#[cfg(any(
    all(
        feature = "full-module-cfi-checks",
        feature = "security-cfi-elision"
    ),
    all(
        feature = "full-module-cfi-checks",
        feature = "outline-page-allocation"
    ),
))]
compile_error!("full-module-cfi-checks cannot be combined with security-cfi-elision or outline-page-allocation");

#[cfg(all(
    feature = "e07-reference-paths",
    not(any(
        feature = "e07-cleanup-full-private-pages",
        feature = "e07-cleanup-dirty-pages"
    ))
))]
compile_error!("E07 requires exactly one compiled cleanup policy");
#[cfg(all(
    feature = "e07-cleanup-full-private-pages",
    feature = "e07-cleanup-dirty-pages"
))]
compile_error!("E07 cleanup policies are mutually exclusive");
#[cfg(all(feature = "e07-probe-count", feature = "e07-probe-trace"))]
compile_error!("E07 probe modes are mutually exclusive");
#[cfg(all(
    not(feature = "e07-reference-paths"),
    any(
        feature = "e07-cleanup-full-private-pages",
        feature = "e07-cleanup-dirty-pages",
        feature = "e07-probe-count",
        feature = "e07-probe-trace"
    )
))]
compile_error!("E07 policy and probe features require e07-reference-paths");
#[cfg(all(
    feature = "e07-transport",
    any(feature = "e07-probe-count", feature = "e07-probe-trace")
))]
pub mod opt008_probe;

#[cfg(feature = "e07-reference-paths")]
pub mod e07_cleanup;

#[cfg(all(
    feature = "e07-transport",
    any(feature = "host-mmu", feature = "e06-transport")
))]
compile_error!("G2 requires software MMU and cannot mix E06 transport");
#[cfg(all(
    feature = "e07-transport",
    not(any(
        feature = "e07-ipc-copy",
        feature = "e07-ipc-share-ro",
        feature = "e07-ipc-cow-rw",
        feature = "e07-ipc-handoff-rw",
        feature = "e07-transport-isolated"
    ))
))]
compile_error!("G2 requires one compiled transport");
#[cfg(any(
    all(feature = "e07-ipc-copy", feature = "e07-ipc-share-ro"),
    all(feature = "e07-ipc-copy", feature = "e07-ipc-cow-rw"),
    all(feature = "e07-ipc-copy", feature = "e07-ipc-handoff-rw"),
    all(feature = "e07-ipc-share-ro", feature = "e07-ipc-cow-rw"),
    all(feature = "e07-ipc-share-ro", feature = "e07-ipc-handoff-rw"),
    all(feature = "e07-ipc-cow-rw", feature = "e07-ipc-handoff-rw")
))]
compile_error!("G2 transport modes are mutually exclusive");
#[cfg(all(
    feature = "e07-transport-isolated",
    any(
        feature = "e07-ipc-copy",
        feature = "e07-ipc-share-ro",
        feature = "e07-ipc-cow-rw",
        feature = "e07-ipc-handoff-rw"
    )
))]
compile_error!("G2 isolated core must not contain a transport-mode feature");
#[cfg(feature = "e07-transport")]
pub mod e07_transport;

#[cfg(all(test, feature = "e07-transport-isolated"))]
extern crate self as riscv32_vm;
#[cfg(all(test, feature = "e07-transport-isolated"))]
#[path = "../../../experiments/support/runner/g2_static_transport.rs"]
#[allow(unsafe_code)]
mod g2_selected_test_transport;

#[cfg(all(
    any(feature = "e07-execution", feature = "e07-execution-boundaries"),
    any(
        feature = "e07-transport",
        feature = "e06-transport",
        feature = "e07-host",
        feature = "e07-lifetime"
    )
))]
compile_error!(
    "G7 execution organization cannot mix G2/E06 transport, G3/G4 native placement or G5 lifetime"
);

#[cfg(all(
    feature = "e07-execution-transaction-vm",
    feature = "e07-execution-boundaries"
))]
compile_error!("G7 T must not compile F/P/H resumable boundary state");

#[cfg(all(
    feature = "e07-execution",
    not(any(
        feature = "e07-execution-transaction-vm",
        feature = "e07-execution-frame-fresh",
        feature = "e07-execution-frame-pool",
        feature = "e07-execution-host-frames"
    ))
))]
compile_error!("G7 requires exactly one compiled execution organization");
#[cfg(any(
    all(
        feature = "e07-execution-transaction-vm",
        feature = "e07-execution-frame-fresh"
    ),
    all(
        feature = "e07-execution-transaction-vm",
        feature = "e07-execution-frame-pool"
    ),
    all(
        feature = "e07-execution-transaction-vm",
        feature = "e07-execution-host-frames"
    ),
    all(
        feature = "e07-execution-frame-fresh",
        feature = "e07-execution-frame-pool"
    ),
    all(
        feature = "e07-execution-frame-fresh",
        feature = "e07-execution-host-frames"
    ),
    all(
        feature = "e07-execution-frame-pool",
        feature = "e07-execution-host-frames"
    )
))]
compile_error!("G7 execution organizations are mutually exclusive");

#[cfg(all(
    feature = "e07-execution",
    any(feature = "e07-probe-count", feature = "e07-probe-trace")
))]
pub mod e07_execution_probe;

pub mod core;
#[cfg(feature = "e07-phase-timing")]
pub mod e07_phase;
/// Build provenance for Host drivers; queried outside VM execution.
pub const EXECUTION_OBSERVATION_COMPILED: bool = cfg!(any(
    feature = "workload-measurement",
    feature = "test-support",
    feature = "host-mmu-diagnostics",
    feature = "host-mmu-lifecycle-counts",
    feature = "host-mmu-lifecycle-profile",
    feature = "mmu-flow-profile",
    feature = "e07-probe-count",
    feature = "e07-probe-trace",
    feature = "e07-phase-timing"
));
#[cfg(feature = "workload-measurement")]
pub mod workload_clock;
#[cfg(all(feature = "workload-measurement", target_os = "linux"))]
pub mod workload_host_counters;

#[cfg(all(
    feature = "e07-lifetime",
    not(any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"))
))]
compile_error!("G5 requires one compiled lifetime policy");
#[cfg(all(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"))]
compile_error!("G5 lifetime policies are mutually exclusive");
#[cfg(all(
    feature = "e07-lifetime",
    any(
        feature = "e07-host",
        feature = "e07-nr-host",
        feature = "e07-gs-host",
        feature = "e07-synth-host",
        feature = "e07-transport",
        feature = "e06-transport",
        feature = "e07-cleanup-full-private-pages"
    )
))]
compile_error!("G5 requires dirty cleanup and independent transport");
pub(crate) mod project_configuration {
    include!(concat!(env!("OUT_DIR"), "/vm_config.rs"));
}
