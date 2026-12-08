//! Stable ABI V1 ledger HCALLs executed by the RV32 mini-kernel.

mod txplane_rv32;

#[cfg(feature = "riscv32-vm")]
pub use txplane_rv32::PreparedRuntimeImage;
#[cfg(feature = "foundation-e2e")]
pub use txplane_rv32::SharedImmutableRuntimeCache;
#[cfg(feature = "riscv32-vm")]
pub use txplane_rv32::{LedgerBridge, encode_prelink_call_arguments, prelink_entry_symbol};
#[cfg(feature = "foundation-e2e")]
pub use txplane_rv32::{
    TxPlaneRv32EffectStage, TxPlaneRv32GrantSnapshot, TxPlaneRv32HostEvent,
    TxPlaneRv32HostObservationKind, TxPlaneRv32ObservedEvent, TxPlaneRv32Observer,
    TxPlaneRv32TerminalStageRetry,
};
pub use txplane_rv32::{TxPlaneRv32Factory, stub_rv32_elf};

pub(crate) use txplane_rv32::load_builtin_security_exports;
