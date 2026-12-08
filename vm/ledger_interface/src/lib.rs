//! The ledger services the interpreter needs, defined by the side that needs them.
//!
//! T4 splits the work: the chain owns transaction inputs, effect materials and
//! fee settlement, while the interpreter owns guest memory, mode and gas. This crate
//! is the seam, and it is written from the interpreter's side because the interpreter
//! is the consumer — the chain implements these traits.
//!
//! # Why a trait at all
//!
//! Not for abstraction's sake. The chain already path-depends on the interpreter
//! crate, so the interpreter can never depend on the chain: a cyclic package
//! dependency is impossible in cargo. Without a standalone seam the interpreter could
//! not compile at all unless the chain were present.
//!
//! # Why this crate names no material type
//!
//! The VM and chain both use the canonical wire records, codecs and validation
//! from `txplane_abi`. This port keeps the transport as opaque bytes so that the
//! service traits do not expose guest-memory lifetimes or depend on the chain.
//! Implementors validate requests with the shared codec; there is no independent
//! chain wire ABI to synchronize.
//!
//! Guest-owned material is resolved through [`MaterialResolver`] using a
//! [`Borrow`] `(view, address, length)` or a [`SpanBorrow`] page-span handle.
//! Only the interpreter can resolve those guest references; the chain owns their
//! ledger meaning. A typed or borrowed transport would be a separate lifetime
//! and API change, not a prerequisite for sharing the codec.
//!
//! # Gas: cursor and waterline
//!
//! T1 §8 invariant 8 gives the interpreter the single authoritative balance, so
//! nothing here holds one. Each call receives the current balance as a
//! [`Waterline`] and reports back a [`GasCursor`] — how much this chain-side
//! execution consumed. The implementor must compare its cursor against the waterline
//! *before* producing any externally visible effect and stop with
//! [`EffectOutcome::OutOfGas`] if it would cross; the interpreter then subtracts the
//! cursor from its own balance. A cursor is a measurement, not a balance, so there is
//! no second authority to keep in sync.

#![forbid(unsafe_code)]

/// Status a ledger HCALL returns in `a0`.
///
/// The values match the shared `HCallStatusV1`. They are restated here rather
/// than imported so that implementing this port costs no dependency; the contract
/// suite pins them against the numbers both sides already use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum HcallStatus {
    Ok = 0,
    InvalidArgument = 1,
    InvalidHandle = 2,
    OutOfBounds = 3,
    PermissionDenied = 4,
    ResourceExhausted = 5,
    NotFound = 6,
    VersionMismatch = 7,
    Conflict = 8,
}

impl HcallStatus {
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// The interpreter's authoritative balance at the moment of the call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct Waterline(pub u64);

/// What a chain-side execution consumed. A measurement, never a balance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct GasCursor(pub u64);

impl GasCursor {
    /// Whether this cursor has crossed `waterline`, i.e. the transaction cannot
    /// afford what has been consumed so far.
    #[must_use]
    pub const fn crossed(self, waterline: Waterline) -> bool {
        self.0 > waterline.0
    }
}

/// A guest range the implementor needs copied out while the view is still live.
///
/// T4 §7.3 requires every such range to be read inside the effect HCALL, before
/// any slot mapping is revoked. Carrying only these three numbers is what keeps guest
/// addresses from leaking into anything the chain holds afterwards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Borrow {
    /// `MemoryViewID` the address belongs to; `0` means the kernel's own memory.
    pub view: u32,
    pub address: u32,
    pub length: u32,
}

/// An object body, named by the page span that holds it rather than by an address.
///
/// Object materials cannot use [`Borrow`], and not for convenience: T4 §4.2 step 4
/// binds an object's materialization into its `ArenaRange` **without granting any user
/// view permission**, and an object whose grants are all read-only may stay on the
/// host's own canonical span, which no slot maps at all. So for an object body there is
/// often no `(view, address)` that names it — only the span handle the material carries
/// as `materialization_ref`.
///
/// `offset` is relative to the span's start. §7.1 requires a body to be exactly
/// `LogicalLength` bytes and forbids tail-page padding from reaching the ledger, so the
/// length is the implementor's to state and the interpreter's to bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanBorrow {
    /// `PageSpanHandle` as it appears in the material. Zero names no span.
    pub span: u32,
    pub offset: u32,
    pub length: u32,
}

/// One authoritative import binding, not a guest-provided watch identifier.
/// ObjectID is the zero-based transaction ObjectTable index (zero is valid).
/// The host handle must match the VM watch registered when that import was
/// materialized. All aliases/views of those pages share a monotone write bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectWatchBinding {
    pub object_id: u32,
    pub host_object_handle: u32,
    /// Must resolve to pages owned by this watch (including tracked private
    /// materialization/aliases). A forged or retired span is an error.
    pub materialization_ref: u32,
}

/// Read-only Host view of the GrantTable. Expose semantic fields without revealing private kernel table addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantAuthority {
    pub parent_grant_id: u32,
    pub object_id: u32,
    pub subject_kind: u32,
    pub subject_id: u32,
    pub range_offset: u32,
    pub range_length: u32,
    pub rights: u32,
    pub status: u32,
}

/// Read-only Host view of FrameHistory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameAuthority {
    pub contract_handle: u32,
    pub domain_id: u32,
    pub valid: bool,
}

/// Read-only view of dirty-set handles from the VM memory backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirtySetAuthority {
    pub object_id: u32,
    pub grant_id: u32,
    pub source_frame_id: u32,
}

/// Internal material-read error, never a Guest ABI status for a Host fault.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MaterialError {
    Status(HcallStatus),
    HostFault(PortFault),
}

impl From<HcallStatus> for MaterialError {
    fn from(status: HcallStatus) -> Self {
        Self::Status(status)
    }
}

impl core::fmt::Display for MaterialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Status(status) => write!(f, "material rejected: {status:?}"),
            Self::HostFault(fault) => write!(f, "material Host fault: {fault}"),
        }
    }
}

impl std::error::Error for MaterialError {}

/// Resolves guest-owned material into host-owned bytes. Implemented by the interpreter.
/// Named views authorize ranges through page mappings; spans authorize ranges through
/// the backend registry. Neither naming scheme can substitute for the other.
/// Host faults are terminal and must never be reduced to a status/absent authority.
pub trait MaterialResolver {
    /// Read the same monotone successful-write evidence used by EFFECT_OBSERVE.
    /// Return one bit per requested binding, in order. Never clear on query.
    /// Missing/mismatched/unregistered watches or an unsupported backend are an
    /// error, NEVER an unwritten object. Initial preload writes are excluded.
    fn object_writes(&self, _objects: &[ObjectWatchBinding]) -> Result<Vec<bool>, MaterialError> {
        Err(HcallStatus::NotFound.into())
    }

    /// Copy `borrow` out of the guest.
    ///
    /// # Errors
    ///
    /// A range the guest could not legally hand over — unmapped, not readable in the
    /// named view, or out of bounds. This is a structure failure, not an empty value:
    /// staging must never succeed with silently truncated material.
    fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, MaterialError>;

    /// Copy `borrow` out of a page span.
    ///
    /// # Errors
    ///
    /// A span the interpreter does not hold, or a range that leaves it. Reaching past a
    /// span is refused rather than truncated: the pages next to it belong to something
    /// else, and a silently short body would be committed as the object's new content.
    fn resolve_span(&self, borrow: SpanBorrow) -> Result<Vec<u8>, MaterialError>;

    /// Look up the private kernel GrantTable. Backends without support must return `NotFound`. The chain rejects
    /// effects requiring Grant proof instead of trusting a Guest-supplied integer.
    fn grant_authority(&self, _grant_id: u32) -> Result<GrantAuthority, MaterialError> {
        Err(HcallStatus::NotFound.into())
    }

    /// Look up the frozen FrameHistory.
    fn frame_authority(&self, _frame_id: u32) -> Result<FrameAuthority, MaterialError> {
        Err(HcallStatus::NotFound.into())
    }

    /// Look up and verify a dirty-set handle issued by the VM memory backend.
    fn dirty_set_authority(
        &self,
        _dirty_set_handle: u32,
    ) -> Result<DirtySetAuthority, MaterialError> {
        Err(HcallStatus::NotFound.into())
    }
}

/// Remembers terminal material failures even when a semantic validator uses
/// Option and discards the immediate error. Check before publishing any outcome.
pub struct MaterialFaultGuard<'a> {
    inner: &'a dyn MaterialResolver,
    fault: std::cell::RefCell<Option<PortFault>>,
}

impl<'a> MaterialFaultGuard<'a> {
    pub fn new(inner: &'a dyn MaterialResolver) -> Self {
        Self {
            inner,
            fault: std::cell::RefCell::new(None),
        }
    }

    pub fn check(&self) -> Result<(), PortFault> {
        self.fault
            .borrow()
            .as_ref()
            .map_or(Ok(()), |fault| Err(fault.clone()))
    }

    fn capture<T>(
        &self,
        operation: impl FnOnce() -> Result<T, MaterialError>,
    ) -> Result<T, MaterialError> {
        self.check().map_err(MaterialError::HostFault)?;
        let result = operation();
        if let Err(MaterialError::HostFault(fault)) = &result {
            *self.fault.borrow_mut() = Some(fault.clone());
        }
        result
    }
}

impl MaterialResolver for MaterialFaultGuard<'_> {
    fn object_writes(&self, objects: &[ObjectWatchBinding]) -> Result<Vec<bool>, MaterialError> {
        self.capture(|| self.inner.object_writes(objects))
    }
    fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, MaterialError> {
        self.capture(|| self.inner.resolve(borrow))
    }
    fn resolve_span(&self, borrow: SpanBorrow) -> Result<Vec<u8>, MaterialError> {
        self.capture(|| self.inner.resolve_span(borrow))
    }
    fn grant_authority(&self, id: u32) -> Result<GrantAuthority, MaterialError> {
        self.capture(|| self.inner.grant_authority(id))
    }
    fn frame_authority(&self, id: u32) -> Result<FrameAuthority, MaterialError> {
        self.capture(|| self.inner.frame_authority(id))
    }
    fn dirty_set_authority(&self, id: u32) -> Result<DirtySetAuthority, MaterialError> {
        self.capture(|| self.inner.dirty_set_authority(id))
    }
}

#[cfg(test)]
mod material_fault_tests {
    use super::*;
    struct Faulty;
    impl MaterialResolver for Faulty {
        fn resolve(&self, _: Borrow) -> Result<Vec<u8>, MaterialError> {
            Err(MaterialError::HostFault(PortFault::new("broken mapping")))
        }
        fn resolve_span(&self, _: SpanBorrow) -> Result<Vec<u8>, MaterialError> {
            panic!("no further borrow after a material fault")
        }
        fn dirty_set_authority(&self, _: u32) -> Result<DirtySetAuthority, MaterialError> {
            Err(MaterialError::HostFault(PortFault::new("broken snapshot")))
        }
    }

    #[test]
    fn material_guard_preserves_a_fault_discarded_by_option_validator() {
        let guard = MaterialFaultGuard::new(&Faulty);
        assert!(guard.dirty_set_authority(1).ok().is_none());
        assert_eq!(guard.check(), Err(PortFault::new("broken snapshot")));
    }

    #[test]
    fn material_guard_blocks_all_later_borrows_after_first_fault() {
        let guard = MaterialFaultGuard::new(&Faulty);
        let first = guard
            .resolve(Borrow {
                view: 0,
                address: 1,
                length: 1,
            })
            .unwrap_err();
        let next = guard
            .resolve_span(SpanBorrow {
                span: 0,
                offset: 0,
                length: 0,
            })
            .unwrap_err();
        assert_eq!(first, next);
        assert_eq!(guard.check(), Err(PortFault::new("broken mapping")));
    }

    #[test]
    fn material_guard_does_not_promote_logical_rejection_to_host_fault() {
        let guard = MaterialFaultGuard::new(&Faulty);
        assert_eq!(guard.grant_authority(1), Err(HcallStatus::NotFound.into()));
        assert!(guard.check().is_ok());
    }
}

/// How an import attempt ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportOutcome {
    /// Bytes to copy into the caller's destination buffer.
    Imported(Vec<u8>),
    /// Nothing was written and the one import was not consumed.
    NeedsCapacity { required: u32 },
    /// The single import already happened.
    AlreadyImported,
    /// This ledger has no transaction to serve.
    ///
    /// Distinct from a zero-length one, which cannot exist: a transaction execution
    /// input always carries a header. Reporting it beats faulting the caller, which
    /// would hide a misconfigured host behind a trap.
    NoTransaction,
}

impl ImportOutcome {
    /// `(a0, a1)` as the guest kernel observes them.
    #[must_use]
    pub fn registers(&self) -> (HcallStatus, u32) {
        match self {
            Self::Imported(bytes) => (
                HcallStatus::Ok,
                u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            ),
            Self::NeedsCapacity { required } => (HcallStatus::OutOfBounds, *required),
            Self::AlreadyImported => (HcallStatus::Conflict, 0),
            Self::NoTransaction => (HcallStatus::NotFound, 0),
        }
    }
}

/// Private issuing identity for one ledger/VM lifecycle.
///
/// A ledger keeps this value private. A different ledger can create its own
/// authority, but cannot mint a permit accepted by this one because acceptance
/// compares the allocation identity as well as the nonce.
pub struct ReclaimAuthority {
    identity: std::sync::Arc<()>,
}

impl ReclaimAuthority {
    /// Create the private issuing authority for one ledger/VM lifecycle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            identity: std::sync::Arc::new(()),
        }
    }

    /// Mint the capability returned by a successful STAGE/ABORT.
    #[must_use]
    pub fn issue(&self, nonce: u64) -> ReclaimPermit {
        ReclaimPermit {
            nonce,
            identity: std::sync::Arc::clone(&self.identity),
        }
    }

    /// Verify both the issuer identity and that issuer's one live nonce.
    #[must_use]
    pub fn accepts(&self, permit: &ReclaimPermit, nonce: u64) -> bool {
        permit.nonce == nonce && std::sync::Arc::ptr_eq(&self.identity, &permit.identity)
    }
}

impl Default for ReclaimAuthority {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for ReclaimAuthority {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ReclaimAuthority(..)")
    }
}

/// Single-use permission to begin whole-VM reclamation.
///
/// T4 §7.3 lets reclamation start only after every borrowed material is host
/// owned and the VM has stopped. Neither `Copy` nor `Clone`. Beginning reclaim
/// borrows it so a failed begin does not destroy the only diagnostic/retry
/// capability; the issuing ledger consumes its matching nonce on success, and the
/// VM drops the value only after finish succeeds.
pub struct ReclaimPermit {
    nonce: u64,
    identity: std::sync::Arc<()>,
}

impl PartialEq for ReclaimPermit {
    fn eq(&self, other: &Self) -> bool {
        self.nonce == other.nonce && std::sync::Arc::ptr_eq(&self.identity, &other.identity)
    }
}

impl Eq for ReclaimPermit {}

impl core::fmt::Debug for ReclaimPermit {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ReclaimPermit(..)")
    }
}

/// How an effect HCALL ended.
///
/// Every variant carries the cursor, because the interpreter must update its balance
/// whatever the outcome — work was done even when the answer is a rejection.
#[derive(Debug)]
pub enum EffectOutcome {
    /// The VM is finished after STAGE/ABORT synchronously copied all borrowed
    /// material. A permit is mandatory on this path; direct-reclaim termination is
    /// represented by [`Self::OutOfGas`] or [`TerminalSignals`], not by an empty
    /// optional capability.
    Terminated {
        permit: ReclaimPermit,
        spent: GasCursor,
        /// The implementor's acknowledgement of what it took: a digest over the
        /// request and every borrowed range, in order.
        ///
        /// What it *means* is T4's to define; what the host needs now is
        /// something reproducible to report, and something that changes when any
        /// material byte does.
        receipt: [u8; 32],
    },
    /// A structure failure: the guest gets a status and keeps running.
    Rejected {
        status: HcallStatus,
        spent: GasCursor,
    },
    /// The cursor crossed the waterline. Nothing was staged, and this path issues no
    /// permit: T4 §7.4 keeps `OutOfGas` out of the effect HCALLs' borrow window.
    OutOfGas { spent: GasCursor },
}

impl EffectOutcome {
    #[must_use]
    pub const fn spent(&self) -> GasCursor {
        match self {
            Self::Terminated { spent, .. }
            | Self::Rejected { spent, .. }
            | Self::OutOfGas { spent } => *spent,
        }
    }
}

/// A trusted-implementation failure. Not a guest-visible error.
///
/// T4 §7.4: a kernel fault, a broken host invariant or a malformed effect HCALL
/// is not encoded as an ordinary contract error; it stops the VM along the node's
/// fault path. A `String` keeps this crate dependency-free while still saying what
/// went wrong.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortFault(pub String);

impl PortFault {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl core::fmt::Display for PortFault {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PortFault {}

/// One pre-existing ledger object, as the ledger describes it to the interpreter.
///
/// Not a wire format: the encoded `ObjectImport` record stays the implementor's, and
/// this is only what the interpreter needs in order to build canonical pages —
/// which object it is, how to interpret the bytes, and the bytes themselves.
/// `logical_length` is `bytes.len()`, so a tail page cannot disagree with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectMaterial<'a> {
    /// Node-local identity the implementor commits against. Opaque here.
    pub host_object_handle: u32,
    /// Frozen layout catalogue reference. Opaque here.
    pub layout_ref: u32,
    /// Frozen type identity. Zero is allowed only in profile-less test fixtures;
    /// production materialization resolves it against the admitted Profile.
    pub object_type_id: u32,
    pub bytes: &'a [u8],
}

/// One read from a transaction-admitted object, addressed by its opaque host handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateReadRequest {
    pub host_object_handle: u32,
    pub offset: u32,
    pub length: u32,
    pub destination_capacity: u32,
}

/// Result returned by the chain-owned state plane.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateReadOutcome {
    Read(Vec<u8>),
    NeedsCapacity { required: u32 },
    UnknownHandle,
    Malformed,
}

impl StateReadOutcome {
    #[must_use]
    pub const fn registers(&self) -> (HcallStatus, u32) {
        match self {
            Self::Read(bytes) => (
                HcallStatus::Ok,
                if bytes.len() > u32::MAX as usize {
                    u32::MAX
                } else {
                    bytes.len() as u32
                },
            ),
            Self::NeedsCapacity { required } => (HcallStatus::OutOfBounds, *required),
            Self::UnknownHandle => (HcallStatus::InvalidHandle, 0),
            Self::Malformed => (HcallStatus::InvalidArgument, 0),
        }
    }
}

/// Pre-existing objects the transaction imports.
///
/// T4 §4.2 splits this work in two, and the split is why the port needs both
/// directions. The **host** produces the canonical page span — page granularity,
/// format conversion and a zeroed tail beyond `logical_length` (§3.3). The **kernel**
/// then decides materialization: a purely read-only object may reference the host's
/// span directly, while any write right makes it clone the span into transaction
/// private pages before user code runs, and bind it into the object's `ArenaRange`
/// with no user-view permission yet.
///
/// So the interpreter reads objects *through here* rather than from whatever built
/// them, and the implementor learns which span backs each object — because the span
/// handle has to reach the kernel inside the very input the implementor owns.
pub trait ObjectPlane {
    /// Optional host-owned canonical 4 KiB pages, including zero tail padding.
    /// This lease is immutable; Kernel writable materialization still clones it.
    fn canonical_object_pages(
        &self,
        _index: u32,
    ) -> Option<std::sync::Arc<[std::sync::Arc<[u8; 4096]>]>> {
        None
    }

    /// How many objects this transaction imports, in `ObjectImportRef` order.
    fn object_count(&self) -> u32;

    /// The object at `index`.
    ///
    /// # Errors
    ///
    /// An index at or beyond [`Self::object_count`]. Objects are named by position in
    /// the transaction input, so an out-of-range one means the two sides disagree
    /// about the transaction, not that an object is missing.
    fn materialize_object(&self, index: u32) -> Result<ObjectMaterial<'_>, PortFault>;

    /// Record the canonical span the interpreter built for object `index`.
    ///
    /// # Errors
    ///
    /// An out-of-range index, a span of `0` (which names no span), or an object that
    /// was already bound: rebinding would leave the kernel able to reach pages the
    /// host no longer treats as this object's.
    fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), PortFault>;

    /// The span bound to object `index`, if any. Lets a caller check its own progress
    /// without decoding the transaction input.
    fn bound_object_span(&self, index: u32) -> Option<u32>;

    /// Read admitted object bytes through the chain's authoritative transaction view.
    /// Implementations that do not expose a state plane fail closed.
    fn read_state(&self, _request: StateReadRequest) -> StateReadOutcome {
        StateReadOutcome::UnknownHandle
    }
}

/// Trusted boot claims the transaction execution input, once.
pub trait TransactionImport {
    /// Encoded length, so the caller can bounds-check its destination before
    /// spending the single import opportunity.
    fn tx_input_len(&self) -> u32;

    /// Whether an import could still succeed.
    ///
    /// False while any imported object is still unbound. T4 §4.3 forbids the root
    /// contract from gaining control unless every object's host and span handle is
    /// fixed, and the import is what hands those handles to the kernel: serving it
    /// early would put a span of `0` in front of the kernel and make the failure
    /// surface as a memory fault far from its cause.
    fn can_import(&self) -> bool;

    /// Claim the input. A short destination consumes nothing.
    fn import_tx(&mut self, output_capacity: u32) -> ImportOutcome;
}

/// The two non-returning effect operations.
///
/// Request bytes are opaque at this trait boundary: the implementor decodes them
/// with the shared `txplane_abi` codec and
/// calls `resolver` for every guest range it must own before the VM is reclaimed.
pub trait EffectSink {
    /// Stage success materials.
    ///
    /// # Errors
    ///
    /// A malformed request, material the interpreter refuses to hand over, or a call
    /// on a VM that already stopped. All of these are trusted-side faults: there is no
    /// guest left to receive a status, because both operations are non-returning.
    fn stage(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault>;

    /// Stage failure materials.
    ///
    /// # Errors
    ///
    /// As [`Self::stage`].
    fn abort(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault>;
}

/// Terminations the interpreter decides on its own, without an effect HCALL.
pub trait TerminalSignals {
    /// The interpreter's balance is exhausted. Bypasses both effect HCALLs, so no
    /// material is borrowed and no permit exists.
    ///
    /// # Errors
    ///
    /// The VM had already stopped, which means two things claim to have ended the same
    /// transaction.
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault>;

    /// A trusted-implementation fault stopped the VM. Idempotent, and never
    /// downgrades a VM that already terminated normally.
    fn terminate_on_fault(&mut self);
}

/// Whole-VM reclamation, gated on the permit.
pub trait VmReclaim {
    /// Begin reclamation for a path that staged material.
    ///
    /// # Errors
    ///
    /// A permit this implementation never issued, or a VM that is not waiting to be
    /// reclaimed through the permit path.
    fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), PortFault>;

    /// Begin reclamation for `OutOfGas` and implementation faults, which borrow
    /// nothing.
    ///
    /// # Errors
    ///
    /// A VM that went through an effect HCALL: material may still be live, and only
    /// the permit proves otherwise.
    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault>;

    /// Complete reclamation.
    ///
    /// # Errors
    ///
    /// Reclamation never began.
    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault>;
}

/// Everything the interpreter needs from a ledger, for storing one behind a pointer.
///
/// A convenience for holders, not another thing to implement: any type satisfying the
/// narrow traits gets it. `Debug` is part of it because an interpreter that stops on a
/// ledger fault has to be able to say which ledger it was talking to; an
/// implementation that cannot be printed can still be used through the narrow traits
/// individually.
pub trait LedgerPort:
    TransactionImport + ObjectPlane + EffectSink + TerminalSignals + VmReclaim + core::fmt::Debug
{
}

impl<T> LedgerPort for T where
    T: TransactionImport
        + ObjectPlane
        + EffectSink
        + TerminalSignals
        + VmReclaim
        + core::fmt::Debug
{
}

pub mod contract;
