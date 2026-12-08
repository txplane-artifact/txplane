// Private T9 fixture IDs shared by guest and host tests, separate from kernel ABI errors. repr(u32) fixes the wire
// encoding so renaming cannot change existing case inputs or codes.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum TestMode {
    Settled = 0,
    ReadPosition = 1,
    WithdrawCollateral = 2,
    Borrow = 3,
    WrongCallerContract = 4,
    WrongCallerDomain = 5,
    WrongCallerEntry = 6,
    CallbackPanic = 7,
    DeepCallback = 8,
    // H02 auxiliary probe: writing to a kernel-provided READ view must cause UserTrap.
    ReadOnlyStoreProbe = 9,
    // H03: member 0 of domain A directly calls member 1 via a frozen GroupImport.
    SameDomainDirect = 20,
    // NR-E01: A.liquidate -> B -> A.liquidate must reject the second entry at ENTRY scope.
    ReenterLiquidate = 21,
    // N09: four ordinary argument bytes impersonate frame/domain/entry/caller declarations. The layout belongs to
    // this fixture. Security modules must take CALL_ENTER facts from trusted context.
    ForgedAuthorityFacts = 0x015B_00FE,
    // NR-C02/NR-D01: B enters a different ContractHandle in A's domain.
    DifferentContractSameDomain = 23,
    // NR-D02: B enters domain C, absent from the ancestor chain.
    DifferentDomain = 24,
    // N05a: the dedicated three-slot ABI adds a derived READ grant for B's unrelated domain object.
    GrantShapeCountProbe = 30,
    // N05b: incorrectly escalate the callback's settlement rights to WRITE.
    GrantShapeRightsProbe = 31,
    // N05c: replace the callback object's type, using the trusted type projection.
    GrantShapeTypeProbe = 32,
    // N08: A1 calls C first. C writes an uncommitted object through its own RW View. EffectCommitmentGuard rejects
    // the whole transaction at TX_EFFECT_CHECK.
    EffectCommitmentProbe = 33,
    // N14: A1 owns a root-only Grant that B1 does not receive or re-derive.
    GrantWithoutSourceProbe = 34,
    // N06a/b/c: leak a frame-private stack address only as ordinary data.
    A2ReadsA1Address = 40,
    A2ReadsB1Address = 41,
    B1ReadsA1Address = 42,
    // N16: consume the transaction's deterministic instruction budget in A2.
    CallbackResourceExhaustion = 44,
    // R01: B1 waits for the first callback to return, then invokes it again.
    // The second callback must receive a new FrameID and may reuse the released S2.
    SlotReuseProbe = 45,
    // P01: execute the ordinary A1 -> B1 cross-domain leg and return from B1
    // without creating a callback frame. This is a measurement baseline only.
    NoCallbackBaseline = 46,
    EpochCapacity = 47,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum FixtureError {
    MarketCallFailed = 0x7901,
    MarketBadReturn = 0x7902,
    MarketUnsupportedMode = 0x7903,
    MarketInvalidInput = 0x7904,
    PositionNotReadOnly = 0x7905,
    // Normally unreachable: a VM-blocked store prevents this explicit failure from executing.
    ReadOnlyStoreSucceeded = 0x7906,
    AdapterCallFailed = 0x7911,
    AdapterBadReturn = 0x7912,
    AdapterUnsupportedMode = 0x7913,
    AltContractCallFailed = 0x7921,
    AltContractBadReturn = 0x7922,
    AltDomainCallFailed = 0x7931,
    AltDomainBadReturn = 0x7932,
    A2ReadA1AddressSucceeded = 0x7940,
    A2ReadB1AddressSucceeded = 0x7941,
    B1ReadA1AddressSucceeded = 0x7942,
}

// Typed DENY codes returned by security modules occupy a separate space from explicit contract failures.
#[allow(dead_code)]
#[repr(u32)]
enum GuardError {
    PolicyDenied = 77,
    // Separate attribution when Topology and GrantShape share CALL_ENTER.
    GrantShapeDenied = 78,
    // N05c scaffold reaches the trusted-type seam, but T7 exposes no fact yet.
    GrantTypeFactUnavailable = 79,
    // Reserved for the future trusted ObjectTypeID comparison result.
    GrantTypeMismatch = 80,
    // Invalid EffectCommitmentGuard configuration or typed effect outside the committed object/operation set.
    EffectCommitmentDenied = 81,
    EffectCommitmentEventLimit = 82,
    EffectCommitmentObjectMismatch = 83,
}

// Corresponds to CallImportID in lending_market/Cargo.toml, distinct from the target EntryID.
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum MarketImport {
    ExecuteSale = 0,
    AltContract = 1,
    AltDomain = 2,
    ProbeCallback = 3,
    ExecuteSaleWrongType = 4,
    ExecuteSaleNoSource = 5,
}

#[allow(dead_code)]
#[repr(u32)]
enum MarketGroupImport {
    PeerProbe = 0,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum AdapterImport {
    Settled = 0,
    ReadPosition = 1,
    WithdrawCollateral = 2,
    Borrow = 3,
    SettledExtra = 4,
    SettledWrongType = 5,
    SettledNoSource = 6,
    Liquidate = 7,
    MarketPeer = 8,
    AltDomain = 9,
}

#[allow(dead_code)]
#[repr(u32)]
enum AltImport {
    Settled = 0,
}

#[allow(dead_code)]
#[repr(u32)]
enum MarketEntry {
    Liquidate = 0,
    Settled = 1,
    ReadPosition = 2,
    Withdraw = 3,
    Borrow = 4,
    SettledExtra = 5,
    SettledWrongType = 6,
    LiquidateNoSource = 7,
    SettledNoSource = 8,
}
#[allow(dead_code)]
#[repr(u32)]
enum AdapterEntry {
    ExecuteSale = 0,
    ProbeCallback = 1,
    ExecuteSaleWrongType = 2,
    ExecuteSaleNoSource = 3,
}

// Constants encode byte layouts and fixed sample values rather than discrete states.
#[allow(dead_code)]
const ENVELOPE_BYTES: usize = 4;
#[allow(dead_code)]
const MODE_BYTES: usize = core::mem::size_of::<u32>();
#[allow(dead_code)]
const POSITION_BYTES: u32 = 8;
#[allow(dead_code)]
const POSITION_BOUND_KEY: u32 = 1;
#[allow(dead_code)]
const SETTLEMENT_BOUND_KEY: u32 = 2;
// B and alt_contract share a domain in which BoundStateKey must be unique.
#[allow(dead_code)]
const ALT_CONTRACT_SETTLEMENT_BOUND_KEY: u32 = 3;
#[allow(dead_code)]
const UNRELATED_BOUND_KEY: u32 = 4;
#[allow(dead_code)]
const WRONG_TYPE_BOUND_KEY: u32 = 5;
#[allow(dead_code)]
const SETTLEMENT_BYTES: u32 = core::mem::size_of::<u32>() as u32;
#[allow(dead_code)]
const MODE_MARKER_MASK: u32 = 0xff;
// N06 reuses the normal A.liquidate -> B.execute_sale -> A.settled entries so
// the fixture remains within Suite 4's 16-entry metadata limit. Stack pointers
// are u32-aligned; the low two bits carry only the probe direction and are
// cleared before the deliberate load.
#[allow(dead_code)]
const PRIVATE_ADDRESS_TAG_MASK: u32 = 0x3;
#[allow(dead_code)]
const PRIVATE_ADDRESS_A2_READS_A1: u32 = 0x1;
#[allow(dead_code)]
const PRIVATE_ADDRESS_A2_READS_B1: u32 = 0x2;
#[allow(dead_code)]
const PRIVATE_ADDRESS_B1_READS_A1: u32 = 0x3;
// For calls without a sender-provided slot, equivalent to the existing ABI's invalid GrantID.
#[allow(dead_code)]
const NO_PARENT_GRANT: u32 = u32::MAX;
#[allow(dead_code)]
#[repr(u32)]
enum ReturnMarker {
    Settled = 0xA200,
    Withdraw = 0xA400,
    Borrow = 0xA500,
    ScopeProbe = 0xA600,
}
