mod artifact_content;
mod codec;
pub use artifact_content::ArtifactContent;

pub use codec::{
    decode_process_execution_package, encode_process_execution_package,
    decode_artifact, decode_contract_manifest, decode_execution_package, decode_execution_profile,
    decode_execution_result, decode_hcall_request, decode_hcall_response, decode_ledger_object,
    decode_receipt, decode_transaction, encode_artifact, encode_contract_manifest,
    validated_execution_package_len, encode_execution_package, encode_execution_profile, encode_execution_result,
    encode_hcall_request, encode_hcall_response, encode_hcall_response_v1, encode_ledger_object,
    encode_receipt, encode_transaction,
};

use std::collections::BTreeMap;

pub use txplane_abi::suite::stable_v1::domain_image::DomainLayoutV1;
pub use txplane_abi::suite::stable_v1::trust_group::{
    LinkBindingV1, MemberGroupExportV1, MemberPlacementV1,
};

pub type ArtifactId = u64;
pub type ObjectId = u64;
pub type ProfileId = u64;
pub type TransactionId = u64;
pub type ContractHandle = u32;
pub type ObjectImportRef = u32;
pub type HostObjectHandle = u32;
pub type HostContractRecordHandle = u32;
pub type HostGasObjectHandle = u32;
pub type FeeTermsHandle = u32;

/// Persistent owner identity in the chain ledger.
///
/// Recipients in the shared effect ABI use transaction-local handles. Only the chain adapter can resolve these to
/// persistent native identities, so this record stores neither ContractHandle nor a transaction-local ObjectID.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OwnerIdentity {
    Account(u64),
    Contract(ArtifactId),
    Object(ObjectId),
    /// Fixed-width chain-native owner address.
    Address([u8; 32]),
    Shared(u64),
    Immutable,
}

impl std::fmt::Display for OwnerIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shared(version) => write!(formatter, "shared:{version}"),
            Self::Immutable => formatter.write_str("immutable"),
            Self::Account(id) => write!(formatter, "account:{id}"),
            Self::Contract(id) => write!(formatter, "contract:{id}"),
            Self::Object(id) => write!(formatter, "object:{id}"),
            Self::Address(address) => {
                formatter.write_str("address:0x")?;
                for byte in address {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

impl From<u64> for OwnerIdentity {
    fn from(account: u64) -> Self {
        Self::Account(account)
    }
}

/// Deterministic Demo mapping from the native `u64` account namespace into
/// `AddressV1`. Production chains may replace this adapter while
/// preserving the 32-byte ABI width.
#[must_use]
pub fn account_address_v1(account: u64) -> [u8; 32] {
    let mut address = [0u8; 32];
    address[..core::mem::size_of::<u64>()].copy_from_slice(&account.to_le_bytes());
    address
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum OwnerKind {
    Account = 1,
    Contract = 2,
    Object = 3,
    Address = 4,
    Shared = 5,
    Immutable = 6,
}

impl OwnerIdentity {
    #[must_use]
    pub const fn kind(&self) -> OwnerKind {
        match self {
            Self::Account(_) => OwnerKind::Account,
            Self::Contract(_) => OwnerKind::Contract,
            Self::Object(_) => OwnerKind::Object,
            Self::Address(_) => OwnerKind::Address,
            Self::Shared(_) => OwnerKind::Shared,
            Self::Immutable => OwnerKind::Immutable,
        }
    }

    #[must_use]
    pub fn matches_account(&self, account: u64) -> bool {
        *self == Self::Account(account) || *self == Self::Address(account_address_v1(account))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ArtifactKind {
    UserContract = 1,
    KernelImage = 2,
    Service = 3,
    SecurityModule = 4,
    PrelinkedImage = 5,
    Manifest = 6,
    /// Authorization-policy module artifact.
    PolicyModule = 7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VmKind {
    FakeTest = 1,
    // Value 2 is retired.
    TxPlaneRv32 = 3,
    // Values 4 and 5 are retired and must not be reassigned.
    /// Retired pre-TxPlane embedded interpreter discriminant; decode-only tombstone.
    Riscv32Vm = 6,
    /// Retired host-managed pool discriminant; decode-only tombstone.
    Riscv32VmPool = 7,
    /// Retired direct-prelink discriminant; decode-only tombstone.
    Riscv32VmPrelink = 8,
    /// Retired prelink/OPRT mini-kernel discriminant; decode-only tombstone.
    Riscv32VmPrelinkMiniKernel = 9,
}

/// Artifact encoding used at deployment and execution. Value 2 is reserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ArtifactFormat {
    FakeBytesV1 = 1,
    RiscvElf32Le = 3,
    // Values 4 and 5 are retired and must not be reassigned.
    /// Deployment-verified canonical image consumed by the TxPlane RV32 hot path.
    /// Raw RV32 ELF is an upload format and is never executed directly.
    TxPlaneDomainImageV1 = 6,
    /// Immutable `TXAR` artifact object value.
    TxPlaneArtifactV1 = 7,
    /// Normalized member-local TXMI; never interchangeable with TXDI.
    TxPlaneMemberImageV1 = 8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EffectAuthority {
    FakeTest = 1,
    HostCollected = 2,
    TxPlaneGuestSealed = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionTarget {
    pub vm_kind: VmKind,
    pub vm_abi_version: u16,
    pub effect_authority: EffectAuthority,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Artifact {
    pub id: ArtifactId,
    pub kind: ArtifactKind,
    pub format: ArtifactFormat,
    pub content: ArtifactContent,
    pub digest: u64,
    pub metadata: BTreeMap<String, String>,
}

impl Artifact {
    #[must_use]
    pub fn new(
        id: ArtifactId,
        kind: ArtifactKind,
        format: ArtifactFormat,
        content: impl Into<ArtifactContent>,
    ) -> Self {
        let content = content.into();
        let digest = content.stable_digest();
        Self {
            id,
            kind,
            format,
            content,
            digest,
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn has_valid_digest(&self) -> bool {
        self.digest == self.content.stable_digest()
    }

    /// Persistent reference for this immutable artifact.
    ///
    /// The demo ledger never mutates an artifact under an existing id, so every
    /// accepted artifact is version 1. Re-publishing identical bytes is idempotent.
    #[must_use]
    pub const fn as_artifact_ref(&self) -> txplane_abi::suite::stable_v1::artifact::ArtifactRefV1 {
        txplane_abi::suite::stable_v1::artifact::ArtifactRefV1::new(self.id, 1)
    }
}

/// Deterministic non-cryptographic digest for artifact identity in the minimal
/// harness. Replace at the deployment boundary if cryptographic authenticity
/// becomes part of the paper claim.
#[must_use]
pub fn stable_digest(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    bytes.iter().fold(OFFSET, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(PRIME)
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AccessMode {
    Read = 1,
    Write = 2,
    WriteDelete = 3,
}

/// Rights carried by a ledger import. The representation intentionally matches
/// `GRANT_READ/WRITE/DELETE` in the runtime ABI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ObjectRights(pub u32);

impl ObjectRights {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const DELETE: Self = Self(4);
    pub const MASK: u32 = Self::READ.0 | Self::WRITE.0 | Self::DELETE.0;

    #[must_use]
    pub const fn contains(self, right: Self) -> bool {
        self.0 & right.0 == right.0
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 & !Self::MASK == 0
            && (self.0 & Self::WRITE.0 == 0 || self.0 & Self::READ.0 != 0)
            && (self.0 & Self::DELETE.0 == 0 || self.0 & Self::READ.0 != 0)
    }
}

impl AccessMode {
    #[must_use]
    pub fn allows_write(self) -> bool {
        matches!(self, Self::Write | Self::WriteDelete)
    }

    #[must_use]
    pub const fn allows_delete(self) -> bool {
        matches!(self, Self::WriteDelete)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectInput {
    pub object_id: ObjectId,
    pub version: u64,
    pub access_mode: AccessMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArgumentLayout {
    RawBytes { min_len: u32, max_len: u32 },
    FixedBytes { len: u32 },
}

/// How a contract entry is selected when the transaction runs.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub enum EntryLoader {
    /// Run from the deployed image's ELF `e_entry` (single-entry ABI).
    #[default]
    SingleElf,
    /// Resolve entry by exported symbol via the prelink dynamic linker (multi-entry ABI).
    PrelinkDynamic {
        symbol: String,
        module: String,
        function: String,
    },
    /// The member has no external transaction entry. It may still be selected
    /// through a frozen group link from another member in the same domain.
    NotCallable,
}

/// Object locations in an entry's argument or return type tree.
///
/// `value_path_id` values are the zero-based indices of a depth-first preorder
/// walk of the declared object positions. V1 byte-only layouts have empty tables.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EntryAbiAccessPlan {
    pub argument_object_paths: Vec<u32>,
    pub return_object_paths: Vec<u32>,
    /// Paths follow object positions in argument order followed by result order. Byte-only entries have no object
    /// positions and leave this empty.
    pub object_bindings: Vec<ObjectPolicyBinding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ObjectSource {
    SenderProvided = 0,
    DomainBound = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectPolicyBinding {
    pub policy_id: u32,
    pub source: ObjectSource,
    pub bound_state_key: u32,
    pub layout_constraint_ref: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryAbi {
    pub abi_version: u16,
    pub argument_layout: ArgumentLayout,
    pub loader: EntryLoader,
    pub entry_id: u32,
    pub access_plan: EntryAbiAccessPlan,
}

impl Default for EntryAbi {
    fn default() -> Self {
        Self::single_elf(ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        })
    }
}

impl EntryAbi {
    /// Single-entry ABI at ELF `e_entry` (`abi_version` 1).
    #[must_use]
    pub fn single_elf(argument_layout: ArgumentLayout) -> Self {
        Self {
            abi_version: 1,
            argument_layout,
            loader: EntryLoader::SingleElf,
            entry_id: 0,
            access_plan: EntryAbiAccessPlan::default(),
        }
    }

    /// Prelink multi-entry ABI resolved by exported symbol (`abi_version` 2).
    #[must_use]
    pub fn prelink_dynamic(
        symbol: impl Into<String>,
        module: impl Into<String>,
        function: impl Into<String>,
        argument_layout: ArgumentLayout,
    ) -> Self {
        Self {
            abi_version: 2,
            argument_layout,
            loader: EntryLoader::PrelinkDynamic {
                symbol: symbol.into(),
                module: module.into(),
                function: function.into(),
            },
            entry_id: 0,
            access_plan: EntryAbiAccessPlan::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundObject {
    pub object_id: ObjectId,
    /// The slot name this domain declares for the object. Non-zero, and unique within
    /// the manifest: a domain reaching one object through two names, or two objects
    /// through one, would leave the key unable to say which object it means.
    pub bound_state_key: u32,
    pub access_mode: AccessMode,
}

/// Stable state slot declared by the domain. A slot may start unbound and acquire an object in a later transaction
/// through CREATE or a linear transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundStateSlot {
    pub bound_state_key: u32,
    pub object_type_id: u32,
    pub access_mode: AccessMode,
}

/// Persistent domain identity in the ledger. Each transaction independently assigns dense DomainIDs to
/// participating domains.
pub type DomainBindingId = u64;
/// Opaque, non-zero handle valid only in one execution package.
pub type DomainLoadHandle = u32;
/// Stable host-private digest of a complete domain load plan.
pub type DomainLoadKey = [u8; 32];

/// Durable identity assigned to one atomically deployed BPA package.
pub type PackageId = u64;
/// Reserved ABI/type package used by the in-tree contract toolchain.
pub const SYSTEM_PACKAGE_ID: PackageId = 0x1;
/// First identifier available to a user BPA deployment.
pub const FIRST_USER_PACKAGE_ID: PackageId = 0x10;

/// One entry in DomainBindingRecord.MemberRefs[]. Its position is the frozen MemberIndex. Preserve registration
/// order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainMemberRef {
    pub contract_artifact_id: ArtifactId,
    pub code_artifact_id: ArtifactId,
}

/// Native chain binding for a multi-member protection domain.
///
/// The id persists in the ledger and member order is fixed at deployment. Assigning dense transaction-local
/// DomainIDs to participating domains preserves that order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainBindingRecord {
    pub id: DomainBindingId,
    pub members: Vec<DomainMemberRef>,
    /// Complete deployment-time group-call binding table. The order is fixed by
    /// `(caller_member_index, import_id)` and validated against every member's
    /// dense import range before the binding is published.
    pub link_bindings: Vec<LinkBindingV1>,
}

/// Minimal durable deployment metadata needed to reconstruct one member image.
/// Raw BPA ABI/layout/ELF bytes are deliberately not duplicated here: the
/// normalized code artifact and these verified projections are sufficient.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberDeploymentRecord {
    pub package_id: PackageId,
    pub unit_index: u32,
    pub member_index: u32,
    pub contract_artifact_id: ArtifactId,
    pub domain_claim: u32,
    pub content_hash: [u8; 32],
    /// Digest of the canonical normalized `DomainImageV1` artifact.
    pub domain_image_hash: [u8; 32],
    pub layout: DomainLayoutV1,
    /// RVA of the writable `MemberRuntimeV1` cell, or zero for a member without a group runtime.
    pub runtime_data_offset: u32,
    pub group_import_count: u32,
    pub group_exports: Vec<MemberGroupExportV1>,
}

/// Durable package directory created by one successful atomic BPA deployment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageDeploymentRecord {
    pub id: PackageId,
    pub format_version: u32,
    pub bpa_hash: [u8; 32],
    pub dependencies: Vec<PackageId>,
    /// Contract artifact IDs in canonical BPA `unit_index` order.
    pub members: Vec<ArtifactId>,
}

/// One verified member projected into a transaction-local domain load plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainLoadMember {
    pub member_index: u32,
    pub package_id: PackageId,
    pub unit_index: u32,
    pub contract_artifact_id: ArtifactId,
    pub code_artifact_id: ArtifactId,
    pub domain_image_hash: [u8; 32],
    pub layout: DomainLayoutV1,
    pub runtime_data_offset: u32,
    pub group_import_count: u32,
    pub group_exports: Vec<MemberGroupExportV1>,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

/// Host-private, transaction-local plan for one closed protection domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainLoadPlan {
    pub domain_id: u32,
    pub domain_load_handle: DomainLoadHandle,
    pub domain_load_key: DomainLoadKey,
    pub domain_binding_id: DomainBindingId,
    /// Complete frozen member directory, including address holes for members
    /// outside this transaction's selected set.
    pub members: Vec<DomainLoadMember>,
    pub link_bindings: Vec<LinkBindingV1>,
    /// Canonical ascending set of member indices materialized for this run.
    pub load_member_set: Vec<u32>,
    pub link_span: u32,
    pub domain_span: u32,
}

/// Business-parameter layout for one prelink multi-entry export (`module::function`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrelinkEntrySignature {
    pub module: String,
    pub function: String,
    /// Frozen external entry identifier carried by the deployment manifest.
    pub entry_id: u32,
    /// Verified ELF-relative offset of the external ABI adapter.
    pub external_entry_offset: u32,
    /// Deployment-frozen base visibility enforced before entry hooks.
    pub visibility: EntryVisibility,
    /// Persistent caller identities for `CALLER_SET`, sorted by artifact id.
    pub caller_contract_artifact_ids: Vec<ArtifactId>,
    /// Deployment-selected entry security bindings, sorted by binding id.
    pub security_bindings: Vec<EntrySecurityBinding>,
    pub params: Vec<PrelinkParamKind>,
    /// Ordinary return values in the Entry ABI.
    pub returns: Vec<PrelinkParamKind>,
    /// Per-entry object access plan. Dynamic selection must not reuse the
    /// package's default entry plan.
    pub access_plan: EntryAbiAccessPlan,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u32)]
pub enum EntryVisibility {
    #[default]
    Public = 1,
    RootOnly = 2,
    CallerSet = 3,
}

/// Persistent form of one entry-level security binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntrySecurityBinding {
    pub binding_id: u32,
    /// Stable runtime `ModuleID`, not an artifact id or host handle.
    pub module_id: u32,
    pub hook_mask: u32,
    /// Immutable binding configuration copied into `EntryMetadataBundleV1`.
    pub config: Vec<u8>,
}

/// Persistent, artifact-addressed form of one caller-local external call import.
/// Deployment validates the complete ABI and stores only the resolved identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractCallImport {
    pub import_id: u32,
    pub target_contract_artifact_id: ArtifactId,
    pub target_entry_id: u32,
}

/// Caller-local import resolved to a target contract and entry at deployment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallBindingImport {
    pub caller_contract_handle: u32,
    pub call_import_id: u32,
    pub target_contract_handle: u32,
    pub target_entry_id: u32,
}

/// Ordinary values the host can place in a counted contract ABI image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrelinkParamKind {
    U32,
    /// Legacy fixed 256-byte value; its existing metadata and wire tag stay valid.
    Bytes256,
    /// A fixed ordinary value of 1..=16384 bytes, without a dynamic header.
    FixedBytes(u32),
    VectorU32,
    String,
    StructValue(u32),
    /// A dynamic ordinary value with a declared 0..=16384 byte bound.
    Bytes(u32),
}

impl PrelinkParamKind {
    pub fn abi_type(self) -> u32 {
        self.entry_type_word().unwrap_or(0)
    }

    /// The shared Entry ABI is the authority for parameterized type bounds.
    pub fn entry_type_word(self) -> Option<u32> {
        use txplane_abi::suite::stable_v1::entry_abi::{
            ABI_TY_BYTES256, ABI_TY_U32, bounded_bytes_type, fixed_bytes_type,
        };
        match self {
            Self::U32 => Some(ABI_TY_U32),
            Self::Bytes256 => Some(ABI_TY_BYTES256),
            Self::FixedBytes(length) => fixed_bytes_type(length),
            Self::Bytes(maximum) => bounded_bytes_type(maximum),
            Self::VectorU32 => Some(txplane_abi::suite::stable_v1::entry_abi::ABI_TY_VECTOR_U32),
            Self::String => Some(txplane_abi::suite::stable_v1::entry_abi::ABI_TY_STRING),
            Self::StructValue(tag) => {
                txplane_abi::suite::stable_v1::entry_abi::StructValueShape::from_tag(tag)
                    .map(|_| tag)
            }
        }
    }
}

pub type EntryHookBinding = txplane_abi::suite::stable_v1::hook::EntryHookBindingV1;
pub type EffectBinding = txplane_abi::suite::stable_v1::hook::EffectBindingV1;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContractManifest {
    pub contract_artifact_id: ArtifactId,
    pub entry_abi: EntryAbi,
    pub dependencies: Vec<ArtifactId>,
    /// Entry-local CALL_ENTER hooks, ordered by binding id.
    pub entry_hooks: Vec<EntryHookBinding>,
    /// Entry-local effect guards, ordered by binding id.
    pub effect_bindings: Vec<EffectBinding>,
    /// Stable state slots in strictly increasing bound_state_key order. bound_objects records initial deployment
    /// bindings. Later bindings live in the ledger directory and never change the immutable manifest.
    pub bound_state_slots: Vec<BoundStateSlot>,
    pub bound_objects: Vec<BoundObject>,
    /// Object types this member may create. An empty set encodes as
    /// `create_type_set_ref = 0` and forbids `KCALL_OBJECT_CREATE`.
    pub creatable_object_types: Vec<u32>,
    /// Declared nonzero member-local event IDs in strictly increasing order, up to 64 entries.
    pub event_types: Vec<u32>,
    /// Per-entry business argument layouts for `PrelinkDynamic` packages.
    /// When non-empty, invoke must resolve `(module, function)` against this table.
    pub prelink_entry_signatures: Vec<PrelinkEntrySignature>,
    /// Caller-local imports, strictly ordered by `import_id` from zero.
    pub call_imports: Vec<ContractCallImport>,
}

impl ContractManifest {
    /// Returns the declared business-parameter layout for a prelink entry, if any.
    #[must_use]
    pub fn prelink_param_layouts(
        &self,
        module: &str,
        function: &str,
    ) -> Option<&[PrelinkParamKind]> {
        self.prelink_entry_signatures
            .iter()
            .find(|entry| entry.module == module && entry.function == function)
            .map(|entry| entry.params.as_slice())
    }
}

/// What a transaction asks the chain to do.
///
/// Deployment is a transaction rather than a host-side call so that publishing code and
/// running it share one ordering, one identifier space, and one receipt format. The two
/// variants carry disjoint fields, which is why they are an enum rather than a struct
/// with optional members.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionPayload {
    /// Run an already-published contract.
    Invoke {
        entry_contract: ArtifactId,
        contract_dependencies: Vec<ArtifactId>,
        arguments: Vec<u8>,
        object_inputs: Vec<ObjectInput>,
    },
    /// Publish contract code together with the manifest that describes it.
    ///
    /// The manifest's `contract_artifact_id` is the identifier the code is published
    /// under, so the two cannot disagree.
    Deploy {
        format: ArtifactFormat,
        code: Vec<u8>,
        manifest: ContractManifest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction {
    pub id: TransactionId,
    pub caller: u64,
    pub resource_limit: u64,
    /// Fee authority is optional for legacy experimental backends. `TxPlaneRv32`
    /// requires it before VM creation.
    pub gas_payment: Option<GasPaymentRequest>,
    pub payload: TransactionPayload,
}

impl Transaction {
    /// The artifact this transaction publishes or runs.
    #[must_use]
    pub const fn contract_id(&self) -> ArtifactId {
        match &self.payload {
            TransactionPayload::Invoke { entry_contract, .. } => *entry_contract,
            TransactionPayload::Deploy { manifest, .. } => manifest.contract_artifact_id,
        }
    }

    #[must_use]
    pub const fn is_deploy(&self) -> bool {
        matches!(self.payload, TransactionPayload::Deploy { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerObject {
    pub id: ObjectId,
    pub version: u64,
    pub owner: OwnerIdentity,
    /// Type-directory entry used for layout and create-authority checks.
    pub object_type_id: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectType {
    pub id: u32,
    pub layout_ref: u32,
    pub max_logical_length: u32,
    pub transfer_policy: ObjectTransferPolicy,
}

/// Chain-level transfer constraints from the object type catalog. The kernel performs authorization state
/// transitions. At commit the chain independently checks the final recipient against this catalog.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectTransferPolicy {
    pub transferable: bool,
    pub allowed_recipient_kinds: Vec<OwnerKind>,
    /// Applies only to data-object recipients. An empty set disallows transfers to every object type.
    pub allowed_recipient_object_types: Vec<u32>,
    /// Optional policy ID. When present, the execution profile must admit the policy.
    pub policy_id: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeeTerms {
    pub id: FeeTermsHandle,
    pub gas_price: u64,
    pub fee_asset: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GasPaymentRequest {
    pub gas_object_id: ObjectId,
    pub fee_terms_handle: FeeTermsHandle,
    pub expected_version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GasPayment {
    pub host_gas_object_handle: HostGasObjectHandle,
    pub gas_object_id: ObjectId,
    pub gas_limit: u64,
    pub fee_terms_handle: FeeTermsHandle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeeSettlement {
    pub gas_object_id: ObjectId,
    pub gas_used: u64,
    pub fee_amount: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractImport {
    pub host_contract_record_handle: HostContractRecordHandle,
    pub domain_id: u32,
    pub member_index: u32,
    pub domain_load_handle: DomainLoadHandle,
    pub entry_first: u32,
    pub call_binding_first: u32,
    pub create_type_set_ref: u32,
    /// The named slots this domain declared, and their object types. Key legality is
    /// decided against this and nothing else.
    pub bound_state_key_set_ref: u32,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectImport {
    pub host_object_handle: HostObjectHandle,
    pub ledger_object_id: ObjectId,
    pub input_version: u64,
    pub page_span_handle: u32,
    /// Entry in the frozen type directory, which is what delete, transfer and
    /// named-slot type matching are judged against.
    pub object_type_id: u32,
    pub object_layout_ref: u32,
    pub logical_length: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundStateAccess {
    pub object_import_ref: ObjectImportRef,
    pub contract_handle: ContractHandle,
    /// Which declared slot of that domain this grant fills.
    pub bound_state_key: u32,
    pub rights: ObjectRights,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootArgumentAccess {
    pub object_import_ref: ObjectImportRef,
    pub value_path_id: u32,
    pub rights: ObjectRights,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Environment {
    pub block_height: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub sender: Vec<u8>,
    pub transaction_identity: Vec<u8>,
}

pub const DEFAULT_MAX_TX_INPUT_BYTES: u32 =
    txplane_abi::suite::stable_v1::resource_budget::EXECUTION_INPUT_BYTES;
pub const DEFAULT_MAX_EFFECT_MATERIAL_BYTES: u32 = 1_048_576;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum TraceLevel {
    Effect = 1,
    #[default]
    Lineage = 2,
    Full = 3,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicySetEntry {
    pub policy_id: u32,
    /// None for built-in policies. External policies reference a SecurityModule artifact.
    pub artifact_id: Option<ArtifactId>,
    pub abi_version: u32,
    /// Entry offset from the start of the policy module image.
    pub entry_offset: u32,
    pub stack_budget: u32,
    pub trace_requirement: TraceLevel,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KCallBinding {
    pub kcall_id: u32,
    pub handler_artifact_id: ArtifactId,
    pub handler_export_id: u32,
    pub abi_version: u32,
    pub cost_key: String,
    pub security_module_ids: Vec<ArtifactId>,
}

pub type SystemHookKind = txplane_abi::suite::stable_v1::hook::SystemHookKindV1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemHookBinding {
    pub hook_kind: SystemHookKind,
    pub security_artifact_id: ArtifactId,
    pub handler_export_id: u32,
    pub abi_version: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionProfile {
    pub id: ProfileId,
    pub target: ExecutionTarget,
    pub kernel_artifact_id: Option<ArtifactId>,
    pub service_artifact_ids: Vec<ArtifactId>,
    pub security_module_ids: Vec<ArtifactId>,
    /// Read-only set of admitted policies in strictly increasing policy_id order.
    pub policy_set: Vec<PolicySetEntry>,
    pub trace_level: TraceLevel,
    pub kcall_catalog: BTreeMap<u32, String>,
    /// Structured function-module dispatch table in strictly increasing kcall_id order.
    pub kcall_bindings: Vec<KCallBinding>,
    /// Freeze in configuration append order. Hooks of the same hook_kind execute in their relative order here.
    pub system_hook_bindings: Vec<SystemHookBinding>,
    pub error_catalog: BTreeMap<u16, String>,
    pub cost_schedule: BTreeMap<String, u64>,
    pub max_tx_input_bytes: u32,
    pub max_effect_material_bytes: u32,
}

impl Default for ExecutionProfile {
    fn default() -> Self {
        Self {
            id: 0,
            target: ExecutionTarget {
                vm_kind: VmKind::FakeTest,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::FakeTest,
            },
            kernel_artifact_id: None,
            service_artifact_ids: Vec::new(),
            security_module_ids: Vec::new(),
            policy_set: Vec::new(),
            trace_level: TraceLevel::Lineage,
            kcall_catalog: BTreeMap::new(),
            kcall_bindings: Vec::new(),
            system_hook_bindings: Vec::new(),
            error_catalog: BTreeMap::new(),
            cost_schedule: BTreeMap::new(),
            max_tx_input_bytes: DEFAULT_MAX_TX_INPUT_BYTES,
            max_effect_material_bytes: DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectSnapshot {
    pub id: ObjectId,
    pub version: u64,
    pub owner: OwnerIdentity,
    /// Immutable committed bytes; native wire encoding remains unchanged.
    pub data: std::sync::Arc<[u8]>,
    pub access_mode: AccessMode,
}

/// Chain-to-host snapshot of the authoritative configuration object.
///
/// `encoded` is an exact `kernel_config::v1::KernelDomainConfigV2` blob. The
/// height is frozen with the transaction so the host derives one immutable
/// `ExecutionProfileV1` and never observes a later configuration version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistentObjectSnapshot {
    pub object_id: ObjectId,
    pub object_version: u64,
    pub object_type_id: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelConfigSnapshot {
    pub object_id: ObjectId,
    pub object_version: u64,
    pub block_height: u64,
    pub encoded: Vec<u8>,
    /// Exact read-only inputs selected by the three persistent configuration
    /// references in the wire header, sorted by ObjectID.
    pub referenced_objects: Vec<PersistentObjectSnapshot>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionPackage {
    pub transaction_id: TransactionId,
    pub caller: u64,
    /// ABI compatibility ID. Consumers validate it before interpreting the package.
    pub abi_suite_id: u32,
    pub kernel_config: Option<KernelConfigSnapshot>,
    pub profile: ExecutionProfile,
    pub kernel_artifact: Option<Artifact>,
    pub entry_artifact: Artifact,
    pub referenced_artifacts: Vec<Artifact>,
    /// Trusted host-side plans. Ledger V4 publishes each domain load handle, member layout and call-binding slice.
    pub domain_load_plans: Vec<DomainLoadPlan>,
    pub contract_manifests: Vec<ContractManifest>,
    pub object_inputs: Vec<ObjectSnapshot>,
    /// Canonically ordered imports used by the `TxPlane` ledger ABI.
    pub contract_imports: Vec<ContractImport>,
    /// Strictly ordered by `(caller_contract_handle, call_import_id)`.
    pub call_binding_imports: Vec<CallBindingImport>,
    /// Frozen entry-level hook/effect metadata selected for this package.
    pub entry_runtime_records: Vec<EntryRuntimeRecord>,
    /// Canonical `EntryMetadataBundleV1` bytes published with Ledger V4.
    pub entry_metadata: Vec<u8>,
    pub object_imports: Vec<ObjectImport>,
    pub bound_state_access: Vec<BoundStateAccess>,
    pub root_argument_access: Vec<RootArgumentAccess>,
    pub environment: Environment,
    pub gas_payment: Option<GasPayment>,
    pub arguments: Vec<u8>,
    pub resource_limit: u64,
}

/// Whether this ABI compatibility ID selects Ledger V4.
pub const fn uses_ledger_v4(suite_id: u32) -> bool {
    txplane_abi::suite::stable_v1::accepts_suite(suite_id)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryRuntimeRecord {
    pub contract_artifact_id: ArtifactId,
    pub domain_id: u32,
    pub member_index: u32,
    pub entry_id: u32,
    pub entry_abi_version: u16,
    pub entry_abi_table_handle: u32,
    pub call_hooks: Vec<EntryHookBinding>,
    pub effect_bindings: Vec<EffectBinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedWrite {
    pub object_id: ObjectId,
    pub expected_version: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedEffectSet {
    pub transaction_id: TransactionId,
    pub writes: Vec<SealedWrite>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum LedgerOperation {
    Create = 1,
    Update = 2,
    Delete = 3,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteEpochMaterial {
    pub grant_id: u32,
    pub source_frame_id: u32,
}

/// Host-side representation of a shared ABI recipient before projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnershipRecipient {
    Encoded(Vec<u8>),
    Contract(ContractHandle),
    Object(u32),
    Shared(u64),
    Immutable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnershipMaterial {
    pub source_grant_id: u32,
    pub source_frame_id: u32,
    /// Host-resolved contract handle for `source_frame_id`.
    pub source_contract_handle: Option<ContractHandle>,
    /// Host-resolved final status of `source_grant_id`.
    pub source_grant_status: Option<u32>,
    pub bound_state_key: u32,
    pub recipient: OwnershipRecipient,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectMaterial {
    /// Transaction-local dense object identifier.
    pub object_id: u32,
    pub operation: LedgerOperation,
    pub object_type_id: Option<u32>,
    pub logical_length: u32,
    pub data: Vec<u8>,
    pub ownership: Option<OwnershipMaterial>,
    pub write_epochs: Vec<WriteEpochMaterial>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventMaterial {
    /// Persistent emitting member identity. Leave it as None when absent from older receipts. Local handles cannot
    /// establish it.
    pub emitter_artifact_id: Option<ArtifactId>,
    pub source_frame_id: u32,
    pub emitter_contract_handle: ContractHandle,
    pub event_type: u32,
    pub topics: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum FailureKind {
    UserPanic = 1,
    UserTrap = 2,
    SemanticError = 3,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailureMaterial {
    pub kind: FailureKind,
    pub error_code: u32,
    pub source_frame_id: u32,
    pub source_contract_handle: ContractHandle,
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RootResult {
    pub bytes: Vec<u8>,
    pub object_projections: Vec<RootObjectProjection>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootObjectProjection {
    pub value_path_id: u32,
    pub object_id: u32,
    pub range_offset: u32,
    pub range_length: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutionOutcome {
    Return(RootResult),
    Panic(FailureMaterial),
    Trap(FailureMaterial),
    OutOfGas,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedExecutionResult {
    pub transaction_id: TransactionId,
    pub outcome: ExecutionOutcome,
    pub object_materials: Vec<ObjectMaterial>,
    pub events: Vec<EventMaterial>,
    pub fee_settlement: FeeSettlement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HcallRequest {
    GetArtifact {
        artifact_id: ArtifactId,
    },
    GetObject {
        object_id: ObjectId,
        expected_version: u64,
    },
    SubmitEffects {
        effects: SealedEffectSet,
    },
    /// A host-mediated call into another contract.
    ///
    /// This is the baseline's only way to reach another contract, and modelling it
    /// faithfully is the point of the comparison: the caller leaves the VM entirely, the
    /// host instantiates a fresh VM for the callee, and arguments and results cross the
    /// boundary by copying. A mini-kernel performs the equivalent transfer inside one VM
    /// as a protection-domain switch, and the difference in cost is the measurement.
    CallContract {
        contract_id: ArtifactId,
        arguments: Vec<u8>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HcallResponse {
    Artifact(Artifact),
    Object(ObjectSnapshot),
    EffectsSubmitted,
    /// A nested call finished successfully. `returned` carries whatever the callee
    /// produced, and `usage` folds the callee's consumption back into the caller's
    /// accounting so that a chain of calls reports one total.
    CallReturned {
        returned: Vec<u8>,
        usage: ResourceUsage,
    },
    Error(crate::error::ErrorCode),
}

/// The unit `native_instructions` is counted in.
///
/// Unit of native execution reported in a transaction receipt.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum NativeUnit {
    // Values 2 and 4 are retired and must not be reassigned.
    #[default]
    FakeStep = 1,
    RiscvInstruction = 3,
    Riscv32VmCycle = 5,
}

/// What a transaction consumed.
///
/// These are the ablation's raw measurements, so the fields are chosen to mean the same
/// thing on every backend even when the mechanism behind them differs completely. In
/// particular [`Self::cross_domain_calls`] counts the *transfers a workload asks for*,
/// not how they are implemented: the baseline satisfies each one with a host round trip
/// and a fresh VM, a mini-kernel with an in-VM domain switch. Holding that count equal
/// while the latency differs is exactly the comparison the paper makes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceUsage {
    pub native_unit: NativeUnit,
    /// Guest instructions retired. Meaningful *within* one VM only; see [`NativeUnit`].
    pub native_instructions: u64,
    pub gas_consumed: u64,
    pub kcalls: u64,
    pub hcalls: u64,
    pub copied_bytes: u64,
    /// Control transfers from one contract to another, however they are realised.
    pub cross_domain_calls: u64,
    /// The most guest address space live at once, in bytes.
    ///
    /// A caller is suspended, not unloaded, while its callee runs, so a call chain holds
    /// every frame's address space simultaneously and this is their sum along the
    /// deepest path. That growth is itself a result: a model that gives each contract
    /// its own address space pays for depth in memory as well as in time.
    pub peak_memory_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmStatus {
    Success,
    Failed(crate::error::ErrorCode),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionResult {
    pub transaction_id: TransactionId,
    pub status: VmStatus,
    pub effect_authority: EffectAuthority,
    pub effects_submitted: bool,
    /// What the contract handed back to whoever invoked it. For a nested call this
    /// becomes the caller's [`HcallResponse::CallReturned`] payload; for an entry
    /// contract it is recorded and otherwise unused.
    pub returned: Vec<u8>,
    pub events: Vec<Vec<u8>>,
    pub object_materials: Vec<ObjectMaterial>,
    pub event_materials: Vec<EventMaterial>,
    pub failure: Option<FailureMaterial>,
    pub root_object_projections: Vec<RootObjectProjection>,
    pub resource_usage: ResourceUsage,
    pub trace: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptStatus {
    Committed,
    Rejected(crate::error::ErrorCode),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionReceipt {
    pub transaction_id: TransactionId,
    pub status: ReceiptStatus,
    pub effect_authority: EffectAuthority,
    pub changed_objects: Vec<ObjectId>,
    pub created_objects: Vec<ObjectId>,
    pub deleted_objects: Vec<ObjectId>,
    pub events: Vec<Vec<u8>>,
    pub event_materials: Vec<EventMaterial>,
    pub failure: Option<FailureMaterial>,
    pub fee_settlement: Option<FeeSettlement>,
    pub resource_usage: ResourceUsage,
    pub trace: Vec<String>,
}
