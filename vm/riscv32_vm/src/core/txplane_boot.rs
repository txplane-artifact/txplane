//! Bringing a VM up as a TxPlane transaction host.
//!
//! Technical baseline §7.1 step 3: before any guest code runs, the host installs the kernel
//! image, the kernel entry configuration, the control page and the initial memory
//! view, and prepares the transaction execution input. This module is that step, as
//! a library function rather than something buried in the CLI, so an integration
//! test can bring up the *same* boot surface in-process and assert the structured
//! [`VmExitStatus`](super::exit_status::VmExitStatus) instead of matching text a
//! binary printed.
//!
//! Everything here is host-side and happens before `mode` ever becomes USER. A
//! failure returns `Err`, and the caller decides how to report it; nothing partially
//! configured is left runnable, because the gate is enabled last.

use txplane_abi::suite::stable_v1::core::PAGE_R;
use txplane_abi::suite::stable_v1::domain::domain_catalog::{
    DOMAIN_CATALOG_FLAG_PRIMARY, DOMAIN_CATALOG_MAX_ENTRIES, DomainCatalogEntryV1, DomainCatalogV1,
};
use txplane_abi::suite::stable_v1::domain::domain_layout_table::{
    DomainLayoutEntryV1, DomainLayoutTableV1,
};
use txplane_abi::suite::stable_v1::domain_image::DomainLayoutV1;
use txplane_abi::suite::stable_v1::domain_table::{
    CreateTypeSetV1, DomainMemberV1, DomainRecordV1, DomainTableV1,
};
use txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1;
use txplane_abi::suite::stable_v1::entry_abi::{EntryAbiRecordV1, EntryAbiWireView};
use txplane_abi::suite::stable_v1::layout::{
    ADDRESS_SPACE_PROFILE_V1, AddressSpaceProfileV1, KERNEL_IMAGE_LAYOUT_V1,
    TXPLANE_SLOT_IMAGE_OFFSET, derive_kernel_entry,
};
use txplane_abi::suite::stable_v1::service_cap::{
    SERVICE_CAP_KNOWN_BITS, SERVICE_CAP_MAX_ENTRIES, ServiceCapEntryV1, ServiceCapTableV1,
};
use txplane_abi::suite::stable_v1::slot::slot_allocator::{ROOT_SLOT_ID, slot_id_to_pid};

use super::base_vm::{BaseVM, BaseVMImpl};
use super::call_gate::{CallGateConfig, MemoryRange};
use super::domain_image::{
    DeploymentPolicyV1, DomainArtifact, DomainImageCache, DomainLoadMemberPlan, DomainLoadPlan,
    ResourceRequestV1, materialize_artifacts, verify_deployment,
};
use super::domain_load::{DomainLoadError, MemberIndex};
use super::elf_loader::{ElfFile, ElfParser};
use super::vm_state::VMState;

use ledger_interface::LedgerPort;
#[cfg(feature = "mock-ledger")]
use ledger_mock::LedgerMock;
use std::collections::BTreeMap;

use super::memory_view::{MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryViewMetadata};
use super::object_plane::CanonicalObject;
use super::module_runtime::{RuntimeImageRef, publish_runtime};
use super::tx_input::{
    EnvironmentSpec, ObjectSpec, RootCallSpec, Submission, build_tx_execution_input,
};
use super::txplane_loader::{
    LoadError, prepare_bootstrap_kernel_buffer, publish_kernel_image_with_empty_directories,
    validate_kernel_artifact,
};

/// Budget for a bring-up transaction.
///
/// Both interpreter instructions and Host work consume this finite budget.
/// Ledger-supplied transactions override it with their admitted gas limit.
const GAS_LIMIT: u64 = 1_000_000_000;

/// What a TxPlane bring-up needs from a VM.
///
/// Narrow on purpose: the bring-up touches host-side state and enables the gate, and
/// nothing else. Both the library's own VM and an embedder's wrapper can provide it,
/// which is what lets a test boot the same surface the binary does.
pub trait TxPlaneHost {
    fn boot_state(&self) -> &VMState;
    fn boot_state_mut(&mut self) -> &mut VMState;
    fn enable_gate(&mut self, config: CallGateConfig) -> Result<(), String>;
    /// Optional Host-handler premise, queried only after successful enable.
    /// Unknown embedders receive no authority. A forwarded token must still be
    /// checked against the concrete execution VM; presence is not a certificate.
    fn canonical_dispatcher_binding(&self) -> Option<super::call_gate::CanonicalDispatcherBinding> {
        None
    }
}

impl TxPlaneHost for BaseVMImpl {
    fn boot_state(&self) -> &VMState {
        self.get_state()
    }

    fn boot_state_mut(&mut self) -> &mut VMState {
        self.get_state_mut()
    }

    fn enable_gate(&mut self, config: CallGateConfig) -> Result<(), String> {
        self.enable_call_gate(config)
    }

    fn canonical_dispatcher_binding(&self) -> Option<super::call_gate::CanonicalDispatcherBinding> {
        BaseVMImpl::canonical_dispatcher_binding(self)
    }
}

/// One deployment-verified submission, for the caller's report.
#[derive(Debug, Clone)]
pub struct VerifiedContract {
    /// How the caller names this submission — a path for the CLI, a chain artifact id
    /// for an embedder. Diagnostics only; nothing derives from it.
    pub label: String,
    pub layout: DomainLayoutV1,
    pub domain_entry_offset: u32,
}

/// A submission an embedder wants cached under a handle it has already published.
///
/// An embedder that builds the transaction execution input itself has already chosen
/// the `domain_image_handle` each `ContractImportV1` names, so the host cannot number
/// artifacts on its own — it has to cache them under exactly those handles.
pub struct DeployedImage<'a> {
    pub domain_id: u32,
    pub image_handle: u32,
    /// Transaction-local capability used by MEMORY to instantiate this domain.
    pub domain_load_handle: u32,
    /// Member identity and canonical image placement frozen in Ledger V4.
    /// Multi-member domains repeat these values in their sealed load plan;
    /// single-member domains need them on the Host-private load alias.
    pub member_index: u32,
    pub member_base_offset: u32,
    /// Whether this is the transaction's root image. Exactly one deployed image must
    /// be marked so the host can stamp its verified entry RVA for Kernel cold-start.
    pub is_root: bool,
    /// Host-validated ABI rows for every callable export of this contract.
    pub entry_abi_records: &'a [EntryAbiRecordV1],
    /// Sorted object types this domain may create. An empty set denies CREATE.
    pub creatable_object_types: &'a [u32],
    /// Suite4-selected outbound Host services admitted for this domain.
    pub service_capability_bits: u32,
    /// Canonical image persisted by the chain at deployment time. The transaction
    /// hot path validates it defensively but never reparses the original ELF.
    pub artifact: DomainArtifact,
    /// Diagnostics only; see [`VerifiedContract::label`].
    pub label: String,
}

/// A chain-resolved, host-private multi-member load plan. It is never copied to
/// guest memory; the transaction-local handle is the only value crossing MEMORY.
#[derive(Debug, Clone)]
pub struct DeployedDomainLoadPlan {
    pub domain_id: u32,
    pub domain_load_handle: u32,
    pub domain_load_key: [u8; 32],
    pub domain_binding_id: u64,
    pub members: Vec<DomainLoadMemberPlan>,
    pub link_bindings: Vec<txplane_abi::suite::stable_v1::trust_group::LinkBindingV1>,
    pub load_member_set: Vec<u32>,
    pub link_span: u32,
    pub domain_span: u32,
}

/// Where the transaction the kernel claims comes from.
///
/// The two variants differ in who owns two things: the encoding of the transaction
/// execution input, and the gas budget. In the CLI the host owns both; with a chain
/// the ledger already holds an input it encoded from its own package, and the budget
/// comes from that transaction's `GasPayment`. Nothing else about the bring-up differs,
/// which is the point of the port.
pub enum TransactionSource<'a> {
    /// The host verifies these submissions, numbers them by content, encodes an input
    /// and serves it from an in-memory ledger.
    HostEncoded {
        contracts: &'a [(String, &'a ElfFile)],
        objects: &'a [ObjectSpec],
    },
    /// A ledger that already holds the transaction.
    Ledger {
        images: &'a [DeployedImage<'a>],
        domain_loads: &'a [DeployedDomainLoadPlan],
        /// Chain-derived, digest-sealed Suite 4 Profile selected for this block.
        /// Placement is VM-private; the public wire bytes remain owned by
        /// `txplane_abi::suite::stable_v1::execution_profile`.
        module_runtime: Option<RuntimeImageRef<'a>>,
        ledger: Box<dyn LedgerPort>,
        gas_limit: u64,
    },
}

/// What the bring-up produced.
#[derive(Debug, Clone)]
pub struct TxPlaneBootReport {
    /// Actual post-enable Host-handler premise only. Validate against the VM
    /// before use; Kernel identity, entry ABI and module proofs remain separate.
    pub canonical_dispatcher: Option<super::call_gate::CanonicalDispatcherBinding>,
    pub kernel_entry: KernelEntryConfigV1,
    /// Where execution begins: the kernel image's `_start`, not the trap entry.
    pub start_pc: u32,
    pub initial_memory_view: u32,
    pub verified: Vec<VerifiedContract>,
    /// Encoded length of the transaction execution input, or `0` when the VM runs no
    /// contracts.
    pub tx_input_bytes: u32,
    /// `(domain_id, image_handle)` pairs, ascending.
    pub domains: Vec<(u32, u32)>,
    /// Canonical pages built for the transaction's pre-existing objects, in
    /// `ObjectImportRef` order.
    pub objects: Vec<CanonicalObject>,
}

/// Whether `path` looks like a kernel image for the frozen profile.
///
/// Cheap pre-flight for the CLI: a plain user ELF is the common mistake, and finding
/// out only after the image has been loaded produces a confusing report. The real
/// authority is still [`bootstrap_txplane`]; this only front-runs its verdict.
pub fn kernel_image_shape_ok(path: &str) -> Result<(), String> {
    let profile = ADDRESS_SPACE_PROFILE_V1;
    let elf = ElfParser::parse_file(path).map_err(|error| format!("cannot parse: {error}"))?;
    validate_kernel_artifact(&profile, &KERNEL_IMAGE_LAYOUT_V1, &elf)
        .map_err(|error| format!("does not match the frozen kernel layout: {error:?}"))
}

/// Bring a VM up from files, serving the transaction from an in-memory ledger.
///
/// The CLI's entry point. Reading files is the caller's business in every other
/// context, so an embedder uses [`bootstrap_txplane_with`] and hands over bytes it
/// already has.
pub fn bootstrap_txplane(
    vm: &mut impl TxPlaneHost,
    kernel_elf_path: &str,
    contracts: &[String],
    objects: &[ObjectSpec],
) -> Result<TxPlaneBootReport, String> {
    vm.boot_state()
        .ensure_bootstrap_memory("bootstrap_txplane")?;
    let kernel_elf = ElfParser::parse_file(kernel_elf_path).map_err(|error| {
        format!("Failed to parse kernel mappings from {kernel_elf_path}: {error}")
    })?;
    let parsed = contracts
        .iter()
        .map(|path| {
            ElfParser::parse_file(path)
                .map(|elf| (path.clone(), elf))
                .map_err(|error| format!("Failed to parse contract {path}: {error}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let submissions: Vec<(String, &ElfFile)> = parsed
        .iter()
        .map(|(label, elf)| (label.clone(), elf))
        .collect();
    bootstrap_txplane_with(
        vm,
        &kernel_elf,
        TransactionSource::HostEncoded {
            contracts: &submissions,
            objects,
        },
    )
}

/// Install the kernel image and prepare the transaction, then enable the call gate.
///
/// Submissions are deployment-verified and cached, never bound: the kernel picks the
/// `SlotID` for each activation, so the host may not choose a placement in advance
/// (T2 §3.6, §4.1). Pre-existing objects become canonical pages whose span is
/// reported to the ledger; deciding whether to share those pages or clone them is the
/// kernel's (T4 §4.2).
pub fn bootstrap_txplane_with(
    vm: &mut impl TxPlaneHost,
    kernel_elf: &ElfFile,
    source: TransactionSource<'_>,
) -> Result<TxPlaneBootReport, String> {
    bootstrap_txplane_inner(vm, kernel_elf, source, None)
}

/// Content memoization only. The ordinary transaction admission below remains
/// mandatory, including runtime/profile validation and the complete image plan.
pub fn bootstrap_txplane_prepared_host(
    vm: &mut impl TxPlaneHost,
    kernel: &super::host_kernel_content::PreparedHostKernelContent,
    source: TransactionSource<'_>,
) -> Result<TxPlaneBootReport, String> {
    bootstrap_txplane_inner(vm, kernel.elf(), source, Some(kernel))
}

#[inline]
fn bootstrap_txplane_inner(
    vm: &mut impl TxPlaneHost,
    kernel_elf: &ElfFile,
    source: TransactionSource<'_>,
    prepared_kernel: Option<&super::host_kernel_content::PreparedHostKernelContent>,
) -> Result<TxPlaneBootReport, String> {
    // Bootstrap is a once-per-transaction factory boundary.  Its children
    // deliberately cover whole authorization-preserving stages rather than
    // per-page or per-alias operations.
    #[cfg(feature = "mmu-flow-profile")]
    let mut preflight_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::FactoryBootstrapPreflight)
    });
    vm.boot_state()
        .ensure_bootstrap_memory("bootstrap_txplane_with")?;
    // T2 §5 makes the region boundaries one profile that the interpreter, the
    // kernel and the deploy path all read; the host does not restate them.
    let profile: AddressSpaceProfileV1 = ADDRESS_SPACE_PROFILE_V1;
    profile
        .validate()
        .map_err(|error| format!("Invalid TxPlane address-space profile: {error:?}"))?;

    // The host composes the artifact's offsets with `kernel_base` and
    // never picks the three kernel addresses itself.
    let kernel_layout = KERNEL_IMAGE_LAYOUT_V1;
    let kernel_entry = derive_kernel_entry(profile.kernel_base, &kernel_layout)
        .map_err(|error| format!("Invalid kernel image layout: {error:?}"))?;

    // Reject an incompatible artifact before configuring the backend or creating a
    // view. `publish_kernel_image` repeats this check as the authoritative boundary,
    // so direct callers cannot bypass it either.
    prepared_kernel
        .map_or_else(
            || {
                if matches!(&source, TransactionSource::Ledger {
                    module_runtime: Some(RuntimeImageRef::Validated(runtime)), ..
                } if runtime.kernel_configuration_matches(kernel_elf))
                {
                    // Preserve the existing geometry validation; only the new
                    // identity scan is reused from the immutable bound image.
                    super::txplane_loader::plan_kernel_image(&profile, &kernel_layout, kernel_elf)
                        .map(|_| ())
                } else {
                    validate_kernel_artifact(&profile, &kernel_layout, kernel_elf)
                }
            },
            |kernel| kernel.page_plan(&profile, &kernel_layout).map(|_| ()),
        )
        .map_err(|error| format!("Kernel artifact does not match the frozen layout: {error:?}"))?;

    // The identity bootstrap needs a backing store that reaches the kernel region;
    // say so up front rather than failing inside the mapper.
    let backend_page_count =
        u32::try_from(vm.boot_state().memory.logical_len() / MEMORY_PAGE_SIZE as usize)
            .unwrap_or(u32::MAX);
    let kernel_pages_needed = (u32::MAX - profile.kernel_base) / MEMORY_PAGE_SIZE + 1;
    if backend_page_count < kernel_pages_needed {
        return Err(format!(
            "TxPlane needs a backing store covering the kernel region [0x{:08X}, 0x100000000): \
             {kernel_pages_needed} pages required, {backend_page_count} available",
            profile.kernel_base
        ));
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = preflight_profile.as_mut() {
        profile.finish(true);
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut memory_views_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::FactoryBootstrapMemoryViews)
    });
    let state = vm.boot_state_mut();
    state
        .memory_views
        .configure_with_profile(
            MemoryBackendConfig {
                backend_page_count,
                // The allocator works between the arenas, so a fresh span can never land on
                // a page a natively loaded image already owns.
                alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
                alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                max_slots: profile
                    .max_slots()
                    .min(txplane_abi::suite::stable_v1::resource_budget::ACTIVE_SLOTS),
            },
            profile,
        )
        .map_err(|error| format!("Invalid TxPlane memory backend configuration: {error:?}"))?;
    // MemoryViewID 0 is reserved for "none": the boot view must be created.
    let initial_memory_view = state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .map_err(|error| format!("Failed to create the TxPlane boot memory view: {error:?}"))?;
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = memory_views_profile.as_mut() {
        profile.finish(true);
    }

    // One transaction publishes the kernel image plus the stack, control page and
    // control area its layout declares. Kernel pages are bound in the GlobalMap and
    // never projected, so USER mode cannot see them in any view.
    // This compatibility bootstrap has no policy-directory input. Select its
    // no-policy profile explicitly; the generic image publisher never makes this
    // security decision on behalf of an embedder.
    #[cfg(feature = "mmu-flow-profile")]
    let mut kernel_publish_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapKernelPublish,
        )
    });
    let image_cache = match &source {
        TransactionSource::Ledger {
            module_runtime: Some(runtime),
            ..
        } if txplane_abi::suite::stable_v1::accepts_suite(runtime.suite_id()) => {
            state.image_page_cache.clone()
        }
        _ => None,
    };
    match image_cache {
        Some(cache) => {
            if let Some(kernel) = prepared_kernel {
                super::txplane_loader::publish_prepared_host_kernel_image(
                    state,
                    &profile,
                    &kernel_layout,
                    kernel,
                    &cache,
                )
            } else {
                #[cfg(not(feature = "host-mmu-only"))]
                if let TransactionSource::Ledger {
                    module_runtime: Some(RuntimeImageRef::Validated(runtime)),
                    ..
                } = &source
                {
                    super::txplane_loader::publish_runtime_kernel_image(
                        state,
                        &profile,
                        &kernel_layout,
                        kernel_elf,
                        &cache,
                        runtime,
                    )
                } else {
                    super::txplane_loader::publish_cached_kernel_image(
                        state,
                        &profile,
                        &kernel_layout,
                        kernel_elf,
                        &cache,
                    )
                }
                #[cfg(feature = "host-mmu-only")]
                super::txplane_loader::publish_cached_kernel_image(
                    state,
                    &profile,
                    &kernel_layout,
                    kernel_elf,
                    &cache,
                )
            }
        }
        None => {
            publish_kernel_image_with_empty_directories(state, &profile, &kernel_layout, kernel_elf)
        }
    }
    .map_err(|error| {
        let mut message = format!("Failed to publish the kernel image: {error:?}");
        if matches!(error, LoadError::OutsideRegion { .. }) {
            message.push_str(&format!(
                "\nlink the kernel against kernel_base 0x{:08X}; plain user ELF execution is \
                 not a TxPlane VM entry path",
                profile.kernel_base
            ));
        }
        message
    })?;
    // The control page must have come out kernel read-only: the interpreter writes
    // `TrapRecordV1` through the backend binding, and a writable one would let the
    // kernel forge the record it is about to be handed.
    if state
        .memory_views
        .global_binding(kernel_entry.control_page_va)
        .is_some_and(|binding| binding.perm != PAGE_R)
    {
        return Err("The control page must be bound kernel read-only".to_string());
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = kernel_publish_profile.as_mut() {
        profile.finish(true);
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut ledger_assembly_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapLedgerAssembly,
        )
    });
    let mut image_cache = DomainImageCache::new();
    let policy = DeploymentPolicyV1::default();
    let mut verified = Vec::new();
    let mut tx_input_bytes = 0;
    let mut canonical_objects = Vec::new();
    let mut gas_limit = GAS_LIMIT;
    let mut root_domain_id = None;
    let mut root_image_handle = None;
    let mut domain_members = Vec::new();
    let mut domain_create_types = Vec::new();
    let mut ledger_catalog_rows = Vec::new();
    let mut service_caps_by_domain = BTreeMap::<u32, u32>::new();
    let mut module_runtime = None;
    let mut initial_staging_handle = None;

    let verify_one = |elf: &ElfFile, resources, label: &str| {
        verify_deployment(
            elf,
            resources,
            &policy,
            profile.slot_span,
            TXPLANE_SLOT_IMAGE_OFFSET,
        )
        .map_err(|error| format!("Deployment verification rejected {label}: {error:?}"))
    };

    match source {
        TransactionSource::HostEncoded { contracts, objects } => {
            if contracts.is_empty() && !objects.is_empty() {
                return Err(
                    "Objects belong to a transaction, so they need a contract to run".to_string(),
                );
            }
            let mut submissions = Vec::new();
            for (label, elf) in contracts {
                let artifact = verify_one(elf, ResourceRequestV1::default(), label)?;
                verified.push(VerifiedContract {
                    label: label.clone(),
                    layout: artifact.header.layout,
                    domain_entry_offset: artifact.header.domain_entry_offset,
                });
                submissions.push(Submission { artifact });
            }
            if !submissions.is_empty() {
                // The kernel learns what is deployed by claiming this input, not by
                // reading a deployment header the host planted in its memory.
                // Numbering follows artifact content, so it cannot
                // depend on the order the submissions were listed in.
                let root = RootCallSpec::default();
                let encoded = build_tx_execution_input(
                    submissions,
                    objects,
                    &root,
                    &EnvironmentSpec::default(),
                    &mut image_cache,
                )
                .map_err(|error| {
                    format!("Failed to build the transaction execution input: {error}")
                })?;
                // No chain in this bring-up, so the in-memory ledger serves the
                // transaction. It is the same port a node implements, so nothing on
                // this path is a shortcut that only the CLI understands. The objects go
                // to the ledger too, because that is where the interpreter must read
                // them from.
                let held: Vec<(u32, u32, Vec<u8>)> = objects
                    .iter()
                    .map(|object| {
                        (
                            object.host_object_handle,
                            object.layout_ref,
                            object.bytes.clone(),
                        )
                    })
                    .collect();
                #[cfg(feature = "mock-ledger")]
                {
                    root_domain_id = Some(root.root_contract_handle);
                    tx_input_bytes = encoded.len() as u32;
                    vm.boot_state_mut().ledger =
                        Some(Box::new(LedgerMock::with_objects(encoded, GAS_LIMIT, held)));
                }
                #[cfg(not(feature = "mock-ledger"))]
                {
                    drop((encoded, held));
                    return Err(
                        "this build has no in-memory ledger: enable the `mock-ledger` \
                         feature, or boot from `TransactionSource::Ledger` with one of \
                         your own"
                            .to_owned(),
                    );
                }
            }
        }
        TransactionSource::Ledger {
            images,
            domain_loads,
            module_runtime: selected_runtime,
            ledger,
            gas_limit: budget,
        } => {
            if let Some(runtime) = selected_runtime {
                if let Some(kernel) = prepared_kernel {
                    kernel.validate_runtime(runtime)?;
                } else {
                    runtime.validate_for_boot_kernel(kernel_elf)?;
                }
            }
            module_runtime = selected_runtime;
            gas_limit = budget;
            tx_input_bytes = ledger.tx_input_len();
            for image in images {
                if image.is_root && root_domain_id.replace(image.domain_id).is_some() {
                    return Err("Ledger deployment marks more than one root image".to_string());
                }
                if image.is_root {
                    root_image_handle = Some(image.image_handle);
                }
                image.artifact.validate().map_err(|error| {
                    format!(
                        "Ledger DomainImage validation rejected {}: {error}",
                        image.label
                    )
                })?;
                if selected_runtime.is_some_and(|runtime| {
                    txplane_abi::suite::stable_v1::accepts_suite(runtime.suite_id())
                }) && image.artifact.encoding
                    != super::domain_image::ArtifactEncoding::MemberImageV1
                {
                    return Err(
                        "Suite 5 requires canonical TXMI members; no ELF/TXDI fallback".into(),
                    );
                }
                let artifact = image.artifact.clone();
                let domain_entry_offset = artifact
                    .external_entry_offset(
                        image
                            .entry_abi_records
                            .first()
                            .ok_or("missing external entry")?
                            .entry_id,
                    )
                    .ok_or("missing canonical external entry")?;
                let entry_offsets = image
                    .entry_abi_records
                    .iter()
                    .map(|entry| {
                        artifact
                            .external_entry_offset(entry.entry_id)
                            .ok_or("missing canonical external entry")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                verified.push(VerifiedContract {
                    label: image.label.clone(),
                    layout: artifact.header.layout,
                    domain_entry_offset: artifact.header.domain_entry_offset,
                });
                image_cache
                    .insert_with_handle(image.domain_id, image.image_handle, artifact)
                    .map_err(|error| {
                        format!(
                            "Cannot register image handle {}: {error}",
                            image.image_handle
                        )
                    })?;
                if image.entry_abi_records.is_empty() {
                    return Err(format!(
                        "Image handle {} has no host-validated Entry ABI rows",
                        image.image_handle
                    ));
                }
                let mut previous_entry_id = None;
                for record in image.entry_abi_records {
                    if record.contract_handle == u32::MAX
                        || previous_entry_id.is_some_and(|previous| record.entry_id <= previous)
                        || EntryAbiWireView::parse(&record.to_le_bytes()).is_none()
                    {
                        return Err(format!(
                            "Image handle {} has a non-canonical Entry ABI table",
                            image.image_handle
                        ));
                    }
                    previous_entry_id = Some(record.entry_id);
                }
                if !image.is_root && image.entry_abi_records[0].entry_id != 0 {
                    return Err(format!(
                        "Image handle {} does not publish primary entry 0",
                        image.image_handle
                    ));
                }
                ledger_catalog_rows.push(DomainCatalogEntryV1 {
                    target_id: image.image_handle,
                    domain_id: image.domain_id,
                    deploy_pid: if image.is_root {
                        slot_id_to_pid(ROOT_SLOT_ID)
                    } else {
                        0
                    },
                    entry_rva: domain_entry_offset,
                    flags: DOMAIN_CATALOG_FLAG_PRIMARY,
                });
                for (expected_entry_id, _) in image.entry_abi_records.iter().enumerate().skip(1) {
                    ledger_catalog_rows.push(DomainCatalogEntryV1 {
                        target_id: image.image_handle,
                        domain_id: image.domain_id,
                        deploy_pid: 0,
                        entry_rva: entry_offsets[expected_entry_id],
                        flags: 0,
                    });
                    if !image.is_root
                        && image.entry_abi_records[expected_entry_id].entry_id
                            != expected_entry_id as u32
                    {
                        return Err(format!(
                            "Image handle {} has a non-dense Entry ABI table",
                            image.image_handle
                        ));
                    }
                }
                if image.creatable_object_types.len()
                    > txplane_abi::suite::stable_v1::domain_table::CREATE_TYPE_SET_CAP
                    || image
                        .creatable_object_types
                        .iter()
                        .any(|type_id| *type_id == 0)
                    || image
                        .creatable_object_types
                        .windows(2)
                        .any(|pair| pair[0] >= pair[1])
                {
                    return Err(format!(
                        "Image handle {} has a non-canonical CreateTypeSet",
                        image.image_handle
                    ));
                }
                if image.service_capability_bits & !SERVICE_CAP_KNOWN_BITS != 0 {
                    return Err(format!(
                        "Image handle {} requests unknown service capability bits 0x{:08X}",
                        image.image_handle, image.service_capability_bits
                    ));
                }
                if image.service_capability_bits != 0 {
                    match service_caps_by_domain.entry(image.domain_id) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(image.service_capability_bits);
                        }
                        std::collections::btree_map::Entry::Occupied(entry)
                            if *entry.get() != image.service_capability_bits =>
                        {
                            return Err(format!(
                                "Domain {} members publish inconsistent service capabilities",
                                image.domain_id
                            ));
                        }
                        std::collections::btree_map::Entry::Occupied(_) => {}
                    }
                }
                domain_members.push(DomainMemberV1 {
                    target_id: image.image_handle,
                    domain_id: image.domain_id,
                    contract_handle: image.entry_abi_records[0].contract_handle,
                    code_digest: 0,
                });
                domain_create_types.push((image.domain_id, image.creatable_object_types));
            }
            for load in domain_loads {
                if selected_runtime.is_some_and(|runtime| {
                    txplane_abi::suite::stable_v1::accepts_suite(runtime.suite_id())
                }) && Some(load.domain_id) == root_domain_id
                {
                    if initial_staging_handle
                        .replace(load.domain_load_handle)
                        .is_some()
                    {
                        return Err("duplicate root domain staging plan".into());
                    }
                }
                image_cache
                    .register_load_plan(
                        DomainLoadPlan {
                            domain_id: load.domain_id,
                            domain_load_handle: load.domain_load_handle,
                            domain_load_key: load.domain_load_key,
                            domain_binding_id: load.domain_binding_id,
                            members: load.members.clone(),
                            link_bindings: load.link_bindings.clone(),
                            load_member_set: load.load_member_set.clone(),
                            link_span: load.link_span,
                            domain_span: load.domain_span,
                        },
                        profile.slot_span,
                    )
                    .map_err(|error| {
                        format!(
                            "Cannot register domain load handle {}: {error}",
                            load.domain_load_handle
                        )
                    })?;
            }
            for image in images {
                if let Some(load) = image_cache.resolve_load(image.domain_load_handle) {
                    load.canonical_plan()
                        .load_member_set
                        .contains(&image.member_index)
                        .then_some(MemberIndex(image.member_index))
                        .ok_or(DomainLoadError::InvalidEntryMember)
                        .map_err(|error| {
                            format!(
                                "Image handle {} has invalid activation member {}: {error}",
                                image.image_handle, image.member_index
                            )
                        })?;
                    if image_cache
                        .resolve_load_image_handle(image.domain_load_handle, image.member_index)
                        != Some(image.image_handle)
                    {
                        return Err(format!(
                            "Image handle {} does not match activation member {}",
                            image.image_handle, image.member_index
                        ));
                    }
                } else {
                    image_cache
                        .register_load_alias(
                            image.domain_load_handle,
                            image.image_handle,
                            image.member_index,
                            image.member_base_offset,
                        )
                        .map_err(|error| {
                            format!(
                                "Cannot register single-member domain load handle {}: {error}",
                                image.domain_load_handle
                            )
                        })?;
                }
            }
            if !images.is_empty() && root_domain_id.is_none() {
                return Err("Ledger deployment does not mark a root image".to_string());
            }
            vm.boot_state_mut().ledger = Some(ledger);
        }
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = ledger_assembly_profile.as_mut() {
        profile.finish(true);
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut domain_materialize_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapDomainMaterialize,
        )
    });
    let mut domains: Vec<(u32, u32)> = image_cache.domains().collect();
    domains.sort_unstable();
    let layout_rows: Vec<DomainLayoutEntryV1> = domains
        .iter()
        .map(|(_, handle)| {
            let artifact = image_cache
                .resolve(*handle)
                .expect("domain iteration only returns registered image handles");
            DomainLayoutEntryV1 {
                domain_image_handle: *handle,
                layout: artifact.header.layout,
            }
        })
        .collect();
    let domain_catalog = if domains.is_empty() {
        None
    } else {
        if domains.len() > DOMAIN_CATALOG_MAX_ENTRIES {
            return Err(format!(
                "Cannot publish DCT0 for {} domains; capacity is {}",
                domains.len(),
                DOMAIN_CATALOG_MAX_ENTRIES
            ));
        }
        let root_domain_id =
            root_domain_id.ok_or_else(|| "Verified deployment has no root domain".to_string())?;
        let root_target_id = root_image_handle
            .or_else(|| image_cache.handle_for_domain(root_domain_id))
            .ok_or_else(|| format!("Root domain {root_domain_id} has no verified image"))?;
        let mut rows = ledger_catalog_rows;
        if rows.is_empty() {
            for (domain_id, handle) in &domains {
                let artifact = image_cache
                    .resolve(*handle)
                    .expect("domain iteration only returns registered image handles");
                let is_root = *domain_id == root_domain_id;
                rows.push(DomainCatalogEntryV1 {
                    target_id: *handle,
                    domain_id: *domain_id,
                    deploy_pid: if is_root {
                        slot_id_to_pid(ROOT_SLOT_ID)
                    } else {
                        0
                    },
                    entry_rva: artifact.header.domain_entry_offset,
                    flags: DOMAIN_CATALOG_FLAG_PRIMARY,
                });
            }
        }
        Some((root_target_id, rows))
    };
    let service_cap_rows = service_caps_by_domain
        .into_iter()
        .map(|(domain_id, bits)| ServiceCapEntryV1::new(domain_id, bits))
        .collect::<Vec<_>>();
    if service_cap_rows.len() > SERVICE_CAP_MAX_ENTRIES
        || service_cap_rows
            .windows(2)
            .any(|rows| rows[0].domain_id == rows[1].domain_id)
    {
        return Err(format!(
            "Cannot publish CAP0 for {} domain rows; capacity is {} and DomainIDs must be unique",
            service_cap_rows.len(),
            SERVICE_CAP_MAX_ENTRIES
        ));
    }
    let frozen_types = module_runtime.map(|runtime| runtime.object_types()).transpose()?;
    if let Some(types) = &frozen_types {
        for (domain_id, permitted) in &domain_create_types {
            for type_id in *permitted {
                if types.binary_search_by_key(type_id, |row| row.object_type_id).is_err() {
                    return Err(format!("Domain {domain_id} permits unknown frozen type {type_id}"));
                }
            }
        }
    }
    let domain_table = build_domain_table(&domain_members, &domain_create_types)?;
    // Give each artifact its backend pages. They are not mapped anywhere yet:
    // MEM_MAP_IMAGE binds the read-only ones into every slot that runs the domain,
    // which is what makes them shared rather than copied.
    let state = vm.boot_state_mut();
    materialize_artifacts(&mut image_cache, state)
        .map_err(|error| format!("Failed to materialize the domain images: {error}"))?;
    if let Some(ledger) = state.ledger.as_ref() {
        let input_len = ledger.tx_input_len();
        if input_len > txplane_abi::suite::stable_v1::ledger::TX_EXECUTION_INPUT_CAPACITY {
            return Err("transaction input exceeds its ABI reservation".into());
        }
        prepare_bootstrap_kernel_buffer(
            state,
            txplane_abi::suite::stable_v1::ledger::TX_EXECUTION_INPUT_VA,
            input_len,
        )?;
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = domain_materialize_profile.as_mut() {
        profile.finish(true);
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut metadata_publish_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapMetadataPublish,
        )
    });
    if let Some((root_target_id, rows)) = domain_catalog {
        let valid = DomainCatalogV1::try_encode_entries(root_target_id, &rows, |offset, bytes| {
            state.write_backend_bytes(DomainCatalogV1::reservation_address() + offset, bytes)
        })
        .map_err(|error| format!("Failed to publish DCT0 before kernel entry: {error}"))?;
        if !valid {
            return Err("Cannot publish the host-validated DomainCatalog".into());
        }
    }
    if !layout_rows.is_empty() {
        prepare_bootstrap_kernel_buffer(
            state,
            DomainLayoutTableV1::reservation_address(),
            16 + layout_rows.len() as u32 * DomainLayoutEntryV1::BYTE_LEN,
        )?;
        let valid = DomainLayoutTableV1::try_encode_entries(&layout_rows, |offset, bytes| {
            state.write_backend_bytes(DomainLayoutTableV1::reservation_address() + offset, bytes)
        })
        .map_err(|error| format!("Failed to publish DLT0 before kernel entry: {error}"))?;
        if !valid {
            return Err("Cannot publish the host-validated DomainLayoutTable".into());
        }
    }
    if let Some(rows) = domain_table {
        let valid = DomainTableV1::try_encode_records(
            &rows.domains,
            &rows.members,
            &rows.type_sets,
            |offset, bytes| {
                state.write_backend_bytes(DomainTableV1::reservation_address() + offset, bytes)
            },
        )
        .map_err(|error| format!("Failed to publish DMT0 before kernel entry: {error}"))?;
        if !valid {
            return Err("Cannot publish the host-validated DomainTable".into());
        }
    }
    // Kernel publication zeroes these metadata reservations before this factory
    // boundary; reclaim revokes/clears them before a reused VM can bootstrap.
    // The borrowed-row encoders validate before the first write and never
    // construct, zero, scan or copy maximum-capacity wire tables on the Host.
    let valid = ServiceCapTableV1::try_encode_entries(&service_cap_rows, |offset, bytes| {
        state.write_backend_bytes(ServiceCapTableV1::reservation_address() + offset, bytes)
    })
    .map_err(|error| format!("Failed to publish CAP0 before kernel entry: {error}"))?;
    if !valid {
        return Err("Cannot publish a non-canonical Suite 2 service capability table".into());
    }
    if let Some(runtime) = module_runtime {
        publish_runtime(state, runtime)
            .map_err(|error| format!("Failed to publish runtime image: {error}"))?;
    }
    state.domain_images = image_cache;
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = metadata_publish_profile.as_mut() {
        profile.finish(true);
    }

    #[cfg(feature = "mmu-flow-profile")]
    let mut initial_staging_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapInitialStaging,
        )
    });
    if module_runtime
        .is_some_and(|runtime| txplane_abi::suite::stable_v1::accepts_suite(runtime.suite_id()))
        && !state.skip_initial_staging
    {
        let handle = initial_staging_handle.ok_or("Suite 5 root staging plan missing")?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut staging_begin_profile = initial_staging_profile.as_ref().map(|_| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryInitialStagingBegin,
            )
        });
        let mut staging = super::memory_txn::MemoryTransaction::begin_with_images(
            &state.memory_views,
            &state.domain_images,
        )
        .with_host_backing_store(state.host_backing_store().cloned());
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support() {
            staging.attach_test_support(context.clone());
        }
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = staging_begin_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut staging_prepare_profile = initial_staging_profile.as_ref().map(|_| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryInitialStagingPrepare,
            )
        });
        staging
            .prepare_initial_staging(handle)
            .map_err(|status| format!("prepare initial domain staging: {status}"))?;
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = staging_prepare_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut staging_commit_profile = initial_staging_profile.as_ref().map(|_| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryInitialStagingCommit,
            )
        });
        staging.commit(&mut state.memory_views, &mut state.memory)?;
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = staging_commit_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "test-support")]
        if let Some(context) = state.test_support() {
            let mut event =
                context.event(super::test_support::TxPlaneObservationKind::InitialStagingPrepared);
            event.owner_slot = Some(0);
            event.call_id = Some(handle);
            state.observe_event(event);
        }
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = initial_staging_profile.as_mut() {
        profile.finish(true);
    }

    // Then the objects' canonical pages. Until every span is reported the ledger keeps
    // the import closed, so a failure here cannot let the root contract run against
    // pages that were never built (§4.3).
    #[cfg(feature = "mmu-flow-profile")]
    let mut canonical_import_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryBootstrapCanonicalImport,
        )
    });
    if state.ledger.is_some() {
        canonical_objects = super::object_plane::materialize_objects_with_types(state, frozen_types.as_deref())
            .map_err(|error| format!("Failed to materialize the objects: {error}"))?;
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = canonical_import_profile.as_mut() {
        profile.finish(true);
    }

    // The host installs the entry configuration (technical baseline §7.1 step 3), so the bring-up
    // also places the start PC rather than leaving the caller to discover that the
    // gate refuses a non-kernel one. This is the image's `_start`, which establishes
    // the kernel's stack; `kernel_entry.entry_pc` is a different address — where
    // *traps* and syscalls land once the gate is live.
    #[cfg(feature = "mmu-flow-profile")]
    let mut gate_enable_profile = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrap,
    )
    .then(|| {
        super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::FactoryBootstrapGateEnable)
    });
    let start_pc = kernel_elf.header.entry;
    let state = vm.boot_state_mut();
    state.pc = start_pc;
    // The kernel image owns its stack; the run loop must not seed a host SP over it.
    state.preserve_guest_sp = true;

    vm.enable_gate(CallGateConfig {
        kernel_entry,
        initial_memory_view,
        user_slot_span: profile.slot_span,
        kernel_range: MemoryRange::new(profile.kernel_base, u32::MAX),
        user_range: MemoryRange::new(profile.user_arena_base, profile.object_arena_base),
        // One budget, two readers: the interpreter's balance and the ledger's own bound
        // come from the same number, because they are the same transaction's gas limit
        // seen from either side of the port. With a chain that number is the
        // transaction's `GasPayment`; the CLI uses a generous constant.
        initial_gas: gas_limit,
    })
    .map_err(|error| format!("Failed to enable TxPlane call gate: {error}"))?;
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = gate_enable_profile.as_mut() {
        profile.finish(true);
    }

    Ok(TxPlaneBootReport {
        canonical_dispatcher: vm.canonical_dispatcher_binding(),
        kernel_entry,
        start_pc,
        initial_memory_view,
        verified,
        tx_input_bytes,
        domains,
        objects: canonical_objects,
    })
}

struct DomainTableRows {
    domains: Vec<DomainRecordV1>,
    members: Vec<DomainMemberV1>,
    type_sets: Vec<CreateTypeSetV1>,
}

fn build_domain_table(
    members: &[DomainMemberV1],
    create_types: &[(u32, &[u32])],
) -> Result<Option<DomainTableRows>, String> {
    if members.is_empty() {
        return Ok(None);
    }
    let mut domain_ids: Vec<u32> = members.iter().map(|member| member.domain_id).collect();
    domain_ids.sort_unstable();
    domain_ids.dedup();
    let mut sorted_members = members.to_vec();
    sorted_members.sort_unstable_by_key(|member| (member.domain_id, member.contract_handle));
    let mut domains = Vec::with_capacity(domain_ids.len());
    let mut type_sets = Vec::new();
    for domain_id in domain_ids {
        let begin = sorted_members
            .iter()
            .position(|member| member.domain_id == domain_id)
            .expect("domain id comes from members");
        let count = sorted_members
            .iter()
            .filter(|member| member.domain_id == domain_id)
            .count();
        let mut merged_types = Vec::new();
        for (_, types) in create_types.iter().filter(|(id, _)| *id == domain_id) {
            merged_types.extend_from_slice(types);
        }
        merged_types.sort_unstable();
        merged_types.dedup();
        let create_type_set_ref = if merged_types.is_empty() {
            0
        } else {
            let set = CreateTypeSetV1::from_types(&merged_types)
                .ok_or_else(|| format!("Domain {domain_id} has an invalid merged CreateTypeSet"))?;
            type_sets.push(set);
            type_sets.len() as u32
        };
        domains.push(DomainRecordV1 {
            domain_id,
            create_type_set_ref,
            publisher_auth: 0,
            member_begin: begin as u32,
            member_count: count as u32,
            reserved: 0,
        });
    }
    Ok(Some(DomainTableRows {
        domains,
        members: sorted_members,
        type_sets,
    }))
}
