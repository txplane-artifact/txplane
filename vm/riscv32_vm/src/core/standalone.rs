//! Standalone, single-member `u32 -> u32` admission using source-built ELF/ABI.
//!
//! This host owns its input and ephemeral ledger. It does not implement chain
//! deployment, object authority, module governance or cross-domain resolution.

use super::{
    BaseVMImpl, DeployedDomainLoadPlan, DeployedImage, DeploymentPolicyV1, DomainImageCache,
    DomainLoadMemberPlan, EnvironmentSpec, ResourceRequestV1, RootCallSpec, Submission,
    TransactionSource, TxPlaneBootReport, ValidatedStableRuntimeImage, bootstrap_txplane_with,
    tx_input::build_tx_execution_input_with_events,
    elf_loader::{ElfFile, ElfParser},
    member_image::{MemberExports, verify_member_deployment},
    module_runtime::RuntimeImageRef,
};
use ledger_interface::{
    EffectOutcome, EffectSink, ImportOutcome, MaterialResolver, ObjectMaterial, ObjectPlane,
    PortFault, ReclaimPermit, TerminalSignals, TransactionImport, VmReclaim, Waterline,
};
use ledger_mock::{LedgerMock, Terminal, TerminalClass};
use std::{cell::RefCell, rc::Rc};
use txplane_abi::{
    suite::stable_v1 as abi,
    support::domain_load_key::{
        CanonicalAddressProfileV1, CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1,
        domain_load_key_v1,
    },
};
use txplane_artifact::{ContractManifestEnvelopeV1, ContractManifestV1};

/// Owned observation, copied before guest views are revoked. This is not a receipt
/// from a persistent chain and cannot authorize a future transaction.
#[derive(Clone, Debug, Default)]
pub struct StandaloneResult(Rc<RefCell<Option<Terminal>>>);

impl StandaloneResult {
    #[must_use]
    pub fn terminal(&self) -> Option<Terminal> {
        self.0.borrow().clone()
    }

    pub fn returned_u32(&self) -> Result<u32, String> {
        let terminal = self.terminal().ok_or("no terminal material")?;
        if terminal.class != TerminalClass::Staged {
            return Err("transaction did not complete".into());
        }
        // Object effects/events precede the root return in LedgerMock's owned
        // materials. This adapter admits no imported objects or create types.
        let bytes = terminal.borrowed.last().ok_or("missing root return")?;
        Ok(u32::from_le_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| "root return is not u32")?,
        ))
    }
}

fn manifest(bytes: &[u8]) -> Result<ContractManifestV1, String> {
    let modules: Vec<serde_json::Value> =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid ABI JSON: {e}"))?;
    if modules.len() != 1 {
        return Err("standalone ABI must contain one member".into());
    }
    let metadata = modules[0]
        .get("metadata")
        .and_then(|v| v.as_array())
        .ok_or("missing ABI metadata")?;
    let mut found = None;
    for row in metadata {
        let key: Vec<u8> =
            serde_json::from_value(row.get("key").cloned().ok_or("missing metadata key")?)
                .map_err(|e| e.to_string())?;
        if key != txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY {
            continue;
        }
        let value: Vec<u8> =
            serde_json::from_value(row.get("value").cloned().ok_or("missing manifest value")?)
                .map_err(|e| e.to_string())?;
        let envelope: ContractManifestEnvelopeV1 =
            serde_json::from_slice(&value).map_err(|e| e.to_string())?;
        if found.is_some()
            || envelope.schema != txplane_artifact::CONTRACT_MANIFEST_SCHEMA
            || envelope.manifest.schema != txplane_artifact::CONTRACT_MANIFEST_SCHEMA
            || envelope.package != envelope.manifest.member
        {
            return Err("invalid or duplicate contract manifest".into());
        }
        found = Some(envelope.manifest);
    }
    found.ok_or_else(|| "missing contract manifest".into())
}

fn exported(
    elf: &ElfFile,
    name: &str,
    kind: u8,
    size: Option<u32>,
    flags: u32,
) -> Result<u32, String> {
    super::member_image::exported_symbol(elf, name, kind, size, flags)
        .map_err(|e| format!("export: {e:?}"))?
        .ok_or_else(|| format!("missing export {name}"))
}

fn runtime(kernel: &ElfFile) -> Result<ValidatedStableRuntimeImage, String> {
    use abi::execution_profile::{
        COST_KEY_EFFECT_OBSERVE_V1, ExecutionProfilePartsV3, HostWorkCostEntryV1,
        KCallTableEntryV2, ResourceLimitsV1, TRACE_REQUIREMENT_EFFECT,
    };
    let mut tables: [Vec<u8>; 14] = Default::default();
    tables[1] = abi::artifact::sha256_digest(kernel.data()).to_vec();
    tables[3] = abi::kcall::BUILTIN_KCALL_IDS
        .into_iter()
        .flat_map(|kcall_id| {
            KCallTableEntryV2 {
                kcall_id,
                ..Default::default()
            }
            .to_le_bytes()
        })
        .collect();
    tables[9] = HostWorkCostEntryV1 {
        cost_key: COST_KEY_EFFECT_OBSERVE_V1,
        base: 64,
        per_input_unit: 8,
        per_output_byte: 4,
    }
    .to_le_bytes()
    .to_vec();
    tables[10] = ResourceLimitsV1::demo_limits().to_le_bytes().to_vec();
    ValidatedStableRuntimeImage::from_profile_parts(
        &ExecutionProfilePartsV3 {
            config_object_version: 1,
            trace_level: TRACE_REQUIREMENT_EFFECT,
            kernel_release_digest_ref: 1,
            tables: core::array::from_fn(|i| tables[i].as_slice()),
            config_bytes: &[],
        },
        Vec::new().into(),
    )
}

/// Bootstrap one public ordinary-value entry. The caller must run, classify and
/// reclaim the VM even after execution failure. Admission failure leaves no runnable
/// session; discard that VM. Parameters are host-owned, never guest authority.
#[allow(
    clippy::too_many_lines,
    reason = "keep canonical admission records and their validation in producer order"
)]
pub fn bootstrap_standalone_u32(
    vm: &mut BaseVMImpl,
    kernel_path: &str,
    contract_path: &str,
    abi_path: &str,
    entry_name: &str,
    argument: u32,
    gas_limit: u64,
) -> Result<(TxPlaneBootReport, StandaloneResult), String> {
    let kernel = ElfParser::parse_file(kernel_path).map_err(|e| e.to_string())?;
    let elf = ElfParser::parse_file(contract_path).map_err(|e| e.to_string())?;
    let manifest = manifest(&std::fs::read(abi_path).map_err(|e| e.to_string())?)?;
    txplane_artifact::preflight::check_stable_manifest(&manifest).map_err(|e| e.to_string())?;
    if manifest.domain_id == 0
        || !manifest.call_imports.is_empty()
        || !manifest.group_imports.is_empty()
        || !manifest.group_exports.is_empty()
        || !manifest.bound_objects.is_empty()
        || !manifest.creatable_object_types.is_empty()
        || !manifest.dependencies.is_empty()
    {
        return Err("standalone requires one member without calls, groups, object bindings or dependencies; use a Ledger adapter".into());
    }
    let mut names = std::collections::BTreeSet::new();
    if manifest.member.is_empty()
        || manifest.member.contains('\0')
        || manifest.entries.iter().any(|row| {
            row.name.is_empty() || row.name.contains('\0') || !names.insert(row.name.as_str())
        })
    {
        return Err(
            "member and entry names must be nonempty, unambiguous selectors without NUL".into(),
        );
    }
    let entry = manifest
        .entries
        .iter()
        .find(|e| e.name == entry_name)
        .ok_or("entry not declared in ABI")?;
    if entry.parameters != ["u32"]
        || entry.returns != ["u32"]
        || !entry.object_slots.is_empty()
        || !entry.security_bindings.is_empty()
        || !entry.caller_contracts.is_empty()
        || entry.visibility != txplane_artifact::EntryVisibilityV1::Public
    {
        return Err(
            "standalone requires a public u32 -> u32 entry without object or security bindings"
                .into(),
        );
    }
    let runtime_data_offset = exported(&elf, "__txplane_member_runtime_v1", 1, Some(12), 2)?;
    let entries = manifest
        .entries
        .iter()
        .enumerate()
        .map(|(index, row)| {
            if usize::try_from(row.entry_id).ok() != Some(index) {
                return Err("entry IDs must be dense and ordered".into());
            }
            Ok(abi::artifact::MemberExternalEntryV1 {
                entry_id: row.entry_id,
                external_entry_offset: exported(&elf, &row.rva_symbol, 2, None, 1)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let address = abi::layout::ADDRESS_SPACE_PROFILE_V1;
    let artifact = verify_member_deployment(
        &elf,
        ResourceRequestV1 {
            heap_size: Some(manifest.heap_size),
            stack_size: Some(manifest.stack_size),
        },
        &DeploymentPolicyV1::default(),
        address.slot_span,
        &MemberExports {
            runtime_data_offset,
            import_count: 0,
            external_entries: &entries,
            group_exports: &[],
        },
    )
    .map_err(|e| format!("deployment: {e:?}"))?;
    let placement =
        abi::trust_group::member_placement(&[0], &[artifact.header.layout], address.slot_span, 0)
            .map_err(|e| format!("placement: {e:?}"))?;
    let domain_span =
        abi::trust_group::domain_end_offset(&[0], &[artifact.header.layout], address.slot_span)
            .map_err(|e| format!("domain extent: {e:?}"))?;
    let canonical = CanonicalDomainLoadMemberV1 {
        member_index: 0,
        package_id: 1,
        unit_index: 0,
        contract_artifact_id: 1,
        code_artifact_id: 1,
        domain_image_hash: artifact.header.image_hash,
        layout: artifact.header.layout,
        runtime_data_offset,
        group_import_count: 0,
        group_exports: vec![],
        member_base_offset: placement.member_base_offset,
        initial_sp_offset: placement.initial_sp_offset,
    };
    let key = domain_load_key_v1(&CanonicalDomainLoadPlanV1 {
        suite_id: abi::SUITE_ID,
        address_profile: CanonicalAddressProfileV1 {
            version: address.version,
            user_arena_base: address.user_arena_base,
            slot_span: address.slot_span,
            object_arena_base: address.object_arena_base,
            kernel_base: address.kernel_base,
        },
        domain_image_abi_version: abi::DESCRIPTOR.domain_image,
        memory_abi_version: abi::MEMORY_VERSION,
        trust_group_abi_version: abi::TRUST_GROUP_VERSION,
        domain_binding_id: 1,
        members: vec![canonical.clone()],
        load_member_set: vec![0],
        link_bindings: vec![],
        link_span: 0,
        domain_span,
    })
    .map_err(|e| format!("load key: {e:?}"))?;
    let mut arguments = Vec::new();
    arguments.extend_from_slice(manifest.member.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(entry.name.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(&argument.to_le_bytes());
    // Event authority belongs to the manifest, including runtime println's type.
    // Preserve the declared u32 IDs; neither grant implicit events nor truncate
    // them to the per-member declaration-count bound.
    let event_declarations = manifest
        .event_types
        .iter()
        .map(|&event_type| abi::ledger::EventDeclarationV1 {
            contract_handle: 0,
            event_type,
        })
        .collect::<Vec<_>>();
    let mut encoded = build_tx_execution_input_with_events(
        vec![Submission {
            artifact: artifact.clone(),
        }],
        &[],
        &RootCallSpec {
            root_contract_handle: 0,
            entry_id: entry.entry_id,
            arguments,
        },
        &EnvironmentSpec::default(),
        &mut DomainImageCache::new(),
        &event_declarations,
    )?;
    let input =
        abi::ledger::validate_tx_execution_input(&encoded).map_err(|e| format!("input: {e:?}"))?;
    let header = input.header();
    let mut import = input.contract_import(0).ok_or("missing root import")?;
    import.domain_load_handle = 1;
    import.member_base_offset = placement.member_base_offset;
    import.initial_sp_offset = placement.initial_sp_offset;
    let offset = header.contract_imports_offset as usize;
    encoded[offset..offset + abi::ledger::ContractImportV1::BYTE_LEN]
        .copy_from_slice(&import.to_le_bytes());
    let metadata = header.entry_metadata_offset as usize;
    let bundle = abi::hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        &encoded[metadata..metadata + abi::hook::EntryMetadataBundleHeaderV1::BYTE_LEN],
    )
    .ok_or("missing entry bundle")?;
    let offset = metadata + bundle.entry_records_offset as usize;
    let mut row = abi::hook::EntryMetadataRecordV1::from_le_bytes(
        &encoded[offset..offset + abi::hook::EntryMetadataRecordV1::BYTE_LEN],
    )
    .ok_or("missing entry row")?;
    row.external_entry_offset = artifact
        .external_entry_offset(entry.entry_id)
        .ok_or("missing member entry")?;
    encoded[offset..offset + abi::hook::EntryMetadataRecordV1::BYTE_LEN]
        .copy_from_slice(&row.to_le_bytes());
    abi::ledger::validate_tx_execution_input_ready(&encoded)
        .map_err(|e| format!("ready input: {e:?}"))?;
    let plan = DeployedDomainLoadPlan {
        domain_id: 0,
        domain_load_handle: 1,
        domain_binding_id: 1,
        domain_load_key: key.to_bytes(),
        members: vec![DomainLoadMemberPlan {
            image_handle: import.host_contract_record_handle,
            member_index: 0,
            package_id: 1,
            unit_index: 0,
            contract_artifact_id: 1,
            code_artifact_id: 1,
            domain_image_hash: canonical.domain_image_hash,
            layout: canonical.layout,
            runtime_data_offset,
            group_import_count: 0,
            group_exports: vec![],
            member_base_offset: placement.member_base_offset,
            initial_sp_offset: placement.initial_sp_offset,
        }],
        link_bindings: vec![],
        load_member_set: vec![0],
        link_span: 0,
        domain_span,
    };
    let runtime = runtime(&kernel)?;
    let result = StandaloneResult::default();
    let ledger = ObservedLedger {
        inner: LedgerMock::new(encoded, gas_limit),
        result: result.clone(),
    };
    let entry_rows = [abi::entry_abi::EntryAbiRecordV1::demo_u32_in_u32_out(
        0,
        entry.entry_id,
    )];
    let images = [DeployedImage {
        domain_id: 0,
        image_handle: import.host_contract_record_handle,
        domain_load_handle: 1,
        member_index: 0,
        member_base_offset: placement.member_base_offset,
        is_root: true,
        entry_abi_records: &entry_rows,
        creatable_object_types: &[],
        service_capability_bits: 0,
        artifact,
        label: contract_path.into(),
    }];
    let report = bootstrap_txplane_with(
        vm,
        &kernel,
        TransactionSource::Ledger {
            images: &images,
            domain_loads: &[plan],
            module_runtime: Some(RuntimeImageRef::Validated(&runtime)),
            ledger: Box::new(ledger),
            gas_limit,
        },
    )?;
    Ok((report, result))
}

#[derive(Debug)]
struct ObservedLedger {
    inner: LedgerMock,
    result: StandaloneResult,
}
impl ObservedLedger {
    fn capture(&self) {
        *self.result.0.borrow_mut() = self.inner.terminal().cloned();
    }
}
impl TransactionImport for ObservedLedger {
    fn tx_input_len(&self) -> u32 {
        self.inner.tx_input_len()
    }
    fn can_import(&self) -> bool {
        self.inner.can_import()
    }
    fn import_tx(&mut self, n: u32) -> ImportOutcome {
        self.inner.import_tx(n)
    }
}
impl ObjectPlane for ObservedLedger {
    fn object_count(&self) -> u32 {
        self.inner.object_count()
    }
    fn materialize_object(&self, i: u32) -> Result<ObjectMaterial<'_>, PortFault> {
        self.inner.materialize_object(i)
    }
    fn bind_object_span(&mut self, i: u32, span: u32) -> Result<(), PortFault> {
        self.inner.bind_object_span(i, span)
    }
    fn bound_object_span(&self, i: u32) -> Option<u32> {
        self.inner.bound_object_span(i)
    }
}
impl EffectSink for ObservedLedger {
    fn stage(
        &mut self,
        gas: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        let outcome = self.inner.stage(gas, request, resolver);
        self.capture();
        outcome
    }
    fn abort(
        &mut self,
        gas: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        let outcome = self.inner.abort(gas, request, resolver);
        self.capture();
        outcome
    }
}
impl TerminalSignals for ObservedLedger {
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> {
        let r = self.inner.interpreter_out_of_gas();
        self.capture();
        r
    }
    fn terminate_on_fault(&mut self) {
        self.inner.terminate_on_fault();
        self.capture();
    }
}
impl VmReclaim for ObservedLedger {
    fn begin_vm_reclaim(&mut self, p: &ReclaimPermit) -> Result<(), PortFault> {
        self.inner.begin_vm_reclaim(p)
    }
    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> {
        self.inner.begin_direct_reclaim()
    }
    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> {
        self.inner.finish_vm_reclaim()
    }
}
