use std::collections::BTreeMap;
use txplane_abi::suite::stable_v1::ledger::MAX_MEMBER_EVENT_DECLARATIONS;

use super::{
    Decoder, Encoder, codec_error, decode_access_mode, ensure_sorted_by_key, ensure_sorted_unique,
};
use crate::{
    abi::{
        ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, BoundObject, BoundStateAccess,
        BoundStateSlot, CallBindingImport, ContractCallImport, ContractImport, ContractManifest,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES, DEFAULT_MAX_TX_INPUT_BYTES, DomainLayoutV1,
        DomainLoadMember, DomainLoadPlan, EffectAuthority, EffectBinding, EntryAbi,
        EntryAbiAccessPlan, EntryHookBinding, EntryLoader, EntryRuntimeRecord,
        EntrySecurityBinding, EntryVisibility, Environment, EventMaterial, ExecutionPackage,
        ExecutionProfile, ExecutionResult, ExecutionTarget, FailureKind, FailureMaterial,
        FeeSettlement, GasPayment, HcallRequest, HcallResponse, KCallBinding, LedgerObject,
        LedgerOperation, LinkBindingV1, MemberGroupExportV1, NativeUnit, ObjectImport,
        ObjectMaterial, ObjectPolicyBinding, ObjectRights, ObjectSnapshot, ObjectSource,
        OwnerIdentity, OwnershipMaterial, OwnershipRecipient, PolicySetEntry,
        PrelinkEntrySignature, PrelinkParamKind, ReceiptStatus, ResourceUsage, RootArgumentAccess,
        RootObjectProjection, SealedEffectSet, SealedWrite, KernelConfigSnapshot,
        PersistentObjectSnapshot, SystemHookBinding, SystemHookKind, TraceLevel,
        TransactionReceipt, VmKind, VmStatus, WriteEpochMaterial,
    },
    error::{ChainError, ErrorCode},
};

const V1: u16 = 1;
const V2: u16 = 2;
const V3: u16 = 3;
const V4: u16 = 4;
const V5: u16 = 5;
const V6: u16 = 6;
const V7: u16 = 7;
const V8: u16 = 8;
const V9: u16 = 9;
const V10: u16 = 10;
const V11: u16 = 11;
const MANIFEST_V2: u16 = 2;
const MANIFEST_V3: u16 = 3;
const MANIFEST_V4: u16 = 4;
const MANIFEST_V5: u16 = 5;
const MANIFEST_V6: u16 = 6;
const MANIFEST_V7: u16 = 7;
const MANIFEST_V8: u16 = 8;
const MANIFEST_V9: u16 = 9;
const MANIFEST_V10: u16 = 10;
const MANIFEST_V11: u16 = 11;
const V12: u16 = 12;
const V13: u16 = 13;
const ARTIFACT_MAGIC: [u8; 4] = *b"ARTF";
const MANIFEST_MAGIC: [u8; 4] = *b"CMNF";
const PROFILE_MAGIC: [u8; 4] = *b"PROF";
const LEDGER_OBJECT_MAGIC: [u8; 4] = *b"LOBJ";
const PACKAGE_MAGIC: [u8; 4] = *b"EXPK";
const RESULT_MAGIC: [u8; 4] = *b"EXRS";
const HCALL_REQUEST_MAGIC: [u8; 4] = *b"HCRQ";
const HCALL_RESPONSE_MAGIC: [u8; 4] = *b"HCRS";
const RECEIPT_MAGIC: [u8; 4] = *b"RCPT";

macro_rules! top_level_codec {
    ($encode_fn:ident, $decode_fn:ident, $ty:ty, $magic:ident, $encode_nested:ident, $decode_nested:ident) => {
        pub fn $encode_fn(value: &$ty) -> Result<Vec<u8>, ChainError> {
            let mut encoder = Encoder::message($magic, V1);
            $encode_nested(&mut encoder, value)?;
            Ok(encoder.finish())
        }

        pub fn $decode_fn(bytes: &[u8]) -> Result<$ty, ChainError> {
            let (mut decoder, version) = Decoder::message(bytes, $magic)?;
            require_v1(version)?;
            let value = $decode_nested(&mut decoder)?;
            decoder.end()?;
            Ok(value)
        }
    };
}

pub fn encode_artifact(value: &Artifact) -> Result<Vec<u8>, ChainError> {
    let version = if value.format == ArtifactFormat::TxPlaneMemberImageV1 {
        V2
    } else {
        V1
    };
    let mut encoder = Encoder::message(ARTIFACT_MAGIC, version);
    encode_artifact_nested(&mut encoder, value)?;
    Ok(encoder.finish())
}

pub fn decode_artifact(bytes: &[u8]) -> Result<Artifact, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, ARTIFACT_MAGIC)?;
    if !matches!(version, V1 | V2) {
        return Err(codec_error("unsupported artifact version"));
    }
    let value = decode_artifact_nested(&mut decoder)?;
    if (value.format == ArtifactFormat::TxPlaneMemberImageV1) != (version == V2) {
        return Err(codec_error(
            "artifact format does not belong to this message version",
        ));
    }
    decoder.end()?;
    Ok(value)
}
pub fn encode_contract_manifest(value: &ContractManifest) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(MANIFEST_MAGIC, MANIFEST_V11);
    encode_manifest_nested(&mut encoder, value)?;
    encode_prelink_entry_signatures(&mut encoder, &value.prelink_entry_signatures)?;
    encode_contract_call_imports(&mut encoder, &value.call_imports)?;
    encode_entry_metadata(&mut encoder, &value.entry_hooks, &value.effect_bindings)?;
    encode_event_types(&mut encoder, &value.event_types)?;
    Ok(encoder.finish())
}

pub fn decode_contract_manifest(bytes: &[u8]) -> Result<ContractManifest, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, MANIFEST_MAGIC)?;
    decoder.retired_module_layout = version < MANIFEST_V11;
    let mut manifest = match version {
        V1 | MANIFEST_V2 => decode_manifest_nested_v1(&mut decoder)?,
        MANIFEST_V3 | MANIFEST_V4 | MANIFEST_V5 | MANIFEST_V6 | MANIFEST_V7 | MANIFEST_V8
        | MANIFEST_V9 | MANIFEST_V10 | MANIFEST_V11 => decode_manifest_nested(&mut decoder)?,
        _ => return Err(codec_error("unsupported manifest version")),
    };
    if matches!(version, MANIFEST_V2 | MANIFEST_V3) {
        manifest.prelink_entry_signatures = decode_prelink_entry_signatures_v3(&mut decoder)?;
    } else if matches!(version, MANIFEST_V4 | MANIFEST_V5 | MANIFEST_V6) {
        manifest.prelink_entry_signatures =
            decode_prelink_entry_signatures_without_returns(&mut decoder)?;
    } else if version == MANIFEST_V7 {
        manifest.prelink_entry_signatures = decode_prelink_entry_signatures_v7(&mut decoder)?;
    } else if matches!(version, MANIFEST_V8 | MANIFEST_V9 | MANIFEST_V10 | MANIFEST_V11) {
        manifest.prelink_entry_signatures =
            decode_prelink_entry_signatures_version(&mut decoder, version >= MANIFEST_V9)?;
    }
    if matches!(
        version,
        MANIFEST_V5 | MANIFEST_V6 | MANIFEST_V7 | MANIFEST_V8 | MANIFEST_V9 | MANIFEST_V10 | MANIFEST_V11
    ) {
        manifest.call_imports = decode_contract_call_imports(&mut decoder)?;
    }
    if matches!(
        version,
        MANIFEST_V6 | MANIFEST_V7 | MANIFEST_V8 | MANIFEST_V9 | MANIFEST_V10 | MANIFEST_V11
    ) {
        (manifest.entry_hooks, manifest.effect_bindings) = decode_entry_metadata(&mut decoder)?;
    }
    if version >= MANIFEST_V10 { manifest.event_types = decode_event_types(&mut decoder)?; }
    decoder.end()?;
    Ok(manifest)
}
pub fn encode_execution_profile(value: &ExecutionProfile) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(PROFILE_MAGIC, V4);
    encode_profile_nested(&mut encoder, value)?;
    Ok(encoder.finish())
}

pub fn decode_execution_profile(bytes: &[u8]) -> Result<ExecutionProfile, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, PROFILE_MAGIC)?;
    decoder.retired_module_layout = version < V4;
    let profile = match version {
        V1 => decode_profile_nested_v1(&mut decoder)?,
        V2 => decode_profile_nested_v2(&mut decoder)?,
        V3 | V4 => decode_profile_nested(&mut decoder)?,
        _ => return Err(codec_error("unsupported profile version")),
    };
    decoder.end()?;
    Ok(profile)
}

pub fn encode_ledger_object(value: &LedgerObject) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(LEDGER_OBJECT_MAGIC, V3);
    encode_ledger_object_nested(&mut encoder, value)?;
    Ok(encoder.finish())
}

pub fn decode_ledger_object(bytes: &[u8]) -> Result<LedgerObject, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, LEDGER_OBJECT_MAGIC)?;
    let object = match version {
        V1 => decode_ledger_object_nested_v1(&mut decoder)?,
        V2 => decode_ledger_object_nested_v2(&mut decoder)?,
        V3 => decode_ledger_object_nested(&mut decoder)?,
        _ => return Err(codec_error("unsupported ledger object version")),
    };
    decoder.end()?;
    Ok(object)
}

pub fn encode_execution_package(value: &ExecutionPackage) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(PACKAGE_MAGIC, V13);
    encode_package_nested(&mut encoder, value)?;
    for manifest in &value.contract_manifests { encode_event_types(&mut encoder, &manifest.event_types)?; }
    Ok(encoder.finish())
}

/// Private resident-process transport, deliberately distinct from the guest
/// package ABI. Traverses and validates the intact package exactly as EXPK does;
/// only immutable artifact content is represented by its SHA-256 reference.
pub fn encode_process_execution_package(value: &ExecutionPackage) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(*b"EPAR", V2);
    encoder.artifact_references = true;
    encode_package_nested(&mut encoder, value)?;
    for manifest in &value.contract_manifests { encode_event_types(&mut encoder, &manifest.event_types)?; }
    Ok(encoder.finish())
}

/// Resolve content before canonical package validation, preserving the same
/// Immutable byte carriers across worker transactions. This never accepts EXPK
/// or falls back when a reference is unavailable or has the wrong digest.
pub fn decode_process_execution_package(
    bytes: &[u8],
    contents: &BTreeMap<[u8; 32], crate::abi::ArtifactContent>,
) -> Result<ExecutionPackage, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, *b"EPAR")?;
    if version != V2 { return Err(codec_error("unsupported process package version")); }
    decoder.artifact_contents = Some(contents);
    let mut package = decode_package_nested_v11(&mut decoder)?;
    for manifest in &mut package.contract_manifests { manifest.event_types = decode_event_types(&mut decoder)?; }
    decoder.end()?;
    Ok(package)
}

/// Run the exact canonical package traversal and admission checks without
/// materializing bytes for a backend that already froze the decoded package.
pub fn validated_execution_package_len(value: &ExecutionPackage) -> Result<usize, ChainError> {
    let mut encoder = Encoder::counting_message();
    encode_package_nested(&mut encoder, value)?;
    for manifest in &value.contract_manifests { encode_event_types(&mut encoder, &manifest.event_types)?; }
    encoder.finish_count()
}

pub fn decode_execution_package(bytes: &[u8]) -> Result<ExecutionPackage, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, PACKAGE_MAGIC)?;
    decoder.retired_module_layout = version < V13;
    let mut package = match version {
        V1 => decode_package_nested_v1(&mut decoder)?,
        V2 => decode_package_nested_v2(&mut decoder)?,
        V3 => decode_package_nested_v3(&mut decoder)?,
        V4 => decode_package_nested_v4(&mut decoder)?,
        V5 => decode_package_nested_v5(&mut decoder)?,
        V6 => decode_package_nested(&mut decoder)?,
        V7 => decode_package_nested_v7(&mut decoder)?,
        V8 => decode_package_nested_v8(&mut decoder)?,
        V9 => decode_package_nested_v9(&mut decoder)?,
        V10 => decode_package_nested_v10(&mut decoder)?,
        V11 | V12 | V13 => decode_package_nested_v11(&mut decoder)?,
        _ => return Err(codec_error("unsupported package version")),
    };
    if version >= V12 {
        for manifest in &mut package.contract_manifests { manifest.event_types = decode_event_types(&mut decoder)?; }
    }
    decoder.end()?;
    Ok(package)
}

pub fn encode_execution_result(value: &ExecutionResult) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(RESULT_MAGIC, V4);
    encode_result_nested(&mut encoder, value)?;
    encode_event_identities(&mut encoder, &value.event_materials);
    Ok(encoder.finish())
}

pub fn decode_execution_result(bytes: &[u8]) -> Result<ExecutionResult, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, RESULT_MAGIC)?;
    let mut result = match version {
        V1 => decode_result_nested_v1(&mut decoder)?,
        V2 => decode_result_nested_v2(&mut decoder)?,
        V3 | V4 => decode_result_nested(&mut decoder)?,
        _ => return Err(codec_error("unsupported result version")),
    };
    if version == V4 { decode_event_identities(&mut decoder, &mut result.event_materials)?; }
    decoder.end()?;
    Ok(result)
}
top_level_codec!(
    encode_hcall_request,
    decode_hcall_request,
    HcallRequest,
    HCALL_REQUEST_MAGIC,
    encode_hcall_request_nested,
    decode_hcall_request_nested
);
pub fn encode_hcall_response(value: &HcallResponse) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(HCALL_RESPONSE_MAGIC, V3);
    encode_hcall_response_nested(&mut encoder, value)?;
    Ok(encoder.finish())
}

/// Encodes the response understood by VM ABI v1 guests.
///
/// V1 only has an untyped owner identifier. This compatibility encoder preserves that
/// identifier for old guests, which must treat it as informational and never derive
/// ledger authority from it. V2 carries the owner kind explicitly.
pub fn encode_hcall_response_v1(value: &HcallResponse) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(HCALL_RESPONSE_MAGIC, V1);
    encode_hcall_response_nested_v1(&mut encoder, value)?;
    Ok(encoder.finish())
}

pub fn decode_hcall_response(bytes: &[u8]) -> Result<HcallResponse, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, HCALL_RESPONSE_MAGIC)?;
    let response = match version {
        V1 => decode_hcall_response_nested_v1(&mut decoder)?,
        V2 => decode_hcall_response_nested_v2(&mut decoder)?,
        V3 => decode_hcall_response_nested(&mut decoder)?,
        _ => return Err(codec_error("unsupported HCALL response version")),
    };
    decoder.end()?;
    Ok(response)
}
pub fn encode_receipt(value: &TransactionReceipt) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(RECEIPT_MAGIC, V2);
    encode_receipt_nested(&mut encoder, value)?;
    encode_event_identities(&mut encoder, &value.event_materials);
    Ok(encoder.finish())
}
pub fn decode_receipt(bytes: &[u8]) -> Result<TransactionReceipt, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, RECEIPT_MAGIC)?;
    if !matches!(version, V1 | V2) { return Err(codec_error("unsupported receipt version")); }
    let mut value = decode_receipt_nested(&mut decoder)?;
    if version == V2 { decode_event_identities(&mut decoder, &mut value.event_materials)?; }
    decoder.end()?;
    Ok(value)
}
fn encode_event_identities(encoder: &mut Encoder, events: &[EventMaterial]) {
    for event in events { encoder.u64(event.emitter_artifact_id.unwrap_or(0)); }
}
fn decode_event_identities(decoder: &mut Decoder<'_>, events: &mut [EventMaterial]) -> Result<(), ChainError> {
    for event in events {
        let id = decoder.u64()?;
        event.emitter_artifact_id = (id != 0).then_some(id);
    }
    Ok(())
}

fn require_v1(version: u16) -> Result<(), ChainError> {
    if version != V1 {
        return Err(codec_error("unsupported message version"));
    }
    Ok(())
}

fn encode_artifact_nested(encoder: &mut Encoder, artifact: &Artifact) -> Result<(), ChainError> {
    encoder.u64(artifact.id);
    encoder.u8(artifact.kind as u8);
    encoder.u8(artifact.format as u8);
    encoder.u64(artifact.digest);
    if encoder.artifact_references {
        if artifact.content.len() > super::MAX_BYTES { return Err(codec_error("byte string exceeds limit")); }
        encoder.fixed_bytes(artifact.content.sha256());
    } else {
        encoder.bytes(&artifact.content)?;
    }
    encoder.len(artifact.metadata.len())?;
    for (key, value) in &artifact.metadata {
        encoder.string(key)?;
        encoder.string(value)?;
    }
    Ok(())
}

fn decode_artifact_nested(decoder: &mut Decoder<'_>) -> Result<Artifact, ChainError> {
    let id = decoder.u64()?;
    let kind = match decoder.u8()? {
        1 => ArtifactKind::UserContract,
        2 => ArtifactKind::KernelImage,
        3 => ArtifactKind::Service,
        4 => ArtifactKind::SecurityModule,
        5 => ArtifactKind::PrelinkedImage,
        6 => ArtifactKind::Manifest,
        7 => ArtifactKind::PolicyModule,
        _ => return Err(codec_error("unknown artifact kind")),
    };
    let format = decode_artifact_format(decoder.u8()?)?;
    let digest = decoder.u64()?;
    let content: crate::abi::ArtifactContent = if let Some(contents) = decoder.artifact_contents {
        let hash: [u8; 32] = decoder.take(32)?.try_into().unwrap();
        let content = contents.get(&hash).ok_or_else(|| codec_error("missing process artifact content"))?;
        if content.len() > super::MAX_BYTES || *content.sha256() != hash {
            return Err(codec_error("invalid process artifact content digest or length"));
        }
        content.clone()
    } else { decoder.bytes()?.to_vec().into() };
    let mut metadata = BTreeMap::new();
    for _ in 0..decoder.len()? {
        let key = decoder.string()?;
        let value = decoder.string()?;
        if metadata.insert(key, value).is_some() {
            return Err(codec_error("duplicate artifact metadata key"));
        }
    }
    Ok(Artifact {
        id,
        kind,
        format,
        content: content.into(),
        digest,
        metadata,
    })
}

fn encode_event_types(encoder: &mut Encoder, types: &[u32]) -> Result<(), ChainError> {
    if types.len() > MAX_MEMBER_EVENT_DECLARATIONS as usize || types.first() == Some(&0) || types.windows(2).any(|w| w[0] >= w[1]) {
        return Err(codec_error("event declarations must be sorted, nonzero and at most 64"));
    }
    encoder.len(types.len())?;
    for id in types { encoder.u32(*id); }
    Ok(())
}
fn decode_event_types(decoder: &mut Decoder<'_>) -> Result<Vec<u32>, ChainError> {
    let count = decoder.len()?;
    if count > MAX_MEMBER_EVENT_DECLARATIONS as usize { return Err(codec_error("too many event declarations")); }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count { out.push(decoder.u32()?); }
    if out.first() == Some(&0) || out.windows(2).any(|w| w[0] >= w[1]) {
        return Err(codec_error("invalid event declarations"));
    }
    Ok(out)
}

pub(super) fn encode_manifest_nested(
    encoder: &mut Encoder,
    manifest: &ContractManifest,
) -> Result<(), ChainError> {
    ensure_sorted_unique(&manifest.dependencies, "manifest dependencies")?;
    ensure_sorted_by_key(
        &manifest.bound_objects,
        |item| item.object_id,
        "manifest bound objects",
    )?;
    ensure_sorted_by_key(
        &manifest.bound_state_slots,
        |item| item.bound_state_key,
        "manifest bound-state slots",
    )?;
    encoder.u64(manifest.contract_artifact_id);
    encoder.u16(manifest.entry_abi.abi_version);
    match manifest.entry_abi.argument_layout {
        ArgumentLayout::RawBytes { min_len, max_len } => {
            if min_len > max_len {
                return Err(codec_error("ABI minimum exceeds maximum"));
            }
            encoder.u8(1);
            encoder.u32(min_len);
            encoder.u32(max_len);
        }
        ArgumentLayout::FixedBytes { len } => {
            encoder.u8(2);
            encoder.u32(len);
        }
    }
    if manifest.entry_abi.abi_version >= 2 {
        encode_entry_loader(encoder, &manifest.entry_abi.loader)?;
    }
    encoder.u32(manifest.entry_abi.entry_id);
    encode_access_plan(encoder, &manifest.entry_abi.access_plan)?;
    encoder.u64_vec(&manifest.dependencies)?;
    encoder.len(manifest.bound_state_slots.len())?;
    for slot in &manifest.bound_state_slots {
        encoder.u32(slot.bound_state_key);
        encoder.u32(slot.object_type_id);
        encoder.u8(slot.access_mode as u8);
    }
    encoder.len(manifest.bound_objects.len())?;
    for object in &manifest.bound_objects {
        encoder.u64(object.object_id);
        encoder.u32(object.bound_state_key);
        encoder.u8(object.access_mode as u8);
    }
    encoder.len(manifest.creatable_object_types.len())?;
    for object_type in &manifest.creatable_object_types {
        encoder.u32(*object_type);
    }
    Ok(())
}

pub(super) fn decode_manifest_nested(
    decoder: &mut Decoder<'_>,
) -> Result<ContractManifest, ChainError> {
    decode_manifest_nested_version(decoder, false)
}

pub(super) fn decode_manifest_nested_v1(
    decoder: &mut Decoder<'_>,
) -> Result<ContractManifest, ChainError> {
    decode_manifest_nested_version(decoder, true)
}

fn decode_manifest_nested_version(
    decoder: &mut Decoder<'_>,
    legacy: bool,
) -> Result<ContractManifest, ChainError> {
    let contract_artifact_id = decoder.u64()?;
    let abi_version = decoder.u16()?;
    let argument_layout = match decoder.u8()? {
        1 => {
            let min_len = decoder.u32()?;
            let max_len = decoder.u32()?;
            if min_len > max_len {
                return Err(codec_error("ABI minimum exceeds maximum"));
            }
            ArgumentLayout::RawBytes { min_len, max_len }
        }
        2 => ArgumentLayout::FixedBytes {
            len: decoder.u32()?,
        },
        _ => return Err(codec_error("unknown argument layout")),
    };
    let loader = if abi_version >= 2 {
        decode_entry_loader(decoder)?
    } else {
        EntryLoader::SingleElf
    };
    let entry_id = decoder.u32()?;
    let access_plan = if legacy {
        decode_access_plan_v1(decoder)?
    } else {
        decode_access_plan(decoder)?
    };
    let dependencies = decoder.u64_vec()?;
    ensure_sorted_unique(&dependencies, "manifest dependencies")?;
    let mut bound_state_slots = Vec::new();
    if !legacy {
        let slot_count = decoder.len()?;
        bound_state_slots.reserve(slot_count);
        for _ in 0..slot_count {
            bound_state_slots.push(BoundStateSlot {
                bound_state_key: decoder.u32()?,
                object_type_id: decoder.u32()?,
                access_mode: decode_access_mode(decoder.u8()?)?,
            });
        }
    }
    ensure_sorted_by_key(
        &bound_state_slots,
        |item| item.bound_state_key,
        "manifest bound-state slots",
    )?;
    let bound_object_count = decoder.len()?;
    let mut bound_objects = Vec::with_capacity(bound_object_count);
    for _ in 0..bound_object_count {
        bound_objects.push(BoundObject {
            object_id: decoder.u64()?,
            bound_state_key: decoder.u32()?,
            access_mode: decode_access_mode(decoder.u8()?)?,
        });
    }
    ensure_sorted_by_key(
        &bound_objects,
        |item| item.object_id,
        "manifest bound objects",
    )?;
    let type_count = decoder.len()?;
    let mut creatable_object_types = Vec::with_capacity(type_count);
    for _ in 0..type_count {
        creatable_object_types.push(decoder.u32()?);
    }
    Ok(ContractManifest {
        contract_artifact_id,
        entry_abi: EntryAbi {
            abi_version,
            argument_layout,
            loader,
            entry_id,
            access_plan,
        },
        dependencies,
        entry_hooks: Vec::new(),
        effect_bindings: Vec::new(),
        bound_state_slots,
        bound_objects,
        creatable_object_types,
        event_types: Vec::new(),
        prelink_entry_signatures: Vec::new(),
        call_imports: Vec::new(),
    })
}

pub(super) fn encode_entry_metadata(
    encoder: &mut Encoder,
    entry_hooks: &[EntryHookBinding],
    effect_bindings: &[EffectBinding],
) -> Result<(), ChainError> {
    ensure_sorted_by_key(entry_hooks, |item| item.binding_id, "manifest entry hooks")?;
    ensure_sorted_by_key(
        effect_bindings,
        |item| item.binding_id,
        "manifest effect bindings",
    )?;
    encoder.len(entry_hooks.len())?;
    for binding in entry_hooks {
        encode_entry_hook_binding(encoder, binding);
    }
    encoder.len(effect_bindings.len())?;
    for binding in effect_bindings {
        encode_effect_binding(encoder, binding);
    }
    Ok(())
}

pub(super) fn decode_entry_metadata(
    decoder: &mut Decoder<'_>,
) -> Result<(Vec<EntryHookBinding>, Vec<EffectBinding>), ChainError> {
    let mut entry_hooks = Vec::with_capacity(decoder.len()?);
    for _ in 0..entry_hooks.capacity() {
        entry_hooks.push(decode_entry_hook_binding(decoder)?);
    }
    ensure_sorted_by_key(&entry_hooks, |item| item.binding_id, "manifest entry hooks")?;
    let mut effect_bindings = Vec::with_capacity(decoder.len()?);
    for _ in 0..effect_bindings.capacity() {
        effect_bindings.push(decode_effect_binding(decoder)?);
    }
    ensure_sorted_by_key(
        &effect_bindings,
        |item| item.binding_id,
        "manifest effect bindings",
    )?;
    Ok((entry_hooks, effect_bindings))
}

fn encode_entry_hook_binding(encoder: &mut Encoder, binding: &EntryHookBinding) {
    encoder.u32(binding.binding_id);
    encoder.u16(binding.hook_kind as u16);
    encoder.u64(binding.security_artifact_id);
    encoder.u32(binding.handler_export_id);
    encoder.u32(binding.abi_version);
    encoder.u32(binding.config_ref);
}

fn decode_entry_hook_binding(decoder: &mut Decoder<'_>) -> Result<EntryHookBinding, ChainError> {
    if decoder.retired_module_layout {
        return Err(codec_error("retired entry hook layout; rebuild deployment metadata"));
    }
    Ok(EntryHookBinding {
        binding_id: decoder.u32()?,
        hook_kind: decode_system_hook_kind(decoder.u16()?)?,
        security_artifact_id: decoder.u64()?,
        handler_export_id: decoder.u32()?,
        abi_version: decoder.u32()?,
        config_ref: decoder.u32()?,
    })
}

fn encode_effect_binding(encoder: &mut Encoder, binding: &EffectBinding) {
    encoder.u32(binding.binding_id);
    encoder.u64(binding.security_artifact_id);
    encoder.u32(binding.handler_export_id);
    encoder.u32(binding.abi_version);
    encoder.u32(binding.config_ref);
    encoder.u32(binding.scope_root_frame_id);
}

fn decode_effect_binding(decoder: &mut Decoder<'_>) -> Result<EffectBinding, ChainError> {
    Ok(EffectBinding {
        binding_id: decoder.u32()?,
        security_artifact_id: decoder.u64()?,
        handler_export_id: decoder.u32()?,
        abi_version: decoder.u32()?,
        config_ref: decoder.u32()?,
        scope_root_frame_id: decoder.u32()?,
    })
}

fn encode_entry_runtime_record(
    encoder: &mut Encoder,
    record: &EntryRuntimeRecord,
) -> Result<(), ChainError> {
    encoder.u64(record.contract_artifact_id);
    encoder.u32(record.domain_id);
    encoder.u32(record.member_index);
    encoder.u32(record.entry_id);
    encoder.u16(record.entry_abi_version);
    encoder.u32(record.entry_abi_table_handle);
    encode_entry_metadata(encoder, &record.call_hooks, &record.effect_bindings)
}

fn decode_entry_runtime_record(
    decoder: &mut Decoder<'_>,
) -> Result<EntryRuntimeRecord, ChainError> {
    let contract_artifact_id = decoder.u64()?;
    let domain_id = decoder.u32()?;
    let member_index = decoder.u32()?;
    let entry_id = decoder.u32()?;
    let entry_abi_version = decoder.u16()?;
    let entry_abi_table_handle = decoder.u32()?;
    let (call_hooks, effect_bindings) = decode_entry_metadata(decoder)?;
    Ok(EntryRuntimeRecord {
        contract_artifact_id,
        domain_id,
        member_index,
        entry_id,
        entry_abi_version,
        entry_abi_table_handle,
        call_hooks,
        effect_bindings,
    })
}

pub(super) fn encode_contract_call_imports(
    encoder: &mut Encoder,
    imports: &[ContractCallImport],
) -> Result<(), ChainError> {
    ensure_sorted_by_key(imports, |item| item.import_id, "contract call imports")?;
    if imports
        .iter()
        .enumerate()
        .any(|(index, item)| item.import_id != index as u32)
    {
        return Err(codec_error("contract call imports must use dense IDs"));
    }
    encoder.len(imports.len())?;
    for item in imports {
        encoder.u32(item.import_id);
        encoder.u64(item.target_contract_artifact_id);
        encoder.u32(item.target_entry_id);
    }
    Ok(())
}

pub(super) fn decode_contract_call_imports(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<ContractCallImport>, ChainError> {
    let count = decoder.len()?;
    let mut imports = Vec::with_capacity(count);
    for index in 0..count {
        let item = ContractCallImport {
            import_id: decoder.u32()?,
            target_contract_artifact_id: decoder.u64()?,
            target_entry_id: decoder.u32()?,
        };
        if item.import_id != index as u32 {
            return Err(codec_error("contract call imports must use dense IDs"));
        }
        imports.push(item);
    }
    Ok(imports)
}

pub(super) fn encode_prelink_entry_signatures(
    encoder: &mut Encoder,
    signatures: &[PrelinkEntrySignature],
) -> Result<(), ChainError> {
    validate_prelink_entry_metadata(signatures)?;
    ensure_sorted_by_key(
        signatures,
        |entry| (entry.module.clone(), entry.function.clone()),
        "prelink entry signatures",
    )?;
    encoder.len(signatures.len())?;
    for entry in signatures {
        encoder.string(&entry.module)?;
        encoder.string(&entry.function)?;
        encoder.u32(entry.entry_id);
        encode_access_plan(encoder, &entry.access_plan)?;
        encoder.len(entry.params.len())?;
        for param in &entry.params {
            encode_prelink_param_kind(encoder, *param)?;
        }
        encoder.len(entry.returns.len())?;
        for kind in &entry.returns {
            encode_prelink_param_kind(encoder, *kind)?;
        }
        if entry.external_entry_offset % 4 != 0 {
            return Err(codec_error(
                "external entry offset must be four-byte aligned",
            ));
        }
        if matches!(entry.visibility, EntryVisibility::CallerSet)
            != !entry.caller_contract_artifact_ids.is_empty()
        {
            return Err(codec_error(
                "entry visibility and caller set are inconsistent",
            ));
        }
        ensure_sorted_unique(
            &entry.caller_contract_artifact_ids,
            "entry caller artifact ids",
        )?;
        ensure_sorted_by_key(
            &entry.security_bindings,
            |binding| binding.binding_id,
            "entry security bindings",
        )?;
        encoder.u32(entry.external_entry_offset);
        encoder.u32(entry.visibility as u32);
        encoder.u64_vec(&entry.caller_contract_artifact_ids)?;
        encoder.len(entry.security_bindings.len())?;
        for binding in &entry.security_bindings {
            if binding.binding_id == u32::MAX
                || binding.module_id == u32::MAX
                || !txplane_abi::suite::stable_v1::hook::entry_security_hook_mask_is_valid(
                    binding.hook_mask,
                )
            {
                return Err(codec_error("entry security binding is not canonical"));
            }
            encoder.u32(binding.binding_id);
            encoder.u32(binding.module_id);
            encoder.u32(binding.hook_mask);
            encoder.bytes(&binding.config)?;
        }
    }
    Ok(())
}

pub(super) fn decode_prelink_entry_signatures_version(
    decoder: &mut Decoder<'_>,
    parameterized: bool,
) -> Result<Vec<PrelinkEntrySignature>, ChainError> {
    let count = decoder.len()?;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(PrelinkEntrySignature {
            module: decoder.string()?,
            function: decoder.string()?,
            entry_id: decoder.u32()?,
            access_plan: decode_access_plan(decoder)?,
            params: decode_prelink_param_kinds_version(decoder, parameterized)?,
            returns: decode_prelink_param_kinds_version(decoder, parameterized)?,
            external_entry_offset: decoder.u32()?,
            visibility: decode_entry_visibility(decoder.u32()?)?,
            caller_contract_artifact_ids: decoder.u64_vec()?,
            security_bindings: {
                let count = decoder.len()?;
                let mut bindings = Vec::with_capacity(count);
                for _ in 0..count {
                    bindings.push(EntrySecurityBinding {
                        binding_id: decoder.u32()?,
                        module_id: decoder.u32()?,
                        hook_mask: decoder.u32()?,
                        config: decoder.bytes()?.to_vec(),
                    });
                }
                bindings
            },
        });
    }
    ensure_sorted_by_key(
        &signatures,
        |entry| (entry.module.clone(), entry.function.clone()),
        "prelink entry signatures",
    )?;
    validate_prelink_entry_metadata(&signatures)?;
    Ok(signatures)
}

fn decode_prelink_entry_signatures_v7(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<PrelinkEntrySignature>, ChainError> {
    let count = decoder.len()?;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(PrelinkEntrySignature {
            module: decoder.string()?,
            function: decoder.string()?,
            entry_id: decoder.u32()?,
            external_entry_offset: 0,
            visibility: EntryVisibility::Public,
            caller_contract_artifact_ids: Vec::new(),
            security_bindings: Vec::new(),
            access_plan: decode_access_plan(decoder)?,
            params: decode_prelink_param_kinds(decoder)?,
            returns: decode_prelink_param_kinds(decoder)?,
        });
    }
    ensure_sorted_by_key(
        &signatures,
        |entry| (entry.module.clone(), entry.function.clone()),
        "prelink entry signatures",
    )?;
    Ok(signatures)
}

fn decode_prelink_entry_signatures_without_returns(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<PrelinkEntrySignature>, ChainError> {
    let count = decoder.len()?;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(PrelinkEntrySignature {
            module: decoder.string()?,
            function: decoder.string()?,
            entry_id: decoder.u32()?,
            external_entry_offset: 0,
            visibility: EntryVisibility::Public,
            caller_contract_artifact_ids: Vec::new(),
            security_bindings: Vec::new(),
            access_plan: decode_access_plan(decoder)?,
            params: decode_prelink_param_kinds(decoder)?,
            returns: Vec::new(),
        });
    }
    ensure_sorted_by_key(
        &signatures,
        |entry| (entry.module.clone(), entry.function.clone()),
        "prelink entry signatures",
    )?;
    Ok(signatures)
}

pub(super) fn decode_prelink_entry_signatures_v3(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<PrelinkEntrySignature>, ChainError> {
    let count = decoder.len()?;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(PrelinkEntrySignature {
            module: decoder.string()?,
            function: decoder.string()?,
            entry_id: 0,
            external_entry_offset: 0,
            visibility: EntryVisibility::Public,
            caller_contract_artifact_ids: Vec::new(),
            security_bindings: Vec::new(),
            access_plan: EntryAbiAccessPlan::default(),
            params: decode_prelink_param_kinds(decoder)?,
            returns: Vec::new(),
        });
    }
    ensure_sorted_by_key(
        &signatures,
        |entry| (entry.module.clone(), entry.function.clone()),
        "prelink entry signatures",
    )?;
    Ok(signatures)
}

fn decode_prelink_param_kinds(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<PrelinkParamKind>, ChainError> {
    decode_prelink_param_kinds_version(decoder, false)
}

fn decode_prelink_param_kinds_version(
    decoder: &mut Decoder<'_>,
    parameterized: bool,
) -> Result<Vec<PrelinkParamKind>, ChainError> {
    let count = decoder.len()?;
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = match decoder.u8()? {
            1 => PrelinkParamKind::U32,
            2 => PrelinkParamKind::Bytes256,
            3 if parameterized => PrelinkParamKind::FixedBytes(decoder.u32()?),
            4 if parameterized => PrelinkParamKind::Bytes(decoder.u32()?),
            5 => PrelinkParamKind::VectorU32,
            6 => PrelinkParamKind::StructValue(decoder.u32()?),
            7 => PrelinkParamKind::String,
            _ => {
                return Err(codec_error(
                    "unknown prelink param kind for message version",
                ));
            }
        };
        validate_prelink_param_kind(kind)?;
        params.push(kind);
    }
    Ok(params)
}

fn validate_prelink_param_kind(kind: PrelinkParamKind) -> Result<(), ChainError> {
    if kind.entry_type_word().is_some() {
        Ok(())
    } else {
        Err(codec_error("prelink byte bound exceeds ABI limits"))
    }
}

fn encode_prelink_param_kind(
    encoder: &mut Encoder,
    kind: PrelinkParamKind,
) -> Result<(), ChainError> {
    validate_prelink_param_kind(kind)?;
    match kind {
        PrelinkParamKind::VectorU32 => encoder.u8(5),
        PrelinkParamKind::StructValue(tag) => {
            encoder.u8(6);
            encoder.u32(tag);
        }
        PrelinkParamKind::String => encoder.u8(7),
        PrelinkParamKind::U32 => encoder.u8(1),
        PrelinkParamKind::Bytes256 => encoder.u8(2),
        PrelinkParamKind::FixedBytes(length) => {
            encoder.u8(3);
            encoder.u32(length);
        }
        PrelinkParamKind::Bytes(maximum) => {
            encoder.u8(4);
            encoder.u32(maximum);
        }
    }
    Ok(())
}

fn decode_entry_visibility(value: u32) -> Result<EntryVisibility, ChainError> {
    match value {
        1 => Ok(EntryVisibility::Public),
        2 => Ok(EntryVisibility::RootOnly),
        3 => Ok(EntryVisibility::CallerSet),
        _ => Err(codec_error("unknown entry visibility")),
    }
}

fn validate_prelink_entry_metadata(signatures: &[PrelinkEntrySignature]) -> Result<(), ChainError> {
    for entry in signatures {
        use txplane_abi::suite::stable_v1::entry_abi::{
            StructValueShape, dynamic_ordinary_size, fixed_ordinary_size,
        };
        if entry.returns.iter().any(|kind| {
            matches!(
                kind,
                PrelinkParamKind::String
                    | PrelinkParamKind::VectorU32
                    | PrelinkParamKind::StructValue(_)
            )
        }) {
            return Err(codec_error(
                "vector and struct return values are not supported",
            ));
        }
        for (position, kind) in entry.params.iter().enumerate() {
            if let PrelinkParamKind::StructValue(tag) = kind {
                if StructValueShape::from_tag(*tag).is_none() {
                    return Err(codec_error("invalid struct descriptor"));
                }
            }
            if dynamic_ordinary_size(kind.abi_type()).is_some()
                && (position + 1 != entry.params.len()
                    || entry.params[..position]
                        .iter()
                        .any(|kind| fixed_ordinary_size(kind.abi_type()).is_none())
                    || entry.access_plan.argument_object_paths.iter().any(|path| {
                        *path as usize
                            >= entry.params.len() + entry.access_plan.argument_object_paths.len()
                                - 1
                    }))
            {
                return Err(codec_error(
                    "dynamic value must be the last input after fixed values",
                ));
            }
        }
        if entry.external_entry_offset % 4 != 0
            || matches!(entry.visibility, EntryVisibility::CallerSet)
                != !entry.caller_contract_artifact_ids.is_empty()
        {
            return Err(codec_error("entry visibility or adapter offset is invalid"));
        }
        ensure_sorted_unique(
            &entry.caller_contract_artifact_ids,
            "entry caller artifact ids",
        )?;
        ensure_sorted_by_key(
            &entry.security_bindings,
            |binding| binding.binding_id,
            "entry security bindings",
        )?;
        if entry.security_bindings.iter().any(|binding| {
            binding.binding_id == u32::MAX
                || binding.module_id == u32::MAX
                || !txplane_abi::suite::stable_v1::hook::entry_security_hook_mask_is_valid(
                    binding.hook_mask,
                )
        }) {
            return Err(codec_error("entry security binding is not canonical"));
        }
    }
    Ok(())
}

fn decode_system_hook_kind(value: u16) -> Result<SystemHookKind, ChainError> {
    match value {
        1 => Ok(SystemHookKind::CallEnter),
        2 => Ok(SystemHookKind::KCallRequest),
        3 => Ok(SystemHookKind::TxEffectCheck),
        _ => Err(codec_error("unknown system hook kind")),
    }
}

fn encode_access_plan(encoder: &mut Encoder, plan: &EntryAbiAccessPlan) -> Result<(), ChainError> {
    encoder.len(plan.argument_object_paths.len())?;
    for path in &plan.argument_object_paths {
        encoder.u32(*path);
    }
    encoder.len(plan.return_object_paths.len())?;
    for path in &plan.return_object_paths {
        encoder.u32(*path);
    }
    encoder.len(plan.object_bindings.len())?;
    for binding in &plan.object_bindings {
        encoder.u32(binding.policy_id);
        encoder.u8(binding.source as u8);
        encoder.u32(binding.bound_state_key);
        encoder.u32(binding.layout_constraint_ref);
    }
    Ok(())
}

fn decode_access_plan(decoder: &mut Decoder<'_>) -> Result<EntryAbiAccessPlan, ChainError> {
    let argument_count = decoder.len()?;
    let mut argument_object_paths = Vec::with_capacity(argument_count);
    for _ in 0..argument_count {
        argument_object_paths.push(decoder.u32()?);
    }
    let return_count = decoder.len()?;
    let mut return_object_paths = Vec::with_capacity(return_count);
    for _ in 0..return_count {
        return_object_paths.push(decoder.u32()?);
    }
    let binding_count = decoder.len()?;
    let mut object_bindings = Vec::with_capacity(binding_count);
    for _ in 0..binding_count {
        object_bindings.push(ObjectPolicyBinding {
            policy_id: decoder.u32()?,
            source: match decoder.u8()? {
                0 => ObjectSource::SenderProvided,
                1 => ObjectSource::DomainBound,
                _ => return Err(codec_error("unknown object source")),
            },
            bound_state_key: decoder.u32()?,
            layout_constraint_ref: decoder.u32()?,
        });
    }
    Ok(EntryAbiAccessPlan {
        argument_object_paths,
        return_object_paths,
        object_bindings,
    })
}

fn decode_access_plan_v1(decoder: &mut Decoder<'_>) -> Result<EntryAbiAccessPlan, ChainError> {
    let argument_count = decoder.len()?;
    let mut argument_object_paths = Vec::with_capacity(argument_count);
    for _ in 0..argument_count {
        argument_object_paths.push(decoder.u32()?);
    }
    let return_count = decoder.len()?;
    let mut return_object_paths = Vec::with_capacity(return_count);
    for _ in 0..return_count {
        return_object_paths.push(decoder.u32()?);
    }
    Ok(EntryAbiAccessPlan {
        argument_object_paths,
        return_object_paths,
        object_bindings: Vec::new(),
    })
}

fn encode_profile_nested(
    encoder: &mut Encoder,
    profile: &ExecutionProfile,
) -> Result<(), ChainError> {
    ensure_sorted_unique(&profile.service_artifact_ids, "profile services")?;
    ensure_sorted_unique(&profile.security_module_ids, "profile security modules")?;
    ensure_sorted_by_key(
        &profile.kcall_bindings,
        |item| item.kcall_id,
        "kcall bindings",
    )?;
    // System-hook array position is the stable BindingID and therefore part
    // of execution order. Do not reorder or impose an artifact-ID sort here.
    if profile.target.vm_abi_version != V1 {
        return Err(codec_error("unsupported VM ABI version"));
    }
    encoder.u64(profile.id);
    encode_execution_target(encoder, profile.target);
    encode_optional_u64(encoder, profile.kernel_artifact_id);
    encoder.u64_vec(&profile.service_artifact_ids)?;
    encoder.u64_vec(&profile.security_module_ids)?;
    encoder.u8(profile.trace_level as u8);
    encoder.len(profile.policy_set.len())?;
    for policy in &profile.policy_set {
        encoder.u32(policy.policy_id);
        encode_optional_u64(encoder, policy.artifact_id);
        encoder.u32(policy.abi_version);
        encoder.u32(policy.entry_offset);
        encoder.u32(policy.stack_budget);
        encoder.u8(policy.trace_requirement as u8);
    }
    encode_u32_string_map(encoder, &profile.kcall_catalog)?;
    encoder.len(profile.kcall_bindings.len())?;
    for binding in &profile.kcall_bindings {
        encoder.u32(binding.kcall_id);
        encoder.u64(binding.handler_artifact_id);
        encoder.u32(binding.handler_export_id);
        encoder.u32(binding.abi_version);
        encoder.string(&binding.cost_key)?;
        encoder.u64_vec(&binding.security_module_ids)?;
    }
    encoder.len(profile.system_hook_bindings.len())?;
    for binding in &profile.system_hook_bindings {
        encoder.u16(binding.hook_kind as u16);
        encoder.u64(binding.security_artifact_id);
        encoder.u32(binding.handler_export_id);
        encoder.u32(binding.abi_version);
    }
    encode_u16_string_map(encoder, &profile.error_catalog)?;
    encoder.len(profile.cost_schedule.len())?;
    for (key, value) in &profile.cost_schedule {
        encoder.string(key)?;
        encoder.u64(*value);
    }
    encoder.u32(profile.max_tx_input_bytes);
    encoder.u32(profile.max_effect_material_bytes);
    Ok(())
}

fn decode_profile_nested(decoder: &mut Decoder<'_>) -> Result<ExecutionProfile, ChainError> {
    decode_profile_nested_version(decoder, false, true, true)
}

fn decode_profile_nested_v2(decoder: &mut Decoder<'_>) -> Result<ExecutionProfile, ChainError> {
    decode_profile_nested_version(decoder, false, false, false)
}

fn decode_profile_nested_v1(decoder: &mut Decoder<'_>) -> Result<ExecutionProfile, ChainError> {
    decode_profile_nested_version(decoder, true, false, false)
}

fn decode_profile_nested_version(
    decoder: &mut Decoder<'_>,
    legacy: bool,
    has_kcall_bindings: bool,
    has_system_hook_bindings: bool,
) -> Result<ExecutionProfile, ChainError> {
    let id = decoder.u64()?;
    let target = decode_execution_target(decoder)?;
    let kernel_artifact_id = decode_optional_u64(decoder)?;
    let service_artifact_ids = decoder.u64_vec()?;
    let security_module_ids = decoder.u64_vec()?;
    ensure_sorted_unique(&service_artifact_ids, "profile services")?;
    ensure_sorted_unique(&security_module_ids, "profile security modules")?;
    let (trace_level, policy_set) = if legacy {
        (TraceLevel::Lineage, Vec::new())
    } else {
        let trace_level = decode_trace_level(decoder.u8()?)?;
        let policy_count = decoder.len()?;
        if policy_count != 0 && decoder.retired_module_layout {
            return Err(codec_error("retired policy layout; rebuild execution profile"));
        }
        let mut policy_set = Vec::with_capacity(policy_count);
        for _ in 0..policy_count {
            policy_set.push(PolicySetEntry {
                policy_id: decoder.u32()?,
                artifact_id: decode_optional_u64(decoder)?,
                abi_version: decoder.u32()?,
                entry_offset: decoder.u32()?,
                stack_budget: decoder.u32()?,
                trace_requirement: decode_trace_level(decoder.u8()?)?,
            });
        }
        (trace_level, policy_set)
    };
    let kcall_catalog = decode_u32_string_map(decoder)?;
    let kcall_bindings = if has_kcall_bindings {
        let binding_count = decoder.len()?;
        let mut bindings = Vec::with_capacity(binding_count);
        for _ in 0..binding_count {
            let binding = KCallBinding {
                kcall_id: decoder.u32()?,
                handler_artifact_id: decoder.u64()?,
                handler_export_id: decoder.u32()?,
                abi_version: decoder.u32()?,
                cost_key: decoder.string()?,
                security_module_ids: decoder.u64_vec()?,
            };
            ensure_sorted_unique(
                &binding.security_module_ids,
                "kcall binding security modules",
            )?;
            bindings.push(binding);
        }
        ensure_sorted_by_key(&bindings, |item| item.kcall_id, "kcall bindings")?;
        bindings
    } else {
        Vec::new()
    };
    let system_hook_bindings = if has_system_hook_bindings {
        let binding_count = decoder.len()?;
        if binding_count != 0 && decoder.retired_module_layout {
            return Err(codec_error("retired system hook layout; rebuild execution profile"));
        }
        let mut bindings = Vec::with_capacity(binding_count);
        for _ in 0..binding_count {
            bindings.push(SystemHookBinding {
                hook_kind: decode_system_hook_kind(decoder.u16()?)?,
                security_artifact_id: decoder.u64()?,
                handler_export_id: decoder.u32()?,
                abi_version: decoder.u32()?,
            });
        }
        bindings
    } else {
        Vec::new()
    };
    let error_catalog = decode_u16_string_map(decoder)?;
    let mut cost_schedule = BTreeMap::new();
    for _ in 0..decoder.len()? {
        let key = decoder.string()?;
        let value = decoder.u64()?;
        if cost_schedule.insert(key, value).is_some() {
            return Err(codec_error("duplicate cost schedule key"));
        }
    }
    let max_tx_input_bytes = decoder.u32()?;
    let max_effect_material_bytes = decoder.u32()?;
    Ok(ExecutionProfile {
        id,
        target,
        kernel_artifact_id,
        service_artifact_ids,
        security_module_ids,
        policy_set,
        trace_level,
        kcall_catalog,
        kcall_bindings,
        system_hook_bindings,
        error_catalog,
        cost_schedule,
        max_tx_input_bytes: if max_tx_input_bytes == 0 {
            DEFAULT_MAX_TX_INPUT_BYTES
        } else {
            max_tx_input_bytes
        },
        max_effect_material_bytes: if max_effect_material_bytes == 0 {
            DEFAULT_MAX_EFFECT_MATERIAL_BYTES
        } else {
            max_effect_material_bytes
        },
    })
}

fn encode_ledger_object_nested(
    encoder: &mut Encoder,
    object: &LedgerObject,
) -> Result<(), ChainError> {
    encoder.u64(object.id);
    encoder.u64(object.version);
    encode_owner_identity(encoder, &object.owner);
    encoder.u32(object.object_type_id);
    encoder.bytes(&object.data)
}

fn decode_ledger_object_nested(decoder: &mut Decoder<'_>) -> Result<LedgerObject, ChainError> {
    Ok(LedgerObject {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: decode_owner_identity(decoder)?,
        object_type_id: decoder.u32()?,
        data: decoder.bytes()?.to_vec(),
    })
}

fn decode_ledger_object_nested_v2(decoder: &mut Decoder<'_>) -> Result<LedgerObject, ChainError> {
    Ok(LedgerObject {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: decode_owner_identity_v2(decoder)?,
        object_type_id: decoder.u32()?,
        data: decoder.bytes()?.to_vec(),
    })
}

fn decode_ledger_object_nested_v1(decoder: &mut Decoder<'_>) -> Result<LedgerObject, ChainError> {
    Ok(LedgerObject {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: OwnerIdentity::Account(decoder.u64()?),
        object_type_id: decoder.u32()?,
        data: decoder.bytes()?.to_vec(),
    })
}

fn encode_contract_import(encoder: &mut Encoder, item: &ContractImport) {
    encoder.u32(item.host_contract_record_handle);
    encoder.u32(item.domain_id);
    encoder.u32(item.member_index);
    encoder.u32(item.domain_load_handle);
    encoder.u32(item.entry_first);
    encoder.u32(item.call_binding_first);
    encoder.u32(item.create_type_set_ref);
    encoder.u32(item.bound_state_key_set_ref);
    encoder.u32(item.member_base_offset);
    encoder.u32(item.initial_sp_offset);
}

fn decode_contract_import(decoder: &mut Decoder<'_>) -> Result<ContractImport, ChainError> {
    Ok(ContractImport {
        host_contract_record_handle: decoder.u32()?,
        domain_id: decoder.u32()?,
        member_index: decoder.u32()?,
        domain_load_handle: decoder.u32()?,
        entry_first: decoder.u32()?,
        call_binding_first: decoder.u32()?,
        create_type_set_ref: decoder.u32()?,
        bound_state_key_set_ref: decoder.u32()?,
        member_base_offset: decoder.u32()?,
        initial_sp_offset: decoder.u32()?,
    })
}

fn decode_contract_import_v6(decoder: &mut Decoder<'_>) -> Result<ContractImport, ChainError> {
    let host_contract_record_handle = decoder.u32()?;
    let domain_id = decoder.u32()?;
    let member_index = decoder.u32()?;
    let legacy_domain_image_handle = decoder.u32()?;
    let _legacy_entry_abi_table_handle = decoder.u32()?;
    Ok(ContractImport {
        host_contract_record_handle,
        domain_id,
        member_index,
        domain_load_handle: legacy_domain_image_handle,
        entry_first: 0,
        call_binding_first: 0,
        create_type_set_ref: decoder.u32()?,
        bound_state_key_set_ref: decoder.u32()?,
        member_base_offset: 0,
        initial_sp_offset: txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1
            .slot_span
            - 16,
    })
}

fn encode_call_binding_import(encoder: &mut Encoder, item: &CallBindingImport) {
    encoder.u32(item.caller_contract_handle);
    encoder.u32(item.call_import_id);
    encoder.u32(item.target_contract_handle);
    encoder.u32(item.target_entry_id);
}

fn decode_call_binding_import(decoder: &mut Decoder<'_>) -> Result<CallBindingImport, ChainError> {
    Ok(CallBindingImport {
        caller_contract_handle: decoder.u32()?,
        call_import_id: decoder.u32()?,
        target_contract_handle: decoder.u32()?,
        target_entry_id: decoder.u32()?,
    })
}

fn encode_object_import(encoder: &mut Encoder, item: &ObjectImport) {
    encoder.u32(item.host_object_handle);
    encoder.u64(item.ledger_object_id);
    encoder.u64(item.input_version);
    encoder.u32(item.page_span_handle);
    encoder.u32(item.object_type_id);
    encoder.u32(item.object_layout_ref);
    encoder.u32(item.logical_length);
}

fn decode_object_import(decoder: &mut Decoder<'_>) -> Result<ObjectImport, ChainError> {
    Ok(ObjectImport {
        host_object_handle: decoder.u32()?,
        ledger_object_id: decoder.u64()?,
        input_version: decoder.u64()?,
        page_span_handle: decoder.u32()?,
        object_type_id: decoder.u32()?,
        object_layout_ref: decoder.u32()?,
        logical_length: decoder.u32()?,
    })
}

fn encode_bound_state_access(encoder: &mut Encoder, item: &BoundStateAccess) {
    encoder.u32(item.object_import_ref);
    encoder.u32(item.contract_handle);
    encoder.u32(item.bound_state_key);
    encoder.u32(item.rights.0);
}

fn decode_bound_state_access(decoder: &mut Decoder<'_>) -> Result<BoundStateAccess, ChainError> {
    Ok(BoundStateAccess {
        object_import_ref: decoder.u32()?,
        contract_handle: decoder.u32()?,
        bound_state_key: decoder.u32()?,
        rights: ObjectRights(decoder.u32()?),
    })
}

fn encode_root_argument_access(encoder: &mut Encoder, item: &RootArgumentAccess) {
    encoder.u32(item.object_import_ref);
    encoder.u32(item.value_path_id);
    encoder.u32(item.rights.0);
}

fn decode_root_argument_access(
    decoder: &mut Decoder<'_>,
) -> Result<RootArgumentAccess, ChainError> {
    Ok(RootArgumentAccess {
        object_import_ref: decoder.u32()?,
        value_path_id: decoder.u32()?,
        rights: ObjectRights(decoder.u32()?),
    })
}

fn encode_environment(encoder: &mut Encoder, environment: &Environment) -> Result<(), ChainError> {
    encoder.u64(environment.block_height);
    encoder.u64(environment.epoch);
    encoder.u64(environment.timestamp);
    encoder.bytes(&environment.sender)?;
    encoder.bytes(&environment.transaction_identity)
}

fn decode_environment(decoder: &mut Decoder<'_>) -> Result<Environment, ChainError> {
    Ok(Environment {
        block_height: decoder.u64()?,
        epoch: decoder.u64()?,
        timestamp: decoder.u64()?,
        sender: decoder.bytes()?.to_vec(),
        transaction_identity: decoder.bytes()?.to_vec(),
    })
}

fn encode_gas_payment(encoder: &mut Encoder, payment: &GasPayment) {
    encoder.u32(payment.host_gas_object_handle);
    encoder.u64(payment.gas_object_id);
    encoder.u64(payment.gas_limit);
    encoder.u32(payment.fee_terms_handle);
}

fn decode_gas_payment(decoder: &mut Decoder<'_>) -> Result<GasPayment, ChainError> {
    Ok(GasPayment {
        host_gas_object_handle: decoder.u32()?,
        gas_object_id: decoder.u64()?,
        gas_limit: decoder.u64()?,
        fee_terms_handle: decoder.u32()?,
    })
}

fn validate_domain_load_plans(
    plans: &[DomainLoadPlan],
    require_domain_image_hash: bool,
) -> Result<(), ChainError> {
    ensure_sorted_by_key(plans, |plan| plan.domain_id, "domain load plans")?;
    for plan in plans {
        if plan.domain_binding_id == 0 || plan.members.is_empty() {
            return Err(codec_error("domain load plan identity is incomplete"));
        }
        let import_counts = plan
            .members
            .iter()
            .map(|member| member.group_import_count)
            .collect::<Vec<_>>();
        let layouts = plan
            .members
            .iter()
            .map(|member| member.layout)
            .collect::<Vec<_>>();
        for (index, member) in plan.members.iter().enumerate() {
            if usize::try_from(member.member_index).ok() != Some(index)
                || member.package_id == 0
                || member.contract_artifact_id == 0
                || member.code_artifact_id == 0
                || (require_domain_image_hash && member.domain_image_hash == [0; 32])
                || member.runtime_data_offset == 0
            {
                return Err(codec_error("domain load member identity is invalid"));
            }
            txplane_abi::suite::stable_v1::trust_group::validate_group_exports(
                &member.group_exports,
                member.layout.code_size,
            )
            .map_err(|_| codec_error("domain load member exports are invalid"))?;
            let expected = txplane_abi::suite::stable_v1::trust_group::member_placement(
                &import_counts,
                &layouts,
                txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
                member.member_index,
            )
            .map_err(|_| codec_error("domain load member layout is invalid"))?;
            if member.member_base_offset != expected.member_base_offset
                || member.initial_sp_offset != expected.initial_sp_offset
            {
                return Err(codec_error("domain load member offsets are not canonical"));
            }
        }
        txplane_abi::suite::stable_v1::trust_group::validate_link_bindings(
            &import_counts,
            &plan.link_bindings,
        )
        .map_err(|_| codec_error("domain load links are invalid"))?;
        if plan
            .load_member_set
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(codec_error("LoadMemberSet must be sorted and unique"));
        }
        let mut loaded = vec![false; plan.members.len()];
        for member_index in &plan.load_member_set {
            let selected = loaded.get_mut(*member_index as usize).ok_or_else(|| {
                codec_error("LoadMemberSet member is outside the frozen directory")
            })?;
            *selected = true;
        }
        if !loaded.iter().any(|selected| *selected) {
            return Err(codec_error("LoadMemberSet cannot be empty"));
        }
        txplane_abi::suite::stable_v1::trust_group::validate_load_member_set(
            &import_counts,
            &loaded,
            &plan.link_bindings,
        )
        .map_err(|_| codec_error("LoadMemberSet is not closed"))?;
        let expected_link_span =
            txplane_abi::suite::stable_v1::trust_group::link_span(&import_counts)
                .map_err(|_| codec_error("domain link span overflows"))?;
        let expected_domain_span = txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
            &import_counts,
            &layouts,
            txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
        )
        .map_err(|_| codec_error("domain span is invalid"))?;
        if plan.link_span != expected_link_span || plan.domain_span != expected_domain_span {
            return Err(codec_error("domain load spans are not canonical"));
        }
    }
    Ok(())
}

fn encode_domain_load_plan(encoder: &mut Encoder, plan: &DomainLoadPlan) -> Result<(), ChainError> {
    encoder.u32(plan.domain_id);
    encoder.u32(plan.domain_load_handle);
    encoder.bytes(&plan.domain_load_key)?;
    encoder.u64(plan.domain_binding_id);
    encoder.len(plan.members.len())?;
    for member in &plan.members {
        encoder.u32(member.member_index);
        encoder.u64(member.package_id);
        encoder.u32(member.unit_index);
        encoder.u64(member.contract_artifact_id);
        encoder.u64(member.code_artifact_id);
        encoder.bytes(&member.domain_image_hash)?;
        encode_domain_layout(encoder, member.layout);
        encoder.u32(member.runtime_data_offset);
        encoder.u32(member.group_import_count);
        encoder.len(member.group_exports.len())?;
        for export in &member.group_exports {
            encoder.u32(export.group_export_id);
            encoder.u32(export.group_entry_offset);
        }
        encoder.u32(member.member_base_offset);
        encoder.u32(member.initial_sp_offset);
    }
    encoder.len(plan.link_bindings.len())?;
    for binding in &plan.link_bindings {
        encoder.u32(binding.caller_member_index);
        encoder.u32(binding.import_id);
        encoder.u32(binding.callee_member_index);
        encoder.u32(binding.group_export_id);
    }
    encoder.len(plan.load_member_set.len())?;
    for member_index in &plan.load_member_set {
        encoder.u32(*member_index);
    }
    encoder.u32(plan.link_span);
    encoder.u32(plan.domain_span);
    Ok(())
}

fn decode_domain_load_plan(
    decoder: &mut Decoder<'_>,
    has_suite4_handoff: bool,
    has_domain_image_hash: bool,
) -> Result<DomainLoadPlan, ChainError> {
    let domain_id = decoder.u32()?;
    let domain_load_handle = if has_suite4_handoff {
        decoder.u32()?
    } else {
        domain_id
            .checked_add(1)
            .ok_or_else(|| codec_error("domain load handle overflows"))?
    };
    let domain_load_key = if has_suite4_handoff {
        decoder
            .bytes()?
            .try_into()
            .map_err(|_| codec_error("domain load key must be 32 bytes"))?
    } else {
        [0; 32]
    };
    let domain_binding_id = decoder.u64()?;
    let member_count = decoder.len()?;
    let mut members = Vec::with_capacity(member_count);
    for _ in 0..member_count {
        let member_index = decoder.u32()?;
        let package_id = decoder.u64()?;
        let unit_index = decoder.u32()?;
        let contract_artifact_id = decoder.u64()?;
        let code_artifact_id = decoder.u64()?;
        let domain_image_hash = if has_domain_image_hash {
            decoder
                .bytes()?
                .try_into()
                .map_err(|_| codec_error("domain image hash must be 32 bytes"))?
        } else {
            [0; 32]
        };
        let layout = decode_domain_layout(decoder)?;
        let runtime_data_offset = decoder.u32()?;
        let group_import_count = decoder.u32()?;
        let export_count = decoder.len()?;
        let mut group_exports = Vec::with_capacity(export_count);
        for _ in 0..export_count {
            group_exports.push(MemberGroupExportV1 {
                group_export_id: decoder.u32()?,
                group_entry_offset: decoder.u32()?,
            });
        }
        members.push(DomainLoadMember {
            member_index,
            package_id,
            unit_index,
            contract_artifact_id,
            code_artifact_id,
            domain_image_hash,
            layout,
            runtime_data_offset,
            group_import_count,
            group_exports,
            member_base_offset: decoder.u32()?,
            initial_sp_offset: decoder.u32()?,
        });
    }
    let binding_count = decoder.len()?;
    let mut link_bindings = Vec::with_capacity(binding_count);
    for _ in 0..binding_count {
        link_bindings.push(LinkBindingV1 {
            caller_member_index: decoder.u32()?,
            import_id: decoder.u32()?,
            callee_member_index: decoder.u32()?,
            group_export_id: decoder.u32()?,
        });
    }
    let load_count = decoder.len()?;
    let mut load_member_set = Vec::with_capacity(load_count);
    for _ in 0..load_count {
        load_member_set.push(decoder.u32()?);
    }
    Ok(DomainLoadPlan {
        domain_id,
        domain_load_handle,
        domain_load_key,
        domain_binding_id,
        members,
        link_bindings,
        load_member_set,
        link_span: decoder.u32()?,
        domain_span: decoder.u32()?,
    })
}

fn encode_domain_layout(encoder: &mut Encoder, layout: DomainLayoutV1) {
    encoder.u32(layout.version);
    encoder.u32(layout.code_size);
    encoder.u32(layout.rodata_size);
    encoder.u32(layout.data_size);
    encoder.u32(layout.heap_size);
    encoder.u32(layout.stack_size);
}

fn decode_domain_layout(decoder: &mut Decoder<'_>) -> Result<DomainLayoutV1, ChainError> {
    Ok(DomainLayoutV1 {
        version: decoder.u32()?,
        code_size: decoder.u32()?,
        rodata_size: decoder.u32()?,
        data_size: decoder.u32()?,
        heap_size: decoder.u32()?,
        stack_size: decoder.u32()?,
    })
}

fn validate_suite4_kernel_config_snapshot(
    snapshot: &KernelConfigSnapshot,
) -> Result<txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1, ChainError> {
    use txplane_abi::suite::stable_v1::kernel_config::{
        ReplayTableCountsV1, replay_scheduled_updates, scheduled_update_at,
    };

    let header =
        txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
            &snapshot.encoded,
        )
        .map_err(|_| codec_error("invalid kernel config snapshot"))?;
    if header.object_version() != snapshot.object_version {
        return Err(codec_error(
            "kernel config snapshot version does not match its wire header",
        ));
    }

    let mut expected = BTreeMap::new();
    for reference in [
        header.cost_schedule_ref,
        header.resource_limits_ref,
        header.object_type_directory_ref,
    ] {
        if expected
            .insert(reference.artifact_id, reference.artifact_version)
            .is_some()
        {
            return Err(codec_error(
                "persistent configuration references must be distinct",
            ));
        }
    }
    if snapshot.referenced_objects.len() != expected.len()
        || snapshot
            .referenced_objects
            .windows(2)
            .any(|pair| pair[0].object_id >= pair[1].object_id)
    {
        return Err(codec_error(
            "persistent configuration objects must be complete and sorted",
        ));
    }
    for object in &snapshot.referenced_objects {
        if object.object_type_id == 0
            || expected.get(&object.object_id).copied() != Some(object.object_version)
        {
            return Err(codec_error(
                "persistent configuration object identity or type is invalid",
            ));
        }
    }
    let updates = (0..header.scheduled_updates.count)
        .map(|index| {
            scheduled_update_at(&snapshot.encoded, header, index)
                .ok_or_else(|| codec_error("invalid schedule table"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    replay_scheduled_updates(
        &updates,
        snapshot.block_height,
        header.base_kernel_release_ref,
        ReplayTableCountsV1::from_config(&header),
    )
    .map(|state| state.kernel_release_ref)
    .map_err(|_| codec_error("invalid kernel config replay"))
}

fn validate_suite4_package_kernel(
    artifact: Option<&Artifact>,
    selected: txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1,
) -> Result<(), ChainError> {
    let artifact = artifact.ok_or_else(|| codec_error("package kernel is missing"))?;
    if artifact.kind != ArtifactKind::KernelImage
        || artifact.format != ArtifactFormat::TxPlaneArtifactV1
        || !artifact.has_valid_digest()
        || artifact.as_artifact_ref() != selected.as_artifact_ref()
    {
        return Err(codec_error(
            "package kernel does not match the frozen config",
        ));
    }
    // Encoding a ledger-owned immutable artifact reuses its static validation.
    // Decoding external bytes constructs fresh ArtifactContent, so this still
    // runs the complete validator on the raw-input path.
    artifact
        .content
        .checked_kernel_release()
        .map_err(|_| codec_error("package kernel artifact is invalid"))?;
    Ok(())
}

fn encode_package_nested(
    encoder: &mut Encoder,
    package: &ExecutionPackage,
) -> Result<(), ChainError> {
    ensure_sorted_by_key(
        &package.referenced_artifacts,
        |item| item.id,
        "referenced artifacts",
    )?;
    ensure_sorted_by_key(
        &package.contract_manifests,
        |item| item.contract_artifact_id,
        "contract manifests",
    )?;
    ensure_sorted_by_key(&package.object_inputs, |item| item.id, "package objects")?;
    encoder.u64(package.transaction_id);
    encoder.u64(package.caller);
    encode_profile_nested(encoder, &package.profile)?;
    encode_optional_artifact(encoder, package.kernel_artifact.as_ref())?;
    encode_artifact_nested(encoder, &package.entry_artifact)?;
    encoder.len(package.referenced_artifacts.len())?;
    for artifact in &package.referenced_artifacts {
        encode_artifact_nested(encoder, artifact)?;
    }
    validate_domain_load_plans(&package.domain_load_plans, true)?;
    encoder.len(package.domain_load_plans.len())?;
    for plan in &package.domain_load_plans {
        encode_domain_load_plan(encoder, plan)?;
    }
    encoder.len(package.contract_manifests.len())?;
    for manifest in &package.contract_manifests {
        encode_manifest_nested(encoder, manifest)?;
        encode_prelink_entry_signatures(encoder, &manifest.prelink_entry_signatures)?;
        encode_contract_call_imports(encoder, &manifest.call_imports)?;
    }
    encoder.len(package.object_inputs.len())?;
    for object in &package.object_inputs {
        encode_object_snapshot(encoder, object)?;
    }
    encoder.len(package.contract_imports.len())?;
    for item in &package.contract_imports {
        encode_contract_import(encoder, item);
    }
    ensure_sorted_by_key(
        &package.call_binding_imports,
        |item| (item.caller_contract_handle, item.call_import_id),
        "call binding imports",
    )?;
    encoder.len(package.call_binding_imports.len())?;
    for item in &package.call_binding_imports {
        encode_call_binding_import(encoder, item);
    }
    ensure_sorted_by_key(
        &package.entry_runtime_records,
        |item| (item.contract_artifact_id, item.entry_id),
        "entry runtime records",
    )?;
    encoder.len(package.entry_runtime_records.len())?;
    for record in &package.entry_runtime_records {
        encode_entry_runtime_record(encoder, record)?;
    }
    encoder.bytes(&package.entry_metadata)?;
    encoder.len(package.object_imports.len())?;
    for item in &package.object_imports {
        encode_object_import(encoder, item);
    }
    encoder.len(package.bound_state_access.len())?;
    for item in &package.bound_state_access {
        encode_bound_state_access(encoder, item);
    }
    encoder.len(package.root_argument_access.len())?;
    for item in &package.root_argument_access {
        encode_root_argument_access(encoder, item);
    }
    encode_environment(encoder, &package.environment)?;
    encoder.bool(package.gas_payment.is_some());
    if let Some(payment) = &package.gas_payment {
        encode_gas_payment(encoder, payment);
    }
    encoder.bytes(&package.arguments)?;
    encoder.u64(package.resource_limit);
    let has_suite4_config = package.kernel_config.is_some();
    if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id) {
        return Err(codec_error("unsupported ABI suite"));
    }
    if package.profile.target.vm_kind == VmKind::TxPlaneRv32 && !has_suite4_config {
        return Err(codec_error(
            "Stable TxPlane execution requires an authoritative kernel configuration",
        ));
    }
    encoder.u32(package.abi_suite_id);
    encoder.bool(has_suite4_config);
    if let Some(snapshot) = &package.kernel_config {
        let selected_kernel = validate_suite4_kernel_config_snapshot(snapshot)?;
        validate_suite4_package_kernel(package.kernel_artifact.as_ref(), selected_kernel)?;
        encoder.u64(snapshot.object_id);
        encoder.u64(snapshot.object_version);
        encoder.u64(snapshot.block_height);
        encoder.bytes(&snapshot.encoded)?;
        encoder.len(snapshot.referenced_objects.len())?;
        for object in &snapshot.referenced_objects {
            encoder.u64(object.object_id);
            encoder.u64(object.object_version);
            encoder.u32(object.object_type_id);
            encoder.bytes(&object.data)?;
        }
    }
    Ok(())
}

fn decode_package_nested_v11(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, true, true, true, true, true, true,
        true,
    )
}

fn decode_package_nested_v10(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, true, true, true, true, true, true,
        false,
    )
}

fn decode_package_nested_v9(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, true, true, true, false, false, false,
        false,
    )
}

fn decode_package_nested(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, false, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_v8(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, true, false, true, false, false, false,
        false,
    )
}

fn decode_package_nested_v7(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, true, true, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_v5(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, true, false, false, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_v4(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, true, true, false, false, false, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_v3(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, true, true, false, false, false, false, false, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_v2(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false,
    )
}

fn decode_package_nested_v1(decoder: &mut Decoder<'_>) -> Result<ExecutionPackage, ChainError> {
    decode_package_nested_version(
        decoder, true, false, false, false, false, false, false, false, false, false, false, false,
        false, false,
    )
}

fn decode_package_nested_version(
    decoder: &mut Decoder<'_>,
    legacy: bool,
    has_kcall_bindings: bool,
    has_system_hook_bindings: bool,
    has_manifest_extensions: bool,
    has_call_binding_imports: bool,
    has_domain_load_plans: bool,
    has_entry_runtime_records: bool,
    has_suite4_handoff: bool,
    has_domain_image_hash: bool,
    has_entry_returns: bool,
    has_suite4_config: bool,
    has_suite4_entry_metadata: bool,
    has_address_owner: bool,
    has_parameterized_values: bool,
) -> Result<ExecutionPackage, ChainError> {
    let transaction_id = decoder.u64()?;
    let caller = decoder.u64()?;
    let profile = if legacy {
        decode_profile_nested_v1(decoder)?
    } else if has_kcall_bindings {
        decode_profile_nested_version(decoder, false, true, has_system_hook_bindings)?
    } else {
        decode_profile_nested_v2(decoder)?
    };
    let kernel_artifact = decode_optional_artifact(decoder)?;
    let entry_artifact = decode_artifact_nested(decoder)?;
    let referenced_artifact_count = decoder.len()?;
    let mut referenced_artifacts = Vec::with_capacity(referenced_artifact_count);
    for _ in 0..referenced_artifact_count {
        referenced_artifacts.push(decode_artifact_nested(decoder)?);
    }
    let domain_load_plans = if has_domain_load_plans {
        let count = decoder.len()?;
        let mut plans = Vec::with_capacity(count);
        for _ in 0..count {
            plans.push(decode_domain_load_plan(
                decoder,
                has_suite4_handoff,
                has_domain_image_hash,
            )?);
        }
        validate_domain_load_plans(&plans, has_domain_image_hash)?;
        plans
    } else {
        Vec::new()
    };
    let manifest_count = decoder.len()?;
    let mut contract_manifests = Vec::with_capacity(manifest_count);
    for _ in 0..manifest_count {
        let mut manifest = if legacy {
            decode_manifest_nested_v1(decoder)?
        } else {
            decode_manifest_nested(decoder)?
        };
        if has_manifest_extensions {
            manifest.prelink_entry_signatures = if has_suite4_entry_metadata {
                decode_prelink_entry_signatures_version(decoder, has_parameterized_values)?
            } else if has_entry_returns {
                decode_prelink_entry_signatures_v7(decoder)?
            } else {
                decode_prelink_entry_signatures_without_returns(decoder)?
            };
            manifest.call_imports = decode_contract_call_imports(decoder)?;
        }
        contract_manifests.push(manifest);
    }
    let object_count = decoder.len()?;
    let mut object_inputs = Vec::with_capacity(object_count);
    for _ in 0..object_count {
        object_inputs.push(if legacy {
            decode_object_snapshot_v1(decoder)?
        } else if has_address_owner {
            decode_object_snapshot(decoder)?
        } else {
            decode_object_snapshot_v2(decoder)?
        });
    }
    let contract_import_count = decoder.len()?;
    let mut contract_imports = Vec::with_capacity(contract_import_count);
    for _ in 0..contract_import_count {
        contract_imports.push(if has_suite4_handoff {
            decode_contract_import(decoder)?
        } else {
            decode_contract_import_v6(decoder)?
        });
    }
    let mut call_binding_imports = Vec::new();
    if has_call_binding_imports {
        let count = decoder.len()?;
        call_binding_imports.reserve(count);
        for _ in 0..count {
            call_binding_imports.push(decode_call_binding_import(decoder)?);
        }
        ensure_sorted_by_key(
            &call_binding_imports,
            |item| (item.caller_contract_handle, item.call_import_id),
            "call binding imports",
        )?;
    }
    let mut entry_runtime_records = Vec::new();
    if has_entry_runtime_records {
        let count = decoder.len()?;
        entry_runtime_records.reserve(count);
        for _ in 0..count {
            entry_runtime_records.push(decode_entry_runtime_record(decoder)?);
        }
        ensure_sorted_by_key(
            &entry_runtime_records,
            |item| (item.contract_artifact_id, item.entry_id),
            "entry runtime records",
        )?;
    }
    let entry_metadata = if has_suite4_handoff {
        decoder.bytes()?.to_vec()
    } else {
        Vec::new()
    };
    let object_import_count = decoder.len()?;
    let mut object_imports = Vec::with_capacity(object_import_count);
    for _ in 0..object_import_count {
        object_imports.push(decode_object_import(decoder)?);
    }
    let bound_state_access_count = decoder.len()?;
    let mut bound_state_access = Vec::with_capacity(bound_state_access_count);
    for _ in 0..bound_state_access_count {
        bound_state_access.push(decode_bound_state_access(decoder)?);
    }
    let root_argument_access_count = decoder.len()?;
    let mut root_argument_access = Vec::with_capacity(root_argument_access_count);
    for _ in 0..root_argument_access_count {
        root_argument_access.push(decode_root_argument_access(decoder)?);
    }
    let environment = decode_environment(decoder)?;
    let gas_payment = if decoder.bool()? {
        Some(decode_gas_payment(decoder)?)
    } else {
        None
    };
    ensure_sorted_by_key(
        &referenced_artifacts,
        |item| item.id,
        "referenced artifacts",
    )?;
    ensure_sorted_by_key(
        &contract_manifests,
        |item| item.contract_artifact_id,
        "contract manifests",
    )?;
    ensure_sorted_by_key(&object_inputs, |item| item.id, "package objects")?;
    let arguments = decoder.bytes()?.to_vec();
    let resource_limit = decoder.u64()?;
    let (abi_suite_id, kernel_config) = if has_suite4_config {
        let suite_id = decoder.u32()?;
        if !txplane_abi::suite::stable_v1::accepts_suite(suite_id) {
            return Err(codec_error("unsupported ABI suite"));
        }
        let snapshot = if decoder.bool()? {
            let snapshot = KernelConfigSnapshot {
                object_id: decoder.u64()?,
                object_version: decoder.u64()?,
                block_height: decoder.u64()?,
                encoded: decoder.bytes()?.to_vec(),
                referenced_objects: {
                    let count = decoder.len()?;
                    let mut objects = Vec::with_capacity(count);
                    for _ in 0..count {
                        objects.push(PersistentObjectSnapshot {
                            object_id: decoder.u64()?,
                            object_version: decoder.u64()?,
                            object_type_id: decoder.u32()?,
                            data: decoder.bytes()?.to_vec(),
                        });
                    }
                    objects
                },
            };
            validate_suite4_kernel_config_snapshot(&snapshot)?;
            Some(snapshot)
        } else {
            None
        };
        if profile.target.vm_kind == VmKind::TxPlaneRv32 && snapshot.is_none() {
            return Err(codec_error(
                "Stable TxPlane execution requires an authoritative kernel configuration",
            ));
        }
        (suite_id, snapshot)
    } else {
        // The native codec also serves unrelated VM backends. Historical packages
        // without an explicit suite may be inspected, never relabelled as Stable.
        if profile.target.vm_kind == VmKind::TxPlaneRv32 {
            return Err(codec_error("legacy TxPlane execution package is retired"));
        }
        (1, None)
    };
    if let Some(snapshot) = &kernel_config {
        let selected_kernel = validate_suite4_kernel_config_snapshot(snapshot)?;
        validate_suite4_package_kernel(kernel_artifact.as_ref(), selected_kernel)?;
    }
    Ok(ExecutionPackage {
        transaction_id,
        caller,
        abi_suite_id,
        kernel_config,
        profile,
        kernel_artifact,
        entry_artifact,
        referenced_artifacts,
        domain_load_plans,
        contract_manifests,
        object_inputs,
        contract_imports,
        call_binding_imports,
        entry_runtime_records,
        entry_metadata,
        object_imports,
        bound_state_access,
        root_argument_access,
        environment,
        gas_payment,
        arguments,
        resource_limit,
    })
}

fn encode_result_nested(encoder: &mut Encoder, result: &ExecutionResult) -> Result<(), ChainError> {
    encoder.u64(result.transaction_id);
    encode_vm_status(encoder, result.status);
    encoder.u8(result.effect_authority as u8);
    encoder.bool(result.effects_submitted);
    encoder.bytes(&result.returned)?;
    encode_events(encoder, &result.events)?;
    encode_object_materials(encoder, &result.object_materials)?;
    encode_event_materials(encoder, &result.event_materials)?;
    encoder.bool(result.failure.is_some());
    if let Some(failure) = &result.failure {
        encode_failure_material(encoder, failure)?;
    }
    encode_root_projections(encoder, &result.root_object_projections)?;
    encode_resource_usage(encoder, &result.resource_usage);
    encode_trace(encoder, &result.trace)
}

fn decode_result_nested(decoder: &mut Decoder<'_>) -> Result<ExecutionResult, ChainError> {
    decode_result_nested_version(decoder, false, true)
}

fn decode_result_nested_v2(decoder: &mut Decoder<'_>) -> Result<ExecutionResult, ChainError> {
    decode_result_nested_version(decoder, false, false)
}

fn decode_result_nested_v1(decoder: &mut Decoder<'_>) -> Result<ExecutionResult, ChainError> {
    decode_result_nested_version(decoder, true, false)
}

fn decode_result_nested_version(
    decoder: &mut Decoder<'_>,
    legacy: bool,
    has_ownership_authority: bool,
) -> Result<ExecutionResult, ChainError> {
    Ok(ExecutionResult {
        transaction_id: decoder.u64()?,
        status: decode_vm_status(decoder)?,
        effect_authority: decode_effect_authority(decoder.u8()?)?,
        effects_submitted: decoder.bool()?,
        returned: decoder.bytes()?.to_vec(),
        events: decode_events(decoder)?,
        object_materials: if legacy {
            decode_object_materials_v1(decoder)?
        } else {
            decode_object_materials(decoder, has_ownership_authority)?
        },
        event_materials: decode_event_materials(decoder)?,
        failure: if decoder.bool()? {
            Some(decode_failure_material_host(decoder)?)
        } else {
            None
        },
        root_object_projections: decode_root_projections(decoder)?,
        resource_usage: decode_resource_usage(decoder)?,
        trace: decode_trace(decoder)?,
    })
}

fn encode_hcall_request_nested(
    encoder: &mut Encoder,
    request: &HcallRequest,
) -> Result<(), ChainError> {
    match request {
        HcallRequest::GetArtifact { artifact_id } => {
            encoder.u8(1);
            encoder.u64(*artifact_id);
        }
        HcallRequest::GetObject {
            object_id,
            expected_version,
        } => {
            encoder.u8(2);
            encoder.u64(*object_id);
            encoder.u64(*expected_version);
        }
        HcallRequest::SubmitEffects { effects } => {
            encoder.u8(3);
            encode_effect_set(encoder, effects)?;
        }
        HcallRequest::CallContract {
            contract_id,
            arguments,
        } => {
            encoder.u8(4);
            encoder.u64(*contract_id);
            encoder.bytes(arguments)?;
        }
    }
    Ok(())
}

fn decode_hcall_request_nested(decoder: &mut Decoder<'_>) -> Result<HcallRequest, ChainError> {
    match decoder.u8()? {
        1 => Ok(HcallRequest::GetArtifact {
            artifact_id: decoder.u64()?,
        }),
        2 => Ok(HcallRequest::GetObject {
            object_id: decoder.u64()?,
            expected_version: decoder.u64()?,
        }),
        3 => Ok(HcallRequest::SubmitEffects {
            effects: decode_effect_set(decoder)?,
        }),
        4 => Ok(HcallRequest::CallContract {
            contract_id: decoder.u64()?,
            arguments: decoder.bytes()?.to_vec(),
        }),
        _ => Err(codec_error("unknown HCALL request")),
    }
}

fn encode_hcall_response_nested(
    encoder: &mut Encoder,
    response: &HcallResponse,
) -> Result<(), ChainError> {
    match response {
        HcallResponse::Artifact(artifact) => {
            encoder.u8(1);
            encode_artifact_nested(encoder, artifact)?;
        }
        HcallResponse::Object(object) => {
            encoder.u8(2);
            encode_object_snapshot(encoder, object)?;
        }
        HcallResponse::EffectsSubmitted => encoder.u8(3),
        HcallResponse::CallReturned { returned, usage } => {
            encoder.u8(4);
            encoder.bytes(returned)?;
            encode_resource_usage(encoder, usage);
        }
        HcallResponse::Error(code) => {
            encoder.u8(5);
            encoder.u16(*code as u16);
        }
    }
    Ok(())
}

fn encode_hcall_response_nested_v1(
    encoder: &mut Encoder,
    response: &HcallResponse,
) -> Result<(), ChainError> {
    match response {
        HcallResponse::Artifact(artifact) => {
            encoder.u8(1);
            encode_artifact_nested(encoder, artifact)?;
        }
        HcallResponse::Object(object) => {
            let owner = match object.owner {
                OwnerIdentity::Account(id)
                | OwnerIdentity::Contract(id)
                | OwnerIdentity::Object(id) => id,
                OwnerIdentity::Address(_) | OwnerIdentity::Shared(_) | OwnerIdentity::Immutable => {
                    return Err(codec_error(
                        "VM ABI v1 cannot represent a fixed-width address owner",
                    ));
                }
            };
            encoder.u8(2);
            encoder.u64(object.id);
            encoder.u64(object.version);
            encoder.u64(owner);
            encoder.u8(object.access_mode as u8);
            encoder.bytes(&object.data)?;
        }
        HcallResponse::EffectsSubmitted => encoder.u8(3),
        HcallResponse::CallReturned { returned, usage } => {
            encoder.u8(4);
            encoder.bytes(returned)?;
            encode_resource_usage(encoder, usage);
        }
        HcallResponse::Error(code) => {
            encoder.u8(5);
            encoder.u16(*code as u16);
        }
    }
    Ok(())
}

fn decode_hcall_response_nested(decoder: &mut Decoder<'_>) -> Result<HcallResponse, ChainError> {
    decode_hcall_response_nested_version(decoder, V3)
}

fn decode_hcall_response_nested_v2(decoder: &mut Decoder<'_>) -> Result<HcallResponse, ChainError> {
    decode_hcall_response_nested_version(decoder, V2)
}

fn decode_hcall_response_nested_v1(decoder: &mut Decoder<'_>) -> Result<HcallResponse, ChainError> {
    decode_hcall_response_nested_version(decoder, V1)
}

fn decode_hcall_response_nested_version(
    decoder: &mut Decoder<'_>,
    owner_version: u16,
) -> Result<HcallResponse, ChainError> {
    match decoder.u8()? {
        1 => Ok(HcallResponse::Artifact(decode_artifact_nested(decoder)?)),
        2 => Ok(HcallResponse::Object(match owner_version {
            V1 => decode_object_snapshot_v1(decoder)?,
            V2 => decode_object_snapshot_v2(decoder)?,
            V3 => decode_object_snapshot(decoder)?,
            _ => return Err(codec_error("unsupported owner identity version")),
        })),
        3 => Ok(HcallResponse::EffectsSubmitted),
        4 => Ok(HcallResponse::CallReturned {
            returned: decoder.bytes()?.to_vec(),
            usage: decode_resource_usage(decoder)?,
        }),
        5 => Ok(HcallResponse::Error(decode_error_code(decoder.u16()?)?)),
        _ => Err(codec_error("unknown HCALL response")),
    }
}

fn encode_root_projections(
    encoder: &mut Encoder,
    projections: &[RootObjectProjection],
) -> Result<(), ChainError> {
    encoder.len(projections.len())?;
    for projection in projections {
        encoder.u32(projection.value_path_id);
        encoder.u32(projection.object_id);
        encoder.u32(projection.range_offset);
        encoder.u32(projection.range_length);
    }
    Ok(())
}

fn decode_root_projections(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<RootObjectProjection>, ChainError> {
    let count = decoder.len()?;
    let mut projections = Vec::with_capacity(count);
    for _ in 0..count {
        projections.push(RootObjectProjection {
            value_path_id: decoder.u32()?,
            object_id: decoder.u32()?,
            range_offset: decoder.u32()?,
            range_length: decoder.u32()?,
        });
    }
    Ok(projections)
}

fn encode_object_materials(
    encoder: &mut Encoder,
    materials: &[ObjectMaterial],
) -> Result<(), ChainError> {
    encoder.len(materials.len())?;
    for material in materials {
        encoder.u32(material.object_id);
        encoder.u32(material.operation as u32);
        encoder.bool(material.object_type_id.is_some());
        if let Some(object_type_id) = material.object_type_id {
            encoder.u32(object_type_id);
        }
        encoder.u32(material.logical_length);
        encoder.bytes(&material.data)?;
        encoder.bool(material.ownership.is_some());
        if let Some(ownership) = &material.ownership {
            encoder.u32(ownership.source_grant_id);
            encoder.u32(ownership.source_frame_id);
            encoder.bool(ownership.source_contract_handle.is_some());
            if let Some(handle) = ownership.source_contract_handle {
                encoder.u32(handle);
            }
            encoder.bool(ownership.source_grant_status.is_some());
            if let Some(status) = ownership.source_grant_status {
                encoder.u32(status);
            }
            encoder.u32(ownership.bound_state_key);
            match &ownership.recipient {
                OwnershipRecipient::Encoded(bytes) => {
                    encoder.u8(1);
                    encoder.bytes(bytes)?;
                }
                OwnershipRecipient::Contract(handle) => {
                    encoder.u8(2);
                    encoder.u32(*handle);
                }
                OwnershipRecipient::Object(object_id) => {
                    encoder.u8(3);
                    encoder.u32(*object_id);
                }
                OwnershipRecipient::Shared(version) => {
                    encoder.u8(4);
                    encoder.u64(*version);
                }
                OwnershipRecipient::Immutable => encoder.u8(5),
            }
        }
        encoder.len(material.write_epochs.len())?;
        for epoch in &material.write_epochs {
            encoder.u32(epoch.grant_id);
            encoder.u32(epoch.source_frame_id);
        }
    }
    Ok(())
}

fn decode_object_materials(
    decoder: &mut Decoder<'_>,
    has_ownership_authority: bool,
) -> Result<Vec<ObjectMaterial>, ChainError> {
    let count = decoder.len()?;
    let mut materials = Vec::with_capacity(count);
    for _ in 0..count {
        let object_id = decoder.u32()?;
        let operation = match decoder.u32()? {
            1 => LedgerOperation::Create,
            2 => LedgerOperation::Update,
            3 => LedgerOperation::Delete,
            _ => return Err(codec_error("unknown ledger operation")),
        };
        let object_type_id = if decoder.bool()? {
            Some(decoder.u32()?)
        } else {
            None
        };
        let logical_length = decoder.u32()?;
        let data = decoder.bytes()?.to_vec();
        let ownership = if decoder.bool()? {
            let source_grant_id = decoder.u32()?;
            let source_frame_id = decoder.u32()?;
            let source_contract_handle = if has_ownership_authority && decoder.bool()? {
                Some(decoder.u32()?)
            } else {
                None
            };
            let source_grant_status = if has_ownership_authority && decoder.bool()? {
                Some(decoder.u32()?)
            } else {
                None
            };
            let bound_state_key = decoder.u32()?;
            let recipient = match decoder.u8()? {
                1 => OwnershipRecipient::Encoded(decoder.bytes()?.to_vec()),
                2 => OwnershipRecipient::Contract(decoder.u32()?),
                3 => OwnershipRecipient::Object(decoder.u32()?),
                4 => OwnershipRecipient::Shared(decoder.u64()?),
                5 => OwnershipRecipient::Immutable,
                _ => return Err(codec_error("unknown ownership recipient")),
            };
            Some(OwnershipMaterial {
                source_grant_id,
                source_frame_id,
                source_contract_handle,
                source_grant_status,
                bound_state_key,
                recipient,
            })
        } else {
            None
        };
        let epoch_count = decoder.len()?;
        let mut write_epochs = Vec::with_capacity(epoch_count);
        for _ in 0..epoch_count {
            write_epochs.push(WriteEpochMaterial {
                grant_id: decoder.u32()?,
                source_frame_id: decoder.u32()?,
            });
        }
        materials.push(ObjectMaterial {
            object_id,
            operation,
            object_type_id,
            logical_length,
            data,
            ownership,
            write_epochs,
        });
    }
    Ok(materials)
}

fn decode_object_materials_v1(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<ObjectMaterial>, ChainError> {
    let count = decoder.len()?;
    let mut materials = Vec::with_capacity(count);
    for _ in 0..count {
        let object_id = decoder.u32()?;
        let operation = match decoder.u32()? {
            1 => LedgerOperation::Create,
            2 => LedgerOperation::Update,
            3 => LedgerOperation::Delete,
            _ => return Err(codec_error("unknown ledger operation")),
        };
        let object_type_id = if decoder.bool()? {
            Some(decoder.u32()?)
        } else {
            None
        };
        let logical_length = decoder.u32()?;
        let data = decoder.bytes()?.to_vec();
        let epoch_count = decoder.len()?;
        let mut write_epochs = Vec::with_capacity(epoch_count);
        for _ in 0..epoch_count {
            write_epochs.push(WriteEpochMaterial {
                grant_id: decoder.u32()?,
                source_frame_id: decoder.u32()?,
            });
            // V1 exposed this VM-local handle in the host model. It is deliberately
            // consumed for compatibility but not retained in the V2 semantic type.
            let _dirty_set_handle = decoder.u32()?;
        }
        materials.push(ObjectMaterial {
            object_id,
            operation,
            object_type_id,
            logical_length,
            data,
            ownership: None,
            write_epochs,
        });
    }
    Ok(materials)
}

fn encode_event_materials(
    encoder: &mut Encoder,
    events: &[EventMaterial],
) -> Result<(), ChainError> {
    encoder.len(events.len())?;
    for event in events {
        encode_event_material(encoder, event)?;
    }
    Ok(())
}

fn decode_event_materials(decoder: &mut Decoder<'_>) -> Result<Vec<EventMaterial>, ChainError> {
    let count = decoder.len()?;
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(decode_event_material(decoder)?);
    }
    Ok(events)
}

fn encode_event_material(encoder: &mut Encoder, event: &EventMaterial) -> Result<(), ChainError> {
    encoder.u32(event.source_frame_id);
    encoder.u32(event.emitter_contract_handle);
    encoder.u32(event.event_type);
    encoder.bytes(&event.topics)?;
    encoder.bytes(&event.payload)
}

fn decode_event_material(decoder: &mut Decoder<'_>) -> Result<EventMaterial, ChainError> {
    Ok(EventMaterial {
        emitter_artifact_id: None,
        source_frame_id: decoder.u32()?,
        emitter_contract_handle: decoder.u32()?,
        event_type: decoder.u32()?,
        topics: decoder.bytes()?.to_vec(),
        payload: decoder.bytes()?.to_vec(),
    })
}

fn encode_failure_material(
    encoder: &mut Encoder,
    failure: &FailureMaterial,
) -> Result<(), ChainError> {
    encoder.u32(failure.kind as u32);
    encoder.u32(failure.error_code);
    encoder.u32(failure.source_frame_id);
    encoder.u32(failure.source_contract_handle);
    encoder.bytes(&failure.message)
}

fn decode_failure_material_host(decoder: &mut Decoder<'_>) -> Result<FailureMaterial, ChainError> {
    let kind = match decoder.u32()? {
        1 => FailureKind::UserPanic,
        2 => FailureKind::UserTrap,
        3 => FailureKind::SemanticError,
        _ => return Err(codec_error("unknown failure kind")),
    };
    Ok(FailureMaterial {
        kind,
        error_code: decoder.u32()?,
        source_frame_id: decoder.u32()?,
        source_contract_handle: decoder.u32()?,
        message: decoder.bytes()?.to_vec(),
    })
}

fn encode_fee_settlement(encoder: &mut Encoder, fee: &FeeSettlement) {
    encoder.u64(fee.gas_object_id);
    encoder.u64(fee.gas_used);
    encoder.u64(fee.fee_amount);
}

fn decode_fee_settlement(decoder: &mut Decoder<'_>) -> Result<FeeSettlement, ChainError> {
    Ok(FeeSettlement {
        gas_object_id: decoder.u64()?,
        gas_used: decoder.u64()?,
        fee_amount: decoder.u64()?,
    })
}

fn encode_receipt_nested(
    encoder: &mut Encoder,
    receipt: &TransactionReceipt,
) -> Result<(), ChainError> {
    encoder.u64(receipt.transaction_id);
    match receipt.status {
        ReceiptStatus::Committed => encoder.u8(1),
        ReceiptStatus::Rejected(code) => {
            encoder.u8(2);
            encoder.u16(code as u16);
        }
    }
    encoder.u8(receipt.effect_authority as u8);
    ensure_sorted_unique(&receipt.changed_objects, "changed objects")?;
    encoder.u64_vec(&receipt.changed_objects)?;
    ensure_sorted_unique(&receipt.created_objects, "created objects")?;
    encoder.u64_vec(&receipt.created_objects)?;
    ensure_sorted_unique(&receipt.deleted_objects, "deleted objects")?;
    encoder.u64_vec(&receipt.deleted_objects)?;
    encode_events(encoder, &receipt.events)?;
    encoder.len(receipt.event_materials.len())?;
    for event in &receipt.event_materials {
        encode_event_material(encoder, event)?;
    }
    encoder.bool(receipt.failure.is_some());
    if let Some(failure) = &receipt.failure {
        encode_failure_material(encoder, failure)?;
    }
    encoder.bool(receipt.fee_settlement.is_some());
    if let Some(fee) = &receipt.fee_settlement {
        encode_fee_settlement(encoder, fee);
    }
    encode_resource_usage(encoder, &receipt.resource_usage);
    encode_trace(encoder, &receipt.trace)
}

fn decode_receipt_nested(decoder: &mut Decoder<'_>) -> Result<TransactionReceipt, ChainError> {
    let transaction_id = decoder.u64()?;
    let status = match decoder.u8()? {
        1 => ReceiptStatus::Committed,
        2 => ReceiptStatus::Rejected(decode_error_code(decoder.u16()?)?),
        _ => return Err(codec_error("unknown receipt status")),
    };
    let effect_authority = decode_effect_authority(decoder.u8()?)?;
    let changed_objects = decoder.u64_vec()?;
    ensure_sorted_unique(&changed_objects, "changed objects")?;
    let created_objects = decoder.u64_vec()?;
    ensure_sorted_unique(&created_objects, "created objects")?;
    let deleted_objects = decoder.u64_vec()?;
    ensure_sorted_unique(&deleted_objects, "deleted objects")?;
    let events = decode_events(decoder)?;
    let event_count = decoder.len()?;
    let mut event_materials = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        event_materials.push(decode_event_material(decoder)?);
    }
    let failure = if decoder.bool()? {
        Some(decode_failure_material_host(decoder)?)
    } else {
        None
    };
    let fee_settlement = if decoder.bool()? {
        Some(decode_fee_settlement(decoder)?)
    } else {
        None
    };
    Ok(TransactionReceipt {
        transaction_id,
        status,
        effect_authority,
        changed_objects,
        created_objects,
        deleted_objects,
        events,
        event_materials,
        failure,
        fee_settlement,
        resource_usage: decode_resource_usage(decoder)?,
        trace: decode_trace(decoder)?,
    })
}

fn encode_object_snapshot(
    encoder: &mut Encoder,
    object: &ObjectSnapshot,
) -> Result<(), ChainError> {
    encoder.u64(object.id);
    encoder.u64(object.version);
    encode_owner_identity(encoder, &object.owner);
    encoder.u8(object.access_mode as u8);
    encoder.bytes(&object.data)
}

fn decode_object_snapshot(decoder: &mut Decoder<'_>) -> Result<ObjectSnapshot, ChainError> {
    Ok(ObjectSnapshot {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: decode_owner_identity(decoder)?,
        access_mode: decode_access_mode(decoder.u8()?)?,
        data: decoder.bytes()?.to_vec().into(),
    })
}

fn decode_object_snapshot_v2(decoder: &mut Decoder<'_>) -> Result<ObjectSnapshot, ChainError> {
    Ok(ObjectSnapshot {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: decode_owner_identity_v2(decoder)?,
        access_mode: decode_access_mode(decoder.u8()?)?,
        data: decoder.bytes()?.to_vec().into(),
    })
}

fn decode_object_snapshot_v1(decoder: &mut Decoder<'_>) -> Result<ObjectSnapshot, ChainError> {
    Ok(ObjectSnapshot {
        id: decoder.u64()?,
        version: decoder.u64()?,
        owner: OwnerIdentity::Account(decoder.u64()?),
        access_mode: decode_access_mode(decoder.u8()?)?,
        data: decoder.bytes()?.to_vec().into(),
    })
}

fn encode_effect_set(encoder: &mut Encoder, effects: &SealedEffectSet) -> Result<(), ChainError> {
    ensure_sorted_by_key(&effects.writes, |item| item.object_id, "sealed writes")?;
    encoder.u64(effects.transaction_id);
    encoder.len(effects.writes.len())?;
    for write in &effects.writes {
        encoder.u64(write.object_id);
        encoder.u64(write.expected_version);
        encoder.bytes(&write.data)?;
    }
    Ok(())
}

fn decode_effect_set(decoder: &mut Decoder<'_>) -> Result<SealedEffectSet, ChainError> {
    let transaction_id = decoder.u64()?;
    let write_count = decoder.len()?;
    let mut writes = Vec::with_capacity(write_count);
    for _ in 0..write_count {
        writes.push(SealedWrite {
            object_id: decoder.u64()?,
            expected_version: decoder.u64()?,
            data: decoder.bytes()?.to_vec(),
        });
    }
    ensure_sorted_by_key(&writes, |item| item.object_id, "sealed writes")?;
    Ok(SealedEffectSet {
        transaction_id,
        writes,
    })
}

fn encode_vm_status(encoder: &mut Encoder, status: VmStatus) {
    match status {
        VmStatus::Success => encoder.u8(1),
        VmStatus::Failed(code) => {
            encoder.u8(2);
            encoder.u16(code as u16);
        }
    }
}

fn decode_vm_status(decoder: &mut Decoder<'_>) -> Result<VmStatus, ChainError> {
    match decoder.u8()? {
        1 => Ok(VmStatus::Success),
        2 => Ok(VmStatus::Failed(decode_error_code(decoder.u16()?)?)),
        _ => Err(codec_error("unknown VM status")),
    }
}

fn encode_resource_usage(encoder: &mut Encoder, usage: &ResourceUsage) {
    encoder.u8(usage.native_unit as u8);
    encoder.u64(usage.native_instructions);
    encoder.u64(usage.gas_consumed);
    encoder.u64(usage.kcalls);
    encoder.u64(usage.hcalls);
    encoder.u64(usage.copied_bytes);
    encoder.u64(usage.cross_domain_calls);
    encoder.u64(usage.peak_memory_bytes);
}

fn decode_resource_usage(decoder: &mut Decoder<'_>) -> Result<ResourceUsage, ChainError> {
    Ok(ResourceUsage {
        native_unit: decode_native_unit(decoder.u8()?)?,
        native_instructions: decoder.u64()?,
        gas_consumed: decoder.u64()?,
        kcalls: decoder.u64()?,
        hcalls: decoder.u64()?,
        copied_bytes: decoder.u64()?,
        cross_domain_calls: decoder.u64()?,
        peak_memory_bytes: decoder.u64()?,
    })
}

fn encode_execution_target(encoder: &mut Encoder, target: ExecutionTarget) {
    encoder.u8(target.vm_kind as u8);
    encoder.u16(target.vm_abi_version);
    encoder.u8(target.effect_authority as u8);
}

fn decode_execution_target(decoder: &mut Decoder<'_>) -> Result<ExecutionTarget, ChainError> {
    let target = ExecutionTarget {
        vm_kind: decode_vm_kind(decoder.u8()?)?,
        vm_abi_version: decoder.u16()?,
        effect_authority: decode_effect_authority(decoder.u8()?)?,
    };
    if target.vm_abi_version != V1 {
        return Err(codec_error("unsupported VM ABI version"));
    }
    Ok(target)
}

fn encode_optional_u64(encoder: &mut Encoder, value: Option<u64>) {
    match value {
        Some(value) => {
            encoder.bool(true);
            encoder.u64(value);
        }
        None => encoder.bool(false),
    }
}

fn decode_optional_u64(decoder: &mut Decoder<'_>) -> Result<Option<u64>, ChainError> {
    if decoder.bool()? {
        Ok(Some(decoder.u64()?))
    } else {
        Ok(None)
    }
}

fn encode_owner_identity(encoder: &mut Encoder, owner: &OwnerIdentity) {
    match owner {
        OwnerIdentity::Shared(version) => {
            encoder.u8(5);
            encoder.u64(*version);
        }
        OwnerIdentity::Immutable => encoder.u8(6),
        OwnerIdentity::Account(id) => {
            encoder.u8(1);
            encoder.u64(*id);
        }
        OwnerIdentity::Contract(id) => {
            encoder.u8(2);
            encoder.u64(*id);
        }
        OwnerIdentity::Object(id) => {
            encoder.u8(3);
            encoder.u64(*id);
        }
        OwnerIdentity::Address(address) => {
            encoder.u8(4);
            encoder.fixed_bytes(address);
        }
    }
}

fn decode_owner_identity(decoder: &mut Decoder<'_>) -> Result<OwnerIdentity, ChainError> {
    let kind = decoder.u8()?;
    match kind {
        1 => Ok(OwnerIdentity::Account(decoder.u64()?)),
        2 => Ok(OwnerIdentity::Contract(decoder.u64()?)),
        3 => Ok(OwnerIdentity::Object(decoder.u64()?)),
        4 => Ok(OwnerIdentity::Address(
            decoder
                .take(32)?
                .try_into()
                .map_err(|_| codec_error("invalid owner address"))?,
        )),
        5 => Ok(OwnerIdentity::Shared(decoder.u64()?)),
        6 => Ok(OwnerIdentity::Immutable),
        _ => Err(codec_error("unknown owner identity")),
    }
}

fn decode_owner_identity_v2(decoder: &mut Decoder<'_>) -> Result<OwnerIdentity, ChainError> {
    match decoder.u8()? {
        1 => Ok(OwnerIdentity::Account(decoder.u64()?)),
        2 => Ok(OwnerIdentity::Contract(decoder.u64()?)),
        3 => Ok(OwnerIdentity::Object(decoder.u64()?)),
        _ => Err(codec_error("unknown V2 owner identity")),
    }
}

fn decode_trace_level(value: u8) -> Result<TraceLevel, ChainError> {
    match value {
        1 => Ok(TraceLevel::Effect),
        2 => Ok(TraceLevel::Lineage),
        3 => Ok(TraceLevel::Full),
        _ => Err(codec_error("unknown trace level")),
    }
}

fn encode_optional_artifact(
    encoder: &mut Encoder,
    artifact: Option<&Artifact>,
) -> Result<(), ChainError> {
    encoder.bool(artifact.is_some());
    if let Some(artifact) = artifact {
        encode_artifact_nested(encoder, artifact)?;
    }
    Ok(())
}

fn decode_optional_artifact(decoder: &mut Decoder<'_>) -> Result<Option<Artifact>, ChainError> {
    if decoder.bool()? {
        Ok(Some(decode_artifact_nested(decoder)?))
    } else {
        Ok(None)
    }
}

fn decode_vm_kind(value: u8) -> Result<VmKind, ChainError> {
    match value {
        1 => Ok(VmKind::FakeTest),
        3 => Ok(VmKind::TxPlaneRv32),
        6 => Ok(VmKind::Riscv32Vm),
        7 => Ok(VmKind::Riscv32VmPool),
        8 => Ok(VmKind::Riscv32VmPrelink),
        9 => Ok(VmKind::Riscv32VmPrelinkMiniKernel),
        _ => Err(codec_error("unknown VM kind")),
    }
}

fn encode_entry_loader(encoder: &mut Encoder, loader: &EntryLoader) -> Result<(), ChainError> {
    match loader {
        EntryLoader::SingleElf => encoder.u8(0),
        EntryLoader::PrelinkDynamic {
            symbol,
            module,
            function,
        } => {
            encoder.u8(1);
            encoder.string(symbol)?;
            encoder.string(module)?;
            encoder.string(function)?;
        }
        EntryLoader::NotCallable => encoder.u8(2),
    }
    Ok(())
}

fn decode_entry_loader(decoder: &mut Decoder<'_>) -> Result<EntryLoader, ChainError> {
    match decoder.u8()? {
        0 => Ok(EntryLoader::SingleElf),
        1 => Ok(EntryLoader::PrelinkDynamic {
            symbol: decoder.string()?,
            module: decoder.string()?,
            function: decoder.string()?,
        }),
        2 => Ok(EntryLoader::NotCallable),
        _ => Err(codec_error("unknown entry loader")),
    }
}

pub(super) fn decode_artifact_format(value: u8) -> Result<ArtifactFormat, ChainError> {
    match value {
        1 => Ok(ArtifactFormat::FakeBytesV1),
        3 => Ok(ArtifactFormat::RiscvElf32Le),
        6 => Ok(ArtifactFormat::TxPlaneDomainImageV1),
        7 => Ok(ArtifactFormat::TxPlaneArtifactV1),
        8 => Ok(ArtifactFormat::TxPlaneMemberImageV1),
        _ => Err(codec_error("unknown artifact format")),
    }
}

fn decode_effect_authority(value: u8) -> Result<EffectAuthority, ChainError> {
    match value {
        1 => Ok(EffectAuthority::FakeTest),
        2 => Ok(EffectAuthority::HostCollected),
        3 => Ok(EffectAuthority::TxPlaneGuestSealed),
        _ => Err(codec_error("unknown effect authority")),
    }
}

fn decode_native_unit(value: u8) -> Result<NativeUnit, ChainError> {
    match value {
        1 => Ok(NativeUnit::FakeStep),
        3 => Ok(NativeUnit::RiscvInstruction),
        5 => Ok(NativeUnit::Riscv32VmCycle),
        _ => Err(codec_error("unknown native instruction unit")),
    }
}

fn encode_events(encoder: &mut Encoder, values: &[Vec<u8>]) -> Result<(), ChainError> {
    encoder.len(values.len())?;
    for value in values {
        encoder.bytes(value)?;
    }
    Ok(())
}

fn decode_events(decoder: &mut Decoder<'_>) -> Result<Vec<Vec<u8>>, ChainError> {
    let count = decoder.len()?;
    (0..count).map(|_| Ok(decoder.bytes()?.to_vec())).collect()
}

fn encode_trace(encoder: &mut Encoder, values: &[String]) -> Result<(), ChainError> {
    encoder.len(values.len())?;
    for value in values {
        encoder.string(value)?;
    }
    Ok(())
}

fn decode_trace(decoder: &mut Decoder<'_>) -> Result<Vec<String>, ChainError> {
    let count = decoder.len()?;
    (0..count).map(|_| decoder.string()).collect()
}

fn encode_u32_string_map(
    encoder: &mut Encoder,
    values: &BTreeMap<u32, String>,
) -> Result<(), ChainError> {
    encoder.len(values.len())?;
    for (key, value) in values {
        encoder.u32(*key);
        encoder.string(value)?;
    }
    Ok(())
}

fn decode_u32_string_map(decoder: &mut Decoder<'_>) -> Result<BTreeMap<u32, String>, ChainError> {
    let mut values = BTreeMap::new();
    for _ in 0..decoder.len()? {
        let key = decoder.u32()?;
        if values.insert(key, decoder.string()?).is_some() {
            return Err(codec_error("duplicate u32 map key"));
        }
    }
    Ok(values)
}

fn encode_u16_string_map(
    encoder: &mut Encoder,
    values: &BTreeMap<u16, String>,
) -> Result<(), ChainError> {
    encoder.len(values.len())?;
    for (key, value) in values {
        encoder.u16(*key);
        encoder.string(value)?;
    }
    Ok(())
}

fn decode_u16_string_map(decoder: &mut Decoder<'_>) -> Result<BTreeMap<u16, String>, ChainError> {
    let mut values = BTreeMap::new();
    for _ in 0..decoder.len()? {
        let key = decoder.u16()?;
        if values.insert(key, decoder.string()?).is_some() {
            return Err(codec_error("duplicate u16 map key"));
        }
    }
    Ok(values)
}

fn decode_error_code(value: u16) -> Result<ErrorCode, ChainError> {
    match value {
        1 => Ok(ErrorCode::InvalidTransaction),
        2 => Ok(ErrorCode::DuplicateTransaction),
        3 => Ok(ErrorCode::ArtifactNotFound),
        4 => Ok(ErrorCode::ArtifactDigestMismatch),
        5 => Ok(ErrorCode::ArtifactConflict),
        6 => Ok(ErrorCode::ObjectNotFound),
        7 => Ok(ErrorCode::ObjectVersionMismatch),
        8 => Ok(ErrorCode::ProfileNotFound),
        9 => Ok(ErrorCode::ProfileBusy),
        10 => Ok(ErrorCode::VmCreateFailed),
        11 => Ok(ErrorCode::VmExecutionFailed),
        12 => Ok(ErrorCode::UnsealedEffect),
        13 => Ok(ErrorCode::InvalidEffect),
        14 => Ok(ErrorCode::ResourceExhausted),
        15 => Ok(ErrorCode::CommitFailed),
        16 => Ok(ErrorCode::CodecError),
        17 => Ok(ErrorCode::ManifestNotFound),
        18 => Ok(ErrorCode::InvalidManifest),
        19 => Ok(ErrorCode::InvalidAbi),
        20 => Ok(ErrorCode::ResourceLimitExceeded),
        21 => Ok(ErrorCode::VmCleanupFailed),
        22 => Ok(ErrorCode::VmBackendUnavailable),
        23 => Ok(ErrorCode::GasObjectImported),
        24 => Ok(ErrorCode::DeploymentVerificationFailed),
        _ => Err(codec_error("unknown error code")),
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn retired_backend_tags_remain_unassigned() {
        assert!(decode_vm_kind(2).is_err());
        for tag in [4, 5] {
            assert!(decode_vm_kind(tag).is_err());
            assert!(decode_artifact_format(tag).is_err());
        }
        for tag in [2, 4] {
            assert!(decode_native_unit(tag).is_err());
        }
        assert_eq!(decode_vm_kind(6).unwrap(), VmKind::Riscv32Vm);
        assert_eq!(decode_artifact_format(3).unwrap(), ArtifactFormat::RiscvElf32Le);
        assert_eq!(decode_native_unit(5).unwrap(), NativeUnit::Riscv32VmCycle);
    }

    #[test]
    fn retired_module_budget_codecs_fail_closed() {
        let policy = PolicySetEntry {
            policy_id: 1, artifact_id: Some(2), abi_version: 1,
            entry_offset: 0, stack_budget: 256, trace_requirement: TraceLevel::Effect,
        };
        let profile = ExecutionProfile { policy_set: vec![policy], ..ExecutionProfile::default() };
        assert_eq!(decode_execution_profile(&encode_execution_profile(&profile).unwrap()).unwrap(), profile);
        let mut old = Encoder::message(PROFILE_MAGIC, V2);
        encode_profile_v2(&mut old, &profile);
        assert!(decode_execution_profile(&old.finish()).is_err());
        // Old headers cannot relabel the new compact layout.
        let mut bytes = encode_execution_profile(&profile).unwrap();
        bytes[4..6].copy_from_slice(&V3.to_be_bytes());
        assert!(decode_execution_profile(&bytes).is_err());
        let mut manifest = ContractManifest::default();
        manifest.entry_hooks.push(EntryHookBinding {
            binding_id: 1, hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: 2, handler_export_id: 1, abi_version: 1, config_ref: 0,
        });
        let mut bytes = encode_contract_manifest(&manifest).unwrap();
        assert_eq!(decode_contract_manifest(&bytes).unwrap(), manifest);
        bytes[4..6].copy_from_slice(&MANIFEST_V10.to_be_bytes());
        assert!(decode_contract_manifest(&bytes).is_err());
    }

    fn encode_profile_v1(encoder: &mut Encoder, profile: &ExecutionProfile) {
        encoder.u64(profile.id);
        encode_execution_target(encoder, profile.target);
        encode_optional_u64(encoder, profile.kernel_artifact_id);
        encoder.u64_vec(&profile.service_artifact_ids).unwrap();
        encoder.u64_vec(&profile.security_module_ids).unwrap();
        encode_u32_string_map(encoder, &profile.kcall_catalog).unwrap();
        encode_u16_string_map(encoder, &profile.error_catalog).unwrap();
        encoder.len(profile.cost_schedule.len()).unwrap();
        for (key, value) in &profile.cost_schedule {
            encoder.string(key).unwrap();
            encoder.u64(*value);
        }
        encoder.u32(profile.max_tx_input_bytes);
        encoder.u32(profile.max_effect_material_bytes);
    }

    fn encode_profile_v2(encoder: &mut Encoder, profile: &ExecutionProfile) {
        encoder.u64(profile.id);
        encode_execution_target(encoder, profile.target);
        encode_optional_u64(encoder, profile.kernel_artifact_id);
        encoder.u64_vec(&profile.service_artifact_ids).unwrap();
        encoder.u64_vec(&profile.security_module_ids).unwrap();
        encoder.u8(profile.trace_level as u8);
        encoder.len(profile.policy_set.len()).unwrap();
        for policy in &profile.policy_set {
            encoder.u32(policy.policy_id);
            encode_optional_u64(encoder, policy.artifact_id);
            encoder.u32(policy.abi_version);
            encoder.u32(policy.entry_offset);
            encoder.u32(0); // Historical V2 fixture word, rejected for nonempty policy sets.
            encoder.u32(policy.stack_budget);
            encoder.u8(policy.trace_requirement as u8);
        }
        encode_u32_string_map(encoder, &profile.kcall_catalog).unwrap();
        encode_u16_string_map(encoder, &profile.error_catalog).unwrap();
        encoder.len(profile.cost_schedule.len()).unwrap();
        for (key, value) in &profile.cost_schedule {
            encoder.string(key).unwrap();
            encoder.u64(*value);
        }
        encoder.u32(profile.max_tx_input_bytes);
        encoder.u32(profile.max_effect_material_bytes);
    }

    fn encode_snapshot_v1(encoder: &mut Encoder, object: &ObjectSnapshot) {
        encoder.u64(object.id);
        encoder.u64(object.version);
        let OwnerIdentity::Account(owner) = object.owner else {
            panic!("V1 only represented account owners")
        };
        encoder.u64(owner);
        encoder.u8(object.access_mode as u8);
        encoder.bytes(&object.data).unwrap();
    }

    fn encode_snapshot_v2(encoder: &mut Encoder, object: &ObjectSnapshot) {
        assert!(!matches!(object.owner, OwnerIdentity::Address(_)));
        encoder.u64(object.id);
        encoder.u64(object.version);
        encode_owner_identity(encoder, &object.owner);
        encoder.u8(object.access_mode as u8);
        encoder.bytes(&object.data).unwrap();
    }

    #[test]
    fn changed_top_level_messages_advertise_new_versions() {
        let member = Artifact::new(
            9,
            ArtifactKind::UserContract,
            ArtifactFormat::TxPlaneMemberImageV1,
            vec![0],
        );
        let mut encoded = encode_artifact(&member).unwrap();
        assert_eq!(&encoded[4..6], &V2.to_be_bytes());
        assert_eq!(decode_artifact(&encoded).unwrap(), member);
        encoded[4..6].copy_from_slice(&V1.to_be_bytes());
        assert!(decode_artifact(&encoded).is_err());
        let manifest = ContractManifest::default();
        assert_eq!(
            &encode_contract_manifest(&manifest).unwrap()[4..6],
            &MANIFEST_V11.to_be_bytes()
        );
        assert_eq!(
            &encode_execution_profile(&ExecutionProfile::default()).unwrap()[4..6],
            &V4.to_be_bytes()
        );
        let object = LedgerObject {
            id: 1,
            version: 0,
            owner: OwnerIdentity::Account(7),
            object_type_id: 0,
            data: Vec::new(),
        };
        assert_eq!(
            &encode_ledger_object(&object).unwrap()[4..6],
            &V3.to_be_bytes()
        );
    }

    #[test]
    fn bounded_vector_manifest_roundtrip_and_shape_rejection() {
        let mut manifest = ContractManifest {
            prelink_entry_signatures: vec![PrelinkEntrySignature {
                module: "values".into(),
                function: "sum".into(),
                entry_id: 0,
                params: vec![PrelinkParamKind::U32, PrelinkParamKind::VectorU32],
                returns: vec![PrelinkParamKind::U32],
                external_entry_offset: 0,
                visibility: Default::default(),
                caller_contract_artifact_ids: vec![],
                security_bindings: vec![],
                access_plan: Default::default(),
            }],
            ..Default::default()
        };
        let bytes = encode_contract_manifest(&manifest).unwrap();
        assert_eq!(decode_contract_manifest(&bytes).unwrap(), manifest);
        manifest.prelink_entry_signatures[0].params.reverse();
        assert!(encode_contract_manifest(&manifest).is_err());
        manifest.prelink_entry_signatures[0].params.reverse();
        manifest.prelink_entry_signatures[0].returns = vec![PrelinkParamKind::VectorU32];
        assert!(encode_contract_manifest(&manifest).is_err());
        manifest.prelink_entry_signatures[0].returns.clear();
        manifest.prelink_entry_signatures[0]
            .access_plan
            .argument_object_paths = vec![0];
        assert!(encode_contract_manifest(&manifest).is_ok());
        manifest.prelink_entry_signatures[0]
            .access_plan
            .argument_object_paths = vec![2];
        assert!(encode_contract_manifest(&manifest).is_err());
        use txplane_abi::suite::stable_v1::entry_abi::StructValueSchema;
        let tag = StructValueSchema::parse("struct_u32<1,1;price,quantity>")
            .unwrap()
            .shape
            .tag()
            .unwrap();
        let entry = &mut manifest.prelink_entry_signatures[0];
        entry.access_plan.argument_object_paths.clear();
        entry.params = vec![PrelinkParamKind::StructValue(tag), PrelinkParamKind::String];
        entry.returns = vec![PrelinkParamKind::U32];
        let bytes = encode_contract_manifest(&manifest).unwrap();
        assert_eq!(decode_contract_manifest(&bytes).unwrap(), manifest);
        manifest.prelink_entry_signatures[0].params = vec![PrelinkParamKind::StructValue(6)];
        assert!(encode_contract_manifest(&manifest).is_err());
    }

    #[test]
    fn member_event_declarations_roundtrip_64_and_reject_65_zero_duplicates() {
        let mut manifest = ContractManifest { event_types: (2..=65).collect(), ..ContractManifest::default() };
        let bytes = encode_contract_manifest(&manifest).unwrap();
        assert_eq!(decode_contract_manifest(&bytes).unwrap(), manifest);
        for types in [ (1..=65).collect(), vec![0], vec![65,65], vec![65,1] ] {
            manifest.event_types = types;
            assert!(encode_contract_manifest(&manifest).is_err());
        }
        let mut legacy = Encoder::message(MANIFEST_MAGIC, MANIFEST_V9);
        let empty = ContractManifest::default();
        encode_manifest_nested(&mut legacy, &empty).unwrap();
        encode_prelink_entry_signatures(&mut legacy, &[]).unwrap();
        encode_contract_call_imports(&mut legacy, &[]).unwrap();
        encode_entry_metadata(&mut legacy, &[], &[]).unwrap();
        assert!(decode_contract_manifest(&legacy.finish()).unwrap().event_types.is_empty());
    }

    #[test]
    fn current_manifest_and_package_roundtrip_suite2_call_bindings() {
        let manifest = ContractManifest {
            contract_artifact_id: 10,
            prelink_entry_signatures: vec![PrelinkEntrySignature {
                module: "bytes".into(),
                function: "consume".into(),
                entry_id: 1,
                params: vec![PrelinkParamKind::Bytes256],
                returns: vec![PrelinkParamKind::U32],
                external_entry_offset: 0,
                visibility: Default::default(),
                caller_contract_artifact_ids: vec![],
                security_bindings: vec![],
                access_plan: Default::default(),
            }],
            call_imports: vec![ContractCallImport {
                import_id: 0,
                target_contract_artifact_id: 20,
                target_entry_id: 7,
            }],
            ..ContractManifest::default()
        };
        let encoded = encode_contract_manifest(&manifest).unwrap();
        assert_eq!(&encoded[4..6], &MANIFEST_V11.to_be_bytes());
        assert_eq!(decode_contract_manifest(&encoded).unwrap(), manifest);

        let package = ExecutionPackage {
            transaction_id: 1,
            caller: 42,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            kernel_config: None,
            profile: ExecutionProfile::default(),
            kernel_artifact: None,
            entry_artifact: Artifact::new(
                10,
                ArtifactKind::UserContract,
                ArtifactFormat::FakeBytesV1,
                vec![1],
            ),
            referenced_artifacts: Vec::new(),
            domain_load_plans: Vec::new(),
            contract_manifests: vec![manifest],
            object_inputs: Vec::new(),
            contract_imports: Vec::new(),
            call_binding_imports: vec![CallBindingImport {
                caller_contract_handle: 1,
                call_import_id: 0,
                target_contract_handle: 2,
                target_entry_id: 7,
            }],
            entry_runtime_records: Vec::new(),
            entry_metadata: Vec::new(),
            object_imports: Vec::new(),
            bound_state_access: Vec::new(),
            root_argument_access: Vec::new(),
            environment: Environment::default(),
            gas_payment: None,
            arguments: Vec::new(),
            resource_limit: 100,
        };
        let encoded = encode_execution_package(&package).unwrap();
        assert_eq!(validated_execution_package_len(&package).unwrap(), encoded.len());
        assert_eq!(&encoded[4..6], &V13.to_be_bytes());
        assert_eq!(decode_execution_package(&encoded).unwrap(), package);

        let referenced = encode_process_execution_package(&package).unwrap();
        let hash = *package.entry_artifact.content.sha256();
        let mut contents = BTreeMap::from([(hash, package.entry_artifact.content.clone())]);
        assert_eq!(decode_process_execution_package(&referenced, &contents).unwrap(), package);
        assert!(decode_execution_package(&referenced).is_err());
        assert!(decode_process_execution_package(&encoded, &contents).is_err());
        assert!(decode_process_execution_package(&referenced, &BTreeMap::new()).is_err());
        contents.insert(hash, vec![9].into());
        assert!(decode_process_execution_package(&referenced, &contents).is_err());
        let mut oversized = package.clone();
        oversized.entry_artifact.content = vec![0; super::super::MAX_BYTES + 1].into();
        assert_eq!(encode_process_execution_package(&oversized).unwrap_err(), encode_execution_package(&oversized).unwrap_err());

        for mode in 0..3 {
            let mut bad = package.clone();
            match mode {
                0 => bad.arguments = vec![0; super::super::MAX_BYTES+1],
                1 => bad.contract_manifests.push(bad.contract_manifests[0].clone()),
                _ => bad.abi_suite_id = u32::MAX,
            }
            let full = encode_execution_package(&bad).unwrap_err();
            let counted = validated_execution_package_len(&bad).unwrap_err();
            assert_eq!(full, counted);
            assert_eq!(full, encode_process_execution_package(&bad).unwrap_err());
        }

        // Legacy U32/Bytes256 payloads retain their original encodings and
        // remain admissible under the old, explicitly bounded message versions.
        let mut legacy_manifest = encode_contract_manifest(&package.contract_manifests[0]).unwrap();
        legacy_manifest.truncate(legacy_manifest.len() - 4); // V8 has no trailing event declarations.
        legacy_manifest[4..6].copy_from_slice(&MANIFEST_V8.to_be_bytes());
        assert_eq!(
            decode_contract_manifest(&legacy_manifest).unwrap(),
            package.contract_manifests[0]
        );
        let mut legacy_package = encoded;
        legacy_package.truncate(legacy_package.len() - 4 * package.contract_manifests.len());
        legacy_package[4..6].copy_from_slice(&V10.to_be_bytes());
        assert_eq!(decode_execution_package(&legacy_package).unwrap(), package);

        for kind in [
            PrelinkParamKind::FixedBytes(1),
            PrelinkParamKind::FixedBytes(256),
            PrelinkParamKind::FixedBytes(16384),
            PrelinkParamKind::Bytes(0),
            PrelinkParamKind::Bytes(1),
            PrelinkParamKind::Bytes(16384),
        ] {
            for return_value in [false, true] {
                let mut package = package.clone();
                let manifest = &mut package.contract_manifests[0];
                let signature = &mut manifest.prelink_entry_signatures[0];
                if return_value {
                    signature.returns = vec![kind];
                } else {
                    signature.params = vec![kind];
                }
                let mut encoded = encode_contract_manifest(manifest).unwrap();
                assert_eq!(decode_contract_manifest(&encoded).unwrap(), *manifest);
                encoded[4..6].copy_from_slice(&MANIFEST_V8.to_be_bytes());
                assert!(decode_contract_manifest(&encoded).is_err());

                let tx = crate::abi::Transaction {
                    id: 1,
                    caller: 42,
                    resource_limit: 100,
                    gas_payment: None,
                    payload: crate::abi::TransactionPayload::Deploy {
                        format: ArtifactFormat::FakeBytesV1,
                        code: vec![1],
                        manifest: manifest.clone(),
                    },
                };
                let mut encoded = crate::abi::encode_transaction(&tx).unwrap();
                assert_eq!(&encoded[4..6], &8u16.to_be_bytes());
                assert_eq!(crate::abi::decode_transaction(&encoded).unwrap(), tx);
                encoded[4..6].copy_from_slice(&6u16.to_be_bytes());
                assert!(crate::abi::decode_transaction(&encoded).is_err());

                let mut encoded = encode_execution_package(&package).unwrap();
                assert_eq!(decode_execution_package(&encoded).unwrap(), package);
                encoded[4..6].copy_from_slice(&V10.to_be_bytes());
                assert!(decode_execution_package(&encoded).is_err());
            }
        }
        let tx = crate::abi::Transaction {
            id: 1,
            caller: 42,
            resource_limit: 100,
            gas_payment: None,
            payload: crate::abi::TransactionPayload::Deploy {
                format: ArtifactFormat::FakeBytesV1,
                code: vec![1],
                manifest: package.contract_manifests[0].clone(),
            },
        };
        let mut encoded = crate::abi::encode_transaction(&tx).unwrap();
        encoded[4..6].copy_from_slice(&6u16.to_be_bytes());
        assert_eq!(crate::abi::decode_transaction(&encoded).unwrap(), tx);
    }

    #[test]
    fn bytes_and_value_parameter_wire_kinds_roundtrip_without_collisions() {
        let tag = txplane_abi::suite::stable_v1::entry_abi::ordinary_type_tag("struct_u32<1,1;id>")
            .unwrap();
        let kinds = vec![
            PrelinkParamKind::FixedBytes(3),
            PrelinkParamKind::Bytes(4096),
            PrelinkParamKind::U32,
            PrelinkParamKind::StructValue(tag),
            PrelinkParamKind::VectorU32,
            PrelinkParamKind::String,
        ];
        let mut encoder = Encoder::message(MANIFEST_MAGIC, MANIFEST_V9);
        encoder.len(kinds.len()).unwrap();
        for kind in &kinds {
            encode_prelink_param_kind(&mut encoder, *kind).unwrap();
        }
        let bytes = encoder.finish();
        let (mut decoder, _) = Decoder::message(&bytes, MANIFEST_MAGIC).unwrap();
        assert_eq!(
            decode_prelink_param_kinds_version(&mut decoder, true).unwrap(),
            kinds
        );
        decoder.end().unwrap();
        assert!(PrelinkParamKind::StructValue(0).entry_type_word().is_none());
    }

    #[test]
    fn parameterized_prelink_kinds_reject_invalid_bounds_tags_and_truncation() {
        for kind in [
            PrelinkParamKind::FixedBytes(0),
            PrelinkParamKind::FixedBytes(16385),
            PrelinkParamKind::FixedBytes(u32::MAX),
            PrelinkParamKind::Bytes(16385),
            PrelinkParamKind::Bytes(u32::MAX),
        ] {
            let mut encoder = Encoder::message(MANIFEST_MAGIC, MANIFEST_V9);
            assert!(encode_prelink_param_kind(&mut encoder, kind).is_err());
        }
        for (tag, bound) in [
            (3, 0),
            (3, 16385),
            (3, u32::MAX),
            (4, 16385),
            (4, u32::MAX),
            (0, 1),
            (8, 1),
            (255, 1),
        ] {
            let mut encoder = Encoder::message(MANIFEST_MAGIC, MANIFEST_V9);
            encoder.len(1).unwrap();
            encoder.u8(tag);
            encoder.u32(bound);
            let bytes = encoder.finish();
            let (mut decoder, _) = Decoder::message(&bytes, MANIFEST_MAGIC).unwrap();
            assert!(decode_prelink_param_kinds_version(&mut decoder, true).is_err());
        }
        for tag in [3, 4] {
            let mut encoder = Encoder::message(MANIFEST_MAGIC, MANIFEST_V9);
            encoder.len(1).unwrap();
            encoder.u8(tag);
            encoder.u32(1);
            let bytes = encoder.finish();
            let (mut decoder, _) = Decoder::message(&bytes, MANIFEST_MAGIC).unwrap();
            assert!(decode_prelink_param_kinds(&mut decoder).is_err());
            for cut in 1..=4 {
                let (mut decoder, _) =
                    Decoder::message(&bytes[..bytes.len() - cut], MANIFEST_MAGIC).unwrap();
                assert!(decode_prelink_param_kinds_version(&mut decoder, true).is_err());
            }
        }
    }

    #[test]
    fn current_package_roundtrips_a_canonical_t6_domain_load_plan() {
        let layout = DomainLayoutV1 {
            version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
            rodata_size: 0,
            data_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
            heap_size: txplane_abi::suite::stable_v1::trust_group::MEMBER_ENVELOPE_CAPACITY_V1
                .next_multiple_of(txplane_abi::suite::stable_v1::core::PAGE_SIZE),
            stack_size: txplane_abi::suite::stable_v1::core::PAGE_SIZE,
        };
        let import_counts = [1, 0];
        let layouts = [layout, layout];
        let members = (0..2)
            .map(|member_index| {
                let placement = txplane_abi::suite::stable_v1::trust_group::member_placement(
                    &import_counts,
                    &layouts,
                    txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
                    member_index,
                )
                .unwrap();
                DomainLoadMember {
                    member_index,
                    package_id: 3,
                    unit_index: member_index,
                    contract_artifact_id: 10 + u64::from(member_index),
                    code_artifact_id: 10 + u64::from(member_index),
                    domain_image_hash: [member_index as u8 + 1; 32],
                    layout,
                    runtime_data_offset: 4,
                    group_import_count: import_counts[member_index as usize],
                    group_exports: if member_index == 1 {
                        vec![MemberGroupExportV1 {
                            group_export_id: 0,
                            group_entry_offset: 0,
                        }]
                    } else {
                        Vec::new()
                    },
                    member_base_offset: placement.member_base_offset,
                    initial_sp_offset: placement.initial_sp_offset,
                }
            })
            .collect::<Vec<_>>();
        let plan = DomainLoadPlan {
            domain_id: 0,
            domain_load_handle: 1,
            domain_load_key: [7; 32],
            domain_binding_id: 30,
            members,
            link_bindings: vec![LinkBindingV1 {
                caller_member_index: 0,
                import_id: 0,
                callee_member_index: 1,
                group_export_id: 0,
            }],
            load_member_set: vec![0, 1],
            link_span: txplane_abi::suite::stable_v1::trust_group::link_span(&import_counts)
                .unwrap(),
            domain_span: txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
                &import_counts,
                &layouts,
                txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
            )
            .unwrap(),
        };
        let package = ExecutionPackage {
            transaction_id: 1,
            caller: 42,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            kernel_config: None,
            profile: ExecutionProfile::default(),
            kernel_artifact: None,
            entry_artifact: Artifact::new(
                10,
                ArtifactKind::UserContract,
                ArtifactFormat::FakeBytesV1,
                vec![1],
            ),
            referenced_artifacts: vec![Artifact::new(
                11,
                ArtifactKind::UserContract,
                ArtifactFormat::FakeBytesV1,
                vec![2],
            )],
            domain_load_plans: vec![plan],
            contract_manifests: Vec::new(),
            object_inputs: Vec::new(),
            contract_imports: Vec::new(),
            call_binding_imports: Vec::new(),
            entry_runtime_records: Vec::new(),
            entry_metadata: Vec::new(),
            object_imports: Vec::new(),
            bound_state_access: Vec::new(),
            root_argument_access: Vec::new(),
            environment: Environment::default(),
            gas_payment: None,
            arguments: Vec::new(),
            resource_limit: 100,
        };

        let encoded = encode_execution_package(&package).unwrap();
        assert_eq!(validated_execution_package_len(&package).unwrap(), encoded.len());
        assert_eq!(&encoded[4..6], &V13.to_be_bytes());
        assert_eq!(decode_execution_package(&encoded).unwrap(), package);
    }

    #[test]
    fn hcall_response_v1_preserves_the_untyped_owner_id_for_old_guests() {
        let snapshot = ObjectSnapshot {
            id: 7,
            version: 3,
            owner: OwnerIdentity::Contract(42),
            data: vec![5].into(),
            access_mode: crate::abi::AccessMode::Write,
        };

        let legacy = encode_hcall_response_v1(&HcallResponse::Object(snapshot.clone())).unwrap();
        assert_eq!(&legacy[4..6], &V1.to_be_bytes());
        assert_eq!(
            decode_hcall_response(&legacy).unwrap(),
            HcallResponse::Object(ObjectSnapshot {
                owner: OwnerIdentity::Account(42),
                ..snapshot.clone()
            })
        );

        let current = encode_hcall_response(&HcallResponse::Object(snapshot.clone())).unwrap();
        assert_eq!(&current[4..6], &V3.to_be_bytes());
        assert_eq!(
            decode_hcall_response(&current).unwrap(),
            HcallResponse::Object(snapshot)
        );
    }

    #[test]
    fn suite4_address_owner_roundtrips_and_legacy_response_fails_closed() {
        let address = [0x5a; 32];
        let object = LedgerObject {
            id: 9,
            version: 4,
            owner: OwnerIdentity::Address(address),
            object_type_id: 7,
            data: b"address-owned".to_vec(),
        };
        let encoded = encode_ledger_object(&object).unwrap();
        assert_eq!(&encoded[4..6], &V3.to_be_bytes());
        assert_eq!(decode_ledger_object(&encoded).unwrap(), object);

        let snapshot = ObjectSnapshot {
            id: object.id,
            version: object.version,
            owner: object.owner,
            data: object.data.into(),
            access_mode: crate::abi::AccessMode::Read,
        };
        let response = encode_hcall_response(&HcallResponse::Object(snapshot.clone())).unwrap();
        assert_eq!(&response[4..6], &V3.to_be_bytes());
        assert_eq!(
            decode_hcall_response(&response).unwrap(),
            HcallResponse::Object(snapshot.clone())
        );
        assert!(encode_hcall_response_v1(&HcallResponse::Object(snapshot)).is_err());
    }

    #[test]
    fn v2_owner_messages_remain_readable_but_reject_suite4_addresses() {
        let mut object = Encoder::message(LEDGER_OBJECT_MAGIC, V2);
        object.u64(9);
        object.u64(4);
        object.u8(crate::abi::OwnerKind::Contract as u8);
        object.u64(42);
        object.u32(7);
        object.bytes(b"v2-owner").unwrap();
        assert_eq!(
            decode_ledger_object(&object.finish()).unwrap().owner,
            OwnerIdentity::Contract(42)
        );

        let mut invalid_object = Encoder::message(LEDGER_OBJECT_MAGIC, V2);
        invalid_object.u64(9);
        invalid_object.u64(4);
        invalid_object.u8(crate::abi::OwnerKind::Address as u8);
        invalid_object.fixed_bytes(&[0x5a; 32]);
        invalid_object.u32(7);
        invalid_object.bytes(b"v3-owner").unwrap();
        assert!(decode_ledger_object(&invalid_object.finish()).is_err());

        let snapshot = ObjectSnapshot {
            id: 9,
            version: 4,
            owner: OwnerIdentity::Object(77),
            data: b"v2-snapshot".to_vec().into(),
            access_mode: crate::abi::AccessMode::Read,
        };
        let mut response = Encoder::message(HCALL_RESPONSE_MAGIC, V2);
        response.u8(2);
        encode_snapshot_v2(&mut response, &snapshot);
        assert_eq!(
            decode_hcall_response(&response.finish()).unwrap(),
            HcallResponse::Object(snapshot)
        );
    }

    #[test]
    fn v1_manifest_profile_and_ledger_object_remain_readable() {
        let mut manifest = Encoder::message(MANIFEST_MAGIC, V1);
        manifest.u64(9);
        manifest.u16(1);
        manifest.u8(1);
        manifest.u32(0);
        manifest.u32(8);
        manifest.u32(0);
        manifest.len(0).unwrap();
        manifest.len(0).unwrap();
        manifest.len(0).unwrap();
        manifest.len(0).unwrap();
        manifest.len(0).unwrap();
        let decoded = decode_contract_manifest(&manifest.finish()).unwrap();
        assert_eq!(decoded.contract_artifact_id, 9);
        assert!(decoded.bound_state_slots.is_empty());
        assert!(decoded.entry_abi.access_plan.object_bindings.is_empty());

        let profile_value = ExecutionProfile::default();
        let mut profile = Encoder::message(PROFILE_MAGIC, V1);
        encode_profile_v1(&mut profile, &profile_value);
        let decoded = decode_execution_profile(&profile.finish()).unwrap();
        assert_eq!(decoded.trace_level, TraceLevel::Lineage);
        assert!(decoded.policy_set.is_empty());

        let mut object = Encoder::message(LEDGER_OBJECT_MAGIC, V1);
        object.u64(4);
        object.u64(2);
        object.u64(99);
        object.u32(7);
        object.bytes(b"old").unwrap();
        let decoded = decode_ledger_object(&object.finish()).unwrap();
        assert_eq!(decoded.owner, OwnerIdentity::Account(99));
    }

    #[test]
    fn v2_profile_and_package_remain_readable_without_kcall_bindings() {
        let profile_value = ExecutionProfile::default();
        let mut profile = Encoder::message(PROFILE_MAGIC, V2);
        encode_profile_v2(&mut profile, &profile_value);
        let decoded = decode_execution_profile(&profile.finish()).unwrap();
        assert!(decoded.kcall_bindings.is_empty());

        let artifact = Artifact::new(
            1,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            vec![1],
        );
        let mut package = Encoder::message(PACKAGE_MAGIC, V2);
        package.u64(10);
        package.u64(42);
        encode_profile_v2(&mut package, &profile_value);
        package.bool(false);
        encode_artifact_nested(&mut package, &artifact).unwrap();
        package.len(0).unwrap();
        package.len(0).unwrap();
        package.len(1).unwrap();
        let snapshot = ObjectSnapshot {
            id: 7,
            version: 3,
            owner: OwnerIdentity::Contract(42),
            data: vec![5].into(),
            access_mode: crate::abi::AccessMode::Read,
        };
        encode_snapshot_v2(&mut package, &snapshot);
        for _ in 0..4 {
            package.len(0).unwrap();
        }
        encode_environment(&mut package, &Environment::default()).unwrap();
        package.bool(false);
        package.bytes(&[]).unwrap();
        package.u64(100);
        let decoded = decode_execution_package(&package.finish()).unwrap();
        assert!(decoded.profile.kcall_bindings.is_empty());
        assert_eq!(decoded.object_inputs, vec![snapshot]);
    }

    #[test]
    fn v3_profile_roundtrips_all_t7_system_hook_kinds() {
        let profile = ExecutionProfile {
            id: 70,
            security_module_ids: vec![20, 21, 22],
            system_hook_bindings: vec![
                SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: 20,
                    handler_export_id: 1,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::KCallRequest,
                    security_artifact_id: 21,
                    handler_export_id: 1,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::TxEffectCheck,
                    security_artifact_id: 22,
                    handler_export_id: 1,
                    abi_version: 1,
                },
            ],
            ..ExecutionProfile::default()
        };

        let encoded = encode_execution_profile(&profile).unwrap();
        assert_eq!(&encoded[4..6], &V4.to_be_bytes());
        let decoded = decode_execution_profile(&encoded).unwrap();
        assert_eq!(
            decoded
                .system_hook_bindings
                .iter()
                .map(|binding| binding.hook_kind)
                .collect::<Vec<_>>(),
            vec![
                SystemHookKind::CallEnter,
                SystemHookKind::KCallRequest,
                SystemHookKind::TxEffectCheck,
            ]
        );
        assert_eq!(decoded, profile);
    }

    #[test]
    fn v1_package_response_and_result_remain_readable() {
        let profile = ExecutionProfile::default();
        let artifact = Artifact::new(
            1,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            vec![1],
        );
        let snapshot = ObjectSnapshot {
            id: 7,
            version: 3,
            owner: OwnerIdentity::Account(42),
            data: vec![5].into(),
            access_mode: crate::abi::AccessMode::Write,
        };

        let mut package = Encoder::message(PACKAGE_MAGIC, V1);
        package.u64(10);
        package.u64(42);
        encode_profile_v1(&mut package, &profile);
        package.bool(false);
        encode_artifact_nested(&mut package, &artifact).unwrap();
        package.len(0).unwrap();
        package.len(0).unwrap();
        package.len(1).unwrap();
        encode_snapshot_v1(&mut package, &snapshot);
        for _ in 0..4 {
            package.len(0).unwrap();
        }
        encode_environment(&mut package, &Environment::default()).unwrap();
        package.bool(false);
        package.bytes(&[]).unwrap();
        package.u64(100);
        let decoded = decode_execution_package(&package.finish()).unwrap();
        assert_eq!(decoded.object_inputs[0].owner, OwnerIdentity::Account(42));
        assert!(decoded.profile.policy_set.is_empty());

        let mut response = Encoder::message(HCALL_RESPONSE_MAGIC, V1);
        response.u8(2);
        encode_snapshot_v1(&mut response, &snapshot);
        assert_eq!(
            decode_hcall_response(&response.finish()).unwrap(),
            HcallResponse::Object(snapshot)
        );

        let mut result = Encoder::message(RESULT_MAGIC, V1);
        result.u64(11);
        encode_vm_status(&mut result, VmStatus::Success);
        result.u8(EffectAuthority::HostCollected as u8);
        result.bool(true);
        result.bytes(&[]).unwrap();
        result.len(0).unwrap();
        result.len(1).unwrap();
        result.u32(0);
        result.u32(LedgerOperation::Update as u32);
        result.bool(false);
        result.u32(1);
        result.bytes(&[9]).unwrap();
        result.len(1).unwrap();
        result.u32(5);
        result.u32(0);
        result.u32(0xfeed);
        result.len(0).unwrap();
        result.bool(false);
        result.len(0).unwrap();
        encode_resource_usage(&mut result, &ResourceUsage::default());
        result.len(0).unwrap();
        let decoded = decode_execution_result(&result.finish()).unwrap();
        assert_eq!(decoded.object_materials.len(), 1);
        assert!(decoded.object_materials[0].ownership.is_none());
        assert_eq!(decoded.object_materials[0].write_epochs[0].grant_id, 5);
    }
}
