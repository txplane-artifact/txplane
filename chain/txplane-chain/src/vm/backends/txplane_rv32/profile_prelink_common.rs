//! Legacy prelink-cache fixtures retained for isolated cache validation tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use riscv32_vm::core::{
    elf_loader::{ElfFile, ElfParser},
    prelink::{
        LinkPlan, LoadedLib, PrelinkBaseLayout, USER_LIB_BASE_0, assign_library_bases_from,
        contract_abi::{self, ContractAbiArgument},
        parse_prelink_base_layout,
    },
};
use sha2::{Digest, Sha256};

use crate::{
    abi::{ContractManifest, EntryLoader, ExecutionPackage, PrelinkParamKind},
    error::{ChainError, ErrorCode},
};

/// Factory-owned immutable kernel and closed-domain load templates.
///
/// Values contain parsed read-only ELF data and deterministic base assignments
/// only. Transaction arguments, grants, mappings, process slots and VM state are
/// deliberately absent.
#[derive(Clone, Default)]
pub(super) struct ImageLoadCache {
    inner: Arc<Mutex<ImageLoadCacheInner>>,
}

#[derive(Default)]
struct ImageLoadCacheInner {
    kernels: BTreeMap<[u8; 32], Arc<ElfFile>>,
    load_templates: BTreeMap<[u8; 32], Vec<LoadedLib>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ImageLoadCacheOutcome {
    pub kernel_hit: bool,
    pub load_template_hit: bool,
}

fn prelink_base_layout() -> PrelinkBaseLayout {
    std::env::var("TXPLANE_PRELINK_BASE_LAYOUT")
        .ok()
        .and_then(|value| parse_prelink_base_layout(&value))
        .unwrap_or(PrelinkBaseLayout::Fixed)
}

/// Exported entry symbol for SDK `.so` contracts: `entry_{module}_{function}`.
#[must_use]
pub fn prelink_entry_symbol(module: &str, function: &str) -> String {
    format!("entry_{module}_{function}")
}

/// The plan shape shared by the invoke path; unresolved policy is part of the bake cache key.
fn prelink_link_plan(symbol: String) -> LinkPlan {
    LinkPlan::dynamic(symbol).tolerating_host_symbols()
}

/// A transaction-local borrow; the kernel bytes cannot be paired with a
/// different package or changed while this validated input is in use.
pub(super) struct PrelinkRunInput<'a> {
    package: &'a ExecutionPackage,
    kernel_bytes: &'a [u8],
}

impl<'a> PrelinkRunInput<'a> {
    pub(super) fn new(package: &'a ExecutionPackage) -> Result<Self, ChainError> {
        Ok(Self {
            package,
            kernel_bytes: super::executable_kernel_bytes(package)?,
        })
    }

    pub(super) fn kernel_bytes(&self) -> &'a [u8] {
        self.kernel_bytes
    }
}

type PreparedPrelinkRun = (
    LinkPlan,
    Arc<ElfFile>,
    Vec<LoadedLib>,
    ImageLoadCacheOutcome,
);

pub(super) fn prepare_prelink_run(
    input: &PrelinkRunInput<'_>,
    cache: &ImageLoadCache,
) -> Result<PreparedPrelinkRun, ChainError> {
    let package = input.package;
    let manifest = entry_manifest(package)?;
    if !matches!(
        manifest.entry_abi.loader,
        EntryLoader::PrelinkDynamic { .. }
    ) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink backend requires PrelinkDynamic entry loader",
        ));
    }

    let (symbol, module, function, payload) = resolve_call_target(manifest, &package.arguments)?;
    let kernel_bytes = input.kernel_bytes();
    let kernel_key = kernel_cache_key(package, kernel_bytes);
    let load_key = load_template_key(package, manifest)?;
    let mut cached = cache
        .inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (kernel_elf, kernel_hit) = if let Some(elf) = cached.kernels.get(&kernel_key) {
        (Arc::clone(elf), true)
    } else {
        let elf = Arc::new(ElfParser::parse_data(kernel_bytes).map_err(|reason| {
            ChainError::new(
                ErrorCode::VmExecutionFailed,
                format!("mini-kernel is not a valid ELF: {reason}"),
            )
        })?);
        cached.kernels.insert(kernel_key, Arc::clone(&elf));
        (elf, false)
    };
    let (libraries, load_template_hit) = if let Some(libs) = cached.load_templates.get(&load_key) {
        (libs.clone(), true)
    } else {
        let libs = build_loaded_libraries(package, manifest)?;
        cached.load_templates.insert(load_key, libs.clone());
        (libs, false)
    };
    drop(cached);
    let mut plan = prelink_link_plan(symbol);
    // SDK entry wrappers always parse the ABI1 image, even when the function
    // takes no business arguments. Skip this and the guest asserts then runs
    // until the step limit.
    let mut args: Vec<ContractAbiArgument> =
        contract_abi::contract_entry_prefix(&module, &function)
            .into_iter()
            .collect();
    args.extend(build_business_args(manifest, &module, &function, &payload)?);
    plan = plan.with_contract_abi_args(args);
    Ok((
        plan,
        kernel_elf,
        libraries,
        ImageLoadCacheOutcome {
            kernel_hit,
            load_template_hit,
        },
    ))
}

fn parse_elf_arc(artifact_id: u64, bytes: &[u8]) -> Result<Arc<ElfFile>, ChainError> {
    Ok(Arc::new(ElfParser::parse_data(bytes).map_err(
        |reason| {
            ChainError::new(
                ErrorCode::VmExecutionFailed,
                format!("prelink artifact {artifact_id} is not a valid ELF: {reason}"),
            )
        },
    )?))
}

fn build_loaded_libraries(
    package: &ExecutionPackage,
    manifest: &ContractManifest,
) -> Result<Vec<LoadedLib>, ChainError> {
    let mut dependencies = Vec::with_capacity(manifest.dependencies.len());
    for dependency_id in &manifest.dependencies {
        let artifact = package
            .referenced_artifacts
            .iter()
            .find(|artifact| artifact.id == *dependency_id)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::ArtifactNotFound,
                    format!("prelink dependency {dependency_id} is missing from the package"),
                )
            })?;
        dependencies.push((artifact.id, artifact.content.as_slice()));
    }
    let entry_base = if package.abi_suite_id == txplane_abi::suite::stable_v1::SUITE_ID
        && package.kernel_config.is_some()
    {
        txplane_abi::suite::stable_v1::layout::TXPLANE_SLOT_IMAGE_OFFSET
    } else {
        USER_LIB_BASE_0
    };
    loaded_libraries(
        (
            package.entry_artifact.id,
            package.entry_artifact.content.as_slice(),
        ),
        &dependencies,
        entry_base,
    )
}

/// Places the entry package and its dependencies using fixed or dynamic base layout.
fn loaded_libraries(
    entry: (u64, &[u8]),
    dependencies: &[(u64, &[u8])],
    entry_base: u32,
) -> Result<Vec<LoadedLib>, ChainError> {
    let layout = prelink_base_layout();
    let mut items = Vec::with_capacity(1 + dependencies.len());
    items.push(entry);
    items.extend(dependencies.iter().copied());

    let mut elves = Vec::with_capacity(items.len());
    for (artifact_id, content) in &items {
        elves.push(parse_elf_arc(*artifact_id, content)?);
    }
    let elf_refs: Vec<&ElfFile> = elves.iter().map(|elf| elf.as_ref()).collect();
    let bases =
        assign_library_bases_from(layout, &elf_refs, entry_base).map_err(map_layout_error)?;

    let mut libraries = Vec::with_capacity(items.len());
    for ((artifact_id, content), (elf, base)) in items.into_iter().zip(elves.into_iter().zip(bases))
    {
        let name = if libraries.is_empty() {
            format!("entry-{artifact_id}")
        } else {
            format!("dep-{artifact_id}")
        };
        libraries.push(LoadedLib { name, base, elf });
        let _ = content; // ELF bytes identity is in `artifact_id` / cache key
    }
    Ok(libraries)
}

fn kernel_cache_key(package: &ExecutionPackage, bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"txplane-kernel-image-v2");
    digest.update(package.profile.id.to_le_bytes());
    digest.update(package.profile.target.vm_abi_version.to_le_bytes());
    if let Some(artifact) = package.kernel_artifact.as_ref() {
        hash_artifact_identity(&mut digest, artifact);
    } else {
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    digest.finalize().into()
}

fn load_template_key(
    package: &ExecutionPackage,
    manifest: &ContractManifest,
) -> Result<[u8; 32], ChainError> {
    let mut digest = Sha256::new();
    digest.update(b"txplane-domain-load-template-v1");
    digest.update(package.profile.id.to_le_bytes());
    let layout_id: u32 = match prelink_base_layout() {
        PrelinkBaseLayout::Fixed => 1,
        PrelinkBaseLayout::Dynamic => 2,
    };
    digest.update(layout_id.to_le_bytes());
    hash_artifact_identity(&mut digest, &package.entry_artifact);
    let dependency_count = u32::try_from(manifest.dependencies.len()).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "prelink dependency count does not fit the canonical cache key",
        )
    })?;
    digest.update(dependency_count.to_le_bytes());
    for dependency_id in &manifest.dependencies {
        digest.update(dependency_id.to_le_bytes());
        if let Some(artifact) = package
            .referenced_artifacts
            .iter()
            .find(|artifact| artifact.id == *dependency_id)
        {
            hash_artifact_identity(&mut digest, artifact);
        }
    }
    // T6 closed-domain membership, relative layout and link bindings are part
    // of the immutable template identity even while the prelink runner still
    // consumes their projected artifact list. `domain_id` is intentionally
    // excluded: it is a dense transaction-local handle, not stable identity.
    let domain_count = u32::try_from(package.domain_load_plans.len()).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "domain load count does not fit the canonical cache key",
        )
    })?;
    digest.update(domain_count.to_le_bytes());
    let mut domain_load_keys: Vec<_> = package
        .domain_load_plans
        .iter()
        .map(|domain| domain.domain_load_key)
        .collect();
    domain_load_keys.sort_unstable();
    for domain_load_key in domain_load_keys {
        digest.update(domain_load_key);
    }
    Ok(digest.finalize().into())
}

fn hash_artifact_identity(digest: &mut Sha256, artifact: &crate::abi::Artifact) {
    let as_artifact_ref = artifact.as_artifact_ref();
    digest.update(artifact.id.to_le_bytes());
    digest.update(as_artifact_ref.artifact_version.to_le_bytes());
    digest.update([artifact.kind as u8, artifact.format as u8]);
    digest.update(artifact.digest.to_le_bytes());
    digest.update((artifact.content.len() as u64).to_le_bytes());
    // A stale caller-supplied digest must not select another ELF's cached template.
    digest.update(&artifact.content);
}

fn map_layout_error(error: riscv32_vm::core::prelink::PrelinkedRunError) -> ChainError {
    ChainError::new(
        ErrorCode::InvalidManifest,
        format!("prelink base layout: {error}"),
    )
}

pub(super) fn resolve_call_target(
    manifest: &ContractManifest,
    arguments: &[u8],
) -> Result<(String, String, String, Vec<u8>), ChainError> {
    if let Some((module, function, payload)) = split_call_prefix(arguments) {
        let symbol = prelink_entry_symbol(&module, &function);
        return Ok((symbol, module, function, payload));
    }

    let EntryLoader::PrelinkDynamic {
        symbol,
        module,
        function,
    } = &manifest.entry_abi.loader
    else {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink backend requires PrelinkDynamic entry loader",
        ));
    };

    let symbol = if symbol.is_empty() {
        prelink_entry_symbol(module, function)
    } else {
        symbol.clone()
    };
    Ok((symbol, module.clone(), function.clone(), arguments.to_vec()))
}

fn split_call_prefix(arguments: &[u8]) -> Option<(String, String, Vec<u8>)> {
    // Only the module and function are NUL-delimited. The typed payload is
    // opaque and may itself contain zero bytes (for example little-endian u32s).
    let mut parts = arguments.splitn(3, |byte| *byte == 0);
    let module = std::str::from_utf8(parts.next()?).ok()?.to_owned();
    let function = std::str::from_utf8(parts.next()?).ok()?.to_owned();
    if module.is_empty() || function.is_empty() {
        return None;
    }
    let payload = parts.next().unwrap_or(&[]).to_vec();
    Some((module, function, payload))
}

fn entry_manifest(package: &ExecutionPackage) -> Result<&ContractManifest, ChainError> {
    package
        .contract_manifests
        .iter()
        .find(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
        .ok_or_else(|| ChainError::new(ErrorCode::ManifestNotFound, "entry manifest is missing"))
}

/// First ABI pool index reserved for business parameters (after module / function names).
const BUSINESS_ARG_BASE: u32 = 2;

fn build_business_args(
    manifest: &ContractManifest,
    module: &str,
    function: &str,
    payload: &[u8],
) -> Result<Vec<ContractAbiArgument>, ChainError> {
    if !manifest.prelink_entry_signatures.is_empty() {
        let params = manifest
            .prelink_param_layouts(module, function)
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    format!("prelink entry {module}::{function} is not declared in manifest"),
                )
            })?;
        return encode_business_params(params, payload);
    }

    // Legacy manifests without an entry table: keep the old u32-only helper.
    let mut args = Vec::new();
    if let Some(n) = parse_u32_argument(payload)? {
        args.push(ContractAbiArgument::u32_value(BUSINESS_ARG_BASE, n));
    }
    Ok(args)
}

fn encode_business_params(
    params: &[PrelinkParamKind],
    payload: &[u8],
) -> Result<Vec<ContractAbiArgument>, ChainError> {
    if params.is_empty() {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink entry takes no business arguments",
        ));
    }

    let mut args = Vec::with_capacity(params.len());
    let mut offset = 0usize;
    for (index, kind) in params.iter().enumerate() {
        let arg_index = BUSINESS_ARG_BASE
            + u32::try_from(index).map_err(|_| {
                ChainError::new(ErrorCode::InvalidAbi, "too many prelink business arguments")
            })?;
        let (arg, consumed) = encode_param_argument(*kind, arg_index, &payload[offset..])?;
        args.push(arg);
        offset = offset.saturating_add(consumed);
    }
    if offset != payload.len() {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink payload length does not match manifest entry signature",
        ));
    }
    Ok(args)
}

fn encode_param_argument(
    kind: PrelinkParamKind,
    arg_index: u32,
    bytes: &[u8],
) -> Result<(ContractAbiArgument, usize), ChainError> {
    match kind {
        PrelinkParamKind::U32 => {
            let (value, consumed) = decode_param_payload(kind, bytes)?;
            Ok((ContractAbiArgument::u32_value(arg_index, value), consumed))
        }
        PrelinkParamKind::String
        | PrelinkParamKind::StructValue(_)
        | PrelinkParamKind::VectorU32
        | PrelinkParamKind::Bytes256
        | PrelinkParamKind::FixedBytes(_)
        | PrelinkParamKind::Bytes(_) => Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "this type requires the canonical entry ABI, not legacy scalar prelink fixtures",
        )),
    }
}

fn decode_param_payload(kind: PrelinkParamKind, bytes: &[u8]) -> Result<(u32, usize), ChainError> {
    match kind {
        PrelinkParamKind::String
        | PrelinkParamKind::StructValue(_)
        | PrelinkParamKind::VectorU32
        | PrelinkParamKind::Bytes256
        | PrelinkParamKind::FixedBytes(_)
        | PrelinkParamKind::Bytes(_) => {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "bytes256 is not a scalar",
            ));
        }
        PrelinkParamKind::U32 => {
            // A multi-parameter ABI payload is the concatenation of its canonical
            // fixed-width scalar encodings. Decode the next scalar instead of
            // handing the complete remaining payload to the single-value parser.
            if bytes.len() > 4 {
                let value = u32::from_le_bytes(bytes[..4].try_into().expect("four-byte u32"));
                return Ok((value, 4));
            }
            let value = parse_u32_argument(bytes)?.ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "prelink u32 argument must be UTF-8 digits or 4-byte little-endian u32",
                )
            })?;
            let consumed = if bytes.len() == 4 { 4 } else { bytes.len() };
            Ok((value, consumed))
        }
    }
}

fn parse_u32_argument(arguments: &[u8]) -> Result<Option<u32>, ChainError> {
    if arguments.is_empty() {
        return Ok(None);
    }
    if arguments.len() == 4 {
        let bytes: [u8; 4] = arguments.try_into().expect("length checked");
        return Ok(Some(u32::from_le_bytes(bytes)));
    }
    let text = std::str::from_utf8(arguments).map_err(|_| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink guest argument must be UTF-8 digits or 4-byte little-endian u32",
        )
    })?;
    text.parse().map(Some).map_err(|_| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink guest argument must be a decimal u32",
        )
    })
}

#[cfg(test)]
mod image_load_cache_tests {
    use super::*;
    use crate::abi::{
        ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, EffectAuthority, Environment,
        ExecutionProfile, ExecutionTarget, VmKind,
    };

    fn kernel_fixture() -> &'static [u8] {
        static KERNEL: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        KERNEL.get_or_init(|| {
            let path = std::env::var_os("TXPLANE_RISCV32_KERNEL").map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kernel/kernel.elf"));
            std::fs::read(&path).unwrap_or_else(|err| panic!("read source-built kernel {}: {err}", path.display()))
        })
    }

    fn assert_equal_length_tamper_rejected(kernel: bool) {
        let mut valid = package(1);
        valid.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
        valid.kernel_artifact = Some(
            crate::runtime_bootstrap::kernel_release_artifact(9, kernel_fixture())
                .unwrap(),
        );
        let cache = ImageLoadCache::default();
        let admitted = prepare_prelink_run(&valid, &cache).unwrap();
        assert!(!admitted.3.kernel_hit && !admitted.3.load_template_hit);
        let mut corrupt = valid.clone();
        let (artifact, original, offset) = if kernel {
            let original = valid.kernel_artifact.as_ref().unwrap();
            let header =
                txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(
                    &original.content,
                )
                .unwrap();
            (
                corrupt.kernel_artifact.as_mut().unwrap(),
                original,
                header.payload_offset as usize,
            )
        } else {
            (&mut corrupt.entry_artifact, &valid.entry_artifact, 0)
        };
        // Keep TXAR metadata intact; corrupt the enclosed ELF, not its container header.
        assert_eq!(&artifact.content[offset..offset + 4], b"\x7fELF");
        artifact.content[offset] ^= 1;
        assert_eq!(artifact.id, original.id);
        assert_eq!(artifact.digest, original.digest);
        assert_eq!(artifact.content.len(), original.content.len());
        assert!(!artifact.has_valid_digest());

        let cold = prepare_prelink_run(&corrupt, &ImageLoadCache::default());
        let warm = prepare_prelink_run(&corrupt, &cache);
        let restored = prepare_prelink_run(&valid, &cache).unwrap();
        assert!(restored.3.kernel_hit && restored.3.load_template_hit);
        assert!(Arc::ptr_eq(&admitted.1, &restored.1));
        assert!(Arc::ptr_eq(&admitted.2[0].elf, &restored.2[0].elf));
        assert_eq!(cache.inner.lock().unwrap().kernels.len(), 1);
        assert_eq!(cache.inner.lock().unwrap().load_templates.len(), 1);

        let reused_old_image = warm.as_ref().ok().is_some_and(|prepared| {
            if kernel {
                Arc::ptr_eq(&prepared.1, &admitted.1)
            } else {
                Arc::ptr_eq(&prepared.2[0].elf, &admitted.2[0].elf)
            }
        });
        let cold_error = cold.err().map(|error| error.code);
        let warm_error = warm.err().map(|error| error.code);
        eprintln!(
            "ELF tamper: kernel={kernel}, cold={cold_error:?}, warm={warm_error:?}, reused_old_image={reused_old_image}"
        );
        assert!(
            cold_error.is_some(),
            "corrupt ELF must fail cold preparation"
        );
        assert_eq!(
            warm_error, cold_error,
            "warm preparation must not accept corrupt ELF"
        );
    }

    #[test]
    fn tampered_kernel_payload_is_rejected_cold_and_warm() {
        assert_equal_length_tamper_rejected(true);
    }

    #[test]
    fn tampered_contract_elf_is_rejected_cold_and_warm() {
        assert_equal_length_tamper_rejected(false);
    }

    fn prepare_prelink_run(
        package: &ExecutionPackage,
        cache: &ImageLoadCache,
    ) -> Result<PreparedPrelinkRun, ChainError> {
        super::prepare_prelink_run(&PrelinkRunInput::new(package)?, cache)
    }

    #[test]
    fn validated_input_rejects_invalid_suite4_structure_even_with_warm_cache() {
        let mut package = package(1);
        package.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
        package.kernel_artifact = Some(
            crate::runtime_bootstrap::kernel_release_artifact(9, kernel_fixture())
                .unwrap(),
        );
        let cache = ImageLoadCache::default();
        let input = PrelinkRunInput::new(&package).unwrap();
        assert_eq!(input.kernel_bytes(), kernel_fixture());
        let cold = super::prepare_prelink_run(&input, &cache).unwrap();
        let content = &package.kernel_artifact.as_ref().unwrap().content;
        let header =
            txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(content)
                .unwrap();
        for offset in [0, header.metadata_offset as usize, 36] {
            let mut corrupt = package.clone();
            corrupt.kernel_artifact.as_mut().unwrap().content[offset] ^= 1;
            let error = prepare_prelink_run(&corrupt, &cache)
                .err()
                .expect("invalid structure rejected");
            assert_eq!(error.code, ErrorCode::InvalidAbi);
        }
        let warm = super::prepare_prelink_run(&input, &cache).unwrap();
        assert!(warm.3.kernel_hit && warm.3.load_template_hit);
        assert!(Arc::ptr_eq(&cold.1, &warm.1));
        assert_eq!(cache.inner.lock().unwrap().kernels.len(), 1);
        assert_eq!(cache.inner.lock().unwrap().load_templates.len(), 1);
    }

    fn package(transaction_id: u64) -> ExecutionPackage {
        let entry = Artifact::new(
            7,
            ArtifactKind::UserContract,
            ArtifactFormat::RiscvElf32Le,
            crate::test_fixtures::contract_bytes().to_vec(),
        );
        ExecutionPackage {
            transaction_id,
            caller: 1,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            kernel_config: None,
            profile: ExecutionProfile {
                id: 3,
                target: ExecutionTarget {
                    vm_kind: VmKind::TxPlaneRv32,
                    vm_abi_version: 3,
                    effect_authority: EffectAuthority::TxPlaneGuestSealed,
                },
                kernel_artifact_id: Some(9),
                ..ExecutionProfile::default()
            },
            kernel_artifact: Some(
                crate::runtime_bootstrap::kernel_release_artifact(9, kernel_fixture())
                    .unwrap(),
            ),
            entry_artifact: entry,
            referenced_artifacts: Vec::new(),
            domain_load_plans: Vec::new(),
            contract_manifests: vec![ContractManifest {
                contract_artifact_id: 7,
                entry_abi: crate::abi::EntryAbi::prelink_dynamic(
                    "entry_demo_run",
                    "demo",
                    "run",
                    ArgumentLayout::RawBytes {
                        min_len: 0,
                        max_len: 0,
                    },
                ),
                ..ContractManifest::default()
            }],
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
            resource_limit: 100_000,
        }
    }

    fn domain_load_plan(domain_id: u32, domain_load_key: [u8; 32]) -> crate::abi::DomainLoadPlan {
        crate::abi::DomainLoadPlan {
            domain_id,
            domain_load_handle: domain_id + 100,
            domain_load_key,
            domain_binding_id: u64::from(domain_id) + 200,
            members: Vec::new(),
            link_bindings: Vec::new(),
            load_member_set: Vec::new(),
            link_span: 0,
            domain_span: 0,
        }
    }

    #[test]
    fn template_key_ignores_transaction_local_domain_order() {
        let mut first = package(1);
        first.domain_load_plans = vec![
            domain_load_plan(0, [0x22; 32]),
            domain_load_plan(1, [0x11; 32]),
        ];
        let mut reordered = first.clone();
        reordered.domain_load_plans = vec![
            domain_load_plan(0, [0x11; 32]),
            domain_load_plan(1, [0x22; 32]),
        ];

        assert_eq!(
            load_template_key(&first, &first.contract_manifests[0]).unwrap(),
            load_template_key(&reordered, &reordered.contract_manifests[0]).unwrap()
        );
    }

    #[test]
    fn same_suite3_image_and_load_plan_hit_across_transactions() {
        let cache = ImageLoadCache::default();
        let first = prepare_prelink_run(&package(1), &cache).expect("cold preparation");
        assert_eq!(
            first.3,
            ImageLoadCacheOutcome {
                kernel_hit: false,
                load_template_hit: false,
            }
        );

        let second = prepare_prelink_run(&package(2), &cache).expect("warm preparation");
        assert_eq!(
            second.3,
            ImageLoadCacheOutcome {
                kernel_hit: true,
                load_template_hit: true,
            }
        );
        assert!(Arc::ptr_eq(&first.1, &second.1));
        assert!(Arc::ptr_eq(&first.2[0].elf, &second.2[0].elf));
    }

    #[test]
    fn transaction_arguments_do_not_enter_readonly_template_identity() {
        let cache = ImageLoadCache::default();
        let mut first_package = package(1);
        first_package.arguments = b"demo\0run\01".to_vec();
        let first = prepare_prelink_run(&first_package, &cache).expect("cold preparation");

        let mut second_package = package(2);
        second_package.arguments = b"demo\0run\02".to_vec();
        let second = prepare_prelink_run(&second_package, &cache).expect("warm preparation");
        assert!(second.3.kernel_hit);
        assert!(second.3.load_template_hit);
        assert!(Arc::ptr_eq(&first.1, &second.1));
        assert_eq!(first.2[0].base, second.2[0].base);
        assert_ne!(first.0.contract_abi_args, second.0.contract_abi_args);
    }

    #[test]
    fn separate_factories_do_not_share_image_load_cache_state() {
        let first_cache = ImageLoadCache::default();
        let second_cache = ImageLoadCache::default();
        let first = prepare_prelink_run(&package(1), &first_cache).expect("first factory");
        let second = prepare_prelink_run(&package(2), &second_cache).expect("second factory");

        assert_eq!(
            first.3,
            ImageLoadCacheOutcome {
                kernel_hit: false,
                load_template_hit: false,
            }
        );
        assert_eq!(first.3, second.3);
        assert!(!Arc::ptr_eq(&first.1, &second.1));
        assert!(!Arc::ptr_eq(&first.2[0].elf, &second.2[0].elf));
    }

    #[test]
    fn profile_or_vm_abi_change_invalidates_the_affected_cache_entries() {
        let cache = ImageLoadCache::default();
        prepare_prelink_run(&package(1), &cache).expect("suite 3 baseline");

        let mut changed_profile = package(2);
        changed_profile.profile.id += 1;
        let profile_result = prepare_prelink_run(&changed_profile, &cache)
            .expect("changed active profile preparation");
        assert!(!profile_result.3.kernel_hit);
        assert!(!profile_result.3.load_template_hit);

        let mut changed_abi = package(3);
        changed_abi.profile.target.vm_abi_version += 1;
        let abi_result =
            prepare_prelink_run(&changed_abi, &cache).expect("changed VM ABI preparation");
        assert!(!abi_result.3.kernel_hit);
        // The load layout is profile-bound but independent of the VM ABI when
        // its member set and link format are unchanged.
        assert!(abi_result.3.load_template_hit);
    }

    #[test]
    fn changed_kernel_or_member_bytes_invalidate_only_the_affected_template() {
        let cache = ImageLoadCache::default();
        prepare_prelink_run(&package(1), &cache).expect("cold preparation");

        let mut changed_kernel = package(2);
        let mut changed_elf = kernel_fixture().to_vec();
        changed_elf.push(0);
        changed_kernel.kernel_artifact =
            Some(crate::runtime_bootstrap::kernel_release_artifact(9, &changed_elf).unwrap());
        let kernel_result = prepare_prelink_run(&changed_kernel, &cache)
            .expect("ELF permits an unreferenced trailing byte");
        assert!(!kernel_result.3.kernel_hit);
        assert!(kernel_result.3.load_template_hit);

        let mut changed_member = package(3);
        changed_member.entry_artifact.content.push(0);
        let member_result = prepare_prelink_run(&changed_member, &cache)
            .expect("ELF permits an unreferenced trailing byte");
        assert!(member_result.3.kernel_hit);
        assert!(!member_result.3.load_template_hit);

        // New admitted bytes must miss; corrupt containers must fail before the cache.
        for change_kernel in [true, false] {
            let mut changed = package(4);
            let artifact = if change_kernel {
                changed.kernel_artifact.as_mut().unwrap()
            } else {
                &mut changed.entry_artifact
            };
            if change_kernel {
                artifact.content[9] ^= 1;
                assert!(prepare_prelink_run(&changed, &cache).is_err());
                let mut elf = kernel_fixture().to_vec();
                elf[9] ^= 1;
                changed.kernel_artifact =
                    Some(crate::runtime_bootstrap::kernel_release_artifact(9, &elf).unwrap());
            } else {
                artifact.content[9] ^= 1; // ELF padding changes the cache content key.
                assert!(!artifact.has_valid_digest());
            }
            let result = prepare_prelink_run(&changed, &cache)
                .expect("ELF identification padding does not change parsing");
            assert_eq!(result.3.kernel_hit, !change_kernel);
            assert_eq!(result.3.load_template_hit, change_kernel);
            let repeated = prepare_prelink_run(&changed, &cache).unwrap();
            assert!(repeated.3.kernel_hit && repeated.3.load_template_hit);
        }
    }
}
