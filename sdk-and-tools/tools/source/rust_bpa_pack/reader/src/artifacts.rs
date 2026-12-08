use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rmp_serde::{from_slice as msgpack_from_slice, to_vec as msgpack_to_vec};
use serde::Deserialize;
use serde_yaml::Value as YamlValue;
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::trust_group::{validate_link_bindings, LinkBindingV1};
use txplane_artifact::{
    CallImportV1, ContractManifestEnvelopeV1, ContractManifestV1, EntryVisibilityV1,
    CONTRACT_MANIFEST_METADATA_KEY, CONTRACT_MANIFEST_SCHEMA,
};

use crate::format::{
    AbiEncoding, DatatypeKind, LayoutEncoding, ModuleBuildInput, ModuleSource, ObjectId,
    TypeDeclaration,
};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const ET_DYN: u16 = 3;
const EM_RISCV: u16 = 243;
const SHT_DYNSYM: u32 = 11;
const DT_NULL: u32 = 0;
const DT_NEEDED: u32 = 1;
const DT_STRTAB: u32 = 5;
const DT_STRSZ: u32 = 10;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const MEMBER_RUNTIME_SYMBOL: &str = "__txplane_member_runtime_v1";

#[derive(Debug, Default, Clone)]
pub(crate) struct DependencyDeclarations {
    pub(crate) internal_self: BTreeSet<String>,
    pub(crate) package_dependencies: BTreeSet<(String, ObjectId)>,
}

/// The subset of the JSON ABI schema needed to identify a logical module.
///
/// The ABI generator emits full `CompiledModule`-compatible JSON. BPA packing
/// only needs the self module handle and identifier table, so it deliberately
/// ignores the remaining Move-specific fields.
#[derive(Debug, Deserialize)]
struct AbiModuleView<M = serde::de::IgnoredAny> {
    self_module_handle_idx: usize,
    module_handles: Vec<AbiModuleHandleView>,
    identifiers: Vec<String>,
    #[serde(default)]
    metadata: M,
}

#[derive(Debug, Deserialize)]
struct AbiModuleHandleView {
    name: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GroupExportView {
    #[serde(default = "txplane_artifact::group_abi_v1")]
    pub(crate) abi_version: u32,
    pub(crate) name: String,
    pub(crate) group_export_id: u32,
    pub(crate) rva_symbol: String,
    pub(crate) parameters: Vec<String>,
    pub(crate) returns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GroupImportView {
    #[serde(default = "txplane_artifact::group_abi_v1")]
    pub(crate) abi_version: u32,
    pub(crate) import_id: u32,
    pub(crate) target_member: String,
    pub(crate) group_export_id: u32,
    pub(crate) parameters: Vec<String>,
    pub(crate) returns: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct GroupInterfaceView {
    pub(crate) member_index: u32,
    pub(crate) domain_id: u32,
    pub(crate) exports: Vec<GroupExportView>,
    pub(crate) imports: Vec<GroupImportView>,
}

/// Human-readable, deterministic projection of a chain-owned LinkBinding row.
///
/// The `binding` is still the protocol value that the chain derives at
/// deployment time.  The surrounding names and signatures make packer
/// diagnostics useful without asking users to decode member indices by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkBindingReportRow {
    pub(crate) caller_member: String,
    pub(crate) caller_member_index: u32,
    pub(crate) import_id: u32,
    pub(crate) callee_member: String,
    pub(crate) callee_member_index: u32,
    pub(crate) group_export_id: u32,
    pub(crate) export_name: String,
    pub(crate) parameters: Vec<String>,
    pub(crate) returns: Vec<String>,
    pub(crate) binding: LinkBindingV1,
}

/// Deterministic T6 preflight report, grouped by protection domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkBindingReport {
    pub(crate) domain_id: u32,
    pub(crate) members: Vec<(String, u32)>,
    pub(crate) bindings: Vec<LinkBindingReportRow>,
}

impl GroupInterfaceView {
    pub(crate) fn uses_group_runtime(&self) -> bool {
        !self.exports.is_empty() || !self.imports.is_empty()
    }

    pub(crate) fn imported_members(&self) -> BTreeSet<String> {
        self.imports
            .iter()
            .map(|import| import.target_member.clone())
            .collect()
    }
}

#[derive(Deserialize)]
struct AbiMetadataView {
    #[serde(default)]
    metadata: Vec<MetadataEntryView>,
}

#[derive(Debug, Deserialize)]
struct MetadataEntryView {
    key: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Deserialize)]
struct ContractEnvelopeView {
    schema: u32,
    package: String,
    manifest: ContractGroupView,
}

#[derive(Deserialize)]
struct ContractGroupView {
    schema: u32,
    member: String,
    member_index: u32,
    domain_id: u32,
    #[serde(default)]
    group_exports: Vec<GroupExportView>,
    #[serde(default)]
    group_imports: Vec<GroupImportView>,
    #[serde(default)]
    call_imports: Vec<CallImportV1>,
}

impl<M> AbiModuleView<M> {
    fn logic_name(&self) -> Result<&str> {
        let self_handle = self
            .module_handles
            .get(self.self_module_handle_idx)
            .context("ABI self_module_handle_idx is out of range")?;
        self.identifiers
            .get(self_handle.name)
            .map(String::as_str)
            .context("ABI self module handle name index is out of range")
    }
}

impl DependencyDeclarations {
    pub(crate) fn package_ids(&self) -> Vec<ObjectId> {
        self.package_dependencies
            .iter()
            .map(|(_, object_id)| *object_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct Phdr {
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

pub(crate) fn discover_module_source(root_dir: &Path) -> Result<ModuleSource> {
    let cargo_toml = root_dir.join("Cargo.toml");
    if !cargo_toml.is_file() {
        bail!("missing Cargo.toml at {}", cargo_toml.display());
    }

    let cargo_bytes = fs::read(&cargo_toml)?;
    let cargo: toml::Value = std::str::from_utf8(&cargo_bytes)?
        .parse()
        .with_context(|| format!("parse {}", cargo_toml.display()))?;
    let package_name = cargo
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
        .context("missing package.name")?
        .to_owned();
    let out_dir = root_dir.join("out");
    let abi_path = out_dir.join("package.abi");
    let layout_yaml_path = out_dir.join(format!("{package_name}_struct_layouts.yaml"));
    let elf_path = out_dir.join(format!("{package_name}.so"));

    if !abi_path.is_file() {
        bail!("missing ABI file {}", abi_path.display());
    }
    if !layout_yaml_path.is_file() {
        bail!("missing layout YAML {}", layout_yaml_path.display());
    }
    if !elf_path.is_file() {
        bail!("missing ELF/so file {}", elf_path.display());
    }
    let read = |path: &Path| fs::read(path).with_context(|| format!("read {}", path.display()));
    let abi_bytes = read(&abi_path)?;
    let layout_yaml_bytes = read(&layout_yaml_path)?;
    let elf_bytes = read(&elf_path)?;
    let sidecar = crate::provenance::provenance_path(&elf_path);
    let provenance = read(&sidecar).context("missing provenance sidecar")?;
    let elf_hash = Sha256::digest(&elf_bytes);
    let depend_compile_id = crate::provenance::validate_artifact_provenance(
        &elf_path,
        &provenance,
        &format!("{elf_hash:x}"),
    )?;
    let mut fingerprint = Sha256::new();
    for (path, bytes, digest) in [
        (&cargo_toml, &cargo_bytes, Sha256::digest(&cargo_bytes)),
        (&abi_path, &abi_bytes, Sha256::digest(&abi_bytes)),
        (
            &layout_yaml_path,
            &layout_yaml_bytes,
            Sha256::digest(&layout_yaml_bytes),
        ),
        (&elf_path, &elf_bytes, elf_hash),
        (&sidecar, &provenance, Sha256::digest(&provenance)),
    ] {
        let name = path.to_string_lossy();
        fingerprint.update((name.len() as u64).to_le_bytes());
        fingerprint.update(name.as_bytes());
        fingerprint.update((bytes.len() as u64).to_le_bytes());
        fingerprint.update(digest);
    }

    Ok(ModuleSource {
        cargo_toml,
        package_name,
        abi_path,
        layout_yaml_path,
        elf_path,
        depend_compile_id,
        cargo,
        abi_bytes,
        layout_yaml_bytes,
        elf_bytes,
        input_digest: fingerprint.finalize().into(),
    })
}

fn parse_phdrs(elf: &[u8]) -> Result<Vec<Phdr>> {
    if elf.len() < 52 {
        bail!("ELF too small");
    }
    let e_phoff = u32::from_le_bytes([elf[28], elf[29], elf[30], elf[31]]) as usize;
    let e_phentsize = u16::from_le_bytes([elf[42], elf[43]]) as usize;
    let e_phnum = u16::from_le_bytes([elf[44], elf[45]]) as usize;

    let mut phdrs = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 32 > elf.len() {
            break;
        }
        phdrs.push(Phdr {
            p_type: u32::from_le_bytes([elf[off], elf[off + 1], elf[off + 2], elf[off + 3]]),
            p_offset: u32::from_le_bytes([elf[off + 4], elf[off + 5], elf[off + 6], elf[off + 7]])
                as u64,
            p_vaddr: u32::from_le_bytes([elf[off + 8], elf[off + 9], elf[off + 10], elf[off + 11]])
                as u64,
            p_filesz: u32::from_le_bytes([
                elf[off + 16],
                elf[off + 17],
                elf[off + 18],
                elf[off + 19],
            ]) as u64,
        });
    }
    Ok(phdrs)
}

fn vaddr_to_file_offset(phdrs: &[Phdr], vaddr: u64) -> Option<usize> {
    for phdr in phdrs {
        if phdr.p_type == PT_LOAD && vaddr >= phdr.p_vaddr && vaddr < phdr.p_vaddr + phdr.p_filesz {
            return Some((phdr.p_offset + (vaddr - phdr.p_vaddr)) as usize);
        }
    }
    None
}

fn read_cstr(data: &[u8], offset: usize) -> String {
    let end = data[offset..]
        .iter()
        .position(|&byte| byte == 0)
        .map(|idx| offset + idx)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[offset..end]).to_string()
}

pub(crate) fn list_elf_dt_needed(elf: &[u8]) -> Result<Vec<String>> {
    validate_elf_bytes(elf, Path::new("<elf-bytes>"))?;
    let phdrs = parse_phdrs(elf)?;
    let dyn_phdr = phdrs
        .iter()
        .find(|phdr| phdr.p_type == PT_DYNAMIC)
        .context("PT_DYNAMIC not found")?;

    let dyn_start = dyn_phdr.p_offset as usize;
    let dyn_end = dyn_start
        .saturating_add(dyn_phdr.p_filesz as usize)
        .min(elf.len());
    let mut strtab_vaddr = 0u64;
    let mut strtab_size = 0u64;
    let mut needed_offsets = Vec::new();
    let mut off = dyn_start;

    while off + 8 <= dyn_end {
        let d_tag = u32::from_le_bytes([elf[off], elf[off + 1], elf[off + 2], elf[off + 3]]);
        let d_val =
            u32::from_le_bytes([elf[off + 4], elf[off + 5], elf[off + 6], elf[off + 7]]) as u64;
        match d_tag {
            DT_NULL => break,
            DT_NEEDED => needed_offsets.push(d_val as usize),
            DT_STRTAB => strtab_vaddr = d_val,
            DT_STRSZ => strtab_size = d_val,
            _ => {}
        }
        off += 8;
    }

    if strtab_vaddr == 0 {
        bail!("DT_STRTAB missing");
    }
    let strtab_foff = vaddr_to_file_offset(&phdrs, strtab_vaddr).context("DT_STRTAB vaddr")?;
    let strtab_end = strtab_foff
        .saturating_add(strtab_size as usize)
        .min(elf.len());

    let mut out = Vec::new();
    for needed_offset in needed_offsets {
        let start = strtab_foff.saturating_add(needed_offset);
        if start >= strtab_end {
            continue;
        }
        let soname = read_cstr(elf, start);
        if !soname.is_empty() {
            out.push(soname);
        }
    }
    Ok(out)
}

/// Enforce the BPA rule: a single-module package ABI has exactly one logical module.
pub(crate) fn validate_abi_exactly_one_module(
    package_name: &str,
    abi_path: &Path,
    abi_encoding: AbiEncoding,
    abi_bytes: &[u8],
) -> Result<()> {
    let abi_modules = abi_module_count(abi_encoding, abi_bytes)?;
    if abi_modules != 1 {
        bail!(
            "BPA pack failed: invalid package.abi for workspace member '{}' ({}).\n\
             Expected exactly 1 logical module in the ABI, found {}.\n\
             Fix: one logical module per member — merge modules in source, or split into multiple workspace members each with its own package.abi.\n\
             Common cause: several Rust `mod` each producing a separate logical module in one package.abi.",
            package_name,
            abi_path.display(),
            abi_modules
        );
    }
    Ok(())
}

pub(crate) fn collect_abi_logic_module_names(
    _encoding: AbiEncoding,
    abi_bytes: &[u8],
) -> Result<Vec<String>> {
    let modules = decode_abi_modules(abi_bytes)?;
    Ok(modules
        .iter()
        .map(|module| module.logic_name().map(ToOwned::to_owned))
        .collect::<Result<Vec<_>>>()?)
}

fn decode_abi_modules(abi_bytes: &[u8]) -> Result<Vec<AbiModuleView>> {
    serde_json::from_slice(abi_bytes).context("decode JSON ABI module list")
}

pub(crate) struct ValidatedModuleInput {
    pub(crate) input: ModuleBuildInput,
    pub(crate) logic_names: Vec<String>,
    pub(crate) group_interface: Option<GroupInterfaceView>,
    pub(crate) dependencies: DependencyDeclarations,
}

/// Validate one immutable member snapshot and retain the parsed information
/// needed by bundle-level checks. Every newly packed module uses this path.
pub(crate) fn build_input_and_logic_name(
    source: ModuleSource,
    unit_index: u32,
    local_package_id: u64,
) -> Result<ValidatedModuleInput> {
    let dependencies = dependency_declarations_from_toml(&source.cargo, &source.cargo_toml)?;
    let mut abi_bytes = source.abi_bytes;
    // Name/count-only readers keep ignoring metadata. Packing opts into one
    // richer decode and shares it across all member checks.
    let modules: Vec<AbiModuleView<Vec<MetadataEntryView>>> = serde_json::from_slice(&abi_bytes)
        .with_context(|| format!("decode ABI {}", source.abi_path.display()))?;
    if modules.is_empty() {
        bail!(
            "BPA pack failed: package.abi for '{}' is empty",
            source.package_name
        );
    }
    let logic_names = modules
        .iter()
        .map(|module| module.logic_name().map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    if logic_names.len() == 1 {
        validate_package_matches_logic_module(
            &source.package_name,
            &logic_names[0],
            "workspace member",
        )?;
    }
    let metadata = modules
        .iter()
        .map(|module| module.metadata.as_slice())
        .collect::<Vec<_>>();
    let yaml_value: YamlValue = serde_yaml::from_slice(&source.layout_yaml_bytes)
        .with_context(|| format!("parse {}", source.layout_yaml_path.display()))?;
    if yaml_value.is_null() {
        bail!("YAML file {} is empty", source.layout_yaml_path.display());
    }
    let local_types = extract_local_type_declarations(&yaml_value, unit_index, local_package_id)
        .with_context(|| {
            format!(
                "extract local types from {}",
                source.layout_yaml_path.display()
            )
        })?;
    let layout_bytes = encode_layout_msgpack_zlib(&yaml_value)?;

    let elf_bytes = source.elf_bytes;
    validate_elf_bytes(&elf_bytes, &source.elf_path)?;
    let needed = list_elf_dt_needed(&elf_bytes)
        .with_context(|| format!("read DT_NEEDED from {}", source.elf_path.display()))?;
    if !needed.is_empty() {
        bail!(
            "BPA Logical Module '{}' is not self-contained: DT_NEEDED contains [{}]",
            source.package_name,
            needed.join(", ")
        );
    }
    let group_interface = group_interface_from_metadata(
        metadata.len(),
        metadata.first().copied().unwrap_or_default(),
        &source.package_name,
    )?;
    validate_entry_security_from_metadata(
        metadata.first().copied().unwrap_or_default(),
        &source.package_name,
    )?;
    // Package 0x1 is genesis-trusted and intentionally skips instruction/symbol
    // legality. It still passes the ELF shape and DT_NEEDED checks above.
    if local_package_id != 1 {
        validate_entry_points_from_metadata(
            metadata.iter().copied(),
            &source.package_name,
            &elf_bytes,
        )?;
        let undefined = list_strong_undefined_dynamic_symbols(&elf_bytes)?;
        if !undefined.is_empty() {
            bail!(
                "BPA Logical Module '{}' contains strong undefined dynamic symbols: [{}]",
                source.package_name,
                undefined.join(", ")
            );
        }
        if group_interface
            .as_ref()
            .is_some_and(GroupInterfaceView::uses_group_runtime)
        {
            find_member_runtime_offset(&elf_bytes).with_context(|| {
                format!(
                    "validate MemberRuntimeV1 anchor in {}",
                    source.elf_path.display()
                )
            })?;
        }
    }
    if let Some(interface) = &group_interface {
        for export in &interface.exports {
            find_exported_function_offset(&elf_bytes, &export.rva_symbol).with_context(|| {
                format!(
                    "validate group export {} in {}",
                    export.rva_symbol,
                    source.elf_path.display()
                )
            })?;
        }
    }

    compact_validated_json(&mut abi_bytes);
    Ok(ValidatedModuleInput {
        logic_names,
        group_interface,
        input: ModuleBuildInput {
            unit_index,
            module_name: source.package_name.clone(),
            immediate_dependencies: dependencies.package_ids(),
            local_types,
            abi_encoding: AbiEncoding::JsonUtf8,
            abi_bytes,
            layout_encoding: LayoutEncoding::MsgpackZlib,
            layout_bytes,
            elf_bytes,
        },
        dependencies,
    })
}

/// Validate the T7 entry-security projection before a manifest can enter a
/// BPA. Runtime/Kernel performs the binary `EntryMetadataBundleV1` checks; the
/// packer catches malformed deployment declarations early and keeps the same
/// rules in the SDK toolchain.
#[cfg(test)]
pub(crate) fn validate_entry_security_metadata(abi_bytes: &[u8], package_name: &str) -> Result<()> {
    let modules: Vec<AbiMetadataView> =
        serde_json::from_slice(abi_bytes).context("decode ABI metadata for entry security")?;
    validate_entry_security_from_metadata(
        modules
            .first()
            .map(|module| module.metadata.as_slice())
            .unwrap_or_default(),
        package_name,
    )
}

fn validate_entry_security_from_metadata(
    metadata: &[MetadataEntryView],
    package_name: &str,
) -> Result<()> {
    let payloads = metadata
        .iter()
        .filter(|entry| entry.key == CONTRACT_MANIFEST_METADATA_KEY)
        .collect::<Vec<_>>();
    if payloads.is_empty() {
        return Ok(());
    }
    if payloads.len() != 1 {
        bail!("package.abi contains duplicate contract manifests");
    }
    let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&payloads[0].value)
        .with_context(|| format!("decode contract manifest for {package_name}"))?;
    if envelope.package != package_name || envelope.manifest.member != package_name {
        bail!("contract manifest package/member does not match '{package_name}'");
    }
    validate_entry_security_manifest(&envelope.manifest)
}

/// Resolve every external entry independently. A missing/bad symbol must not
/// fall back to __txplane_domain_entry or ELF e_entry, even if either is valid.
pub(crate) fn validate_entry_points(abi: &[u8], package: &str, elf: &[u8]) -> Result<()> {
    let modules: Vec<AbiMetadataView> =
        serde_json::from_slice(abi).context("decode external entry metadata")?;
    validate_entry_points_from_metadata(
        modules.iter().map(|module| module.metadata.as_slice()),
        package,
        elf,
    )
}

fn validate_entry_points_from_metadata<'a>(
    modules: impl IntoIterator<Item = &'a [MetadataEntryView]>,
    package: &str,
    elf: &[u8],
) -> Result<()> {
    for metadata in modules {
        for item in metadata
            .iter()
            .filter(|m| m.key == CONTRACT_MANIFEST_METADATA_KEY)
        {
            let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&item.value)?;
            if envelope.package != package || envelope.manifest.member != package {
                bail!("external entry manifest does not match member '{package}'");
            }
            let mut ids = BTreeSet::new();
            for entry in &envelope.manifest.entries {
                if !ids.insert(entry.entry_id) {
                    bail!("duplicate external EntryID {}", entry.entry_id);
                }
                validate_external_entry_symbol(elf, &entry.rva_symbol).with_context(|| {
                    format!(
                        "external entry {package}::{} EntryID={}",
                        entry.name, entry.entry_id
                    )
                })?;
            }
            if ids.iter().copied().ne(0..ids.len() as u32) {
                bail!("external EntryIDs must be dense from zero");
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_external_entry_symbol(elf: &[u8], symbol: &str) -> Result<u32> {
    validate_elf_bytes(elf, Path::new("<external-entry>"))?;
    let rva = find_exported_symbol_offset(elf, symbol, 2, None, PF_X, "external entry")?;
    let end = rva
        .checked_add(4)
        .context("external entry instruction range overflows")?;
    let offset = u32::from_le_bytes(elf[28..32].try_into()?) as usize;
    let stride = u16::from_le_bytes(elf[42..44].try_into()?) as usize;
    let count = u16::from_le_bytes(elf[44..46].try_into()?) as usize;
    for i in 0..count {
        let start = offset
            .checked_add(i.checked_mul(stride).context("program header overflow")?)
            .context("program header overflow")?;
        let ph = elf
            .get(start..start.saturating_add(32))
            .context("truncated program header")?;
        let kind = u32::from_le_bytes(ph[..4].try_into()?);
        let flags = u32::from_le_bytes(ph[24..28].try_into()?);
        let base = u32::from_le_bytes(ph[8..12].try_into()?);
        let filesz = u32::from_le_bytes(ph[16..20].try_into()?);
        let memsz = u32::from_le_bytes(ph[20..24].try_into()?);
        if kind == PT_LOAD
            && flags & 7 == 5
            && rva >= base
            && end
                <= base
                    .checked_add(filesz.min(memsz))
                    .context("RX range overflow")?
        {
            let file_base = u32::from_le_bytes(ph[4..8].try_into()?);
            let file_offset = file_base
                .checked_add(rva - base)
                .context("entry file offset overflow")? as usize;
            let instruction = elf
                .get(file_offset..file_offset.saturating_add(4))
                .context("entry instruction is not file backed")?;
            if instruction[0] & 3 != 3 {
                bail!("external entry '{symbol}' is not an RV32IM instruction boundary");
            }
            return Ok(rva);
        }
    }
    bail!(
        "external entry '{symbol}' RVA {rva:#x} is not a file-backed RX instruction (RWX is forbidden)"
    )
}

fn validate_entry_security_manifest(manifest: &ContractManifestV1) -> Result<()> {
    for entry in &manifest.entries {
        match entry.visibility {
            EntryVisibilityV1::Public | EntryVisibilityV1::RootOnly => {
                if !entry.caller_contracts.is_empty() {
                    bail!(
                        "entry '{}' caller_contracts requires caller_set visibility",
                        entry.name
                    );
                }
            }
            EntryVisibilityV1::CallerSet => {
                if entry.caller_contracts.is_empty() {
                    bail!("entry '{}' caller_set has no callers", entry.name);
                }
                let mut callers = entry.caller_contracts.clone();
                callers.sort_unstable();
                if callers.windows(2).any(|pair| pair[0] == pair[1]) {
                    bail!(
                        "entry '{}' caller_contracts contains duplicates",
                        entry.name
                    );
                }
                if callers != entry.caller_contracts {
                    bail!(
                        "entry '{}' caller_contracts must be in canonical lexical order",
                        entry.name
                    );
                }
                if entry
                    .caller_contracts
                    .iter()
                    .any(|caller| caller.is_empty())
                {
                    bail!("entry '{}' caller_contracts cannot be empty", entry.name);
                }
            }
        }
        for (expected, binding) in entry.security_bindings.iter().enumerate() {
            if txplane_artifact::config_refs::is_envelope(&binding.config) {
                bail!("raw config uses reserved deployment reference prefix");
            }
            if let Some(refs) = &binding.config_refs {
                refs.validate(&binding.config)
                    .map_err(|e| anyhow::anyhow!(e))?;
                if refs
                    .rows
                    .iter()
                    .any(|r| !r.target.starts_with("self::") || r.target.len() == 6)
                {
                    bail!("config reference V1 requires self::member");
                }
            }
            if binding.binding_id != expected as u32 {
                bail!(
                    "entry '{}' security binding ids must be dense from zero",
                    entry.name
                );
            }
            if binding.module_id == 0 || binding.hook_mask == 0 || binding.hook_mask & !0b101 != 0 {
                bail!("entry '{}' has an invalid security binding", entry.name);
            }
            u32::try_from(binding.config.len()).with_context(|| {
                format!(
                    "entry '{}' security binding config is too large",
                    entry.name
                )
            })?;
        }
    }
    Ok(())
}

pub(crate) fn read_group_interface(
    abi_bytes: &[u8],
    expected_package: &str,
) -> Result<Option<GroupInterfaceView>> {
    let modules: Vec<AbiMetadataView> =
        serde_json::from_slice(abi_bytes).context("decode group metadata from JSON ABI")?;
    group_interface_from_metadata(
        modules.len(),
        modules
            .first()
            .map(|module| module.metadata.as_slice())
            .unwrap_or_default(),
        expected_package,
    )
}

fn group_interface_from_metadata(
    module_count: usize,
    metadata: &[MetadataEntryView],
    expected_package: &str,
) -> Result<Option<GroupInterfaceView>> {
    if module_count != 1 {
        return Ok(None);
    }
    let payloads = metadata
        .iter()
        .filter(|entry| entry.key == CONTRACT_MANIFEST_METADATA_KEY)
        .collect::<Vec<_>>();
    if payloads.is_empty() {
        return Ok(None);
    }
    if payloads.len() != 1 {
        bail!("package.abi contains duplicate contract manifests");
    }
    let envelope: ContractEnvelopeView = serde_json::from_slice(&payloads[0].value)
        .context("decode txplane.contract-manifest.v1 group interface")?;
    if envelope.schema != CONTRACT_MANIFEST_SCHEMA {
        bail!(
            "contract manifest envelope schema {} is unsupported; expected {}",
            envelope.schema,
            CONTRACT_MANIFEST_SCHEMA
        );
    }
    if envelope.package != expected_package {
        bail!(
            "contract manifest package '{}' does not match module '{}'",
            envelope.package,
            expected_package
        );
    }
    if envelope.manifest.schema != CONTRACT_MANIFEST_SCHEMA {
        bail!(
            "contract manifest schema {} is unsupported; expected {}",
            envelope.manifest.schema,
            CONTRACT_MANIFEST_SCHEMA
        );
    }
    if envelope.manifest.member != expected_package {
        bail!(
            "contract manifest member '{}' does not match module '{}'",
            envelope.manifest.member,
            expected_package
        );
    }
    validate_call_imports(&envelope.manifest.call_imports)?;
    for e in &envelope.manifest.group_exports {txplane_artifact::validate_group_signature(e.abi_version,&e.parameters,&e.returns).map_err(anyhow::Error::msg)?;}
    for e in &envelope.manifest.group_imports {txplane_artifact::validate_group_signature(e.abi_version,&e.parameters,&e.returns).map_err(anyhow::Error::msg)?;}
    Ok(Some(GroupInterfaceView {
        member_index: envelope.manifest.member_index,
        domain_id: envelope.manifest.domain_id,
        exports: envelope.manifest.group_exports,
        imports: envelope.manifest.group_imports,
    }))
}

fn validate_call_imports(imports: &[CallImportV1]) -> Result<()> {
    for (expected, import) in imports.iter().enumerate() {
        if import.import_id != expected as u32 {
            bail!("contract CallImportIDs must be dense and ordered from zero");
        }
        if import.target_contract.is_empty() {
            bail!("contract call import target_contract cannot be empty");
        }
    }
    Ok(())
}

/// Derive the canonical chain link table from the member manifests.
///
/// The BPA only carries each member's manifest; `LinkBindingV1` is a
/// domain-deployment record owned by the chain.  The packer nevertheless
/// derives and validates the exact rows here so malformed or ambiguous
/// multi-member packages fail before publication.
#[allow(dead_code)]
pub(crate) fn derive_link_bindings(
    interfaces: &BTreeMap<String, GroupInterfaceView>,
) -> Result<Vec<LinkBindingV1>> {
    Ok(derive_link_binding_report(interfaces)?
        .into_iter()
        .flat_map(|report| report.bindings.into_iter().map(|row| row.binding))
        .collect())
}

/// Derive and describe the canonical chain LinkBinding table.
///
/// Domains, members, and rows are all ordered deterministically.  This is
/// intentionally a preflight derivation only: the resulting rows are not
/// embedded in the BPA, because the chain owns the deployment record.
pub(crate) fn derive_link_binding_report(
    interfaces: &BTreeMap<String, GroupInterfaceView>,
) -> Result<Vec<LinkBindingReport>> {
    if interfaces.is_empty() {
        return Ok(Vec::new());
    }

    // MemberIndex is local to a protection domain. A BPA may carry several
    // independent domains, so derive one canonical link sequence per domain.
    let mut domains = BTreeMap::<u32, Vec<_>>::new();
    for (member_name, interface) in interfaces {
        domains
            .entry(interface.domain_id)
            .or_default()
            .push((member_name, interface));
    }
    for (caller_name, caller) in interfaces {
        for import in &caller.imports {
            if let Some(callee) = interfaces.get(&import.target_member) {
                if callee.domain_id != caller.domain_id {
                    bail!(
                        "BPA member '{caller_name}' group ImportID {} crosses protection domains",
                        import.import_id
                    );
                }
            }
        }
    }

    let mut reports = Vec::new();
    for (domain_id, members) in domains {
        let domain_interfaces = members
            .into_iter()
            .map(|(name, interface)| (name.clone(), interface.clone()))
            .collect::<BTreeMap<_, _>>();
        let domain_bindings = derive_domain_link_bindings(&domain_interfaces)
            .with_context(|| format!("derive T6 LinkBindings for domain {domain_id}"))?;
        let mut ordered_members = domain_interfaces
            .iter()
            .map(|(name, interface)| (name.clone(), interface.member_index))
            .collect::<Vec<_>>();
        ordered_members.sort_by_key(|(_, member_index)| *member_index);

        let mut report_rows = Vec::with_capacity(domain_bindings.len());
        for binding in domain_bindings {
            let (caller_member, caller) = domain_interfaces
                .iter()
                .find(|(_, interface)| interface.member_index == binding.caller_member_index)
                .context("derived LinkBinding caller member index is not present")?;
            let import = caller
                .imports
                .iter()
                .find(|import| import.import_id == binding.import_id)
                .context("derived LinkBinding import ID is not present")?;
            let callee = domain_interfaces
                .get(&import.target_member)
                .context("derived LinkBinding callee member is not present")?;
            let export = callee
                .exports
                .iter()
                .find(|export| export.group_export_id == binding.group_export_id)
                .context("derived LinkBinding export ID is not present")?;
            report_rows.push(LinkBindingReportRow {
                caller_member: caller_member.clone(),
                caller_member_index: binding.caller_member_index,
                import_id: binding.import_id,
                callee_member: import.target_member.clone(),
                callee_member_index: binding.callee_member_index,
                group_export_id: binding.group_export_id,
                export_name: export.name.clone(),
                parameters: import.parameters.clone(),
                returns: import.returns.clone(),
                binding,
            });
        }
        report_rows.sort_by_key(|row| (row.caller_member_index, row.import_id));
        reports.push(LinkBindingReport {
            domain_id,
            members: ordered_members,
            bindings: report_rows,
        });
    }
    Ok(reports)
}

/// Format the T6 derivation in stable text suitable for build logs and CI.
pub(crate) fn format_link_binding_report(reports: &[LinkBindingReport]) -> String {
    let row_count = reports
        .iter()
        .map(|report| report.bindings.len())
        .sum::<usize>();
    let mut output = String::new();
    let _ = writeln!(
        output,
        "group link bindings: generated {row_count} LinkBindingV1 row(s) across {} protection domain(s)",
        reports.len()
    );
    for report in reports {
        let members = report
            .members
            .iter()
            .map(|(name, member_index)| format!("{name}#{member_index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            output,
            "  domain={} members=[{}]",
            report.domain_id, members
        );
        for (row_index, row) in report.bindings.iter().enumerate() {
            let _ = writeln!(
                output,
                "    binding[{row_index}] caller={}#{} import={} -> callee={}#{} export={} {} ({}) -> ({})",
                row.caller_member,
                row.caller_member_index,
                row.import_id,
                row.callee_member,
                row.callee_member_index,
                row.group_export_id,
                row.export_name,
                row.parameters.join(", "),
                row.returns.join(", "),
            );
        }
    }
    output
}

fn derive_domain_link_bindings(
    interfaces: &BTreeMap<String, GroupInterfaceView>,
) -> Result<Vec<LinkBindingV1>> {
    if interfaces.is_empty() {
        return Ok(Vec::new());
    }

    let mut ordered = interfaces.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|(_, interface)| interface.member_index);
    // MemberIndex is local to the protection domain. Even a single-member domain starts at zero regardless of BPA
    // unit order. Apply the chain's validate_package rule to every package, including those without T6 group calls.
    for (expected, (member_name, interface)) in ordered.iter().enumerate() {
        let expected = u32::try_from(expected).context("too many BPA group members")?;
        if interface.member_index != expected {
            bail!(
                "BPA member '{member_name}' has member_index {}; expected dense index {expected}",
                interface.member_index
            );
        }
    }

    let import_counts = ordered
        .iter()
        .map(|(_, interface)| {
            u32::try_from(interface.imports.len()).context("too many group imports")
        })
        .collect::<Result<Vec<_>>>()?;
    let mut bindings = Vec::new();

    for (caller_name, caller) in &ordered {
        for (expected, import) in caller.imports.iter().enumerate() {
            if import.import_id != expected as u32 {
                bail!(
                    "BPA member '{caller_name}' group ImportIDs must be dense and ordered from zero"
                );
            }
            let callee = interfaces.get(&import.target_member).with_context(|| {
                format!(
                    "BPA member '{caller_name}' group ImportID {} names missing member '{}'",
                    import.import_id, import.target_member
                )
            })?;
            if callee.domain_id != caller.domain_id {
                bail!(
                    "BPA member '{caller_name}' group ImportID {} crosses protection domains",
                    import.import_id
                );
            }
            let export = callee
                .exports
                .iter()
                .find(|export| export.group_export_id == import.group_export_id)
                .with_context(|| {
                    format!(
                        "BPA member '{caller_name}' group ImportID {} names missing GroupExportID {} in '{}'",
                        import.import_id, import.group_export_id, import.target_member
                    )
                })?;
            if export.abi_version != import.abi_version || export.parameters != import.parameters || export.returns != import.returns {
                bail!(
                    "BPA member '{caller_name}' group ImportID {} ABI does not match '{}' GroupExportID {}",
                    import.import_id,
                    import.target_member,
                    import.group_export_id
                );
            }
            bindings.push(LinkBindingV1 {
                caller_member_index: caller.member_index,
                import_id: import.import_id,
                callee_member_index: callee.member_index,
                group_export_id: import.group_export_id,
            });
        }
        for (expected, export) in caller.exports.iter().enumerate() {
            if export.group_export_id != expected as u32 {
                bail!(
                    "BPA member '{caller_name}' GroupExportIDs must be dense and ordered from zero"
                );
            }
        }
    }

    validate_link_bindings(&import_counts, &bindings)
        .map_err(|error| anyhow!("invalid T6 LinkBindings: {error:?}"))?;
    Ok(bindings)
}

fn find_exported_symbol_offset(
    elf: &[u8],
    expected_name: &str,
    expected_type: u8,
    expected_size: Option<u32>,
    required_segment_flag: u32,
    description: &str,
) -> Result<u32> {
    let program_offset = u32::from_le_bytes(elf[28..32].try_into().expect("ELF header")) as usize;
    let program_size = u16::from_le_bytes(elf[42..44].try_into().expect("ELF header")) as usize;
    let program_count = u16::from_le_bytes(elf[44..46].try_into().expect("ELF header")) as usize;
    if program_size < 32 {
        bail!("ELF program header is smaller than ELF32 requires");
    }
    let mut mapped_ranges = Vec::new();
    for index in 0..program_count {
        let start = program_offset
            .checked_add(
                index
                    .checked_mul(program_size)
                    .context("program header overflow")?,
            )
            .context("program header overflow")?;
        let header = elf
            .get(start..start.saturating_add(32))
            .context("program header is truncated")?;
        let kind = u32::from_le_bytes(header[0..4].try_into().expect("p_type"));
        let flags = u32::from_le_bytes(header[24..28].try_into().expect("p_flags"));
        if kind == PT_LOAD && flags & required_segment_flag != 0 {
            let base = u32::from_le_bytes(header[8..12].try_into().expect("p_vaddr"));
            let size = u32::from_le_bytes(header[20..24].try_into().expect("p_memsz"));
            mapped_ranges.push(base..base.checked_add(size).context("PT_LOAD range overflow")?);
        }
    }

    let section_offset = u32::from_le_bytes(elf[32..36].try_into().expect("ELF header")) as usize;
    let section_size = u16::from_le_bytes(elf[46..48].try_into().expect("ELF header")) as usize;
    let section_count = u16::from_le_bytes(elf[48..50].try_into().expect("ELF header")) as usize;
    if section_size < 40 {
        bail!("ELF section header is smaller than ELF32 requires");
    }
    let section_at = |index: usize| -> Result<&[u8]> {
        let start = section_offset
            .checked_add(
                index
                    .checked_mul(section_size)
                    .context("section offset overflow")?,
            )
            .context("section offset overflow")?;
        elf.get(start..start.saturating_add(40))
            .context("section header is truncated")
    };
    let mut found = None;
    for index in 0..section_count {
        let section = section_at(index)?;
        if u32::from_le_bytes(section[4..8].try_into().expect("section type")) != SHT_DYNSYM {
            continue;
        }
        let symbol_offset =
            u32::from_le_bytes(section[16..20].try_into().expect("symbol offset")) as usize;
        let symbol_size =
            u32::from_le_bytes(section[20..24].try_into().expect("symbol size")) as usize;
        let string_index =
            u32::from_le_bytes(section[24..28].try_into().expect("string index")) as usize;
        let entry_size =
            u32::from_le_bytes(section[36..40].try_into().expect("entry size")) as usize;
        if entry_size < 16 || symbol_size % entry_size != 0 || string_index >= section_count {
            bail!("ELF dynamic symbol table is malformed");
        }
        let symbols = elf
            .get(symbol_offset..symbol_offset.saturating_add(symbol_size))
            .context("dynamic symbol table is truncated")?;
        let strings_section = section_at(string_index)?;
        let strings_offset =
            u32::from_le_bytes(strings_section[16..20].try_into().expect("string offset")) as usize;
        let strings_size =
            u32::from_le_bytes(strings_section[20..24].try_into().expect("string size")) as usize;
        let strings = elf
            .get(strings_offset..strings_offset.saturating_add(strings_size))
            .context("dynamic string table is truncated")?;
        for symbol in symbols.chunks_exact(entry_size).map(|entry| &entry[..16]) {
            let name_offset = u32::from_le_bytes(symbol[..4].try_into().expect("st_name")) as usize;
            let Some(tail) = strings.get(name_offset..) else {
                continue;
            };
            let end = tail
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(tail.len());
            if tail.get(..end) != Some(expected_name.as_bytes()) {
                continue;
            }
            let value = u32::from_le_bytes(symbol[4..8].try_into().expect("st_value"));
            let size = u32::from_le_bytes(symbol[8..12].try_into().expect("st_size"));
            let binding = symbol[12] >> 4;
            let symbol_type = symbol[12] & 0xf;
            let section_index = u16::from_le_bytes(symbol[14..16].try_into().expect("st_shndx"));
            let required_extent = expected_size.unwrap_or(1);
            let symbol_end = value
                .checked_add(required_extent)
                .context("exported symbol range overflow")?;
            if binding != 1
                || symbol_type != expected_type
                || section_index == 0
                || value % 4 != 0
                || expected_size.is_some_and(|expected| size != expected)
                || !mapped_ranges
                    .iter()
                    .any(|range| range.contains(&value) && symbol_end <= range.end)
            {
                bail!(
                    "{description} symbol '{expected_name}' is not a defined aligned mapped export"
                );
            }
            if found.replace(value).is_some() {
                bail!("{description} symbol '{expected_name}' is defined more than once");
            }
        }
    }
    found.with_context(|| format!("ELF is missing {description} symbol '{expected_name}'"))
}

fn find_exported_function_offset(elf: &[u8], expected_name: &str) -> Result<u32> {
    find_exported_symbol_offset(elf, expected_name, 2, None, PF_X, "group export")
}

fn find_member_runtime_offset(elf: &[u8]) -> Result<u32> {
    find_exported_symbol_offset(
        elf,
        MEMBER_RUNTIME_SYMBOL,
        1,
        Some(12),
        PF_W,
        "MemberRuntimeV1",
    )
}

/// `Cargo.toml` + `out/package.abi` only (for early validation right after `rust_gen_abi`).
pub fn check_module_abi_only(module_root: PathBuf) -> Result<()> {
    let cargo_toml = module_root.join("Cargo.toml");
    if !cargo_toml.is_file() {
        bail!("missing Cargo.toml at {}", cargo_toml.display());
    }
    let package_name = read_package_name(&cargo_toml)?;
    let abi_path = module_root.join("out").join("package.abi");
    if !abi_path.is_file() {
        bail!("missing ABI file {}", abi_path.display());
    }
    let abi_bytes = fs::read(&abi_path).with_context(|| format!("read {}", abi_path.display()))?;
    let abi_encoding = detect_abi_encoding(&abi_bytes)
        .with_context(|| format!("detect ABI encoding for {}", abi_path.display()))?;
    validate_abi_exactly_one_module(&package_name, &abi_path, abi_encoding, &abi_bytes)?;
    let logic = abi_logic_module_name(abi_encoding, &abi_bytes).with_context(|| {
        format!(
            "logical module name from ABI for workspace member '{}'",
            package_name
        )
    })?;
    validate_package_matches_logic_module(
        &package_name,
        &logic,
        &format!("workspace member '{}'", package_name),
    )?;
    println!(
        "check-module --abi-only ok: {} (member: {}, logical module: '{}')",
        module_root.display(),
        package_name,
        logic
    );
    Ok(())
}

/// Validate one module directory (same rules as `pack` for that member).
///
/// `unit_index` must match the slot when packing the umbrella bundle (first module → 0, second → 1, …)
/// so layout-derived `local_types` get the correct `owner_unit_index`.
pub fn check_module(module_root: PathBuf, unit_index: u32) -> Result<()> {
    let source = discover_module_source(&module_root)?;
    let package_name = source.package_name.clone();
    let validated = build_input_and_logic_name(source, unit_index, 0)
        .with_context(|| format!("validate module root {}", module_root.display()))?;
    println!(
        "check-module ok: {} (member: {}, logical module(s): [{}], unit_index: {})",
        module_root.display(),
        package_name,
        validated.logic_names.join(", "),
        unit_index
    );
    Ok(())
}

pub(crate) fn read_package_name(cargo_toml_path: &Path) -> Result<String> {
    let parsed = load_toml(cargo_toml_path)?;
    parsed
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(|name| name.as_str())
        .map(ToOwned::to_owned)
        .context("missing package.name")
}

fn dependency_declarations_from_toml(
    cargo: &toml::Value,
    cargo_toml_path: &Path,
) -> Result<DependencyDeclarations> {
    let dep_manifest = txplane_build::parse_dependency_manifest_from_toml(
        cargo.as_table().context("Cargo.toml must be a table")?,
        cargo_toml_path,
    )
    .map_err(|e| anyhow!(e))?;

    let mut declarations = DependencyDeclarations::default();
    for entry in dep_manifest.entries {
        match entry.kind {
            txplane_build::DependencyKind::SelfModule => {
                declarations.internal_self.insert(entry.crate_name);
            }
            txplane_build::DependencyKind::Prelinked | txplane_build::DependencyKind::Published => {
                if entry.address[..24].iter().any(|byte| *byte != 0)
                    || u64::from_be_bytes(
                        entry.address[24..]
                            .try_into()
                            .expect("32-byte dependency address"),
                    ) == 0
                {
                    bail!(
                        "{}: dependency '{}' is not a positive sequential u64 PackageId; BPA dependency cells are ledger PackageIds",
                        cargo_toml_path.display(),
                        entry.crate_name
                    );
                }
                declarations
                    .package_dependencies
                    .insert((entry.crate_name, entry.address));
            }
        }
    }
    Ok(declarations)
}

#[cfg(test)]
pub(crate) fn read_immediate_dependencies(cargo_toml_path: &Path) -> Result<Vec<ObjectId>> {
    Ok(
        dependency_declarations_from_toml(&load_toml(cargo_toml_path)?, cargo_toml_path)?
            .package_ids(),
    )
}

pub(crate) fn validate_package_matches_logic_module(
    package_name: &str,
    logic_name: &str,
    context_label: &str,
) -> Result<()> {
    if package_name == logic_name {
        return Ok(());
    }
    // `rust_gen_abi` maps Cargo names into Move identifiers by replacing `-` with `_`.
    if package_name.replace('-', "_") == logic_name.replace('-', "_") {
        return Ok(());
    }
    bail!(
        "BPA rule violation in {}:\n\
         package.name must match the ABI logical module name.\n\
         Found package.name='{}' but ABI logical module name='{}'.\n\
         Rule: one package = one ABI logic module, and they must have the same name \
         (hyphens in Cargo names match underscores in Move module names).",
        context_label,
        package_name,
        logic_name
    );
}

pub(crate) fn validate_internal_self_dependencies_for_bundle(
    current_package_name: &str,
    declarations: &DependencyDeclarations,
    bundle_member_names: &BTreeSet<String>,
    group_import_targets: Option<&BTreeSet<String>>,
) -> Result<()> {
    if declarations.internal_self.contains(current_package_name) {
        bail!(
            "workspace member '{}' cannot declare itself as an internal dependency via \"self\"",
            current_package_name
        );
    }

    for dep_name in &declarations.internal_self {
        if !bundle_member_names.contains(dep_name) {
            bail!(
                "workspace member '{}' declares internal dependency '{}' = \"self\", \
                 but there is no bundle member with package.name='{}'",
                current_package_name,
                dep_name,
                dep_name
            );
        }
    }
    if !declarations.internal_self.is_empty() {
        if let Some(allowed_targets) = group_import_targets {
            if declarations
                .internal_self
                .iter()
                .all(|name| allowed_targets.contains(name))
            {
                return Ok(());
            }
        }
        bail!(
            "workspace member '{}' declares unsupported internal dependencies [{}]. \
             Group calls may use `self` only when every dependency has a matching \
             versioned group_import; Logical Modules must never encode this edge as DT_NEEDED",
            current_package_name,
            declarations
                .internal_self
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    Ok(())
}

pub(crate) fn load_toml(path: &Path) -> Result<toml::Value> {
    let content = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    content
        .parse::<toml::Value>()
        .with_context(|| format!("parse {}", path.display()))
}

// pub(crate) fn parse_object_id_hex(input: &str) -> Result<ObjectId> {
//     let hex = input.strip_prefix("0x").unwrap_or(input);
//     if hex.len() != 64 {
//         bail!("expected 64 hex chars, got {}", hex.len());
//     }

//     let mut out = [0u8; 32];
//     for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
//         out[i] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
//     }
//     Ok(out)
// }

pub(crate) fn detect_abi_encoding(bytes: &[u8]) -> Result<AbiEncoding> {
    decode_abi_modules(bytes)?;
    Ok(AbiEncoding::JsonUtf8)
}

/// Decode the single logical module name from a JSON ABI blob.
fn decode_single_abi_module(abi_bytes: &[u8]) -> Result<AbiModuleView> {
    let mut modules = decode_abi_modules(abi_bytes)?;
    match modules.len() {
        0 => bail!("ABI contains no modules"),
        1 => Ok(modules.remove(0)),
        n => bail!("ABI contains {n} modules; expected exactly 1"),
    }
}

/// The logical module identifier encoded by the JSON ABI's self module handle.
pub(crate) fn abi_logic_module_name(_encoding: AbiEncoding, abi_bytes: &[u8]) -> Result<String> {
    Ok(decode_single_abi_module(abi_bytes)?
        .logic_name()?
        .to_owned())
}

pub(crate) fn abi_module_count(_encoding: AbiEncoding, bytes: &[u8]) -> Result<usize> {
    Ok(decode_abi_modules(bytes)?.len())
}

pub(crate) fn verify_abi_bytes(
    encoding: AbiEncoding,
    bytes: &[u8],
    package_name: &str,
) -> Result<()> {
    let n = abi_module_count(encoding, bytes)?;
    if n == 0 {
        bail!("BPA verify failed: ABI section for '{package_name}' is empty");
    }
    Ok(())
}

pub(crate) fn extract_local_type_declarations(
    yaml_value: &YamlValue,
    owner_unit_index: u32,
    local_package_id: u64,
) -> Result<Vec<TypeDeclaration>> {
    let mapping = yaml_value
        .as_mapping()
        .context("layout YAML top-level must be a mapping")?;
    let mut out = BTreeSet::new();

    for (key, value) in mapping {
        let Some(key_str) = key.as_str() else {
            continue;
        };
        let Some((logic_module_name, datatype_name)) =
            parse_local_type_key(key_str, local_package_id)
        else {
            continue;
        };
        let kind = detect_datatype_kind(value).with_context(|| format!("key {}", key_str))?;
        out.insert(TypeDeclaration {
            owner_unit_index,
            kind,
            logic_module_name,
            datatype_name,
        });
    }

    Ok(out.into_iter().collect())
}

pub(crate) fn encode_layout_msgpack_zlib(yaml_value: &YamlValue) -> Result<Vec<u8>> {
    let msgpack_bytes =
        msgpack_to_vec(yaml_value).context("serialize layout YAML to MessagePack")?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&msgpack_bytes)
        .context("compress layout MessagePack with zlib")?;
    encoder.finish().context("finish zlib stream")
}

pub(crate) fn decode_layout_value(encoding: LayoutEncoding, bytes: &[u8]) -> Result<YamlValue> {
    match encoding {
        LayoutEncoding::MsgpackZlib => {
            let mut decoder = ZlibDecoder::new(bytes);
            let mut decoded = Vec::new();
            decoder
                .read_to_end(&mut decoded)
                .context("zlib decompress layout bytes")?;
            msgpack_from_slice(&decoded).context("decode layout MessagePack payload")
        }
    }
}

pub(crate) fn verify_layout_bytes(encoding: LayoutEncoding, bytes: &[u8]) -> Result<()> {
    decode_layout_value(encoding, bytes).map(|_| ())
}

pub(crate) fn validate_elf_bytes(bytes: &[u8], path: &Path) -> Result<()> {
    if bytes.len() < 52
        || bytes[..4] != [0x7f, b'E', b'L', b'F']
        || bytes[4] != 1
        || bytes[5] != 1
        || bytes[6] != 1
        || u16::from_le_bytes([bytes[16], bytes[17]]) != ET_DYN
        || u16::from_le_bytes([bytes[18], bytes[19]]) != EM_RISCV
    {
        bail!(
            "file {} is not an ELF32 little-endian RISC-V ET_DYN Logical Module",
            path.display()
        );
    }
    Ok(())
}

fn list_strong_undefined_dynamic_symbols(bytes: &[u8]) -> Result<Vec<String>> {
    let section_offset = u32::from_le_bytes(bytes[32..36].try_into().expect("ELF header")) as usize;
    let section_size = u16::from_le_bytes(bytes[46..48].try_into().expect("ELF header")) as usize;
    let section_count = u16::from_le_bytes(bytes[48..50].try_into().expect("ELF header")) as usize;
    if section_count == 0 {
        return Ok(Vec::new());
    }
    if section_size < 40 {
        bail!("ELF section header size is smaller than ELF32 requires");
    }
    let section_at = |index: usize| -> Result<&[u8]> {
        if index >= section_count {
            bail!("ELF section link is outside the section table");
        }
        let start = section_offset
            .checked_add(
                index
                    .checked_mul(section_size)
                    .context("ELF section offset overflows")?,
            )
            .context("ELF section offset overflows")?;
        bytes
            .get(start..start.saturating_add(40))
            .context("ELF section header is truncated")
    };

    let mut undefined = Vec::new();
    for index in 0..section_count {
        let section = section_at(index)?;
        if u32::from_le_bytes(section[4..8].try_into().expect("section type")) != SHT_DYNSYM {
            continue;
        }
        let symbols_offset =
            u32::from_le_bytes(section[16..20].try_into().expect("section offset")) as usize;
        let symbols_size =
            u32::from_le_bytes(section[20..24].try_into().expect("section size")) as usize;
        let strings_index =
            u32::from_le_bytes(section[24..28].try_into().expect("section link")) as usize;
        let entry_size =
            u32::from_le_bytes(section[36..40].try_into().expect("section entry size")) as usize;
        if entry_size < 16 || symbols_size % entry_size != 0 {
            bail!("ELF dynamic symbol table has an invalid entry size");
        }
        let symbols = bytes
            .get(symbols_offset..symbols_offset.saturating_add(symbols_size))
            .context("ELF dynamic symbol table is truncated")?;
        let strings_section = section_at(strings_index)?;
        let strings_offset =
            u32::from_le_bytes(strings_section[16..20].try_into().expect("string offset")) as usize;
        let strings_size =
            u32::from_le_bytes(strings_section[20..24].try_into().expect("string size")) as usize;
        let strings = bytes
            .get(strings_offset..strings_offset.saturating_add(strings_size))
            .context("ELF dynamic string table is truncated")?;

        for symbol in symbols.chunks_exact(entry_size).map(|entry| &entry[..16]) {
            let binding = symbol[12] >> 4;
            let section_index = u16::from_le_bytes(symbol[14..16].try_into().expect("st_shndx"));
            if section_index != 0 || binding == 0 || binding == 2 {
                continue;
            }
            let name_offset = u32::from_le_bytes(symbol[..4].try_into().expect("st_name")) as usize;
            let Some(tail) = strings.get(name_offset..) else {
                bail!("ELF dynamic symbol name is outside the string table");
            };
            let end = tail
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(tail.len());
            let name = std::str::from_utf8(&tail[..end]).context("ELF symbol name is not UTF-8")?;
            if !name.is_empty() {
                undefined.push(name.to_owned());
            }
        }
    }
    undefined.sort();
    undefined.dedup();
    Ok(undefined)
}

// fn hex_nibble(ch: u8) -> Result<u8> {
//     match ch {
//         b'0'..=b'9' => Ok(ch - b'0'),
//         b'a'..=b'f' => Ok(ch - b'a' + 10),
//         b'A'..=b'F' => Ok(ch - b'A' + 10),
//         _ => bail!("invalid hex character '{}'", ch as char),
//     }
// }

fn parse_local_type_key(key: &str, local_package_id: u64) -> Option<(String, String)> {
    let mut parts = key.split("::");
    let address = parts.next()?;
    let logic_module_name = parts.next()?;
    let datatype_name = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !address_matches_package_id(address, local_package_id) {
        return None;
    }
    Some((logic_module_name.to_string(), datatype_name.to_string()))
}

fn address_matches_package_id(address: &str, local_package_id: u64) -> bool {
    let trimmed = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address);
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return false;
    }
    let significant = trimmed.trim_start_matches('0');
    if significant.is_empty() {
        return local_package_id == 0;
    }
    significant.len() <= 16 && u64::from_str_radix(significant, 16).ok() == Some(local_package_id)
}

fn detect_datatype_kind(value: &YamlValue) -> Result<DatatypeKind> {
    let mapping = value
        .as_mapping()
        .context("type declaration value must be a mapping")?;
    let struct_key = YamlValue::String("STRUCT".to_string());
    let enum_key = YamlValue::String("ENUM".to_string());
    let has_struct = mapping.contains_key(&struct_key);
    let has_enum = mapping.contains_key(&enum_key);

    match (has_struct, has_enum) {
        (true, false) => Ok(DatatypeKind::Struct),
        (false, true) => Ok(DatatypeKind::Enum),
        (false, false) => bail!("expected STRUCT or ENUM key"),
        (true, true) => bail!("type declaration cannot contain both STRUCT and ENUM"),
    }
}

/// Compact already validated JSON in place, preserving strings and all tokens.
fn compact_validated_json(bytes: &mut Vec<u8>) {
    let mut in_string = false;
    let mut escaped = false;
    let mut written = 0;
    for index in 0..bytes.len() {
        let byte = bytes[index];
        if !in_string && matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        bytes[written] = byte;
        written += 1;
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        }
    }
    bytes.truncate(written);
}
