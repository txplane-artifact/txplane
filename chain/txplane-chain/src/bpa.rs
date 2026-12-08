//! Reading contract code out of a BPA bundle.
//!
//! A BPA is the container the `TxPlane` contract toolchain emits: one file holding, per
//! module, a Move ABI, a type-layout blob, and the executable image. Only the image is
//! needed to run a contract, so that is all this reads.
//!
//! This deliberately sits beside the chain rather than inside it. The ledger stores plain
//! executables, and adding a container format to `ArtifactFormat` would mean the chain
//! had to agree with an external toolchain about a second encoding. Tools unpack; the
//! chain receives code.

use crate::error::{ChainError, ErrorCode};
use txplane_bpa_reader::reader::read_verified;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use txplane_artifact::{
    CONTRACT_MANIFEST_METADATA_KEY, CONTRACT_MANIFEST_SCHEMA, ContractManifestEnvelopeV1,
    ContractManifestV1,
};

const MAGIC: [u8; 4] = *b"BPA\0";
const HEADER_BYTES: usize = 40;
const PAYLOAD_HEADER_BYTES: usize = 20;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const MEMBER_RUNTIME_SYMBOL: &str = "__txplane_member_runtime_v1";

/// Set when a payload is a reference into the shared-asset table rather than inline
/// bytes. Produced only by `rust_bpa_pack --dedup_assets`.
const FLAG_LAYOUT_IS_REF: u16 = 1 << 0;
const FLAG_ELF_IS_REF: u16 = 1 << 1;

/// One module's executable image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BpaModule {
    pub name: String,
    pub elf: Vec<u8>,
}

/// One fully verified contract member, including deployment projections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBpaModule {
    pub unit_index: u32,
    pub name: String,
    pub content_hash: [u8; 32],
    pub abi: Vec<u8>,
    pub layout: Vec<u8>,
    pub elf: Vec<u8>,
    pub contract_manifest: ContractManifestV1,
    /// Verified external adapter offsets keyed by stable `EntryID`.
    pub entry_offsets: BTreeMap<u32, u32>,
    pub runtime_data_offset: u32,
    pub group_exports: Vec<txplane_abi::suite::stable_v1::trust_group::MemberGroupExportV1>,
}

/// Fully verified package material used by the chain deployment path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBpaPackage {
    pub format_version: u32,
    pub hash: [u8; 32],
    pub dependencies: Vec<u64>,
    pub modules: Vec<VerifiedBpaModule>,
}

#[derive(Deserialize)]
struct AbiMetadataModule {
    #[serde(default)]
    metadata: Vec<AbiMetadataEntry>,
}

#[derive(Deserialize)]
struct AbiMetadataEntry {
    key: Vec<u8>,
    value: Vec<u8>,
}

/// Whether `bytes` looks like a BPA bundle rather than a bare executable.
#[must_use]
pub fn is_bpa(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == MAGIC
}

/// Extracts every module image from a BPA bundle, in directory order.
pub fn read_modules(bytes: &[u8]) -> Result<Vec<BpaModule>, ChainError> {
    let header = Header::parse(bytes)?;
    let mut cursor = Cursor::at(bytes, header.directory_offset);

    let mut entries = Vec::with_capacity(header.module_count);
    for _ in 0..header.module_count {
        // unit_index, then the module name, then where its blob lives.
        cursor.u32()?;
        let name = cursor.string()?;
        let offset = cursor.usize()?;
        let size = cursor.usize()?;
        // The directory records a payload hash. Verifying it would need the packer's
        // exact field ordering, which is not the same as hashing the blob, so this reader
        // skips it rather than implementing a check that could be wrong.
        cursor.skip(32)?;
        entries.push((name, offset, size));
    }

    entries
        .into_iter()
        .map(|(name, offset, size)| {
            let blob = bytes
                .get(offset..offset.saturating_add(size))
                .ok_or_else(|| malformed("module blob runs past the end of the bundle"))?;
            let elf = read_image(blob)?;
            Ok(BpaModule { name, elf })
        })
        .collect()
}

/// Fully verify hashes, entry/runtime anchors and domain-local MemberIndex.
/// BPA UnitIndex identifies a package member, never its position in a Domain.
pub fn read_verified_package(bytes: &[u8]) -> Result<VerifiedBpaPackage, ChainError> {
    let package = read_verified(bytes).map_err(|error| malformed(error.to_string()))?;
    let dependencies = package
        .dependencies
        .iter()
        .map(decode_package_id)
        .collect::<Result<Vec<_>, _>>()?;
    let mut modules = package
        .members
        .into_iter()
        .map(|member| {
            let contract_manifest = parse_contract_manifest(
                &member.abi_bytes,
                member.unit_index,
                &member.package_name,
            )?;
            Ok(VerifiedBpaModule {
                unit_index: member.unit_index,
                name: member.package_name,
                content_hash: member.content_hash,
                abi: member.abi_bytes,
                layout: member.layout_bytes,
                elf: member.elf_bytes,
                contract_manifest,
                entry_offsets: BTreeMap::new(),
                runtime_data_offset: 0,
                group_exports: Vec::new(),
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    validate_package(&modules)?;
    let mut domain_sizes = BTreeMap::<u32, usize>::new();
    for module in &modules {
        *domain_sizes
            .entry(module.contract_manifest.domain_id)
            .or_default() += 1;
    }
    for module in &mut modules {
        let manifest = &module.contract_manifest;
        module.entry_offsets = manifest
            .entries
            .iter()
            .map(|entry| {
                Ok((
                    entry.entry_id,
                    find_exported_symbol_offset(
                        &module.elf,
                        &module.name,
                        &entry.rva_symbol,
                        2,
                        None,
                        PF_X,
                        "external entry",
                    )?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, ChainError>>()?;
        let is_t6 = domain_sizes[&manifest.domain_id] > 1
            || !manifest.group_imports.is_empty()
            || !manifest.group_exports.is_empty();
        // Every stable member publishes MemberRuntime, including singleton
        // domains. Keep verified metadata complete for every producer.
        module.runtime_data_offset = find_member_runtime_offset(&module.elf, &module.name)?;
        if !is_t6 {
            continue;
        }
        module.group_exports = manifest
            .group_exports
            .iter()
            .map(|export| {
                Ok(
                    txplane_abi::suite::stable_v1::trust_group::MemberGroupExportV1 {
                        group_export_id: export.group_export_id,
                        group_entry_offset: find_exported_function_offset(
                            &module.elf,
                            &module.name,
                            &export.rva_symbol,
                        )?,
                    },
                )
            })
            .collect::<Result<Vec<_>, ChainError>>()?;
        let code_size = executable_extent(&module.elf, &module.name)?;
        txplane_abi::suite::stable_v1::trust_group::validate_group_exports(
            &module.group_exports,
            code_size,
        )
        .map_err(|error| {
            malformed(format!(
                "BPA member '{}' has invalid group exports: {error:?}",
                module.name
            ))
        })?;
    }
    Ok(VerifiedBpaPackage {
        format_version: package.format_version,
        hash: package.hash,
        dependencies,
        modules,
    })
}

fn decode_package_id(cell: &[u8; 32]) -> Result<u64, ChainError> {
    if cell[..24].iter().any(|byte| *byte != 0) {
        return Err(malformed(
            "BPA dependency is not a sequential 64-bit PackageId",
        ));
    }
    let id = u64::from_be_bytes(cell[24..].try_into().expect("8-byte package id"));
    if id == 0 {
        return Err(malformed("BPA dependency PackageId cannot be zero"));
    }
    Ok(id)
}

fn parse_contract_manifest(
    abi: &[u8],
    unit_index: u32,
    member_name: &str,
) -> Result<ContractManifestV1, ChainError> {
    let modules: Vec<AbiMetadataModule> =
        serde_json::from_slice(abi).map_err(|error| malformed(error.to_string()))?;
    if modules.len() != 1 {
        return Err(malformed(format!(
            "BPA member '{member_name}' must contain exactly one ABI module"
        )));
    }
    let payloads = modules[0]
        .metadata
        .iter()
        .filter(|entry| entry.key == CONTRACT_MANIFEST_METADATA_KEY)
        .collect::<Vec<_>>();
    if payloads.len() != 1 {
        return Err(malformed(format!(
            "BPA member '{member_name}' must contain exactly one contract manifest"
        )));
    }
    let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&payloads[0].value)
        .map_err(|error| malformed(format!("invalid contract manifest: {error}")))?;
    if envelope.schema != CONTRACT_MANIFEST_SCHEMA
        || envelope.manifest.schema != CONTRACT_MANIFEST_SCHEMA
        || envelope.package != member_name
        || envelope.manifest.member != member_name
    {
        return Err(malformed(format!(
            "BPA member '{member_name}' contract manifest identity does not match its directory entry"
        )));
    }
    let _ = unit_index;
    Ok(envelope.manifest)
}

fn validate_package(modules: &[VerifiedBpaModule]) -> Result<(), ChainError> {
    if modules.is_empty() {
        return Err(malformed("BPA package contains no contract members"));
    }
    let mut names = BTreeMap::new();
    let mut domains = BTreeMap::<u32, Vec<&VerifiedBpaModule>>::new();
    for (expected_index, module) in modules.iter().enumerate() {
        if module.unit_index != expected_index as u32 {
            return Err(malformed(
                "BPA member indices must be dense and ordered from zero",
            ));
        }
        if module.layout.is_empty() {
            return Err(malformed(format!(
                "BPA member '{}' has an empty layout",
                module.name
            )));
        }
        if names.insert(module.name.as_str(), module).is_some() {
            return Err(malformed("BPA member names must be unique"));
        }
        if module.contract_manifest.domain_id == 0 {
            return Err(malformed("BPA protection domain id cannot be zero"));
        }
        domains
            .entry(module.contract_manifest.domain_id)
            .or_default()
            .push(module);
        let entry_ids = module
            .contract_manifest
            .entries
            .iter()
            .map(|entry| entry.entry_id)
            .collect::<BTreeSet<_>>();
        if entry_ids.len() != module.contract_manifest.entries.len()
            || entry_ids.iter().copied().ne(0..entry_ids.len() as u32)
        {
            return Err(malformed(format!(
                "BPA member '{}' EntryIDs must be dense from zero",
                module.name
            )));
        }
    }

    for members in domains.values_mut() {
        members.sort_by_key(|module| module.contract_manifest.member_index);
        if members.iter().enumerate().any(|(index, module)| {
            usize::try_from(module.contract_manifest.member_index).ok() != Some(index)
        }) {
            return Err(malformed(
                "BPA domain MemberIndex values must be dense from zero",
            ));
        }
        if members.len() == 1 && !members[0].contract_manifest.group_imports.is_empty() {
            return Err(malformed(
                "a single-member domain cannot declare T6 group imports",
            ));
        }
    }

    for module in modules {
        for dependency in &module.contract_manifest.dependencies {
            if dependency == &module.name || !names.contains_key(dependency.as_str()) {
                return Err(malformed(format!(
                    "BPA member '{}' names invalid dependency '{dependency}'",
                    module.name
                )));
            }
        }
        for e in &module.contract_manifest.group_exports {txplane_artifact::validate_group_signature(e.abi_version,&e.parameters,&e.returns).map_err(malformed)?;}
        for e in &module.contract_manifest.group_imports {txplane_artifact::validate_group_signature(e.abi_version,&e.parameters,&e.returns).map_err(malformed)?;}
        let export_ids = module
            .contract_manifest
            .group_exports
            .iter()
            .map(|export| export.group_export_id)
            .collect::<BTreeSet<_>>();
        if export_ids.len() != module.contract_manifest.group_exports.len()
            || export_ids.iter().copied().ne(0..export_ids.len() as u32)
        {
            return Err(malformed(format!(
                "BPA member '{}' GroupExportIDs must be dense from zero",
                module.name
            )));
        }
        for (expected, import) in module.contract_manifest.group_imports.iter().enumerate() {
            if import.import_id != expected as u32 {
                return Err(malformed(format!(
                    "BPA member '{}' group ImportIDs must be dense from zero",
                    module.name
                )));
            }
            let target = names.get(import.target_member.as_str()).ok_or_else(|| {
                malformed(format!(
                    "BPA member '{}' group import {} names missing target '{}'",
                    module.name, import.import_id, import.target_member
                ))
            })?;
            if target.contract_manifest.domain_id != module.contract_manifest.domain_id {
                return Err(malformed(format!(
                    "BPA member '{}' group import {} crosses protection domains",
                    module.name, import.import_id
                )));
            }
            let export = target
                .contract_manifest
                .group_exports
                .iter()
                .find(|export| export.group_export_id == import.group_export_id)
                .ok_or_else(|| malformed("group import target export does not exist"))?;
            if export.abi_version != import.abi_version || export.parameters != import.parameters || export.returns != import.returns {
                return Err(malformed(format!(
                    "BPA member '{}' group import {} ABI does not match its target export",
                    module.name, import.import_id
                )));
            }
        }
        for (expected, import) in module.contract_manifest.call_imports.iter().enumerate() {
            if import.import_id != expected as u32 {
                return Err(malformed(format!(
                    "BPA member '{}' CallImportIDs must be dense from zero",
                    module.name
                )));
            }
            let target_name = import
                .target_contract
                .strip_prefix("self::")
                .ok_or_else(|| malformed("CallImport target must use self::<member>"))?;
            let target = names.get(target_name).ok_or_else(|| {
                malformed(format!(
                    "BPA member '{}' CallImport {} names missing target '{target_name}'",
                    module.name, import.import_id
                ))
            })?;
            if target.contract_manifest.domain_id == module.contract_manifest.domain_id {
                return Err(malformed(format!(
                    "BPA member '{}' CallImport {} must cross protection domains",
                    module.name, import.import_id
                )));
            }
            let target_entry = target
                .contract_manifest
                .entries
                .iter()
                .find(|entry| entry.entry_id == import.target_entry_id)
                .ok_or_else(|| malformed("CallImport target EntryID does not exist"))?;
            let slots_match = target_entry.object_slots == import.object_slots
                || ((!module.contract_manifest.object_type_imports.is_empty()
                    || !target.contract_manifest.object_type_imports.is_empty())
                    && target_entry.object_slots.len() == import.object_slots.len()
                    && target_entry.object_slots.iter().zip(&import.object_slots).all(|(a, b)| {
                        let mut a = a.clone();
                        a.object_type_id = b.object_type_id;
                        a == *b
                    }));
            if target_entry.parameters != import.parameters
                || target_entry.returns != import.returns
                || !slots_match
            {
                return Err(malformed(format!(
                    "BPA member '{}' CallImport {} ABI does not match its target entry",
                    module.name, import.import_id
                )));
            }
        }
    }
    Ok(())
}

/// Compare type identities after deployment has resolved local aliases.
pub(crate) fn validate_resolved_package(modules: &[VerifiedBpaModule]) -> Result<(), ChainError> {
    for module in modules {
        for import in &module.contract_manifest.call_imports {
            let name = import.target_contract.strip_prefix("self::")
                .ok_or_else(|| malformed("CallImport requires a package-local target"))?;
            let target = modules.iter().find(|m| m.name == name)
                .and_then(|m| m.contract_manifest.entries.iter().find(|e| e.entry_id == import.target_entry_id))
                .ok_or_else(|| malformed("resolved CallImport target missing"))?;
            if target.object_slots != import.object_slots {
                return Err(malformed("CallImport object types differ after deployment binding"));
            }
        }
    }
    Ok(())
}

pub(crate) fn bind_type_cell(elf: &mut [u8], member: &str, local: u32, id: u32) -> Result<(), ChainError> {
    let symbol = format!("__txplane_object_type_{local}");
    let address = find_exported_symbol_offset(elf, member, &symbol, 1, Some(4), 4, "object type")?;
    let ph = read_u32_at(elf, 28, member)? as usize;
    let size = usize::from(read_u16_at(elf, 42, member)?);
    let count = usize::from(read_u16_at(elf, 44, member)?);
    for index in 0..count {
        let at = ph.checked_add(index.checked_mul(size).ok_or_else(|| malformed("type cell header overflow"))?)
            .ok_or_else(|| malformed("type cell header overflow"))?;
        let header = elf.get(at..at.saturating_add(32)).ok_or_else(|| malformed("truncated type cell header"))?;
        let word = |offset| u32::from_le_bytes(header[offset..offset+4].try_into().unwrap());
        let (kind, offset, base, filesz, flags) = (word(0), word(4), word(8), word(16), word(24));
        if kind != PT_LOAD || address < base { continue; }
        let delta = address - base;
        if delta.checked_add(4).is_none_or(|end| end > filesz) { continue; }
        if flags != 4 { return Err(malformed("type binding must be in a read-only, non-executable segment")); }
        let offset = offset.checked_add(delta).ok_or_else(|| malformed("type cell offset overflow"))? as usize;
        let cell = elf.get_mut(offset..offset.saturating_add(4)).ok_or_else(|| malformed("truncated type cell"))?;
        if cell != local.to_le_bytes() { return Err(malformed("type binding cell does not contain its declared local ID")); }
        cell.copy_from_slice(&id.to_le_bytes());
        return Ok(());
    }
    Err(malformed("object type cell is not file-backed"))
}

pub(crate) fn bind_optional_type_cell(elf: &mut [u8], member: &str, local: u32, id: u32) -> Result<(), ChainError> {
    match bind_type_cell(elf, member, local, id) {
        Err(error) if error.message == format!("{member} ELF is missing object type symbol __txplane_object_type_{local}") => Ok(()),
        result => result,
    }
}

fn find_exported_symbol_offset(
    elf: &[u8],
    member: &str,
    expected_name: &str,
    expected_type: u8,
    expected_size: Option<u32>,
    required_segment_flag: u32,
    description: &str,
) -> Result<u32, ChainError> {
    let program_offset = usize::try_from(read_u32_at(elf, 28, member)?)
        .map_err(|_| malformed(format!("{member} program header offset overflows")))?;
    let program_size = usize::from(read_u16_at(elf, 42, member)?);
    let program_count = usize::from(read_u16_at(elf, 44, member)?);
    if program_size < 32 {
        return Err(malformed(format!(
            "{member} ELF program header is smaller than ELF32 requires"
        )));
    }
    let mut mapped_ranges = Vec::new();
    for index in 0..program_count {
        let start =
            program_offset
                .checked_add(index.checked_mul(program_size).ok_or_else(|| {
                    malformed(format!("{member} program header offset overflows"))
                })?)
                .ok_or_else(|| malformed(format!("{member} program header offset overflows")))?;
        let header = elf
            .get(start..start.saturating_add(32))
            .ok_or_else(|| malformed(format!("{member} program header is truncated")))?;
        let kind = u32::from_le_bytes(header[0..4].try_into().expect("p_type"));
        let flags = u32::from_le_bytes(header[24..28].try_into().expect("p_flags"));
        if kind == PT_LOAD && flags & required_segment_flag != 0 {
            let base = u32::from_le_bytes(header[8..12].try_into().expect("p_vaddr"));
            let size = u32::from_le_bytes(header[20..24].try_into().expect("p_memsz"));
            let end = base
                .checked_add(size)
                .ok_or_else(|| malformed(format!("{member} PT_LOAD range overflows")))?;
            mapped_ranges.push(base..end);
        }
    }

    let section_offset = usize::try_from(read_u32_at(elf, 32, member)?)
        .map_err(|_| malformed(format!("{member} ELF section table offset overflows")))?;
    let section_size = usize::from(read_u16_at(elf, 46, member)?);
    let section_count = usize::from(read_u16_at(elf, 48, member)?);
    if section_size < 40 {
        return Err(malformed(format!(
            "{member} ELF section header is smaller than ELF32 requires"
        )));
    }
    let section_at = |index: usize| -> Result<&[u8], ChainError> {
        if index >= section_count {
            return Err(malformed(format!(
                "{member} ELF section link is outside the section table"
            )));
        }
        let start = section_offset
            .checked_add(
                index
                    .checked_mul(section_size)
                    .ok_or_else(|| malformed(format!("{member} ELF section offset overflows")))?,
            )
            .ok_or_else(|| malformed(format!("{member} ELF section offset overflows")))?;
        elf.get(start..start.saturating_add(40))
            .ok_or_else(|| malformed(format!("{member} ELF section header is truncated")))
    };

    let mut found = None;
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
            u32::from_le_bytes(section[36..40].try_into().expect("entry size")) as usize;
        if entry_size < 16 || symbols_size % entry_size != 0 {
            return Err(malformed(format!(
                "{member} ELF dynamic symbol table is malformed"
            )));
        }
        let symbols = elf
            .get(symbols_offset..symbols_offset.saturating_add(symbols_size))
            .ok_or_else(|| malformed(format!("{member} ELF dynamic symbols are truncated")))?;
        let strings_section = section_at(strings_index)?;
        let strings_offset =
            u32::from_le_bytes(strings_section[16..20].try_into().expect("string offset")) as usize;
        let strings_size =
            u32::from_le_bytes(strings_section[20..24].try_into().expect("string size")) as usize;
        let strings = elf
            .get(strings_offset..strings_offset.saturating_add(strings_size))
            .ok_or_else(|| malformed(format!("{member} ELF dynamic strings are truncated")))?;

        for symbol in symbols.chunks_exact(entry_size).map(|entry| &entry[..16]) {
            let name_offset = u32::from_le_bytes(symbol[..4].try_into().expect("st_name")) as usize;
            let Some(tail) = strings.get(name_offset..) else {
                continue;
            };
            let name_end = tail
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(tail.len());
            if tail.get(..name_end) != Some(expected_name.as_bytes()) {
                continue;
            }
            let binding = symbol[12] >> 4;
            let symbol_type = symbol[12] & 0xf;
            let target_section = usize::from(u16::from_le_bytes(
                symbol[14..16].try_into().expect("st_shndx"),
            ));
            if binding != 1 || symbol_type != expected_type || target_section == 0 {
                return Err(malformed(format!(
                    "{member} {description} symbol {expected_name} has an invalid definition"
                )));
            }
            let value = u32::from_le_bytes(symbol[4..8].try_into().expect("st_value"));
            let size = u32::from_le_bytes(symbol[8..12].try_into().expect("st_size"));
            let required_extent = expected_size.unwrap_or(1);
            let end = value.checked_add(required_extent).ok_or_else(|| {
                malformed(format!("{member} {description} symbol range overflows"))
            })?;
            if !mapped_ranges
                .iter()
                .any(|range| range.contains(&value) && end <= range.end)
                || value % 4 != 0
                || expected_size.is_some_and(|expected| size != expected)
            {
                return Err(malformed(format!(
                    "{member} {description} symbol {expected_name} is not an aligned mapped offset"
                )));
            }
            if found.replace(value).is_some() {
                return Err(malformed(format!(
                    "{member} ELF defines {description} symbol {expected_name} more than once"
                )));
            }
        }
    }
    found.ok_or_else(|| {
        malformed(format!(
            "{member} ELF is missing {description} symbol {expected_name}"
        ))
    })
}

fn find_exported_function_offset(
    elf: &[u8],
    member: &str,
    expected_name: &str,
) -> Result<u32, ChainError> {
    find_exported_symbol_offset(elf, member, expected_name, 2, None, PF_X, "group export")
}

pub(crate) fn find_member_runtime_offset(elf: &[u8], member: &str) -> Result<u32, ChainError> {
    find_exported_symbol_offset(
        elf,
        member,
        MEMBER_RUNTIME_SYMBOL,
        1,
        Some(txplane_abi::suite::stable_v1::trust_group::MemberRuntimeV1::BYTE_LEN as u32),
        PF_W,
        "MemberRuntimeV1",
    )
}

fn executable_extent(elf: &[u8], member: &str) -> Result<u32, ChainError> {
    let program_offset = usize::try_from(read_u32_at(elf, 28, member)?)
        .map_err(|_| malformed(format!("{member} program header offset overflows")))?;
    let program_size = usize::from(read_u16_at(elf, 42, member)?);
    let program_count = usize::from(read_u16_at(elf, 44, member)?);
    let mut extent = 0u32;
    for index in 0..program_count {
        let start =
            program_offset
                .checked_add(index.checked_mul(program_size).ok_or_else(|| {
                    malformed(format!("{member} program header offset overflows"))
                })?)
                .ok_or_else(|| malformed(format!("{member} program header offset overflows")))?;
        let header = elf
            .get(start..start.saturating_add(32))
            .ok_or_else(|| malformed(format!("{member} program header is truncated")))?;
        let kind = u32::from_le_bytes(header[0..4].try_into().expect("p_type"));
        let flags = u32::from_le_bytes(header[24..28].try_into().expect("p_flags"));
        if kind == PT_LOAD && flags & PF_X != 0 {
            let base = u32::from_le_bytes(header[8..12].try_into().expect("p_vaddr"));
            let size = u32::from_le_bytes(header[20..24].try_into().expect("p_memsz"));
            extent = extent.max(base.checked_add(size).ok_or_else(|| {
                malformed(format!("{member} executable segment range overflows"))
            })?);
        }
    }
    (extent != 0)
        .then_some(extent)
        .ok_or_else(|| malformed(format!("{member} has no executable segment")))
}

fn read_u16_at(bytes: &[u8], offset: usize, member: &str) -> Result<u16, ChainError> {
    bytes
        .get(offset..offset.saturating_add(2))
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| malformed(format!("{member} ELF field is truncated")))
}

fn read_u32_at(bytes: &[u8], offset: usize, member: &str) -> Result<u32, ChainError> {
    bytes
        .get(offset..offset.saturating_add(4))
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| malformed(format!("{member} ELF field is truncated")))
}

/// Extracts the single module's image, rejecting a bundle that holds several.
///
/// Deployment publishes one artifact under one identifier, so a bundle with more than one
/// module is ambiguous rather than merely unsupported.
pub fn read_single_module(bytes: &[u8]) -> Result<BpaModule, ChainError> {
    let mut modules = read_modules(bytes)?;
    if modules.len() != 1 {
        return Err(malformed(format!(
            "expected exactly one module in the bundle, found {}",
            modules.len()
        )));
    }
    Ok(modules.remove(0))
}

/// Returns the contract image from either a BPA bundle or a bare executable.
pub fn read_image_from_artifact(bytes: &[u8]) -> Result<Vec<u8>, ChainError> {
    if is_bpa(bytes) {
        return Ok(read_single_module(bytes)?.elf);
    }
    Ok(bytes.to_vec())
}

struct Header {
    directory_offset: usize,
    module_count: usize,
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, ChainError> {
        if bytes.len() < HEADER_BYTES {
            return Err(malformed("bundle is shorter than its header"));
        }
        if bytes[0..4] != MAGIC {
            return Err(malformed("missing BPA magic"));
        }
        let mut cursor = Cursor::at(bytes, 4);
        let version = cursor.u32()?;
        if version != 1 {
            return Err(malformed(format!(
                "unsupported bundle version {version}; this reader handles version 1"
            )));
        }
        if cursor.usize()? != HEADER_BYTES {
            return Err(malformed("unexpected header size"));
        }
        cursor.u32()?; // dependency_count
        cursor.u32()?; // type_count
        let module_count = cursor.usize()?;
        cursor.u32()?; // dependency_offset
        cursor.u32()?; // type_offset
        let directory_offset = cursor.usize()?;

        if directory_offset > bytes.len() {
            return Err(malformed(
                "module directory starts past the end of the file",
            ));
        }
        Ok(Self {
            directory_offset,
            module_count,
        })
    }
}

fn read_image(blob: &[u8]) -> Result<Vec<u8>, ChainError> {
    if blob.len() < PAYLOAD_HEADER_BYTES {
        return Err(malformed("module blob is shorter than its payload header"));
    }
    let mut cursor = Cursor::at(blob, 4); // skip unit_index
    cursor.skip(2)?; // abi_encoding, layout_encoding
    let flags = cursor.u16()?;
    if flags & (FLAG_LAYOUT_IS_REF | FLAG_ELF_IS_REF) != 0 {
        return Err(malformed(
            "bundle uses shared assets; repack without --dedup_assets",
        ));
    }
    let abi_len = cursor.usize()?;
    let layout_len = cursor.usize()?;
    let elf_len = cursor.usize()?;

    // The three payloads follow the header back to back, in this order.
    let start = PAYLOAD_HEADER_BYTES
        .checked_add(abi_len)
        .and_then(|value| value.checked_add(layout_len))
        .ok_or_else(|| malformed("payload lengths overflow"))?;
    let end = start
        .checked_add(elf_len)
        .ok_or_else(|| malformed("payload lengths overflow"))?;
    blob.get(start..end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| malformed("module image runs past the end of its blob"))
}

/// A little-endian reader. The bundle format is little-endian throughout, unlike the
/// chain's own big-endian wire format.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn at(bytes: &'a [u8], offset: usize) -> Self {
        Self { bytes, offset }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ChainError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| malformed("bundle offset overflow"))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| malformed("bundle is truncated"))?;
        self.offset = end;
        Ok(value)
    }

    fn skip(&mut self, len: usize) -> Result<(), ChainError> {
        self.take(len).map(|_| ())
    }

    fn u16(&mut self) -> Result<u16, ChainError> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| malformed("invalid u16"))?,
        ))
    }

    fn u32(&mut self) -> Result<u32, ChainError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| malformed("invalid u32"))?,
        ))
    }

    fn usize(&mut self) -> Result<usize, ChainError> {
        usize::try_from(self.u32()?).map_err(|_| malformed("length exceeds this platform"))
    }

    fn string(&mut self) -> Result<String, ChainError> {
        let len = self.usize()?;
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| malformed("module name is not valid UTF-8"))
    }
}

fn malformed(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::InvalidTransaction, message)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn type_cell_elf(local: u32) -> Vec<u8> {
        let mut elf = vec![0; 0x300];
        fn word(elf: &mut [u8], at: usize, n: u32) { elf[at..at+4].copy_from_slice(&n.to_le_bytes()); }
        word(&mut elf, 28, 52);
        word(&mut elf, 32, 0x180);
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf[48..50].copy_from_slice(&4u16.to_le_bytes());
        for (offset, n) in [(0, PT_LOAD), (4, 0x80), (8, 0x1000), (16, 4), (20, 4), (24, 4)] {
            word(&mut elf, 52+offset, n);
        }
        word(&mut elf, 0x80, local);
        let symbol = 0x100;
        for (offset, n) in [(0, 1), (4, 0x1000), (8, 4)] { word(&mut elf, symbol+offset, n); }
        elf[symbol+12] = 0x11;
        elf[symbol+14] = 1;
        let name = format!("\0__txplane_object_type_{local}\0");
        elf[0x120..0x120+name.len()].copy_from_slice(name.as_bytes());
        let table = 0x180+80;
        for (offset, n) in [(4, SHT_DYNSYM), (16, 0x100), (20, 16), (24, 3), (36, 16)] { word(&mut elf, table+offset, n); }
        word(&mut elf, 0x180+120+16, 0x120);
        word(&mut elf, 0x180+120+20, name.len() as u32);
        elf
    }

    #[test]
    fn deployment_binds_only_the_named_readonly_type_cell() {
        let mut elf = type_cell_elf(7);
        let before = elf.clone();
        bind_type_cell(&mut elf, "A", 7, 0x8000_0000).unwrap();
        assert_eq!(&elf[0x80..0x84], &0x8000_0000u32.to_le_bytes());
        assert_eq!(&elf[..0x80], &before[..0x80]);
        assert_eq!(&elf[0x84..], &before[0x84..]);
        assert!(bind_type_cell(&mut elf, "A", 7, 0x8000_0001).is_err());
    }

    #[test]
    fn missing_writable_or_executable_type_cells_are_rejected() {
        assert!(bind_type_cell(&mut type_cell_elf(7), "A", 8, 99).is_err());
        for flags in [5u32, 6, 7] {
            let mut elf = type_cell_elf(7);
            elf[76..80].copy_from_slice(&flags.to_le_bytes());
            let before = elf.clone();
            assert!(bind_type_cell(&mut elf, "A", 7, 99).is_err());
            assert_eq!(elf, before);
        }
    }

    #[test]
    fn suite5_member_indices_are_domain_local_without_changing_old_packages() {
        let mut modules: Vec<_> = (0..2)
            .map(|unit_index| VerifiedBpaModule {
                unit_index,
                name: format!("member_{unit_index}"),
                content_hash: [0; 32],
                abi: vec![],
                layout: vec![1],
                elf: vec![],
                contract_manifest: ContractManifestV1 {
                    domain_id: unit_index + 1,
                    member_index: 0,
                    ..Default::default()
                },
                entry_offsets: BTreeMap::new(),
                runtime_data_offset: 0,
                group_exports: vec![],
            })
            .collect();
        assert!(validate_package(&modules).is_ok());
        modules[1].contract_manifest.member_index = 1;
        assert!(validate_package(&modules).is_err());
        modules[1].contract_manifest.domain_id = 1;
        assert!(validate_package(&modules).is_ok());
        modules[1].contract_manifest.member_index = 0;
        assert!(validate_package(&modules).is_err());
    }

    #[test]
    fn trust_group_package_rejects_package_index_for_isolated_member() {
        let mut modules: Vec<_> = (0..3)
            .map(|unit_index| VerifiedBpaModule {
                unit_index,
                name: format!("member_{unit_index}"),
                content_hash: [0; 32],
                abi: vec![],
                layout: vec![1],
                elf: vec![],
                contract_manifest: ContractManifestV1 {
                    domain_id: if unit_index < 2 { 1 } else { 2 },
                    member_index: if unit_index < 2 { unit_index } else { 0 },
                    ..Default::default()
                },
                entry_offsets: BTreeMap::new(),
                runtime_data_offset: 0,
                group_exports: vec![],
            })
            .collect();
        assert!(validate_package(&modules).is_ok());
        modules[2].contract_manifest.member_index = 2;
        assert!(validate_package(&modules).is_err());
        modules[2].contract_manifest.member_index = 1;
        assert!(validate_package(&modules).is_err());
        modules[2].contract_manifest.member_index = 0;
        assert!(validate_package(&modules).is_ok());
        // Stable V1 never admits the legacy package-index alternative.
        modules[2].contract_manifest.member_index = 2;
        assert!(validate_package(&modules).is_err());
    }

    #[test]
    fn reads_the_contract_image_from_a_real_bundle() {
        let module = read_single_module(crate::test_fixtures::fib_bundle()).expect("bundle parses");
        assert_eq!(module.name, "fib");
        assert_eq!(&module.elf[0..4], b"\x7fELF");
        // ELF32, little-endian, RISC-V.
        assert_eq!(module.elf[4], 1);
        assert_eq!(module.elf[5], 1);
        assert_eq!(u16::from_le_bytes([module.elf[18], module.elf[19]]), 0xF3);
    }

    #[test]
    fn a_bare_elf_passes_through_unchanged() {
        let elf = read_image_from_artifact(crate::test_fixtures::fib_bundle()).expect("bundle parses");
        let again = read_image_from_artifact(&elf).expect("bare image passes through");
        assert_eq!(elf, again);
        assert!(!is_bpa(&elf));
    }

    #[test]
    fn rejects_input_that_is_not_a_bundle() {
        assert!(read_modules(b"not a bundle at all, but long enough to hold a header___").is_err());
        assert!(read_modules(b"BPA\0short").is_err());
    }
}
