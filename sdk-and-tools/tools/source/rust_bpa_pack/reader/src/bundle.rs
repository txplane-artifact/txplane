use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::artifacts::{
    abi_module_count, collect_abi_logic_module_names, decode_layout_value, derive_link_binding_report,
    read_group_interface, validate_elf_bytes, validate_entry_points, validate_package_matches_logic_module,
    verify_abi_bytes, verify_layout_bytes,
};
use crate::codec::{
    format_hex, print_header, read_header, read_module_entry, read_module_payload_header,
    read_type_decl, validate_header, write_module_payload_header,
};
use crate::format::{
    BuiltModuleBlob, BundleView, Hash256, ModuleBuildInput, ModuleEntry, ModulePayloadHeader,
    ASSET_KIND_ELF, ASSET_KIND_LAYOUT, BPA_VERSION_V2, MODULE_PAYLOAD_ELF_REF,
    MODULE_PAYLOAD_HEADER_SIZE, MODULE_PAYLOAD_LAYOUT_REF,
};

pub(crate) const ASSET_TABLE_MAGIC: [u8; 4] = *b"AST2";

#[derive(Debug, Clone)]
pub(crate) struct SharedAsset {
    kind: u8,
    bytes: Vec<u8>,
}

pub(crate) fn hash_bytes(bytes: &[u8]) -> Hash256 {
    Sha256::digest(bytes).into()
}

pub(crate) fn verify(input: PathBuf) -> Result<()> {
    let bytes = fs::read(&input).with_context(|| format!("read {}", input.display()))?;
    let view = read_bundle(&bytes)?;
    verify_bundle(&view, &bytes)?;

    println!("verify ok: {}", input.display());
    print_header(&view.header);
    println!("dependencies: {}", view.dependencies.len());
    println!("local types: {}", view.local_types.len());
    println!("modules: {}", view.modules.len());
    Ok(())
}

pub(crate) fn show_header(input: PathBuf) -> Result<()> {
    let bytes = fs::read(&input).with_context(|| format!("read {}", input.display()))?;
    let mut cursor = Cursor::new(bytes.as_slice());
    let header = read_header(&mut cursor)?;
    validate_header(&header, bytes.len())?;
    print_header(&header);
    Ok(())
}

pub(crate) fn list_bundle(input: PathBuf) -> Result<()> {
    let bytes = fs::read(&input).with_context(|| format!("read {}", input.display()))?;
    let view = read_bundle(&bytes)?;

    print_header(&view.header);
    println!("immediate_dependencies:");
    if view.dependencies.is_empty() {
        println!("  (none)");
    } else {
        for dep in &view.dependencies {
            println!("  {}", format_hex(dep));
        }
    }

    println!("local_type_definitions:");
    if view.local_types.is_empty() {
        println!("  (none)");
    } else {
        for ty in &view.local_types {
            println!(
                "  unit={} {} {}::{}",
                ty.owner_unit_index,
                ty.kind.as_str(),
                ty.logic_module_name,
                ty.datatype_name
            );
        }
    }

    println!("modules:");
    println!("  (member = Cargo package name; logical = ABI logical module name)");
    let shared_assets = read_shared_assets(&view, &bytes)?;
    for entry in &view.modules {
        let (payload, abi_bytes, layout_bytes, elf_bytes) =
            resolve_module_payload(&bytes, entry, view.header.version, &shared_assets)?;
        let logic_names = collect_abi_logic_module_names(payload.abi_encoding, &abi_bytes)
            .with_context(|| {
                format!(
                    "logical module names from ABI for bundle member '{}'",
                    entry.module_name
                )
            })?;
        let logic_name = if logic_names.len() == 1 {
            logic_names[0].clone()
        } else {
            format!("{} (+{} modules)", entry.module_name, logic_names.len())
        };
        let end_offset = entry
            .offset
            .checked_add(entry.size)
            .ok_or_else(|| anyhow!("module {} overflows offset+size", entry.module_name))?;
        let abi_modules = abi_module_count(payload.abi_encoding, &abi_bytes)?;
        let layout_value = decode_layout_value(payload.layout_encoding, &layout_bytes)?;
        let layout_entries = layout_value.as_mapping().map_or(0, |mapping| mapping.len());
        let module_types: Vec<_> = view
            .local_types
            .iter()
            .filter(|ty| ty.owner_unit_index == entry.unit_index)
            .collect();

        println!(
            "  [{}] member={} logical={}",
            entry.unit_index, entry.module_name, logic_name
        );
        println!(
            "    offsets: start={} end={} size={}",
            entry.offset, end_offset, entry.size
        );
        println!("    hash: {}", format_hex(&entry.hash));
        println!(
            "    abi: encoding={} len={} compiled_modules={}",
            payload.abi_encoding.as_str(),
            abi_bytes.len(),
            abi_modules
        );
        println!(
            "    layout: encoding={} len={} top_level_entries={}",
            payload.layout_encoding.as_str(),
            layout_bytes.len(),
            layout_entries
        );
        println!("    elf: len={}", elf_bytes.len());
        if module_types.is_empty() {
            println!("    local_types: (none)");
        } else {
            println!("    local_types ({}):", module_types.len());
            for ty in module_types {
                println!(
                    "      - {} {}::{}",
                    ty.kind.as_str(),
                    ty.logic_module_name,
                    ty.datatype_name
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn read_bundle(bytes: &[u8]) -> Result<BundleView> {
    let mut cursor = Cursor::new(bytes);
    let header = read_header(&mut cursor)?;
    validate_header(&header, bytes.len())?;

    cursor.set_position(header.dependency_offset as u64);
    let mut dependencies = Vec::with_capacity(header.dependency_count as usize);
    for _ in 0..header.dependency_count {
        let mut object_id = [0u8; 32];
        cursor.read_exact(&mut object_id)?;
        dependencies.push(object_id);
    }
    if cursor.position() != header.type_offset as u64 {
        bail!(
            "dependency section size mismatch: parsed_end={} expected_type_offset={}",
            cursor.position(),
            header.type_offset
        );
    }

    let mut local_types = Vec::with_capacity(header.type_count as usize);
    for _ in 0..header.type_count {
        local_types.push(read_type_decl(&mut cursor)?);
    }
    if cursor.position() != header.directory_offset as u64 {
        bail!(
            "type section size mismatch: parsed_end={} expected_directory_offset={}",
            cursor.position(),
            header.directory_offset
        );
    }

    let mut modules = Vec::with_capacity(header.module_count as usize);
    for _ in 0..header.module_count {
        modules.push(read_module_entry(&mut cursor)?);
    }
    if cursor.position() != header.module_data_offset as u64 {
        bail!(
            "directory section size mismatch: parsed_end={} expected_module_data_offset={}",
            cursor.position(),
            header.module_data_offset
        );
    }

    Ok(BundleView {
        header,
        dependencies,
        local_types,
        modules,
    })
}

pub(crate) fn verify_bundle(view: &BundleView, bytes: &[u8]) -> Result<()> {
    ensure_sorted_and_unique(&view.dependencies, "immediate_dependencies")?;
    ensure_sorted_and_unique(&view.local_types, "local_type_definitions")?;
    let shared_assets = read_shared_assets(view, bytes)?;
    let min_module_offset = first_module_offset(view).unwrap_or(view.header.module_data_offset);

    let mut seen_unit_indices = BTreeSet::new();
    let mut seen_module_names = BTreeSet::new();
    let mut logic_name_to_member: BTreeMap<String, String> = BTreeMap::new();
    let mut group_interfaces = BTreeMap::new();
    let mut last_offset = view.header.module_data_offset;
    for entry in &view.modules {
        if !seen_unit_indices.insert(entry.unit_index) {
            bail!("duplicate module unit_index {}", entry.unit_index);
        }
        if !seen_module_names.insert(entry.module_name.clone()) {
            bail!("duplicate module_name {}", entry.module_name);
        }
        if entry.offset < min_module_offset {
            bail!(
                "module {} offset {} is before module payload start {}",
                entry.module_name,
                entry.offset,
                min_module_offset
            );
        }
        if entry.offset < last_offset {
            bail!("module directory is not ordered by ascending blob offsets");
        }
        let (payload_header, abi_bytes, layout_bytes, elf_bytes) =
            resolve_module_payload(bytes, entry, view.header.version, &shared_assets)?;
        let got_hash =
            compute_module_content_hash(&payload_header, &abi_bytes, &layout_bytes, &elf_bytes);
        if got_hash != entry.hash {
            bail!("hash mismatch for module {}", entry.module_name);
        }
        if payload_header.unit_index != entry.unit_index {
            bail!(
                "payload unit_index {} does not match directory unit_index {} for module {}",
                payload_header.unit_index,
                entry.unit_index,
                entry.module_name
            );
        }
        verify_abi_bytes(
            payload_header.abi_encoding,
            &abi_bytes,
            entry.module_name.as_str(),
        )
        .with_context(|| format!("verify ABI for module {}", entry.module_name))?;
        let logic_names = collect_abi_logic_module_names(payload_header.abi_encoding, &abi_bytes)
            .with_context(|| {
            format!(
                "logical module names from ABI for module {}",
                entry.module_name
            )
        })?;
        if logic_names.len() == 1 {
            validate_package_matches_logic_module(
                &entry.module_name,
                &logic_names[0],
                &format!("bundle member '{}'", entry.module_name),
            )?;
        }
        for logic_name in logic_names {
            if let Some(first_member) = logic_name_to_member.get(&logic_name) {
                bail!(
                    "BPA verify failed: duplicate logical module name '{}' \
                     used by workspace members '{}' and '{}'.\n\
                     On-chain BPA parse rejects this; re-pack after renaming one compiled module in the ABI.",
                    logic_name, first_member, entry.module_name
                );
            }
            logic_name_to_member.insert(logic_name, entry.module_name.clone());
        }
        verify_layout_bytes(payload_header.layout_encoding, &layout_bytes)
            .with_context(|| format!("verify layout for module {}", entry.module_name))?;
        validate_elf_bytes(&elf_bytes, Path::new(&entry.module_name))
            .with_context(|| format!("verify ELF for module {}", entry.module_name))?;
        validate_entry_points(&abi_bytes, &entry.module_name, &elf_bytes)?;
        // Apply pack's domain index and link preflight when reading packaged artifacts. Verifying the container
        // hash alone is insufficient.
        if let Some(interface) = read_group_interface(&abi_bytes, &entry.module_name)? {
            group_interfaces.insert(entry.module_name.clone(), interface);
        }

        last_offset = entry
            .offset
            .checked_add(entry.size)
            .ok_or_else(|| anyhow!("entry {} overflows offset+size", entry.module_name))?;
    }

    derive_link_binding_report(&group_interfaces)?;
    let module_indices: BTreeSet<u32> = view
        .modules
        .iter()
        .map(|module| module.unit_index)
        .collect();
    for ty in &view.local_types {
        if !module_indices.contains(&ty.owner_unit_index) {
            bail!(
                "local type {}::{} references missing owner_unit_index {}",
                ty.logic_module_name,
                ty.datatype_name,
                ty.owner_unit_index
            );
        }
    }
    Ok(())
}

fn first_module_offset(view: &BundleView) -> Option<u32> {
    view.modules.iter().map(|entry| entry.offset).min()
}

pub(crate) fn read_shared_assets(view: &BundleView, bytes: &[u8]) -> Result<Vec<SharedAsset>> {
    if view.header.version != BPA_VERSION_V2 {
        return Ok(Vec::new());
    }
    let first_module_offset = first_module_offset(view).unwrap_or(view.header.module_data_offset);
    if first_module_offset < view.header.module_data_offset {
        bail!("BPA v2 first module offset is before shared asset table");
    }
    let mut cursor = Cursor::new(bytes);
    cursor.set_position(view.header.module_data_offset as u64);
    let mut magic = [0u8; 4];
    cursor.read_exact(&mut magic)?;
    if magic != ASSET_TABLE_MAGIC {
        bail!("BPA v2 missing shared asset table");
    }
    let asset_count = read_u32_local(&mut cursor)? as usize;
    let table_end = view
        .header
        .module_data_offset
        .checked_add(shared_asset_entries_size(asset_count)?)
        .ok_or_else(|| anyhow!("shared asset table overflow"))?;
    if table_end > first_module_offset {
        bail!("BPA v2 shared asset table overlaps module payloads");
    }

    let mut assets = Vec::with_capacity(asset_count);
    for _ in 0..asset_count {
        let kind = read_u8_local(&mut cursor)?;
        let mut reserved = [0u8; 3];
        cursor.read_exact(&mut reserved)?;
        let offset = read_u32_local(&mut cursor)?;
        let size = read_u32_local(&mut cursor)?;
        let mut hash = [0u8; 32];
        cursor.read_exact(&mut hash)?;
        if kind != ASSET_KIND_LAYOUT && kind != ASSET_KIND_ELF {
            bail!("unknown BPA v2 shared asset kind {kind}");
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| anyhow!("BPA v2 shared asset offset overflow"))?;
        if offset < table_end || end > first_module_offset {
            bail!("BPA v2 shared asset points outside asset data region");
        }
        let bytes = bytes[offset as usize..end as usize].to_vec();
        if hash_bytes(&bytes) != hash {
            bail!("BPA v2 shared asset hash mismatch");
        }
        assets.push(SharedAsset { kind, bytes });
    }
    Ok(assets)
}

fn shared_asset_entries_size(asset_count: usize) -> Result<u32> {
    let entries = u32::try_from(asset_count)
        .context("too many shared assets")?
        .checked_mul(44)
        .ok_or_else(|| anyhow!("asset table size overflow"))?;
    8u32.checked_add(entries)
        .ok_or_else(|| anyhow!("asset table size overflow"))
}

pub(crate) fn resolve_module_payload(
    bytes: &[u8],
    entry: &ModuleEntry,
    version: u32,
    shared_assets: &[SharedAsset],
) -> Result<(ModulePayloadHeader, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let blob = module_blob_bytes(bytes, entry)?;
    if version != BPA_VERSION_V2 {
        let (payload, abi_bytes, layout_bytes, elf_bytes) = split_module_blob(blob)?;
        return Ok((
            payload,
            abi_bytes.to_vec(),
            layout_bytes.to_vec(),
            elf_bytes.to_vec(),
        ));
    }

    let payload = read_module_payload_header_from_blob(blob)?;
    let mut cursor = Cursor::new(blob);
    cursor.set_position(MODULE_PAYLOAD_HEADER_SIZE as u64);
    let abi_bytes = read_bytes(&mut cursor, payload.abi_len as usize)?;
    let layout_bytes = if payload.flags & MODULE_PAYLOAD_LAYOUT_REF != 0 {
        let idx = read_u32_local(&mut cursor)? as usize;
        let asset = shared_assets
            .get(idx)
            .ok_or_else(|| anyhow!("BPA v2 layout asset index {idx} out of range"))?;
        if asset.kind != ASSET_KIND_LAYOUT {
            bail!("BPA v2 layout asset index {idx} points to non-layout asset");
        }
        if asset.bytes.len() != payload.layout_len as usize {
            bail!("BPA v2 layout asset length mismatch");
        }
        asset.bytes.clone()
    } else {
        read_bytes(&mut cursor, payload.layout_len as usize)?
    };
    let elf_bytes = if payload.flags & MODULE_PAYLOAD_ELF_REF != 0 {
        let idx = read_u32_local(&mut cursor)? as usize;
        let asset = shared_assets
            .get(idx)
            .ok_or_else(|| anyhow!("BPA v2 ELF asset index {idx} out of range"))?;
        if asset.kind != ASSET_KIND_ELF {
            bail!("BPA v2 ELF asset index {idx} points to non-ELF asset");
        }
        if asset.bytes.len() != payload.elf_len as usize {
            bail!("BPA v2 ELF asset length mismatch");
        }
        asset.bytes.clone()
    } else {
        read_bytes(&mut cursor, payload.elf_len as usize)?
    };
    if cursor.position() as usize != blob.len() {
        bail!(
            "module {} compact payload size mismatch: parsed={} blob={}",
            entry.module_name,
            cursor.position(),
            blob.len()
        );
    }
    Ok((payload, abi_bytes, layout_bytes, elf_bytes))
}

fn read_bytes(cursor: &mut Cursor<&[u8]>, len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    cursor.read_exact(&mut out)?;
    Ok(out)
}

fn read_u8_local(cursor: &mut Cursor<&[u8]>) -> Result<u8> {
    let mut buf = [0u8; 1];
    cursor.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u32_local(cursor: &mut Cursor<&[u8]>) -> Result<u32> {
    let mut buf = [0u8; 4];
    cursor.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub(crate) fn module_blob_bytes<'a>(bytes: &'a [u8], entry: &ModuleEntry) -> Result<&'a [u8]> {
    let end = entry
        .offset
        .checked_add(entry.size)
        .ok_or_else(|| anyhow!("module {} overflows offset+size", entry.module_name))?;
    let file_len = u32::try_from(bytes.len()).context("input too large (>u32)")?;
    if end > file_len {
        bail!(
            "module {} out of range: [{}..{}) > file_size {}",
            entry.module_name,
            entry.offset,
            end,
            file_len
        );
    }
    Ok(&bytes[entry.offset as usize..end as usize])
}

pub(crate) fn split_module_blob(blob: &[u8]) -> Result<(ModulePayloadHeader, &[u8], &[u8], &[u8])> {
    if blob.len() < MODULE_PAYLOAD_HEADER_SIZE as usize {
        bail!("module blob is smaller than ModulePayloadHeader");
    }
    let payload_header = read_module_payload_header_from_blob(blob)?;
    let abi_start = MODULE_PAYLOAD_HEADER_SIZE as usize;
    let abi_end = abi_start
        .checked_add(payload_header.abi_len as usize)
        .ok_or_else(|| anyhow!("abi_end overflow"))?;
    let layout_end = abi_end
        .checked_add(payload_header.layout_len as usize)
        .ok_or_else(|| anyhow!("layout_end overflow"))?;
    let elf_end = layout_end
        .checked_add(payload_header.elf_len as usize)
        .ok_or_else(|| anyhow!("elf_end overflow"))?;
    if elf_end != blob.len() {
        bail!(
            "module blob size mismatch: payload spans {} bytes but blob has {} bytes",
            elf_end,
            blob.len()
        );
    }

    Ok((
        payload_header,
        &blob[abi_start..abi_end],
        &blob[abi_end..layout_end],
        &blob[layout_end..elf_end],
    ))
}

pub(crate) fn assemble_module_blob(
    input: ModuleBuildInput,
    logic_module_name: String,
) -> Result<BuiltModuleBlob> {
    let payload_header = ModulePayloadHeader {
        unit_index: input.unit_index,
        abi_encoding: input.abi_encoding,
        layout_encoding: input.layout_encoding,
        flags: 0,
        abi_len: u32::try_from(input.abi_bytes.len()).context("ABI bytes too large (>u32)")?,
        layout_len: u32::try_from(input.layout_bytes.len())
            .context("layout bytes too large (>u32)")?,
        elf_len: u32::try_from(input.elf_bytes.len()).context("ELF bytes too large (>u32)")?,
    };

    let size = MODULE_PAYLOAD_HEADER_SIZE
        .checked_add(payload_header.abi_len)
        .and_then(|size| size.checked_add(payload_header.layout_len))
        .and_then(|size| size.checked_add(payload_header.elf_len))
        .context("module blob too large (>u32)")?;
    let mut blob = Vec::with_capacity(size as usize);
    write_module_payload_header(&mut blob, &payload_header)?;
    blob.write_all(&input.abi_bytes)?;
    blob.write_all(&input.layout_bytes)?;
    blob.write_all(&input.elf_bytes)?;

    let hash = compute_module_content_hash(
        &payload_header,
        &input.abi_bytes,
        &input.layout_bytes,
        &input.elf_bytes,
    );
    let entry = ModuleEntry {
        unit_index: input.unit_index,
        module_name: input.module_name,
        offset: 0,
        size: u32::try_from(blob.len()).context("module blob too large (>u32)")?,
        hash,
    };
    Ok(BuiltModuleBlob {
        entry,
        blob_bytes: blob,
        logic_module_name,
    })
}

fn compute_module_content_hash(
    payload_header: &ModulePayloadHeader,
    abi_bytes: &[u8],
    layout_bytes: &[u8],
    elf_bytes: &[u8],
) -> Hash256 {
    let mut hasher = Sha256::new();
    hasher.update([payload_header.abi_encoding.to_u8()]);
    hasher.update([payload_header.layout_encoding.to_u8()]);
    hasher.update(payload_header.abi_len.to_le_bytes());
    hasher.update(payload_header.layout_len.to_le_bytes());
    hasher.update(payload_header.elf_len.to_le_bytes());
    hasher.update(abi_bytes);
    hasher.update(layout_bytes);
    hasher.update(elf_bytes);
    hasher.finalize().into()
}

fn read_module_payload_header_from_blob(blob: &[u8]) -> Result<ModulePayloadHeader> {
    let mut cursor = Cursor::new(blob);
    read_module_payload_header(&mut cursor)
}

fn ensure_sorted_and_unique<T>(items: &[T], section_name: &str) -> Result<()>
where
    T: Ord,
{
    for pair in items.windows(2) {
        if pair[0] >= pair[1] {
            bail!("{section_name} must be strictly sorted and deduplicated");
        }
    }
    Ok(())
}
