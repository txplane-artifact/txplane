//! BPA creation and its SDK-bound packing identity (CLI only).
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::artifacts::{
    build_input_and_logic_name, derive_link_binding_report, discover_module_source,
    format_link_binding_report, validate_internal_self_dependencies_for_bundle,
};
use crate::bundle::{assemble_module_blob, hash_bytes, split_module_blob, ASSET_TABLE_MAGIC};
use crate::codec::{
    format_hex, print_header, serialized_module_entry_size, serialized_type_decl_size,
    write_header, write_module_entry, write_module_payload_header, write_type_decl, write_u32, write_u8,
};
use crate::format::{
    BuiltModuleBlob, FileHeaderV1, Hash256, ModulePayloadHeader, ModuleSource, ObjectId,
    TypeDeclaration, ASSET_KIND_ELF, ASSET_KIND_LAYOUT, BPA_MAGIC, BPA_VERSION, BPA_VERSION_V2,
    FILE_HEADER_SIZE, MODULE_PAYLOAD_ELF_REF, MODULE_PAYLOAD_HEADER_SIZE, MODULE_PAYLOAD_LAYOUT_REF,
};
use crate::provenance::{
    bundle_is_current, provenance_bytes, provenance_path, shared_member_depend_compile_id,
};

/// Assemble a `.bpa` from workspace member directories.
///
/// A new pack validates every member through [`crate::artifacts::build_input_and_logic_name`].
/// An unchanged output is reused only when the stored input and artifact hashes still match.
pub(crate) fn pack(
    module_roots: Vec<PathBuf>,
    output: PathBuf,
    start_index: u32,
    dedup_assets: bool,
    local_package_id: u64,
) -> Result<()> {
    if module_roots.is_empty() {
        bail!("at least one --module path is required");
    }

    let mut discovered_sources = Vec::with_capacity(module_roots.len());
    let mut all_member_names = BTreeSet::new();
    for module_root in module_roots {
        let source = discover_module_source(&module_root)?;
        if !all_member_names.insert(source.package_name.clone()) {
            bail!("duplicate module package.name '{}'", source.package_name);
        }
        discovered_sources.push(source);
    }

    let member_ids = discovered_sources
        .iter()
        .map(|source| {
            (
                source.package_name.as_str(),
                source.depend_compile_id.as_str(),
            )
        })
        .collect::<Vec<_>>();
    let depend_compile_id = shared_member_depend_compile_id(&member_ids)?;
    let input_digest = bundle_input_digest(
        &discovered_sources,
        start_index,
        dedup_assets,
        local_package_id,
    )?;
    if bundle_is_current(&output, &depend_compile_id, &input_digest) {
        println!("reusing BPA: {}", output.display());
        return Ok(());
    }

    let mut built_modules = Vec::with_capacity(discovered_sources.len());
    let mut bundle_dependencies = BTreeSet::new();
    let mut bundle_types = BTreeSet::new();
    // Maps each ABI logical name to the first workspace member that defined it.
    let mut logic_name_to_member: BTreeMap<String, String> = BTreeMap::new();
    let mut next_index = start_index;
    let mut group_interfaces = BTreeMap::new();

    for source in discovered_sources {
        let validated = build_input_and_logic_name(source, next_index, local_package_id)?;
        let input = validated.input;
        let logic_names = validated.logic_names;
        if let Some(interface) = validated.group_interface {
            group_interfaces.insert(input.module_name.clone(), interface);
        }
        let group_import_targets = group_interfaces
            .get(&input.module_name)
            .filter(|interface| interface.uses_group_runtime())
            .map(|interface| interface.imported_members());
        validate_internal_self_dependencies_for_bundle(
            &input.module_name,
            &validated.dependencies,
            &all_member_names,
            group_import_targets.as_ref(),
        )
        .with_context(|| format!("validate internal dependencies for '{}'", input.module_name))?;
        for logic_name in &logic_names {
            if let Some(first_member) = logic_name_to_member.get(logic_name) {
                bail!(
                    "BPA pack failed: duplicate logical module name '{}' \
                     used by workspace members '{}' and '{}'.\n\
                     On-chain BPA parse rejects this (same rule as duplicate logical module name).\n\
                     Give each member a distinct compiled module name in the ABI, or split into separate bundles.",
                    logic_name, first_member, input.module_name
                );
            }
            logic_name_to_member.insert(logic_name.clone(), input.module_name.clone());
        }
        for dep in &input.immediate_dependencies {
            bundle_dependencies.insert(*dep);
        }
        for ty in &input.local_types {
            bundle_types.insert(ty.clone());
        }

        let display_logic = if logic_names.len() == 1 {
            logic_names[0].clone()
        } else {
            format!("{} (+{} modules)", input.module_name, logic_names.len())
        };
        built_modules.push(assemble_module_blob(input, display_logic)?);
        next_index = next_index
            .checked_add(1)
            .ok_or_else(|| anyhow!("unit_index overflow"))?;
    }
    let link_binding_report = derive_link_binding_report(&group_interfaces)?;
    if group_interfaces
        .values()
        .any(|interface| interface.uses_group_runtime())
    {
        print!("{}", format_link_binding_report(&link_binding_report));
    }

    let dependencies: Vec<ObjectId> = bundle_dependencies.into_iter().collect();
    let local_types: Vec<TypeDeclaration> = bundle_types.into_iter().collect();

    if dedup_assets {
        return write_bundle_v2_dedup(
            built_modules,
            dependencies,
            local_types,
            output,
            &depend_compile_id,
            &input_digest,
        );
    }

    let dependency_section_size = u32::try_from(dependencies.len())
        .context("too many dependencies")?
        .checked_mul(32)
        .ok_or_else(|| anyhow!("dependency section overflow"))?;
    let type_section_size = u32::try_from(
        local_types
            .iter()
            .map(serialized_type_decl_size)
            .sum::<usize>(),
    )
    .context("type section too large (>u32)")?;
    let directory_section_size = u32::try_from(
        built_modules
            .iter()
            .map(|module| serialized_module_entry_size(&module.entry))
            .sum::<usize>(),
    )
    .context("directory section too large (>u32)")?;

    let dependency_offset = FILE_HEADER_SIZE;
    let type_offset = dependency_offset
        .checked_add(dependency_section_size)
        .ok_or_else(|| anyhow!("type_offset overflow"))?;
    let directory_offset = type_offset
        .checked_add(type_section_size)
        .ok_or_else(|| anyhow!("directory_offset overflow"))?;
    let module_data_offset = directory_offset
        .checked_add(directory_section_size)
        .ok_or_else(|| anyhow!("module_data_offset overflow"))?;

    let mut next_blob_offset = module_data_offset;
    for module in &mut built_modules {
        module.entry.offset = next_blob_offset;
        next_blob_offset = next_blob_offset
            .checked_add(module.entry.size)
            .ok_or_else(|| anyhow!("bundle size overflow"))?;
    }

    let header = FileHeaderV1 {
        magic: BPA_MAGIC,
        version: BPA_VERSION,
        header_size: FILE_HEADER_SIZE,
        dependency_count: u32::try_from(dependencies.len()).context("too many dependencies")?,
        type_count: u32::try_from(local_types.len()).context("too many local types")?,
        module_count: u32::try_from(built_modules.len()).context("too many modules")?,
        dependency_offset,
        type_offset,
        directory_offset,
        module_data_offset,
    };

    publish_bundle(&output, &depend_compile_id, &input_digest, |out| {
        write_header(&mut *out, &header)?;
        for dep in &dependencies {
            out.write_all(dep)?;
        }
        for ty in &local_types {
            write_type_decl(&mut *out, ty)?;
        }
        for module in &built_modules {
            write_module_entry(&mut *out, &module.entry)?;
        }
        for module in &built_modules {
            out.write_all(&module.blob_bytes)
                .with_context(|| format!("append module {}", module.entry.module_name))?;
        }
        Ok(())
    })?;

    println!("bpa written: {}", output.display());
    print_header(&header);
    println!("dependencies: {}", dependencies.len());
    println!("local types: {}", local_types.len());
    println!("modules: {}", built_modules.len());
    println!("  (member = Cargo package name; logical = ABI logical module name)");
    for module in &built_modules {
        println!(
            "- [{}] member={} logical={} offset={} size={} hash={}",
            module.entry.unit_index,
            module.entry.module_name,
            module.logic_module_name,
            module.entry.offset,
            module.entry.size,
            format_hex(&module.entry.hash)
        );
    }
    Ok(())
}

fn bundle_input_digest(
    sources: &[ModuleSource],
    start_index: u32,
    dedup_assets: bool,
    local_package_id: u64,
) -> Result<String> {
    let mut hash = Sha256::new();
    // Invalidate the old non-canonical packing cache and revalidate after a
    // packer implementation change, even when member provenance is unchanged.
    hash.update(b"txplane-bpa-input-v2\0");
    hash.update(env!("TXPLANE_DEPEND_COMPILE_ID").as_bytes());
    hash.update(start_index.to_le_bytes());
    hash.update([u8::from(dedup_assets)]);
    hash.update(local_package_id.to_le_bytes());
    for source in sources {
        hash.update(source.input_digest);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn write_bundle_v2_dedup(
    built_modules: Vec<BuiltModuleBlob>,
    dependencies: Vec<ObjectId>,
    local_types: Vec<TypeDeclaration>,
    output: PathBuf,
    depend_compile_id: &str,
    input_digest: &str,
) -> Result<()> {
    // Ordered, borrowed assets avoid both random output order and copies of
    // every unique ELF/layout merely to count duplicates.
    let mut layout_counts = BTreeMap::new();
    let mut elf_counts = BTreeMap::new();
    let mut module_hashes = Vec::with_capacity(built_modules.len());
    for module in &built_modules {
        let (_, _, layout_bytes, elf_bytes) = split_module_blob(&module.blob_bytes)?;
        module_hashes.push((
            count_asset(&mut layout_counts, layout_bytes)?,
            count_asset(&mut elf_counts, elf_bytes)?,
        ));
    }

    let mut assets = Vec::new();
    let mut layout_refs = HashMap::new();
    let mut elf_refs = HashMap::new();
    for (hash, (count, bytes)) in layout_counts {
        if count > 1 {
            layout_refs.insert(hash, assets.len() as u32);
            assets.push(SharedAssetRef {
                kind: ASSET_KIND_LAYOUT,
                bytes,
                hash,
                offset: 0,
            });
        }
    }
    for (hash, (count, bytes)) in elf_counts {
        if count > 1 {
            elf_refs.insert(hash, assets.len() as u32);
            assets.push(SharedAssetRef {
                kind: ASSET_KIND_ELF,
                bytes,
                hash,
                offset: 0,
            });
        }
    }

    let dependency_section_size = u32::try_from(dependencies.len())
        .context("too many dependencies")?
        .checked_mul(32)
        .ok_or_else(|| anyhow!("dependency section overflow"))?;
    let type_section_size = u32::try_from(
        local_types
            .iter()
            .map(serialized_type_decl_size)
            .sum::<usize>(),
    )
    .context("type section too large (>u32)")?;
    let directory_section_size = u32::try_from(
        built_modules
            .iter()
            .map(|module| serialized_module_entry_size(&module.entry))
            .sum::<usize>(),
    )
    .context("directory section too large (>u32)")?;

    let dependency_offset = FILE_HEADER_SIZE;
    let type_offset = dependency_offset
        .checked_add(dependency_section_size)
        .ok_or_else(|| anyhow!("type_offset overflow"))?;
    let directory_offset = type_offset
        .checked_add(type_section_size)
        .ok_or_else(|| anyhow!("directory_offset overflow"))?;
    let module_data_offset = directory_offset
        .checked_add(directory_section_size)
        .ok_or_else(|| anyhow!("module_data_offset overflow"))?;

    let asset_table_size = shared_asset_table_size(&assets)?;
    let mut next_asset_offset = module_data_offset
        .checked_add(asset_table_size)
        .ok_or_else(|| anyhow!("asset offset overflow"))?;
    for asset in &mut assets {
        asset.offset = next_asset_offset;
        next_asset_offset = next_asset_offset
            .checked_add(u32::try_from(asset.bytes.len()).context("asset too large (>u32)")?)
            .ok_or_else(|| anyhow!("asset data overflow"))?;
    }

    let mut next_blob_offset = next_asset_offset;
    let mut compact_modules = Vec::with_capacity(built_modules.len());
    for (module, (layout_hash, elf_hash)) in built_modules.iter().zip(module_hashes) {
        let (payload, _, _, _) = split_module_blob(&module.blob_bytes)?;
        let layout_ref = layout_refs.get(&layout_hash).copied();
        let elf_ref = elf_refs.get(&elf_hash).copied();
        let mut entry = module.entry.clone();
        entry.offset = next_blob_offset;
        entry.size = MODULE_PAYLOAD_HEADER_SIZE
            .checked_add(payload.abi_len)
            .and_then(|size| {
                size.checked_add(if layout_ref.is_some() {
                    4
                } else {
                    payload.layout_len
                })
            })
            .and_then(|size| {
                size.checked_add(if elf_ref.is_some() {
                    4
                } else {
                    payload.elf_len
                })
            })
            .context("compact module size overflow")?;
        next_blob_offset = next_blob_offset
            .checked_add(entry.size)
            .context("bundle size overflow")?;
        compact_modules.push((entry, layout_ref, elf_ref));
    }

    let header = FileHeaderV1 {
        magic: BPA_MAGIC,
        version: BPA_VERSION_V2,
        header_size: FILE_HEADER_SIZE,
        dependency_count: u32::try_from(dependencies.len()).context("too many dependencies")?,
        type_count: u32::try_from(local_types.len()).context("too many local types")?,
        module_count: u32::try_from(compact_modules.len()).context("too many modules")?,
        dependency_offset,
        type_offset,
        directory_offset,
        module_data_offset,
    };

    publish_bundle(&output, depend_compile_id, input_digest, |out| {
        write_header(&mut *out, &header)?;
        for dep in &dependencies {
            out.write_all(dep)?;
        }
        for ty in &local_types {
            write_type_decl(&mut *out, ty)?;
        }
        for (entry, _, _) in &compact_modules {
            write_module_entry(&mut *out, entry)?;
        }
        write_shared_asset_table(&mut *out, &assets)?;
        for asset in &assets {
            out.write_all(asset.bytes)?;
        }
        for (module, (_, layout_ref, elf_ref)) in built_modules.iter().zip(&compact_modules) {
            write_compact_module_blob(&mut *out, module, *layout_ref, *elf_ref)?;
        }
        Ok(())
    })?;

    println!("bpa written: {}", output.display());
    print_header(&header);
    println!("dependencies: {}", dependencies.len());
    println!("local types: {}", local_types.len());
    println!("modules: {}", compact_modules.len());
    println!("shared assets: {}", assets.len());
    for (module, (entry, _, _)) in built_modules.iter().zip(&compact_modules) {
        println!(
            "- [{}] member={} logical={} offset={} size={} hash={}",
            entry.unit_index,
            entry.module_name,
            module.logic_module_name,
            entry.offset,
            entry.size,
            format_hex(&entry.hash)
        );
    }
    Ok(())
}

struct SharedAssetRef<'a> {
    kind: u8,
    bytes: &'a [u8],
    hash: Hash256,
    offset: u32,
}

fn count_asset<'a>(
    counts: &mut BTreeMap<Hash256, (usize, &'a [u8])>,
    bytes: &'a [u8],
) -> Result<Hash256> {
    let hash = hash_bytes(bytes);
    let entry = counts.entry(hash).or_insert((0, bytes));
    if entry.1 != bytes {
        bail!("shared asset hash collision");
    }
    entry.0 += 1;
    Ok(hash)
}

fn shared_asset_table_size(assets: &[SharedAssetRef<'_>]) -> Result<u32> {
    let entries = u32::try_from(assets.len())
        .context("too many shared assets")?
        .checked_mul(44)
        .ok_or_else(|| anyhow!("asset table size overflow"))?;
    8u32.checked_add(entries)
        .ok_or_else(|| anyhow!("asset table size overflow"))
}

fn write_shared_asset_table(mut writer: impl Write, assets: &[SharedAssetRef<'_>]) -> Result<()> {
    writer.write_all(&ASSET_TABLE_MAGIC)?;
    write_u32(
        &mut writer,
        u32::try_from(assets.len()).context("too many shared assets")?,
    )?;
    for asset in assets {
        write_u8(&mut writer, asset.kind)?;
        writer.write_all(&[0u8; 3])?;
        write_u32(&mut writer, asset.offset)?;
        write_u32(
            &mut writer,
            u32::try_from(asset.bytes.len()).context("asset too large (>u32)")?,
        )?;
        writer.write_all(&asset.hash)?;
    }
    Ok(())
}

fn write_compact_module_blob(
    mut writer: impl Write,
    module: &BuiltModuleBlob,
    layout_ref: Option<u32>,
    elf_ref: Option<u32>,
) -> Result<()> {
    let (payload, abi_bytes, layout_bytes, elf_bytes) = split_module_blob(&module.blob_bytes)?;
    let flags = layout_ref.map_or(0, |_| MODULE_PAYLOAD_LAYOUT_REF)
        | elf_ref.map_or(0, |_| MODULE_PAYLOAD_ELF_REF);
    write_module_payload_header(&mut writer, &ModulePayloadHeader { flags, ..payload })?;
    writer.write_all(abi_bytes)?;
    if let Some(index) = layout_ref {
        write_u32(&mut writer, index)?;
    } else {
        writer.write_all(layout_bytes)?;
    }
    if let Some(index) = elf_ref {
        write_u32(&mut writer, index)?;
    } else {
        writer.write_all(elf_bytes)?;
    }
    Ok(())
}

struct HashingWriter<W> {
    writer: W,
    hash: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.writer.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

fn publish_bundle(
    output: &Path,
    depend_compile_id: &str,
    input_digest: &str,
    write: impl FnOnce(&mut HashingWriter<BufWriter<fs::File>>) -> Result<()>,
) -> Result<()> {
    let transaction =
        txplane_build::output::OutputTransaction::new(output.parent().unwrap_or(Path::new(".")))?;
    let name = Path::new(
        output
            .file_name()
            .context("bundle output needs a filename")?,
    );
    let mut writer = HashingWriter {
        writer: BufWriter::new(transaction.create(name)?),
        hash: Sha256::new(),
    };
    write(&mut writer)?;
    writer.flush()?;
    let hash = format!("{:x}", writer.hash.finalize());
    drop(writer.writer);
    let sidecar = provenance_path(name);
    transaction.create(&sidecar)?.write_all(&provenance_bytes(
        depend_compile_id,
        Some(input_digest),
        &hash,
    )?)?;
    transaction
        .publish(&[name.to_owned(), sidecar])
        .context("publish BPA and provenance")?;
    Ok(())
}
