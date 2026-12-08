//! Suite 5 deployment normalization and explicit TXMI consumption.
//!
//! The ELF verifier is shared with the existing deployment path. No ELF or
//! TXDI is accepted in place of a persisted TXMI during transaction execution.

use super::domain_image::{
    ArtifactEncoding, ArtifactSpansV1, DeployError, DeploymentPolicyV1, DomainArtifact,
    DomainArtifactError, ResourceRequestV1, verify_deployment,
};
use super::elf_loader::ElfFile;
use txplane_abi::suite::stable_v1::{
    artifact::*,
    domain_image::{DomainImageHeaderV1, DomainRelocV1, section_kind},
};

/// Inputs have been resolved from validated ELF symbols and deployment metadata.
pub struct MemberExports<'a> {
    pub runtime_data_offset: u32,
    pub import_count: u32,
    pub external_entries: &'a [MemberExternalEntryV1],
    pub group_exports: &'a [MemberGroupExportV1],
}

pub fn verify_member_deployment(
    elf: &ElfFile,
    resources: ResourceRequestV1,
    policy: &DeploymentPolicyV1,
    slot_span: u32,
    exports: &MemberExports<'_>,
) -> Result<DomainArtifact, DeployError> {
    let image = verify_deployment(elf, resources, policy, slot_span, 0)?;
    let bad = || DeployError::Elf("invalid canonical member runtime/entry metadata".into());
    let layout = MemberLayoutV1::from(image.header.layout);
    let data_base = data_base(layout).ok_or_else(bad)?;
    let runtime_in_data = exports
        .runtime_data_offset
        .checked_sub(data_base)
        .ok_or_else(bad)? as usize;
    let heap_anchor = heap_bounds_anchor(elf)?;
    let mut sections = Vec::<(u32, Vec<u8>, u32)>::new();
    for kind in [
        section_kind::CODE,
        section_kind::RODATA,
        section_kind::DATA_TEMPLATE,
        section_kind::RELOCATION_TABLE,
    ] {
        let Some((row, source)) = image.section(kind) else {
            continue;
        };
        let mut bytes = source.to_vec();
        if kind == section_kind::RELOCATION_TABLE {
            bytes.clear();
            for row in source.chunks_exact(DomainRelocV1::BYTE_LEN) {
                let r = DomainRelocV1::from_le_bytes(row).ok_or_else(bad)?;
                let target = data_base.checked_add(r.target_offset).ok_or_else(bad)?;
                if target
                    < exports
                        .runtime_data_offset
                        .checked_add(12)
                        .ok_or_else(bad)?
                    && target.checked_add(4).ok_or_else(bad)? > exports.runtime_data_offset
                {
                    return Err(bad());
                }
                bytes.extend_from_slice(
                    &MemberRelocV1 {
                        target_offset: target,
                        reloc_type: MEMBER_RELOC_BASE32_V1,
                        reserved: 0,
                        addend: r.addend,
                    }
                    .to_le_bytes(),
                );
            }
        }
        if kind == section_kind::DATA_TEMPLATE {
            if runtime_in_data
                .checked_add(12)
                .is_none_or(|end| end > row.memory_size as usize)
                || (runtime_in_data..runtime_in_data + 12)
                    .any(|i| bytes.get(i).copied().unwrap_or(0) != 0)
            {
                return Err(bad());
            }
        }
        sections.push((kind, bytes, if kind <= 3 { row.memory_size } else { 0 }));
    }
    if let Some(anchor) = heap_anchor {
        let data = sections
            .iter()
            .find(|s| s.0 == section_kind::DATA_TEMPLATE)
            .ok_or_else(bad)?;
        let local = anchor.checked_sub(data_base).ok_or_else(bad)? as usize;
        if anchor % 4 != 0
            || local.checked_add(8).is_none_or(|end| end > data.2 as usize)
            || (local..local + 8).any(|i| data.1.get(i).copied().unwrap_or(0) != 0)
            || (anchor < exports.runtime_data_offset + 12
                && anchor + 8 > exports.runtime_data_offset)
        {
            return Err(bad());
        }
        let start =
            txplane_abi::suite::stable_v1::trust_group::member_user_heap_base_offset(&layout)
                .map_err(|_| bad())?;
        let heap_base =
            txplane_abi::suite::stable_v1::trust_group::member_envelope_base_offset(&layout)
                .map_err(|_| bad())?;
        let end = heap_base
            .checked_add(layout.heap_size.checked_add(4095).ok_or_else(bad)? & !4095)
            .ok_or_else(bad)?;
        let table = if let Some(index) = sections
            .iter()
            .position(|s| s.0 == section_kind::RELOCATION_TABLE)
        {
            &mut sections[index].1
        } else {
            sections.push((section_kind::RELOCATION_TABLE, Vec::new(), 0));
            &mut sections.last_mut().unwrap().1
        };
        let mut relocs = table
            .chunks_exact(MemberRelocV1::BYTE_LEN)
            .map(|bytes| MemberRelocV1::from_le_bytes(bytes).ok_or_else(bad))
            .collect::<Result<Vec<_>, _>>()?;
        if relocs
            .iter()
            .any(|r| r.target_offset >= anchor && r.target_offset < anchor + 8)
        {
            return Err(bad());
        }
        for (target_offset, value) in [(anchor, start), (anchor + 4, end)] {
            relocs.push(MemberRelocV1 {
                target_offset,
                reloc_type: MEMBER_RELOC_BASE32_V1,
                reserved: 0,
                addend: i32::try_from(value).map_err(|_| bad())?,
            });
        }
        relocs.sort_unstable_by_key(|r| r.target_offset);
        *table = relocs.iter().flat_map(|r| r.to_le_bytes()).collect();
    }
    let code = image.section(section_kind::CODE).ok_or_else(bad)?.1;
    for offset in exports
        .external_entries
        .iter()
        .map(|e| e.external_entry_offset)
        .chain(exports.group_exports.iter().map(|e| e.group_entry_offset))
    {
        if offset % 4 != 0
            || code
                .get(offset as usize..offset as usize + 4)
                .is_none_or(|word| word == [0; 4])
        {
            return Err(bad());
        }
    }
    if !exports.external_entries.is_empty() {
        sections.push((
            MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1,
            exports
                .external_entries
                .iter()
                .flat_map(|e| e.to_le_bytes())
                .collect(),
            0,
        ));
    }
    if !exports.group_exports.is_empty() {
        sections.push((
            MEMBER_SECTION_GROUP_EXPORT_TABLE_V1,
            exports
                .group_exports
                .iter()
                .flat_map(|e| e.to_le_bytes())
                .collect(),
            0,
        ));
    }
    let mut bytes =
        vec![0; MemberImageHeaderV1::BYTE_LEN + sections.len() * MemberImageSectionV1::BYTE_LEN];
    for (index, (kind, content, memory_size)) in sections.iter().enumerate() {
        bytes.resize((bytes.len() + 3) & !3, 0);
        let row = MemberImageSectionV1 {
            kind: *kind,
            flags: 0,
            file_offset: u32::try_from(bytes.len()).map_err(|_| bad())?,
            file_size: u32::try_from(content.len()).map_err(|_| bad())?,
            memory_size: *memory_size,
            alignment: 4,
        };
        let start = MemberImageHeaderV1::BYTE_LEN + index * MemberImageSectionV1::BYTE_LEN;
        bytes[start..start + MemberImageSectionV1::BYTE_LEN].copy_from_slice(&row.to_le_bytes());
        bytes.extend_from_slice(content);
    }
    bytes.resize((bytes.len() + 3) & !3, 0);
    let mut header = MemberImageHeaderV1::new(
        bytes.len() as u32,
        layout,
        MemberImageHeaderV1::BYTE_LEN as u32,
        sections.len() as u32,
    );
    header.runtime_data_offset = exports.runtime_data_offset;
    header.import_count = exports.import_count;
    header.source_hash = image.header.source_hash;
    bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    header.image_hash = super::domain_image::sha256(&bytes)?;
    bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    DomainArtifact::from_member_bytes(bytes, &header.image_hash)
        .map_err(|e| DeployError::Elf(e.to_string()))
}

/// Optional versioned SDK anchor. Older members keep their original allocator;
/// malformed or duplicate anchors are rejected rather than treated as absent.
fn heap_bounds_anchor(elf: &ElfFile) -> Result<Option<u32>, DeployError> {
    exported_symbol(elf, "__txplane_heap_bounds_v1", 1, Some(8), 2)
}

/// Resolve one defined global dynamic symbol in its required PT_LOAD class.
pub(crate) fn exported_symbol(
    elf: &ElfFile,
    name: &str,
    kind: u8,
    expected_size: Option<u32>,
    flags: u32,
) -> Result<Option<u32>, DeployError> {
    let bad = || DeployError::Elf(format!("invalid {name} export"));
    let bytes = elf.data();
    let word = |at: usize| -> Result<u32, DeployError> {
        Ok(u32::from_le_bytes(
            bytes
                .get(at..at + 4)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ))
    };
    let half = |at: usize| -> Result<usize, DeployError> {
        Ok(u16::from_le_bytes(
            bytes
                .get(at..at + 2)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ) as usize)
    };
    let base = word(32)? as usize;
    let stride = half(46)?;
    let count = half(48)?;
    if count != 0 && stride < 40 {
        return Err(bad());
    }
    let mut found = None;
    for index in 0..count {
        let sh = base
            .checked_add(index.checked_mul(stride).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        if word(sh + 4)? != 11 {
            continue;
        } // SHT_DYNSYM
        let offset = word(sh + 16)? as usize;
        let size = word(sh + 20)? as usize;
        let link = word(sh + 24)? as usize;
        let entry = word(sh + 36)? as usize;
        if entry < 16 || size % entry != 0 || link >= count {
            return Err(bad());
        }
        let strings_sh = base
            .checked_add(link.checked_mul(stride).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        let strings_offset = word(strings_sh + 16)? as usize;
        let strings_size = word(strings_sh + 20)? as usize;
        let strings = bytes
            .get(strings_offset..strings_offset.checked_add(strings_size).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        let symbols = bytes
            .get(offset..offset.checked_add(size).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        for symbol in symbols.chunks_exact(entry) {
            let name_offset = u32::from_le_bytes(symbol[..4].try_into().unwrap()) as usize;
            let tail = strings.get(name_offset..).ok_or_else(bad)?;
            let end = tail.iter().position(|b| *b == 0).ok_or_else(bad)?;
            if &tail[..end] != name.as_bytes() {
                continue;
            }
            let value = u32::from_le_bytes(symbol[4..8].try_into().unwrap());
            let size = u32::from_le_bytes(symbol[8..12].try_into().unwrap());
            let section = u16::from_le_bytes(symbol[14..16].try_into().unwrap());
            if symbol[12] != (0x10 | kind)
                || value % 4 != 0
                || expected_size.is_some_and(|expected| size != expected)
                || section == 0
                || section as usize >= count
                || !elf.program_headers().iter().any(|p| {
                    p.r#type == 1
                        && p.flags & flags == flags
                        && value >= p.vaddr
                        && value
                            .checked_add(expected_size.unwrap_or(1))
                            .is_some_and(|end| end <= p.vaddr.saturating_add(p.memsz))
                })
                || found.replace(value).is_some()
            {
                return Err(bad());
            }
        }
    }
    Ok(found)
}

fn data_base(layout: MemberLayoutV1) -> Option<u32> {
    let code = layout.code_size.checked_add(4095)? & !4095;
    let ro = layout.rodata_size.checked_add(4095)? & !4095;
    code.checked_add(ro)
}

#[cfg(test)]
mod static_code_tests {
    use super::*;
    use crate::core::domain_image::{PIE_DATA_VA, pie_submission};

    fn member(group_offset: u32, sentinel: bool) -> Result<DomainArtifact, DeployError> {
        let mut elf = pie_submission(&[], &[]);
        let data = elf
            .program_headers
            .iter()
            .find(|ph| ph.r#type == 1 && ph.vaddr == PIE_DATA_VA)
            .unwrap();
        let at = data.offset as usize;
        elf.data[at..at + 12].fill(0);
        if sentinel {
            let code = elf
                .program_headers
                .iter()
                .find(|ph| ph.r#type == 1 && ph.flags & 1 != 0)
                .unwrap();
            let at = code.offset as usize + group_offset as usize;
            elf.data[at..at + 4].copy_from_slice(&0xc0001073u32.to_le_bytes());
        }
        verify_member_deployment(
            &elf,
            ResourceRequestV1::default(),
            &DeploymentPolicyV1::default(),
            0x00400000,
            &MemberExports {
                runtime_data_offset: PIE_DATA_VA,
                import_count: 0,
                external_entries: &[MemberExternalEntryV1 {
                    entry_id: 0,
                    external_entry_offset: 0,
                }],
                group_exports: &[MemberGroupExportV1 {
                    group_export_id: 0,
                    group_entry_offset: group_offset,
                }],
            },
        )
    }

    fn heap_member(
        heap_size: u32,
        anchor_size: u32,
        anchor_offset: u32,
        conflicting_relocation: bool,
    ) -> Result<DomainArtifact, DeployError> {
        let anchor = PIE_DATA_VA + anchor_offset;
        let relocs = if conflicting_relocation {
            vec![(anchor, 3, 0)]
        } else {
            vec![]
        };
        let mut elf = pie_submission(&relocs, &[]);
        let data = elf
            .program_headers
            .iter()
            .find(|p| p.r#type == 1 && p.vaddr == PIE_DATA_VA)
            .unwrap()
            .clone();
        elf.data[data.offset as usize..data.offset as usize + 64].fill(0);
        let symbols_offset = elf.data.len();
        elf.data.extend_from_slice(&[0; 32]);
        let symbol = &mut elf.data[symbols_offset + 16..symbols_offset + 32];
        symbol[..4].copy_from_slice(&1u32.to_le_bytes());
        symbol[4..8].copy_from_slice(&anchor.to_le_bytes());
        symbol[8..12].copy_from_slice(&anchor_size.to_le_bytes());
        symbol[12] = 0x11;
        symbol[14..16].copy_from_slice(&1u16.to_le_bytes());
        let strings_offset = elf.data.len();
        let strings = b"\0__txplane_heap_bounds_v1\0";
        elf.data.extend_from_slice(strings);
        elf.data.resize((elf.data.len() + 3) & !3, 0);
        let table = elf.data.len();
        elf.data.resize(table + 160, 0);
        for (index, fields) in [
            (
                1,
                vec![
                    (4, 1),
                    (8, 3),
                    (12, PIE_DATA_VA),
                    (16, data.offset),
                    (20, 64),
                    (32, 4),
                ],
            ),
            (
                2,
                vec![
                    (4, 11),
                    (16, symbols_offset as u32),
                    (20, 32),
                    (24, 3),
                    (28, 1),
                    (32, 4),
                    (36, 16),
                ],
            ),
            (
                3,
                vec![
                    (4, 3),
                    (16, strings_offset as u32),
                    (20, strings.len() as u32),
                    (32, 1),
                ],
            ),
        ] {
            for (field, value) in fields {
                let at = table + index * 40 + field;
                elf.data[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        elf.data[32..36].copy_from_slice(&(table as u32).to_le_bytes());
        elf.data[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf.data[48..50].copy_from_slice(&4u16.to_le_bytes());
        verify_member_deployment(
            &elf,
            ResourceRequestV1 {
                heap_size: Some(heap_size),
                stack_size: Some(65536),
            },
            &DeploymentPolicyV1::default(),
            0x00400000,
            &MemberExports {
                runtime_data_offset: PIE_DATA_VA,
                import_count: 0,
                external_entries: &[MemberExternalEntryV1 {
                    entry_id: 0,
                    external_entry_offset: 0,
                }],
                group_exports: &[],
            },
        )
    }

    #[test]
    fn sdk_heap_bounds_are_layout_owned_relocations_and_reject_aliases() {
        use txplane_abi::suite::stable_v1::trust_group::{
            member_envelope_base_offset, member_user_heap_base_offset,
        };
        for heap_size in [32768, 65536, 131072] {
            let artifact = heap_member(heap_size, 8, 16, false).unwrap();
            let layout = MemberLayoutV1::from(artifact.header.layout);
            let rows = artifact
                .section(section_kind::RELOCATION_TABLE)
                .unwrap()
                .1
                .chunks_exact(MemberRelocV1::BYTE_LEN)
                .map(|r| MemberRelocV1::from_le_bytes(r).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].target_offset, PIE_DATA_VA + 16);
            assert_eq!(
                rows[0].addend as u32,
                member_user_heap_base_offset(&layout).unwrap()
            );
            assert_eq!(rows[1].target_offset, PIE_DATA_VA + 20);
            assert_eq!(
                rows[1].addend as u32,
                member_envelope_base_offset(&layout).unwrap() + heap_size
            );
        }
        assert!(heap_member(65536, 4, 16, false).is_err()); // wrong anchor version/shape
        assert!(heap_member(65536, 8, 4, false).is_err()); // overlaps group runtime
        assert!(heap_member(65536, 8, 60, false).is_err()); // straddles data segment
        assert!(heap_member(65536, 8, 16, true).is_err()); // conflicting ELF relocation
    }
    #[test]
    fn canonical_t6_exports_must_name_real_instructions() {
        use super::super::domain_image::{
            CANONICAL_CODE_SCANS, DomainImageCache, materialize_artifacts,
        };
        use crate::core::{
            guest_memory::GuestMemory,
            memory_view::{MemoryBackendConfig, MemoryViewTable},
            vm_state::VMState,
        };
        let artifact = member(4, false).unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        artifact.validate().unwrap();
        assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        let artifact =
            DomainArtifact::from_member_bytes(artifact.bytes.clone(), &artifact.header.image_hash)
                .unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        artifact.clone().validate().unwrap();
        let mut cache = DomainImageCache::new();
        cache.insert(7, artifact).unwrap();
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        let memory = GuestMemory::new_sparse(0x40 * 4096);
        let mut state = VMState::new(0x40 * 4096);
        state.memory_views = tables;
        state.memory = memory;
        materialize_artifacts(&mut cache, &mut state).unwrap();
        assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        assert!(member(4, true).is_err());
        assert!(member(2, false).is_err());
    }

    #[test]
    fn persisted_t6_member_cannot_gain_cross_member_edges_by_rehashing() {
        let artifact = member(4, false).unwrap();
        let (code, _) = artifact.section(section_kind::CODE).unwrap();
        let mut bytes = artifact.bytes.to_vec();
        let at = code.file_offset as usize;
        bytes[at..at + 4].copy_from_slice(&0x0400006fu32.to_le_bytes()); // outside this member's 64-byte code
        let mut header = MemberImageHeaderV1::from_le_bytes(&bytes).unwrap();
        header.image_hash = [0; 32];
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        header.image_hash = super::super::domain_image::sha256(&bytes).unwrap();
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        validate_member_image_hash(&bytes).unwrap();
        assert!(matches!(
            DomainArtifact::from_member_bytes(bytes, &header.image_hash),
            Err(DomainArtifactError::StaticCode(
                txplane_abi::support::rv32_verify::VerificationError::DirectEdge { .. }
            ))
        ));
    }

    #[test]
    fn member_integrity_reuse_requires_original_bytes_header_and_encoding() {
        let artifact = member(4, false).unwrap();
        let count = MEMBER_INTEGRITY_RUNS.with(std::cell::Cell::get);
        for _ in 0..16 {
            artifact.clone().validate().unwrap();
        }
        assert_eq!(MEMBER_INTEGRITY_RUNS.with(std::cell::Cell::get), count);
        let mut cold = artifact.clone();
        cold.static_code = Default::default();
        cold.validate_static_code().unwrap();
        cold.validate().unwrap();
        assert_eq!(MEMBER_INTEGRITY_RUNS.with(std::cell::Cell::get), count + 1);
        cold.validate().unwrap();
        assert_eq!(MEMBER_INTEGRITY_RUNS.with(std::cell::Cell::get), count + 1);

        let mut replaced = artifact.clone();
        replaced.bytes = std::sync::Arc::from(artifact.bytes.as_ref());
        assert!(replaced.validate().is_err());
        let mut changed = artifact.clone();
        changed.header.domain_entry_offset += 4;
        assert!(changed.validate().is_err());
        let mut changed = artifact.clone();
        changed.encoding = ArtifactEncoding::DomainImageV1;
        assert!(changed.validate().is_err());
        let mut changed = artifact.clone();
        std::sync::Arc::make_mut(&mut changed.bytes)[0] ^= 1;
        assert!(changed.validate().is_err());
        let mut wrong_hash = artifact.header.image_hash;
        wrong_hash[0] ^= 1;
        assert!(DomainArtifact::from_member_bytes(artifact.bytes.clone(), &wrong_hash).is_err());
        artifact.validate().unwrap();
    }
}

#[cfg(test)]
thread_local! {
    static MEMBER_INTEGRITY_RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl DomainArtifact {
    pub fn from_member_bytes(
        bytes: impl Into<std::sync::Arc<[u8]>>,
        expected_hash: &[u8; 32],
    ) -> Result<Self, DomainArtifactError> {
        Self::from_member_bytes_with_cache(bytes.into(), expected_hash, Default::default())
    }

    fn from_member_bytes_with_cache(
        bytes: std::sync::Arc<[u8]>,
        expected_hash: &[u8; 32],
        static_code: std::sync::Arc<std::sync::OnceLock<super::domain_image::CachedStaticCode>>,
    ) -> Result<Self, DomainArtifactError> {
        #[cfg(test)]
        MEMBER_INTEGRITY_RUNS.with(|count| count.set(count.get() + 1));
        validate_member_image_hash(&bytes).map_err(DomainArtifactError::InvalidMember)?;
        // Hash validation includes the full structural pass. Only decode its
        // fixed header here, preserving the frozen ABI implementation.
        let member = MemberImageHeaderV1::from_le_bytes(&bytes).ok_or(
            DomainArtifactError::InvalidMember(ArtifactError::InvalidHeader),
        )?;
        if &member.image_hash != expected_hash {
            return Err(DomainArtifactError::HeaderMismatch);
        }
        let mut result = Self {
            encoding: ArtifactEncoding::MemberImageV1,
            // This is a host-only layout projection. It is never encoded or
            // published as a DomainImage; the original TXMI remains authoritative.
            header: DomainImageHeaderV1 {
                magic: member.magic,
                format_version: member.format_version,
                header_size: member.header_size,
                total_size: member.total_size,
                abi_version: member.abi_version,
                isa_profile_id: member.isa_profile_id,
                flags: member.flags,
                layout: member.layout.into(),
                domain_entry_offset: 0,
                section_table_offset: member.section_table_offset,
                section_count: member.section_count,
                section_entry_size: member.section_entry_size,
                source_hash: member.source_hash,
                image_hash: member.image_hash,
            },
            bytes,
            spans: ArtifactSpansV1::default(),
            page_templates: Default::default(),
            static_code,
        };
        if let Some((_, entries)) = result.section(MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1) {
            if let Some(first) = MemberExternalEntryV1::from_le_bytes(entries) {
                result.header.domain_entry_offset = first.external_entry_offset;
            }
        }
        result.validate_static_code()?;
        result.remember_integrity();
        Ok(result)
    }

    pub(super) fn validate_member(&self) -> Result<(), DomainArtifactError> {
        let verified = Self::from_member_bytes_with_cache(
            self.bytes.clone(),
            &self.header.image_hash,
            self.static_code.clone(),
        )?;
        if self.header != verified.header {
            return Err(DomainArtifactError::HeaderMismatch);
        }
        Ok(())
    }

    pub fn external_entry_offset(&self, entry_id: u32) -> Option<u32> {
        if self.encoding == ArtifactEncoding::DomainImageV1 {
            return Some(self.header.domain_entry_offset);
        }
        self.section(MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1)?
            .1
            .chunks_exact(8)
            .filter_map(MemberExternalEntryV1::from_le_bytes)
            .find(|e| e.entry_id == entry_id)
            .map(|e| e.external_entry_offset)
    }

    /// One host-private data-relative relocation projection for both loaders.
    pub(crate) fn data_relocation(&self, bytes: &[u8]) -> Option<DomainRelocV1> {
        let mut row = DomainRelocV1::from_le_bytes(bytes)?;
        if self.encoding == ArtifactEncoding::MemberImageV1 {
            row.target_offset = row
                .target_offset
                .checked_sub(data_base(self.header.layout.into())?)?;
        }
        Some(row)
    }
}
