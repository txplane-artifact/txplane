//! ArtifactFormatVersion 1 wire records.
//!
//! These records describe immutable ModuleArtifact and KernelReleaseArtifact
//! object values. They intentionally do not contain transaction-local handles,
//! virtual addresses, cache keys, or host pointers. All integer fields are
//! little-endian and offsets are relative to the containing object value.

use core::mem::{offset_of, size_of};

use crate::protocol::stable_v1::records::call_id::HCALL_BIT;
use crate::protocol::stable_v1::records::core::{ISA_PROFILE_RV32IM_V1, PAGE_SIZE, TXPLANE_ABI_V1};
use crate::protocol::stable_v1::records::domain_image::DomainLayoutV1;
use crate::protocol::stable_v1::records::hook::SECURITY_HOOK_MASK_V1;
use crate::protocol::stable_v1::records::layout::gate::{
    CONTROL_PAGE_V1_SIZE, KernelImageLayoutV1, STACK_ALIGNMENT,
};
// These rows are owned by the closed-trust-group family.  Re-exporting the
// canonical types here keeps Artifact/TXMI consumers source-compatible without
// creating a second nominal Rust type for the same wire record.
pub use crate::protocol::stable_v1::records::trust_group::{MemberGroupExportV1, MemberRuntimeV1};

pub const ARTIFACT_OBJECT_MAGIC: u32 = u32::from_le_bytes(*b"TXAR");
pub const ARTIFACT_FORMAT_VERSION_V1: u32 = 1;
pub const ARTIFACT_KIND_MODULE_V1: u32 = 1;
pub const ARTIFACT_KIND_KERNEL_RELEASE_V1: u32 = 2;
pub const ARTIFACT_INVALID_ID_V1: u32 = u32::MAX;

pub const ARTIFACT_OBJECT_HEADER_V1_SIZE: usize = 40;
pub const ARTIFACT_TABLE_REF_V1_SIZE: usize = 12;
pub const ARTIFACT_SPAN_REF_V1_SIZE: usize = 8;
pub const MODULE_ARTIFACT_METADATA_V2_SIZE: usize = 136;
pub const MODULE_EXPORT_ENTRY_V1_SIZE: usize = 16;
pub const MODULE_ABI_REQUIREMENT_V1_SIZE: usize = 20;
pub const FUNCTION_KCALL_ABI_V1_SIZE: usize = 24;
pub const HCALL_REQUIREMENT_V1_SIZE: usize = 8;
pub const MODULE_CONFIG_ENTRY_V1_SIZE: usize = 8;
pub const KERNEL_RELEASE_COMPATIBILITY_V1_SIZE: usize = 20;
pub const KERNEL_RELEASE_METADATA_V1_SIZE: usize = 56;
pub const CODE_DIGEST_V1_SIZE: usize = 32;
pub const MEMBER_IMAGE_HEADER_V1_SIZE: usize = 136;
pub const MEMBER_IMAGE_SECTION_V1_SIZE: usize = 24;
pub const MEMBER_RELOC_V1_SIZE: usize = 12;
pub const MEMBER_EXTERNAL_ENTRY_V1_SIZE: usize = 8;
pub const MEMBER_GROUP_EXPORT_V1_SIZE: usize = 8;
pub const MEMBER_RUNTIME_V1_SIZE: usize = 12;

/// Canonical member-local layout carried by a `MemberImageV1`.
///
/// This is deliberately a nominal type owned by the deployment-artifact
/// family.  It has the same wire shape as the historical `DomainLayoutV1`,
/// but it has different semantics: member code starts at its member base and
/// the slot boot prefix is not part of the member footprint.  Keeping the
/// types distinct prevents a TxPlane kernel/domain-image layout from being silently
/// stamped into a Suite 4 TXMI.  Explicit conversions below are provided for
/// migration-only callers that still hold the legacy record.
pub const MEMBER_LAYOUT_VERSION_V1: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberLayoutV1 {
    pub version: u32,
    pub code_size: u32,
    pub rodata_size: u32,
    pub data_size: u32,
    pub heap_size: u32,
    pub stack_size: u32,
}

impl MemberLayoutV1 {
    pub const BYTE_LEN: usize = 24;
    pub const VERSION: u32 = MEMBER_LAYOUT_VERSION_V1;

    /// Minimum page-aligned member footprint, including the unmapped stack
    /// guard.  Unlike `DomainLayoutV1::slot_footprint`, this starts at the
    /// member base and never includes the historical slot boot prefix.
    pub fn slot_footprint(&self) -> u32 {
        if self.version != Self::VERSION || self.code_size == 0 || self.stack_size == 0 {
            return u32::MAX;
        }
        let code = match align_page(self.code_size) {
            Ok(value) => value,
            Err(_) => return u32::MAX,
        };
        let rodata = match align_page(self.rodata_size) {
            Ok(value) => value,
            Err(_) => return u32::MAX,
        };
        let data = match align_page(self.data_size) {
            Ok(value) => value,
            Err(_) => return u32::MAX,
        };
        let heap = match align_page(self.heap_size) {
            Ok(value) => value,
            Err(_) => return u32::MAX,
        };
        let stack = match align_page(self.stack_size) {
            Ok(value) => value,
            Err(_) => return u32::MAX,
        };
        code.checked_add(rodata)
            .and_then(|value| value.checked_add(data))
            .and_then(|value| value.checked_add(heap))
            .and_then(|value| value.checked_add(PAGE_SIZE))
            .and_then(|value| value.checked_add(stack))
            .unwrap_or(u32::MAX)
    }

    /// Whether this member fits in `slot_span` at the supplied member offset.
    pub fn fits_slot(&self, slot_span: u32, member_offset: u32) -> bool {
        if self.version != Self::VERSION
            || slot_span < PAGE_SIZE
            || slot_span & (slot_span - 1) != 0
            || member_offset % PAGE_SIZE != 0
        {
            return false;
        }
        let footprint = self.slot_footprint();
        footprint != u32::MAX
            && member_offset
                .checked_add(footprint)
                .is_some_and(|end| end <= slot_span)
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.version,
                self.code_size,
                self.rodata_size,
                self.data_size,
                self.heap_size,
                self.stack_size,
            ],
            &mut bytes,
        );
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<6>(bytes)?;
        Some(Self {
            version: words[0],
            code_size: words[1],
            rodata_size: words[2],
            data_size: words[3],
            heap_size: words[4],
            stack_size: words[5],
        })
    }
}

impl From<DomainLayoutV1> for MemberLayoutV1 {
    fn from(layout: DomainLayoutV1) -> Self {
        Self {
            version: layout.version,
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        }
    }
}

impl From<&DomainLayoutV1> for MemberLayoutV1 {
    fn from(layout: &DomainLayoutV1) -> Self {
        (*layout).into()
    }
}

impl From<MemberLayoutV1> for DomainLayoutV1 {
    fn from(layout: MemberLayoutV1) -> Self {
        Self {
            version: layout.version,
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        }
    }
}

pub const MEMBER_IMAGE_MAGIC: u32 = u32::from_le_bytes(*b"TXMI");
pub const MEMBER_IMAGE_FORMAT_VERSION_V1: u32 = 2;
pub const MEMBER_SECTION_CODE_V1: u32 = 1;
pub const MEMBER_SECTION_RODATA_V1: u32 = 2;
pub const MEMBER_SECTION_DATA_TEMPLATE_V1: u32 = 3;
pub const MEMBER_SECTION_RELOCATION_TABLE_V1: u32 = 4;
pub const MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1: u32 = 5;
pub const MEMBER_SECTION_GROUP_EXPORT_TABLE_V1: u32 = 6;
pub const MEMBER_RELOC_BASE32_V1: u16 = 1;

/// Suite 4 reserves this many bytes at the beginning of every member's
/// private heap for inbound call envelopes.  The reservation is part of the
/// `MemberLayoutV1` contract, so a MemberImage whose logical
/// heap is smaller than this value cannot be loaded safely.
pub const MEMBER_ENVELOPE_CAPACITY_V1: u32 = crate::protocol::stable_v1::records::resource_ledger::MAX_CALL_DATA_BYTES + 4;
pub const MEMBER_ENVELOPE_ALIGNMENT_V1: u32 = 16;

pub type AbiVersionV1 = u32;

pub const MODULE_KIND_POLICY_V1: u32 = 1;
pub const MODULE_KIND_SECURITY_V1: u32 = 2;
pub const MODULE_KIND_FUNCTION_V1: u32 = 3;
pub const TRACE_REQUIREMENT_EFFECT_V1: u32 = 1;
pub const TRACE_REQUIREMENT_LINEAGE_V1: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberImageHeaderV1 {
    pub magic: u32,
    pub format_version: u32,
    pub header_size: u32,
    pub total_size: u32,
    pub abi_version: u32,
    pub isa_profile_id: u32,
    pub flags: u32,
    pub import_count: u32,
    /// Canonical member-local layout.  This is intentionally not the legacy
    /// `DomainLayoutV1`: TXMI code starts at the member base and has no slot
    /// boot prefix.
    pub layout: MemberLayoutV1,
    pub runtime_data_offset: u32,
    pub section_table_offset: u32,
    pub section_count: u32,
    pub section_entry_size: u32,
    pub source_hash: [u8; 32],
    pub image_hash: [u8; 32],
}

impl MemberImageHeaderV1 {
    pub const BYTE_LEN: usize = MEMBER_IMAGE_HEADER_V1_SIZE;

    pub fn new<L>(total_size: u32, layout: L, section_table_offset: u32, section_count: u32) -> Self
    where
        L: Into<MemberLayoutV1>,
    {
        Self {
            magic: MEMBER_IMAGE_MAGIC,
            format_version: MEMBER_IMAGE_FORMAT_VERSION_V1,
            header_size: Self::BYTE_LEN as u32,
            total_size,
            abi_version: TXPLANE_ABI_V1,
            isa_profile_id: ISA_PROFILE_RV32IM_V1,
            flags: 0,
            import_count: 0,
            layout: layout.into(),
            runtime_data_offset: 0,
            section_table_offset,
            section_count,
            section_entry_size: MEMBER_IMAGE_SECTION_V1_SIZE as u32,
            source_hash: [0; 32],
            image_hash: [0; 32],
        }
    }

    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        let words = [
            self.magic,
            self.format_version,
            self.header_size,
            self.total_size,
            self.abi_version,
            self.isa_profile_id,
            self.flags,
            self.import_count,
            self.layout.version,
            self.layout.code_size,
            self.layout.rodata_size,
            self.layout.data_size,
            self.layout.heap_size,
            self.layout.stack_size,
            self.runtime_data_offset,
            self.section_table_offset,
            self.section_count,
            self.section_entry_size,
        ];
        write_words(&words, &mut out[..72]);
        out[72..104].copy_from_slice(&self.source_hash);
        out[104..136].copy_from_slice(&self.image_hash);
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let w = read_words::<18>(bytes)?;
        Some(Self {
            magic: w[0],
            format_version: w[1],
            header_size: w[2],
            total_size: w[3],
            abi_version: w[4],
            isa_profile_id: w[5],
            flags: w[6],
            import_count: w[7],
            layout: MemberLayoutV1 {
                version: w[8],
                code_size: w[9],
                rodata_size: w[10],
                data_size: w[11],
                heap_size: w[12],
                stack_size: w[13],
            },
            runtime_data_offset: w[14],
            section_table_offset: w[15],
            section_count: w[16],
            section_entry_size: w[17],
            source_hash: bytes[72..104].try_into().ok()?,
            image_hash: bytes[104..136].try_into().ok()?,
        })
    }

    pub fn validate(&self, bytes: &[u8]) -> Result<(), ArtifactError> {
        if self.magic != MEMBER_IMAGE_MAGIC
            || self.format_version != MEMBER_IMAGE_FORMAT_VERSION_V1
            || self.header_size != Self::BYTE_LEN as u32
            || self.abi_version != TXPLANE_ABI_V1
            || self.isa_profile_id != ISA_PROFILE_RV32IM_V1
            || self.flags != 0
            || self.section_entry_size != MEMBER_IMAGE_SECTION_V1_SIZE as u32
            || usize::try_from(self.total_size).ok() != Some(bytes.len())
            || bytes.len() < Self::BYTE_LEN
        {
            return Err(ArtifactError::InvalidHeader);
        }
        if self.total_size % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        validate_member_layout(&self.layout)?;
        if self.section_table_offset % 4 != 0 || self.section_table_offset < self.header_size {
            return Err(ArtifactError::InvalidRange);
        }
        let table_len = self
            .section_count
            .checked_mul(self.section_entry_size)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if !range_ok(self.section_table_offset, table_len, self.total_size) {
            return Err(ArtifactError::InvalidRange);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberImageSectionV1 {
    pub kind: u32,
    pub flags: u32,
    pub file_offset: u32,
    pub file_size: u32,
    pub memory_size: u32,
    pub alignment: u32,
}

impl MemberImageSectionV1 {
    pub const BYTE_LEN: usize = MEMBER_IMAGE_SECTION_V1_SIZE;
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut o = [0; Self::BYTE_LEN];
        write_words(
            &[
                self.kind,
                self.flags,
                self.file_offset,
                self.file_size,
                self.memory_size,
                self.alignment,
            ],
            &mut o,
        );
        o
    }
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        let w = read_words::<6>(b)?;
        Some(Self {
            kind: w[0],
            flags: w[1],
            file_offset: w[2],
            file_size: w[3],
            memory_size: w[4],
            alignment: w[5],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberRelocV1 {
    pub target_offset: u32,
    pub reloc_type: u16,
    pub reserved: u16,
    pub addend: i32,
}
impl MemberRelocV1 {
    pub const BYTE_LEN: usize = MEMBER_RELOC_V1_SIZE;
    pub fn to_le_bytes(self) -> [u8; 12] {
        let mut o = [0; 12];
        o[..4].copy_from_slice(&self.target_offset.to_le_bytes());
        o[4..6].copy_from_slice(&self.reloc_type.to_le_bytes());
        o[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        o[8..12].copy_from_slice(&self.addend.to_le_bytes());
        o
    }
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            target_offset: u32::from_le_bytes(b.get(..4)?.try_into().ok()?),
            reloc_type: u16::from_le_bytes(b.get(4..6)?.try_into().ok()?),
            reserved: u16::from_le_bytes(b.get(6..8)?.try_into().ok()?),
            addend: i32::from_le_bytes(b.get(8..12)?.try_into().ok()?),
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberExternalEntryV1 {
    pub entry_id: u32,
    pub external_entry_offset: u32,
}
impl MemberExternalEntryV1 {
    pub const BYTE_LEN: usize = 8;
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut o = [0; 8];
        write_words(&[self.entry_id, self.external_entry_offset], &mut o);
        o
    }
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        let w = read_words::<2>(b)?;
        Some(Self {
            entry_id: w[0],
            external_entry_offset: w[1],
        })
    }
}

/// Validate a MemberImage header and its section table for overlap/range/size
/// rules. Semantic checks requiring a validated code-boundary map remain the
/// responsibility of the deployment verifier.
pub fn validate_member_image(bytes: &[u8]) -> Result<MemberImageHeaderV1, ArtifactError> {
    let header = MemberImageHeaderV1::from_le_bytes(bytes).ok_or(ArtifactError::InvalidHeader)?;
    header.validate(bytes)?;
    let mut ranges = [(0u32, 0u32); 16];
    let mut seen = [false; 7];
    let mut data_size = 0u32;
    let data_start = data_start_for_layout(&header.layout)?;
    let data_end_for_reloc = data_start
        .checked_add(header.layout.data_size)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let count =
        usize::try_from(header.section_count).map_err(|_| ArtifactError::ArithmeticOverflow)?;
    let table_len = header
        .section_count
        .checked_mul(header.section_entry_size)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    if count > ranges.len() {
        return Err(ArtifactError::InvalidTable);
    }
    for i in 0..count {
        #[cfg(feature = "host-cost-observation")]
        crate::support::host_cost::count("scan.member_section_records", 0);
        let off = header.section_table_offset as usize + i * MEMBER_IMAGE_SECTION_V1_SIZE;
        let section = MemberImageSectionV1::from_le_bytes(
            bytes
                .get(off..off + MEMBER_IMAGE_SECTION_V1_SIZE)
                .ok_or(ArtifactError::InvalidTable)?,
        )
        .ok_or(ArtifactError::InvalidTable)?;
        if section.flags != 0
            || section.alignment == 0
            || section.alignment & (section.alignment - 1) != 0
            || section.file_offset % 4 != 0
            || !range_ok(section.file_offset, section.file_size, header.total_size)
            || !matches!(section.kind, 1..=6)
        {
            return Err(ArtifactError::InvalidTable);
        }
        if seen[section.kind as usize] {
            return Err(ArtifactError::InvalidTable);
        }
        seen[section.kind as usize] = true;
        if ranges_overlap(
            section.file_offset,
            section.file_size,
            header.section_table_offset,
            table_len,
        ) || ranges_overlap(
            section.file_offset,
            section.file_size,
            0,
            header.header_size,
        ) {
            return Err(ArtifactError::OverlappingRanges);
        }
        // CODE/RODATA/DATA_TEMPLATE are mapped image regions and therefore
        // may only provide an initial file prefix of their memory allocation.
        // The four metadata tables are not mapped regions at all: their bytes
        // live in the object value and `memory_size` must be zero.  Applying
        // file_size <= memory_size to every kind would reject a perfectly
        // valid relocation/export table (or force table bytes to be counted as
        // user memory), while accepting a non-zero table memory footprint would
        // create an undocumented executable/RW alias.
        match section.kind {
            MEMBER_SECTION_CODE_V1 | MEMBER_SECTION_RODATA_V1 | MEMBER_SECTION_DATA_TEMPLATE_V1 => {
                if section.file_size > section.memory_size {
                    return Err(ArtifactError::InvalidTable);
                }
            }
            MEMBER_SECTION_RELOCATION_TABLE_V1
            | MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1
            | MEMBER_SECTION_GROUP_EXPORT_TABLE_V1 => {
                if section.memory_size != 0 {
                    return Err(ArtifactError::InvalidTable);
                }
            }
            _ => return Err(ArtifactError::InvalidTable),
        }
        if section.kind == MEMBER_SECTION_DATA_TEMPLATE_V1 {
            data_size = section.memory_size;
        }
        match section.kind {
            MEMBER_SECTION_RELOCATION_TABLE_V1 => {
                if section.file_size % MEMBER_RELOC_V1_SIZE as u32 != 0 {
                    return Err(ArtifactError::InvalidTable);
                }
                let start = section.file_offset as usize;
                for row in (0..section.file_size as usize).step_by(MEMBER_RELOC_V1_SIZE) {
                    #[cfg(feature = "host-cost-observation")]
                    crate::support::host_cost::count(
                        "scan.member_relocation_records",
                        MEMBER_RELOC_V1_SIZE,
                    );
                    let reloc = MemberRelocV1::from_le_bytes(
                        bytes
                            .get(start + row..start + row + MEMBER_RELOC_V1_SIZE)
                            .ok_or(ArtifactError::InvalidTable)?,
                    )
                    .ok_or(ArtifactError::InvalidTable)?;
                    if reloc.reloc_type != MEMBER_RELOC_BASE32_V1
                        || reloc.reserved != 0
                        || reloc.target_offset % 4 != 0
                        || reloc
                            .target_offset
                            .checked_add(4)
                            .is_none_or(|end| end > data_end_for_reloc)
                        || reloc.target_offset < data_start
                    {
                        return Err(ArtifactError::InvalidTable);
                    }
                }
            }
            MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1 | MEMBER_SECTION_GROUP_EXPORT_TABLE_V1 => {
                if section.file_size % 8 != 0 {
                    return Err(ArtifactError::InvalidTable);
                }
                let start = section.file_offset as usize;
                let mut previous = None;
                for row in (0..section.file_size as usize).step_by(8) {
                    let entry = read_words::<2>(
                        bytes
                            .get(start + row..start + row + 8)
                            .ok_or(ArtifactError::InvalidTable)?,
                    )
                    .ok_or(ArtifactError::InvalidTable)?;
                    if entry[1] % 4 != 0
                        || entry[1]
                            .checked_add(4)
                            .is_none_or(|end| end > header.layout.code_size)
                        || previous.is_some_and(|id| id >= entry[0])
                    {
                        return Err(ArtifactError::InvalidTable);
                    }
                    previous = Some(entry[0]);
                }
            }
            _ => {}
        }
        let expected_memory = match section.kind {
            MEMBER_SECTION_CODE_V1 => Some(header.layout.code_size),
            MEMBER_SECTION_RODATA_V1 => Some(header.layout.rodata_size),
            MEMBER_SECTION_DATA_TEMPLATE_V1 => Some(header.layout.data_size),
            _ => None,
        };
        if expected_memory.is_some_and(|size| section.memory_size != size) {
            return Err(ArtifactError::InvalidTable);
        }
        for &(start, len) in &ranges[..i] {
            if len != 0 && ranges_overlap(start, len, section.file_offset, section.file_size) {
                return Err(ArtifactError::OverlappingRanges);
            }
        }
        ranges[i] = (section.file_offset, section.file_size);
    }
    if !seen[MEMBER_SECTION_CODE_V1 as usize]
        || header.runtime_data_offset == 0
        || header.runtime_data_offset % 4 != 0
        || !seen[MEMBER_SECTION_DATA_TEMPLATE_V1 as usize]
    {
        return Err(ArtifactError::InvalidTable);
    }
    let runtime_end = header
        .runtime_data_offset
        .checked_add(MEMBER_RUNTIME_V1_SIZE as u32)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let data_end = data_start
        .checked_add(data_size)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    if header.runtime_data_offset < data_start || runtime_end > data_end {
        return Err(ArtifactError::InvalidTable);
    }
    // Canonical images have zero-filled bytes between the fixed header/table
    // and section payloads; non-zero padding would make two encodings hash to
    // different images.
    let mut cursor = header.header_size;
    while cursor < header.section_table_offset {
        if bytes[cursor as usize] != 0 {
            return Err(ArtifactError::InvalidTable);
        }
        cursor += 1;
    }
    let mut ordered = ranges;
    ordered[..count].sort_unstable_by_key(|entry| entry.0);
    // The section table itself is followed by canonical zero padding until
    // the first payload.  The same rule applies between payloads and after
    // the final payload; otherwise two byte strings with identical decoded
    // sections would have different image hashes.
    cursor = header
        .section_table_offset
        .checked_add(table_len)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    for &(start, length) in &ordered[..count] {
        let end = start
            .checked_add(length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if start > cursor
            && bytes[cursor as usize..start as usize]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(ArtifactError::InvalidTable);
        }
        cursor = cursor.max(end);
    }
    if cursor < header.total_size
        && bytes[cursor as usize..header.total_size as usize]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(ArtifactError::InvalidTable);
    }
    Ok(header)
}

/// Verify the SHA-256 image seal after structural validation.  The image_hash
/// field itself is zeroed in the preimage.
#[cfg(feature = "domain-image-integrity")]
pub fn validate_member_image_hash(bytes: &[u8]) -> Result<(), ArtifactError> {
    let header = validate_member_image(bytes)?;
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.member_image_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count("sha256.member_image_preimage_bytes", bytes.len());
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(&bytes[..104]);
    hasher.update([0u8; 32]);
    hasher.update(&bytes[136..]);
    let digest: [u8; 32] = hasher.finalize().into();
    if digest != header.image_hash {
        return Err(ArtifactError::InvalidHeader);
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArtifactObjectHeaderV1 {
    pub magic: u32,
    pub format_version: u32,
    pub artifact_kind: u32,
    pub header_size: u32,
    pub total_size: u32,
    pub metadata_offset: u32,
    pub metadata_length: u32,
    pub payload_offset: u32,
    pub payload_length: u32,
    pub flags: u32,
}

impl ArtifactObjectHeaderV1 {
    pub const BYTE_LEN: usize = ARTIFACT_OBJECT_HEADER_V1_SIZE;

    #[must_use]
    pub const fn new(
        artifact_kind: u32,
        total_size: u32,
        metadata_offset: u32,
        metadata_length: u32,
        payload_offset: u32,
        payload_length: u32,
    ) -> Self {
        Self {
            magic: ARTIFACT_OBJECT_MAGIC,
            format_version: ARTIFACT_FORMAT_VERSION_V1,
            artifact_kind,
            header_size: Self::BYTE_LEN as u32,
            total_size,
            metadata_offset,
            metadata_length,
            payload_offset,
            payload_length,
            flags: 0,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.magic,
                self.format_version,
                self.artifact_kind,
                self.header_size,
                self.total_size,
                self.metadata_offset,
                self.metadata_length,
                self.payload_offset,
                self.payload_length,
                self.flags,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<10>(bytes)?;
        Some(Self {
            magic: words[0],
            format_version: words[1],
            artifact_kind: words[2],
            header_size: words[3],
            total_size: words[4],
            metadata_offset: words[5],
            metadata_length: words[6],
            payload_offset: words[7],
            payload_length: words[8],
            flags: words[9],
        })
    }

    pub fn validate(&self, object: &[u8]) -> Result<(), ArtifactError> {
        if self.magic != ARTIFACT_OBJECT_MAGIC
            || self.format_version != ARTIFACT_FORMAT_VERSION_V1
            || self.header_size != Self::BYTE_LEN as u32
            || self.flags != 0
        {
            return Err(ArtifactError::InvalidHeader);
        }
        if !matches!(
            self.artifact_kind,
            ARTIFACT_KIND_MODULE_V1 | ARTIFACT_KIND_KERNEL_RELEASE_V1
        ) {
            return Err(ArtifactError::InvalidKind);
        }
        if usize::try_from(self.total_size).ok() != Some(object.len())
            || object.len() < Self::BYTE_LEN
        {
            return Err(ArtifactError::InvalidTotalSize);
        }
        if self.total_size % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset % 4 != 0 || self.payload_offset % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset < self.header_size || self.payload_offset < self.header_size {
            return Err(ArtifactError::InvalidRange);
        }
        if self.payload_length == 0 {
            return Err(ArtifactError::InvalidRange);
        }
        if !range_ok(self.metadata_offset, self.metadata_length, self.total_size)
            || !range_ok(self.payload_offset, self.payload_length, self.total_size)
        {
            return Err(ArtifactError::InvalidRange);
        }
        if ranges_overlap(
            self.metadata_offset,
            self.metadata_length,
            self.payload_offset,
            self.payload_length,
        ) {
            return Err(ArtifactError::OverlappingRanges);
        }
        let metadata_end = self
            .metadata_offset
            .checked_add(self.metadata_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let payload_end = self
            .payload_offset
            .checked_add(self.payload_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        // Only the complement of these validated ranges is canonical padding.
        let metadata = (self.metadata_offset, metadata_end);
        let payload = (self.payload_offset, payload_end);
        let (first, second) = if metadata.0 <= payload.0 {
            (metadata, payload)
        } else {
            (payload, metadata)
        };
        let mut cursor = self.header_size;
        #[cfg(feature = "host-cost-observation")]
        if self.artifact_kind == ARTIFACT_KIND_KERNEL_RELEASE_V1 {
            crate::support::host_cost::count("scan.kernel_txar_padding_pass", 0);
        }
        for (start, end) in [first, second] {
            if start > cursor
                && object[cursor as usize..start as usize]
                    .iter()
                    .any(|byte| *byte != 0)
            {
                return Err(ArtifactError::InvalidRange);
            }
            cursor = cursor.max(end);
        }
        if object[cursor as usize..self.total_size as usize]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ArtifactError::InvalidRange);
        }
        Ok(())
    }

    #[cfg(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    fn validate_host_gap(&self, object: &[u8]) -> Result<(), ArtifactError> {
        if self.magic != ARTIFACT_OBJECT_MAGIC
            || self.format_version != ARTIFACT_FORMAT_VERSION_V1
            || self.header_size != Self::BYTE_LEN as u32
            || self.flags != 0
        {
            return Err(ArtifactError::InvalidHeader);
        }
        if !matches!(
            self.artifact_kind,
            ARTIFACT_KIND_MODULE_V1 | ARTIFACT_KIND_KERNEL_RELEASE_V1
        ) {
            return Err(ArtifactError::InvalidKind);
        }
        if usize::try_from(self.total_size).ok() != Some(object.len())
            || object.len() < Self::BYTE_LEN
        {
            return Err(ArtifactError::InvalidTotalSize);
        }
        if self.total_size % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset % 4 != 0 || self.payload_offset % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset < self.header_size || self.payload_offset < self.header_size {
            return Err(ArtifactError::InvalidRange);
        }
        if self.payload_length == 0 {
            return Err(ArtifactError::InvalidRange);
        }
        if !range_ok(self.metadata_offset, self.metadata_length, self.total_size)
            || !range_ok(self.payload_offset, self.payload_length, self.total_size)
        {
            return Err(ArtifactError::InvalidRange);
        }
        if ranges_overlap(
            self.metadata_offset,
            self.metadata_length,
            self.payload_offset,
            self.payload_length,
        ) {
            return Err(ArtifactError::OverlappingRanges);
        }
        let metadata_end = self
            .metadata_offset
            .checked_add(self.metadata_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let payload_end = self
            .payload_offset
            .checked_add(self.payload_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        // All structural and overlap checks above are unchanged.
        let metadata = (self.metadata_offset, metadata_end);
        let payload = (self.payload_offset, payload_end);
        let (first, second) = if metadata.0 <= payload.0 {
            (metadata, payload)
        } else {
            (payload, metadata)
        };
        let mut cursor = self.header_size;
        #[cfg(feature = "host-cost-observation")]
        if self.artifact_kind == ARTIFACT_KIND_KERNEL_RELEASE_V1 {
            crate::support::host_cost::count("scan.kernel_txar_padding_pass", 0);
        }
        for (start, end) in [first, second] {
            if start > cursor
                && object[cursor as usize..start as usize]
                    .iter()
                    .any(|byte| *byte != 0)
            {
                return Err(ArtifactError::InvalidRange);
            }
            cursor = cursor.max(end);
        }
        if object[cursor as usize..].iter().any(|byte| *byte != 0) {
            return Err(ArtifactError::InvalidRange);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArtifactTableRefV1 {
    pub offset: u32,
    pub count: u32,
    pub entry_size: u32,
}

impl ArtifactTableRefV1 {
    pub const BYTE_LEN: usize = ARTIFACT_TABLE_REF_V1_SIZE;

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset: 0,
            count: 0,
            entry_size: 0,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.count == 0 && self.offset == 0 && self.entry_size == 0
    }

    #[must_use]
    pub const fn new(offset: u32, count: u32, entry_size: u32) -> Self {
        Self {
            offset,
            count,
            entry_size,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(&[self.offset, self.count, self.entry_size], &mut out);
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<3>(bytes)?;
        Some(Self::new(words[0], words[1], words[2]))
    }

    pub fn validate(
        self,
        metadata_offset: u32,
        metadata_length: u32,
        expected_entry_size: u32,
        total_size: u32,
    ) -> Result<(), ArtifactError> {
        if self.is_empty() {
            return Ok(());
        }
        if self.count == 0 || self.offset == 0 || self.entry_size == 0 {
            return Err(ArtifactError::InvalidTable);
        }
        if self.offset % 4 != 0
            || self.entry_size != expected_entry_size
            || self.offset < metadata_offset
        {
            return Err(ArtifactError::InvalidTable);
        }
        let bytes = self
            .count
            .checked_mul(self.entry_size)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let metadata_end = metadata_offset
            .checked_add(metadata_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if !range_ok(self.offset, bytes, total_size) || !range_ok(self.offset, bytes, metadata_end)
        {
            return Err(ArtifactError::InvalidTable);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArtifactSpanRefV1 {
    pub offset: u32,
    pub length: u32,
}

impl ArtifactSpanRefV1 {
    pub const BYTE_LEN: usize = ARTIFACT_SPAN_REF_V1_SIZE;

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset: 0,
            length: 0,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.offset == 0 && self.length == 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(&[self.offset, self.length], &mut out);
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self {
            offset: words[0],
            length: words[1],
        })
    }

    pub fn validate(
        self,
        metadata_offset: u32,
        metadata_length: u32,
        total_size: u32,
    ) -> Result<(), ArtifactError> {
        if self.is_empty() {
            return Ok(());
        }
        if self.offset == 0 || self.length == 0 {
            return Err(ArtifactError::InvalidSpan);
        }
        if self.offset % 4 != 0 || self.offset < metadata_offset {
            return Err(ArtifactError::InvalidSpan);
        }
        let metadata_end = metadata_offset
            .checked_add(metadata_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if !range_ok(self.offset, self.length, total_size)
            || !range_ok(self.offset, self.length, metadata_end)
        {
            return Err(ArtifactError::InvalidSpan);
        }
        Ok(())
    }
}

/// Chain-native immutable object reference. Truncating either word to a
/// runtime `u32` handle is invalid.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArtifactRefV1 {
    pub artifact_id: u64,
    pub artifact_version: u64,
}

impl ArtifactRefV1 {
    pub const BYTE_LEN: usize = 16;

    #[must_use]
    pub const fn new(artifact_id: u64, artifact_version: u64) -> Self {
        Self {
            artifact_id,
            artifact_version,
        }
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.artifact_id != 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[..8].copy_from_slice(&self.artifact_id.to_le_bytes());
        out[8..].copy_from_slice(&self.artifact_version.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            artifact_id: u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
            artifact_version: u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?),
        })
    }
}

#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleRefV1 {
    pub artifact_id: u64,
    pub artifact_version: u64,
}

impl ModuleRefV1 {
    pub const BYTE_LEN: usize = ArtifactRefV1::BYTE_LEN;

    #[must_use]
    pub const fn new(artifact_id: u64, artifact_version: u64) -> Self {
        Self {
            artifact_id,
            artifact_version,
        }
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.artifact_id != 0
    }

    #[must_use]
    pub const fn as_artifact_ref(self) -> ArtifactRefV1 {
        ArtifactRefV1::new(self.artifact_id, self.artifact_version)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.as_artifact_ref().to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let reference = ArtifactRefV1::from_le_bytes(bytes)?;
        Some(Self::new(reference.artifact_id, reference.artifact_version))
    }
}

#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelReleaseRefV1 {
    pub artifact_id: u64,
    pub artifact_version: u64,
}

impl KernelReleaseRefV1 {
    pub const BYTE_LEN: usize = ArtifactRefV1::BYTE_LEN;

    #[must_use]
    pub const fn new(artifact_id: u64, artifact_version: u64) -> Self {
        Self {
            artifact_id,
            artifact_version,
        }
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.artifact_id != 0
    }

    #[must_use]
    pub const fn as_artifact_ref(self) -> ArtifactRefV1 {
        ArtifactRefV1::new(self.artifact_id, self.artifact_version)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.as_artifact_ref().to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let reference = ArtifactRefV1::from_le_bytes(bytes)?;
        Some(Self::new(reference.artifact_id, reference.artifact_version))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleAbiRequirementV1 {
    pub txplane_abi: AbiVersionV1,
    pub kcall_abi: AbiVersionV1,
    pub hcall_abi: AbiVersionV1,
    pub hook_abi: AbiVersionV1,
    pub kernel_module_abi: AbiVersionV1,
}

impl ModuleAbiRequirementV1 {
    pub const BYTE_LEN: usize = MODULE_ABI_REQUIREMENT_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.txplane_abi,
                self.kcall_abi,
                self.hcall_abi,
                self.hook_abi,
                self.kernel_module_abi,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<5>(bytes)?;
        Some(Self {
            txplane_abi: words[0],
            kcall_abi: words[1],
            hcall_abi: words[2],
            hook_abi: words[3],
            kernel_module_abi: words[4],
        })
    }

    /// A release supporting `(major, minor)` can satisfy a requirement when
    /// its major matches and its minor is not lower.
    #[must_use]
    pub const fn is_compatible_with(self, release: Self) -> bool {
        version_compatible(release.txplane_abi, self.txplane_abi)
            && version_compatible(release.kcall_abi, self.kcall_abi)
            && version_compatible(release.hcall_abi, self.hcall_abi)
            && version_compatible(release.kernel_module_abi, self.kernel_module_abi)
            && (self.hook_abi == 0 || version_compatible(release.hook_abi, self.hook_abi))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleArtifactMetadataV2 {
    pub metadata_version: u32,
    pub module_id: u32,
    pub module_kind: u32,
    pub primary_export_id: u32,
    pub abi_requirement: ModuleAbiRequirementV1,
    pub policy_id: u32,
    pub security_hook_mask: u32,
    pub stack_budget: u32,
    pub trace_requirement: u32,
    pub flags: u32,
    pub export_table: ArtifactTableRefV1,
    pub function_kcall_abi_table: ArtifactTableRefV1,
    pub hcall_requirement_table: ArtifactTableRefV1,
    pub error_code_table: ArtifactTableRefV1,
    pub config_table: ArtifactTableRefV1,
    pub config_bytes: ArtifactSpanRefV1,
    pub service_requirement_table: ArtifactTableRefV1,
}

impl ModuleArtifactMetadataV2 {
    pub const BYTE_LEN: usize = MODULE_ARTIFACT_METADATA_V2_SIZE;
    pub const VERSION: u32 = 2;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        let mut offset = 0usize;
        for word in [
            self.metadata_version,
            self.module_id,
            self.module_kind,
            self.primary_export_id,
            self.abi_requirement.txplane_abi,
            self.abi_requirement.kcall_abi,
            self.abi_requirement.hcall_abi,
            self.abi_requirement.hook_abi,
            self.abi_requirement.kernel_module_abi,
            self.policy_id,
            self.security_hook_mask,
            self.stack_budget,
            self.trace_requirement,
            self.flags,
        ] {
            out[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            offset += 4;
        }
        for table in [
            self.export_table,
            self.function_kcall_abi_table,
            self.hcall_requirement_table,
            self.error_code_table,
            self.config_table,
        ] {
            out[offset..offset + 12].copy_from_slice(&table.to_le_bytes());
            offset += 12;
        }
        out[offset..offset + 8].copy_from_slice(&self.config_bytes.to_le_bytes());
        out[124..136].copy_from_slice(&self.service_requirement_table.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let word = |index: usize| -> Option<u32> {
            let start = index * 4;
            u32::from_le_bytes(bytes[start..start + 4].try_into().ok()?).into()
        };
        let table = |offset: usize| ArtifactTableRefV1::from_le_bytes(&bytes[offset..offset + 12]);
        Some(Self {
            metadata_version: word(0)?,
            module_id: word(1)?,
            module_kind: word(2)?,
            primary_export_id: word(3)?,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: word(4)?,
                kcall_abi: word(5)?,
                hcall_abi: word(6)?,
                hook_abi: word(7)?,
                kernel_module_abi: word(8)?,
            },
            policy_id: word(9)?,
            security_hook_mask: word(10)?,
            stack_budget: word(11)?,
            trace_requirement: word(12)?,
            flags: word(13)?,
            export_table: table(56)?,
            function_kcall_abi_table: table(68)?,
            hcall_requirement_table: table(80)?,
            error_code_table: table(92)?,
            config_table: table(104)?,
            config_bytes: ArtifactSpanRefV1::from_le_bytes(&bytes[116..124])?,
            service_requirement_table: table(124)?,
        })
    }

    pub fn validate(&self) -> Result<(), ArtifactError> {
        if self.metadata_version != Self::VERSION
            || self.module_id == ARTIFACT_INVALID_ID_V1
            || self.flags != 0
            || self.stack_budget == 0
            || !matches!(
                self.module_kind,
                MODULE_KIND_POLICY_V1 | MODULE_KIND_SECURITY_V1 | MODULE_KIND_FUNCTION_V1
            )
            || !matches!(
                self.trace_requirement,
                TRACE_REQUIREMENT_EFFECT_V1 | TRACE_REQUIREMENT_LINEAGE_V1
            )
        {
            return Err(ArtifactError::InvalidMetadata);
        }
        if self.abi_requirement.txplane_abi == 0
            || self.abi_requirement.kcall_abi == 0
            || self.abi_requirement.hcall_abi == 0
            || self.abi_requirement.kernel_module_abi == 0
        {
            return Err(ArtifactError::InvalidMetadata);
        }
        match self.module_kind {
            MODULE_KIND_POLICY_V1 => {
                if self.policy_id == ARTIFACT_INVALID_ID_V1
                    || self.security_hook_mask != 0
                    || self.abi_requirement.hook_abi != 0
                {
                    return Err(ArtifactError::InvalidMetadata);
                }
            }
            MODULE_KIND_SECURITY_V1 => {
                if self.policy_id != ARTIFACT_INVALID_ID_V1
                    || self.security_hook_mask == 0
                    || self.security_hook_mask & !SECURITY_HOOK_MASK_V1 != 0
                    || self.abi_requirement.hook_abi == 0
                {
                    return Err(ArtifactError::InvalidMetadata);
                }
            }
            MODULE_KIND_FUNCTION_V1 => {
                if self.policy_id != ARTIFACT_INVALID_ID_V1
                    || self.security_hook_mask != 0
                    || self.abi_requirement.hook_abi != 0
                {
                    return Err(ArtifactError::InvalidMetadata);
                }
            }
            _ => return Err(ArtifactError::InvalidMetadata),
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleExportEntryV1 {
    pub export_id: u32,
    pub entry_offset: u32,
    pub abi_ref: u32,
    pub flags: u32,
}

impl ModuleExportEntryV1 {
    pub const BYTE_LEN: usize = MODULE_EXPORT_ENTRY_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[self.export_id, self.entry_offset, self.abi_ref, self.flags],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<4>(bytes)?;
        Some(Self {
            export_id: words[0],
            entry_offset: words[1],
            abi_ref: words[2],
            flags: words[3],
        })
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.flags == 0 && self.entry_offset % 4 == 0 && self.export_id != ARTIFACT_INVALID_ID_V1
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct HCallRequirementV1 {
    pub hcall_id: u32,
    pub hcall_abi: u32,
}

impl HCallRequirementV1 {
    pub const BYTE_LEN: usize = HCALL_REQUIREMENT_V1_SIZE;

    #[must_use]
    pub const fn new(hcall_id: u32, hcall_abi: u32) -> Self {
        Self {
            hcall_id,
            hcall_abi,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(&[self.hcall_id, self.hcall_abi], &mut out);
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self::new(words[0], words[1]))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleConfigEntryV1 {
    pub offset: u32,
    pub length: u32,
}

impl ModuleConfigEntryV1 {
    pub const BYTE_LEN: usize = MODULE_CONFIG_ENTRY_V1_SIZE;

    #[must_use]
    pub const fn new(offset: u32, length: u32) -> Self {
        Self { offset, length }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(&[self.offset, self.length], &mut out);
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self::new(words[0], words[1]))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelReleaseCompatibilityV1 {
    pub txplane_abi: AbiVersionV1,
    pub kcall_abi: AbiVersionV1,
    pub hcall_abi: AbiVersionV1,
    pub hook_abi: AbiVersionV1,
    pub kernel_module_abi: AbiVersionV1,
}

impl KernelReleaseCompatibilityV1 {
    pub const BYTE_LEN: usize = KERNEL_RELEASE_COMPATIBILITY_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        ModuleAbiRequirementV1 {
            txplane_abi: self.txplane_abi,
            kcall_abi: self.kcall_abi,
            hcall_abi: self.hcall_abi,
            hook_abi: self.hook_abi,
            kernel_module_abi: self.kernel_module_abi,
        }
        .to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let requirement = ModuleAbiRequirementV1::from_le_bytes(bytes)?;
        Some(Self {
            txplane_abi: requirement.txplane_abi,
            kcall_abi: requirement.kcall_abi,
            hcall_abi: requirement.hcall_abi,
            hook_abi: requirement.hook_abi,
            kernel_module_abi: requirement.kernel_module_abi,
        })
    }

    #[must_use]
    pub const fn supports(self, requirement: ModuleAbiRequirementV1) -> bool {
        requirement.is_compatible_with(ModuleAbiRequirementV1 {
            txplane_abi: self.txplane_abi,
            kcall_abi: self.kcall_abi,
            hcall_abi: self.hcall_abi,
            hook_abi: self.hook_abi,
            kernel_module_abi: self.kernel_module_abi,
        })
    }

    /// A kernel release must publish every compatibility dimension.  Zero is
    /// reserved for an omitted/unknown requirement and is therefore not a
    /// valid release declaration (module requirements may use zero only for a
    /// non-security hook ABI).
    #[must_use]
    pub const fn well_formed(self) -> bool {
        self.txplane_abi != 0
            && self.kcall_abi != 0
            && self.hcall_abi != 0
            && self.hook_abi != 0
            && self.kernel_module_abi != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelReleaseMetadataV1 {
    pub metadata_version: u32,
    pub compatibility: KernelReleaseCompatibilityV1,
    pub image_layout: KernelImageLayoutV1,
}

impl Default for KernelReleaseMetadataV1 {
    fn default() -> Self {
        Self {
            metadata_version: 0,
            compatibility: KernelReleaseCompatibilityV1::default(),
            image_layout: KernelImageLayoutV1 {
                version: 0,
                kernel_span: 0,
                entry_offset: 0,
                stack_base_offset: 0,
                stack_size: 0,
                control_page_offset: 0,
                control_page_size: 0,
                reserved: 0,
            },
        }
    }
}

impl KernelReleaseMetadataV1 {
    pub const BYTE_LEN: usize = KERNEL_RELEASE_METADATA_V1_SIZE;
    pub const VERSION: u32 = 1;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[..4].copy_from_slice(&self.metadata_version.to_le_bytes());
        out[4..24].copy_from_slice(&self.compatibility.to_le_bytes());
        let layout = [
            self.image_layout.version,
            self.image_layout.kernel_span,
            self.image_layout.entry_offset,
            self.image_layout.stack_base_offset,
            self.image_layout.stack_size,
            self.image_layout.control_page_offset,
            self.image_layout.control_page_size,
            self.image_layout.reserved,
        ];
        write_words(&layout, &mut out[24..56]);
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            metadata_version: u32::from_le_bytes(bytes[..4].try_into().ok()?),
            compatibility: KernelReleaseCompatibilityV1::from_le_bytes(&bytes[4..24])?,
            image_layout: KernelImageLayoutV1 {
                version: u32::from_le_bytes(bytes[24..28].try_into().ok()?),
                kernel_span: u32::from_le_bytes(bytes[28..32].try_into().ok()?),
                entry_offset: u32::from_le_bytes(bytes[32..36].try_into().ok()?),
                stack_base_offset: u32::from_le_bytes(bytes[36..40].try_into().ok()?),
                stack_size: u32::from_le_bytes(bytes[40..44].try_into().ok()?),
                control_page_offset: u32::from_le_bytes(bytes[44..48].try_into().ok()?),
                control_page_size: u32::from_le_bytes(bytes[48..52].try_into().ok()?),
                reserved: u32::from_le_bytes(bytes[52..56].try_into().ok()?),
            },
        })
    }

    #[must_use]
    pub const fn validate(&self) -> bool {
        self.metadata_version == Self::VERSION
            && self.compatibility.well_formed()
            && self.image_layout.version == KernelImageLayoutV1::VERSION
            && self.image_layout.reserved == 0
            && self.image_layout.kernel_span != 0
            && self.image_layout.stack_size != 0
            && self.image_layout.control_page_size == CONTROL_PAGE_V1_SIZE
            && self.image_layout.entry_offset % 4 == 0
            && match self.image_layout.entry_offset.checked_add(4) {
                Some(end) => end <= self.image_layout.kernel_span,
                None => false,
            }
            && match self
                .image_layout
                .stack_base_offset
                .checked_add(self.image_layout.stack_size)
            {
                Some(end) => end <= self.image_layout.kernel_span,
                None => false,
            }
            && self.image_layout.stack_base_offset % STACK_ALIGNMENT == 0
            && self.image_layout.stack_size % STACK_ALIGNMENT == 0
            && self.image_layout.control_page_offset % PAGE_SIZE == 0
            && match self
                .image_layout
                .control_page_offset
                .checked_add(self.image_layout.control_page_size)
            {
                Some(end) => end <= self.image_layout.kernel_span,
                None => false,
            }
            && !ranges_overlap(
                self.image_layout.entry_offset,
                4,
                self.image_layout.stack_base_offset,
                self.image_layout.stack_size,
            )
            && !ranges_overlap(
                self.image_layout.entry_offset,
                4,
                self.image_layout.control_page_offset,
                self.image_layout.control_page_size,
            )
            && !ranges_overlap(
                self.image_layout.stack_base_offset,
                self.image_layout.stack_size,
                self.image_layout.control_page_offset,
                self.image_layout.control_page_size,
            )
    }
}

/// Validate a complete immutable artifact container and its kind-specific
/// metadata.  This is the fail-closed entry point for chain/host readers; a
/// successful header-only [`ArtifactObjectHeaderV1::validate`] is not enough,
/// because it cannot check table references or semantic cross-links.
pub fn validate_artifact(object: &[u8]) -> Result<ArtifactObjectHeaderV1, ArtifactError> {
    let header =
        ArtifactObjectHeaderV1::from_le_bytes(object).ok_or(ArtifactError::InvalidHeader)?;
    match header.artifact_kind {
        ARTIFACT_KIND_MODULE_V1 => {
            validate_module_artifact(object)?;
        }
        ARTIFACT_KIND_KERNEL_RELEASE_V1 => {
            validate_kernel_release_artifact(object)?;
        }
        _ => return Err(ArtifactError::InvalidKind),
    }
    Ok(header)
}

/// Validate a complete `ModuleArtifact` container and return its fixed
/// metadata record.  ELF/ISA and relocation instruction semantics are
/// deliberately left to the deployment verifier; this function checks every
/// ABI-visible range and reference that can be checked without an ELF parser.
pub fn validate_module_artifact(object: &[u8]) -> Result<ModuleArtifactMetadataV2, ArtifactError> {
    let header =
        ArtifactObjectHeaderV1::from_le_bytes(object).ok_or(ArtifactError::InvalidHeader)?;
    #[cfg(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    header.validate_host_gap(object)?;
    #[cfg(not(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    )))]
    header.validate(object)?;
    if header.artifact_kind != ARTIFACT_KIND_MODULE_V1 {
        return Err(ArtifactError::InvalidKind);
    }
    if header.metadata_length < MODULE_ARTIFACT_METADATA_V2_SIZE as u32 {
        return Err(ArtifactError::InvalidMetadata);
    }
    let metadata_end = header
        .metadata_offset
        .checked_add(header.metadata_length)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let metadata = object
        .get(header.metadata_offset as usize..metadata_end as usize)
        .ok_or(ArtifactError::InvalidMetadata)?;
    let record =
        ModuleArtifactMetadataV2::from_le_bytes(metadata).ok_or(ArtifactError::InvalidMetadata)?;
    record.validate()?;
    validate_module_metadata_ranges(object, &header, &record, metadata_end)?;
    Ok(record)
}

/// Validate a complete `KernelReleaseArtifact` container and return its fixed
/// metadata record.
pub fn validate_kernel_release_artifact(
    object: &[u8],
) -> Result<KernelReleaseMetadataV1, ArtifactError> {
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count("validate.kernel_release_input_bytes", object.len());
    let header =
        ArtifactObjectHeaderV1::from_le_bytes(object).ok_or(ArtifactError::InvalidHeader)?;
    #[cfg(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    header.validate_host_gap(object)?;
    #[cfg(not(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    )))]
    header.validate(object)?;
    if header.artifact_kind != ARTIFACT_KIND_KERNEL_RELEASE_V1 {
        return Err(ArtifactError::InvalidKind);
    }
    if header.metadata_length < KERNEL_RELEASE_METADATA_V1_SIZE as u32 {
        return Err(ArtifactError::InvalidMetadata);
    }
    let metadata_end = header
        .metadata_offset
        .checked_add(header.metadata_length)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let metadata = object
        .get(header.metadata_offset as usize..metadata_end as usize)
        .ok_or(ArtifactError::InvalidMetadata)?;
    let record =
        KernelReleaseMetadataV1::from_le_bytes(metadata).ok_or(ArtifactError::InvalidMetadata)?;
    if !record.validate() {
        return Err(ArtifactError::InvalidMetadata);
    }
    // Kernel release V1 has no optional metadata tables.  A future table must
    // use a new ArtifactFormatVersion; accepting non-zero bytes here would make
    // two different encodings equivalent to the same release declaration.
    if metadata[KERNEL_RELEASE_METADATA_V1_SIZE..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ArtifactError::InvalidMetadata);
    }
    Ok(record)
}

/// Check the metadata arena and all module table cross-references.  The
/// records are intentionally parsed in-place so this remains `no_std` and
/// does not allocate based on attacker-controlled table counts.
fn validate_module_metadata_ranges(
    object: &[u8],
    header: &ArtifactObjectHeaderV1,
    metadata: &ModuleArtifactMetadataV2,
    metadata_end: u32,
) -> Result<(), ArtifactError> {
    let metadata_start = header.metadata_offset;
    let tables = [
        (metadata.export_table, MODULE_EXPORT_ENTRY_V1_SIZE as u32),
        (
            metadata.function_kcall_abi_table,
            FUNCTION_KCALL_ABI_V1_SIZE as u32,
        ),
        (
            metadata.hcall_requirement_table,
            HCALL_REQUIREMENT_V1_SIZE as u32,
        ),
        (metadata.error_code_table, 4),
        (metadata.config_table, MODULE_CONFIG_ENTRY_V1_SIZE as u32),
        (
            metadata.service_requirement_table,
            super::context::object_services::ServiceImportV1::BYTE_LEN as u32,
        ),
    ];

    // Main record, five tables and config bytes all occupy disjoint ranges in
    // the metadata arena.  The fixed array avoids a Vec while still checking
    // every pair for overlap.
    let mut ranges = [(0u32, 0u32); 8];
    ranges[0] = (metadata_start, MODULE_ARTIFACT_METADATA_V2_SIZE as u32);
    let mut range_count = 1usize;
    for (table, expected_size) in tables {
        table.validate(
            metadata_start,
            header.metadata_length,
            expected_size,
            header.total_size,
        )?;
        if table.is_empty() {
            continue;
        }
        let bytes = table
            .count
            .checked_mul(table.entry_size)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let end = table
            .offset
            .checked_add(bytes)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if end > metadata_end {
            return Err(ArtifactError::InvalidTable);
        }
        if ranges[..range_count]
            .iter()
            .any(|&(start, length)| ranges_overlap(start, length, table.offset, bytes))
        {
            return Err(ArtifactError::OverlappingRanges);
        }
        if range_count == ranges.len() {
            return Err(ArtifactError::InvalidTable);
        }
        ranges[range_count] = (table.offset, bytes);
        range_count += 1;
    }

    metadata
        .config_bytes
        .validate(metadata_start, header.metadata_length, header.total_size)?;
    if !metadata.config_bytes.is_empty() {
        let span_end = metadata
            .config_bytes
            .offset
            .checked_add(metadata.config_bytes.length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        if span_end > metadata_end
            || ranges[..range_count].iter().any(|&(start, length)| {
                ranges_overlap(
                    start,
                    length,
                    metadata.config_bytes.offset,
                    metadata.config_bytes.length,
                )
            })
        {
            return Err(ArtifactError::OverlappingRanges);
        }
        ranges[range_count] = (metadata.config_bytes.offset, metadata.config_bytes.length);
        range_count += 1;
    }

    // Unknown bytes in the metadata arena are canonical zero padding.  This
    // catches a producer accidentally appending a second, unregistered table.
    for cursor in metadata_start..metadata_end {
        let covered = ranges[..range_count]
            .iter()
            .any(|&(start, length)| cursor >= start && cursor < start + length);
        if !covered && object[cursor as usize] != 0 {
            return Err(ArtifactError::InvalidTable);
        }
    }

    let imports = metadata.service_requirement_table;
    if imports.count > super::context::object_services::MAX_IMPORTS
        || (imports.count != 0 && metadata.module_kind != MODULE_KIND_FUNCTION_V1)
    {
        return Err(ArtifactError::InvalidTable);
    }
    let mut previous = 0;
    for index in 0..imports.count {
        let offset = imports.offset as usize + index as usize * 16;
        let row = super::context::object_services::ServiceImportV1::from_le_bytes(
            &object[offset..offset + 16],
        )
        .ok_or(ArtifactError::InvalidTable)?;
        if !row.valid() || row.import_id <= previous {
            return Err(ArtifactError::InvalidTable);
        }
        previous = row.import_id;
    }
    let export_table = tables[0].0;
    let function_table = tables[1].0;
    let hcall_table = tables[2].0;
    let error_table = tables[3].0;
    let config_table = tables[4].0;

    validate_module_exports(object, metadata, export_table, function_table)?;
    validate_module_function_abis(
        object,
        function_table,
        error_table,
        export_table,
        header.metadata_offset,
        metadata_end,
    )?;
    validate_module_hcalls(object, hcall_table)?;
    validate_module_errors(object, error_table)?;
    validate_module_configs(object, config_table, metadata.config_bytes)?;
    Ok(())
}

fn table_entry<'a>(
    object: &'a [u8],
    table: ArtifactTableRefV1,
    index: u32,
    byte_len: usize,
) -> Option<&'a [u8]> {
    if index >= table.count || table.entry_size as usize != byte_len {
        return None;
    }
    let index_offset = index.checked_mul(table.entry_size)?;
    let start = table.offset.checked_add(index_offset)? as usize;
    let end = start.checked_add(byte_len)?;
    object.get(start..end)
}

/// Read one export from metadata returned by [`validate_module_artifact`].
#[must_use]
pub fn module_export_at(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
    index: u32,
) -> Option<ModuleExportEntryV1> {
    ModuleExportEntryV1::from_le_bytes(table_entry(
        object,
        metadata.export_table,
        index,
        ModuleExportEntryV1::BYTE_LEN,
    )?)
}

/// Read one stable error code from validated module metadata.
#[must_use]
pub fn module_error_code_at(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
    index: u32,
) -> Option<u32> {
    let bytes = table_entry(object, metadata.error_code_table, index, 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Read one declared host-call requirement from validated module metadata.
#[must_use]
pub fn module_hcall_requirement_at(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
    index: u32,
) -> Option<HCallRequirementV1> {
    HCallRequirementV1::from_le_bytes(table_entry(
        object,
        metadata.hcall_requirement_table,
        index,
        HCallRequirementV1::BYTE_LEN,
    )?)
}

/// Resolve the function ABI referenced by an export.
#[must_use]
pub fn function_kcall_abi_for_export(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
    export: ModuleExportEntryV1,
) -> Option<crate::protocol::stable_v1::records::kernel_module::FunctionKCallAbiV1> {
    use crate::protocol::stable_v1::records::kernel_module::FunctionKCallAbiV1;

    let table = metadata.function_kcall_abi_table;
    if table.entry_size as usize != FunctionKCallAbiV1::BYTE_LEN {
        return None;
    }
    let relative = export.abi_ref.checked_sub(table.offset)?;
    if export.abi_ref == 0 || relative % table.entry_size != 0 {
        return None;
    }
    FunctionKCallAbiV1::from_le_bytes(table_entry(
        object,
        table,
        relative / table.entry_size,
        FunctionKCallAbiV1::BYTE_LEN,
    )?)
}

/// Resolve the declared primary export without searching arbitrary bytes.
#[must_use]
pub fn primary_module_export(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
) -> Option<ModuleExportEntryV1> {
    if metadata.primary_export_id == ARTIFACT_INVALID_ID_V1 {
        return None;
    }
    (0..metadata.export_table.count)
        .filter_map(|index| module_export_at(object, metadata, index))
        .find(|export| export.export_id == metadata.primary_export_id)
}

fn offset_in_table(table: ArtifactTableRefV1, offset: u32, entry_size: u32) -> bool {
    if table.is_empty()
        || entry_size == 0
        || table.entry_size != entry_size
        || offset < table.offset
    {
        return false;
    }
    let delta = offset - table.offset;
    delta % entry_size == 0 && delta / entry_size < table.count
}

fn validate_module_exports(
    object: &[u8],
    metadata: &ModuleArtifactMetadataV2,
    exports: ArtifactTableRefV1,
    function_abis: ArtifactTableRefV1,
) -> Result<(), ArtifactError> {
    let mut previous = None;
    let mut primary_found = metadata.primary_export_id == ARTIFACT_INVALID_ID_V1;
    for index in 0..exports.count {
        let row = ModuleExportEntryV1::from_le_bytes(
            table_entry(object, exports, index, MODULE_EXPORT_ENTRY_V1_SIZE)
                .ok_or(ArtifactError::InvalidTable)?,
        )
        .ok_or(ArtifactError::InvalidTable)?;
        // Export offsets are normalized image offsets, not offsets into the
        // serialized Artifact container.  A sparse ET_DYN image may have a
        // normalized code span larger than the raw payload, so comparing this
        // value with `ArtifactObjectHeader::payload_length` would reject valid
        // artifacts.  The deployment verifier, which owns the normalized
        // segment map, checks the complete RX range and instruction boundary.
        if !row.is_valid() || previous.is_some_and(|value| value >= row.export_id) {
            return Err(ArtifactError::InvalidMetadata);
        }
        if row.export_id == metadata.primary_export_id {
            primary_found = true;
        }
        if row.abi_ref != 0 {
            if metadata.module_kind != MODULE_KIND_FUNCTION_V1
                || !offset_in_table(
                    function_abis,
                    row.abi_ref,
                    FUNCTION_KCALL_ABI_V1_SIZE as u32,
                )
            {
                return Err(ArtifactError::InvalidMetadata);
            }
        }
        previous = Some(row.export_id);
    }
    // Policy and security modules are entered through their declared primary
    // entry.  Function modules may intentionally have no primary entry (their
    // exports are selected by FunctionKCallBinding), represented by INVALID.
    if matches!(
        metadata.module_kind,
        MODULE_KIND_POLICY_V1 | MODULE_KIND_SECURITY_V1
    ) && metadata.primary_export_id == ARTIFACT_INVALID_ID_V1
    {
        return Err(ArtifactError::InvalidMetadata);
    }
    if !primary_found {
        return Err(ArtifactError::InvalidMetadata);
    }
    Ok(())
}

fn validate_module_function_abis(
    object: &[u8],
    function_abis: ArtifactTableRefV1,
    error_codes: ArtifactTableRefV1,
    exports: ArtifactTableRefV1,
    metadata_start: u32,
    metadata_end: u32,
) -> Result<(), ArtifactError> {
    for index in 0..function_abis.count {
        let row = read_words::<6>(
            table_entry(object, function_abis, index, FUNCTION_KCALL_ABI_V1_SIZE)
                .ok_or(ArtifactError::InvalidTable)?,
        )
        .ok_or(ArtifactError::InvalidTable)?;
        // Layout references are artifact-relative metadata references.  The
        // actual descriptor format is owned by the deployment verifier, but a
        // non-zero reference must at least point into this immutable metadata
        // arena and be 4-byte aligned.
        for reference in [row[0], row[1]] {
            if reference != 0
                && (reference % 4 != 0
                    || reference < metadata_start
                    || reference
                        .checked_add(4)
                        .is_none_or(|end| end > metadata_end))
            {
                return Err(ArtifactError::InvalidMetadata);
            }
        }
        if row[5] == 0 {
            if row[4] != 0 {
                return Err(ArtifactError::InvalidMetadata);
            }
        } else if row[4]
            .checked_add(row[5])
            .is_none_or(|end| end > error_codes.count)
        {
            return Err(ArtifactError::InvalidMetadata);
        }

        // Every declared ABI record must be reachable from an export.  This
        // prevents governance from activating an unreferenced call ABI.
        let abi_offset = function_abis
            .offset
            .checked_add(
                index
                    .checked_mul(FUNCTION_KCALL_ABI_V1_SIZE as u32)
                    .ok_or(ArtifactError::ArithmeticOverflow)?,
            )
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let referenced = (0..exports.count).any(|export_index| {
            table_entry(object, exports, export_index, MODULE_EXPORT_ENTRY_V1_SIZE)
                .and_then(ModuleExportEntryV1::from_le_bytes)
                .is_some_and(|export| export.abi_ref == abi_offset)
        });
        if !referenced {
            return Err(ArtifactError::InvalidMetadata);
        }
    }
    Ok(())
}

fn validate_module_hcalls(object: &[u8], table: ArtifactTableRefV1) -> Result<(), ArtifactError> {
    let mut previous = None;
    for index in 0..table.count {
        let row = HCallRequirementV1::from_le_bytes(
            table_entry(object, table, index, HCALL_REQUIREMENT_V1_SIZE)
                .ok_or(ArtifactError::InvalidTable)?,
        )
        .ok_or(ArtifactError::InvalidTable)?;
        let key = (row.hcall_id, row.hcall_abi);
        // HCALL requirements are consumed by the kernel→host namespace.  A
        // KCALL/invalid id here would otherwise be accepted as metadata and
        // could later alias a user-facing dispatch number when the host builds
        // the module's allowed-call set.  The concrete assigned/executable
        // catalogue remains a suite/loader concern, but the namespace bit is
        // an invariant of the shared ABI itself.
        if row.hcall_id & HCALL_BIT == 0
            || row.hcall_abi == 0
            || previous.is_some_and(|value| value >= key)
        {
            return Err(ArtifactError::InvalidMetadata);
        }
        previous = Some(key);
    }
    Ok(())
}

fn validate_module_errors(object: &[u8], table: ArtifactTableRefV1) -> Result<(), ArtifactError> {
    let mut previous = None;
    for index in 0..table.count {
        let code = u32::from_le_bytes(
            table_entry(object, table, index, 4)
                .ok_or(ArtifactError::InvalidTable)?
                .try_into()
                .map_err(|_| ArtifactError::InvalidTable)?,
        );
        if code == 0 || previous.is_some_and(|value| value >= code) {
            return Err(ArtifactError::InvalidMetadata);
        }
        previous = Some(code);
    }
    Ok(())
}

fn validate_module_configs(
    object: &[u8],
    table: ArtifactTableRefV1,
    config_bytes: ArtifactSpanRefV1,
) -> Result<(), ArtifactError> {
    if table.count != 0 && config_bytes.is_empty() {
        return Err(ArtifactError::InvalidTable);
    }
    let config_end = config_bytes
        .offset
        .checked_add(config_bytes.length)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let mut ranges = [(0u32, 0u32); 64];
    let mut range_count = 0usize;
    for index in 0..table.count {
        let row = ModuleConfigEntryV1::from_le_bytes(
            table_entry(object, table, index, MODULE_CONFIG_ENTRY_V1_SIZE)
                .ok_or(ArtifactError::InvalidTable)?,
        )
        .ok_or(ArtifactError::InvalidTable)?;
        if row.length == 0 {
            if config_bytes.is_empty()
                || row.offset < config_bytes.offset
                || row.offset > config_end
                || row.offset % 4 != 0
            {
                return Err(ArtifactError::InvalidTable);
            }
            continue;
        }
        if row.offset % 4 != 0
            || row.offset < config_bytes.offset
            || row
                .offset
                .checked_add(row.length)
                .is_none_or(|end| end > config_end)
        {
            return Err(ArtifactError::InvalidTable);
        }
        if ranges[..range_count]
            .iter()
            .any(|&(start, length)| ranges_overlap(start, length, row.offset, row.length))
        {
            return Err(ArtifactError::OverlappingRanges);
        }
        if range_count == ranges.len() {
            return Err(ArtifactError::InvalidTable);
        }
        ranges[range_count] = (row.offset, row.length);
        range_count += 1;
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodeDigestV1 {
    pub sha256: [u8; 32],
}

impl CodeDigestV1 {
    pub const BYTE_LEN: usize = CODE_DIGEST_V1_SIZE;

    #[must_use]
    pub const fn new(sha256: [u8; 32]) -> Self {
        Self { sha256 }
    }

    #[must_use]
    pub const fn is_nonzero(self) -> bool {
        let mut index = 0;
        while index < self.sha256.len() {
            if self.sha256[index] != 0 {
                return true;
            }
            index += 1;
        }
        false
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.sha256
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            sha256: bytes.get(..32)?.try_into().ok()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactError {
    InvalidHeader,
    InvalidKind,
    InvalidTotalSize,
    InvalidRange,
    OverlappingRanges,
    Misaligned,
    InvalidTable,
    InvalidSpan,
    InvalidMetadata,
    ArithmeticOverflow,
}

#[inline]
const fn range_ok(offset: u32, length: u32, total: u32) -> bool {
    match offset.checked_add(length) {
        Some(end) => end <= total,
        None => false,
    }
}

#[inline]
const fn ranges_overlap(a_offset: u32, a_len: u32, b_offset: u32, b_len: u32) -> bool {
    let Some(a_end) = a_offset.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_offset.checked_add(b_len) else {
        return true;
    };
    a_offset < b_end && b_offset < a_end
}

/// Return the first byte of the normalized writable data region in a
/// `MemberImageV1`.  CODE and RODATA each occupy a page-rounded image span;
/// using the raw sizes here would let a runtime word alias the tail padding of
/// either read-only region.
fn data_start_for_layout(layout: &MemberLayoutV1) -> Result<u32, ArtifactError> {
    let code_span = layout
        .code_size
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let rodata_span = layout
        .rodata_size
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    code_span
        .checked_add(rodata_span)
        .ok_or(ArtifactError::ArithmeticOverflow)
}

/// Check the layout facts that are intrinsic to a standalone member image.
///
/// Slot fitting itself needs the target slot span and therefore remains a
/// trust-group/host check.  The heap envelope, however, is not a deployment
/// choice: Suite 4 reserves a fixed 260-byte prefix in *every* member heap.
/// Rejecting a smaller heap here prevents a valid-looking image from reaching
/// a later loader that would have to overlap the user allocator with the call
/// envelope.  The checked page arithmetic also prevents a layout that wraps
/// before the host has a chance to perform slot fitting.
fn validate_member_layout(layout: &MemberLayoutV1) -> Result<(), ArtifactError> {
    if layout.version != MEMBER_LAYOUT_VERSION_V1
        || layout.code_size == 0
        || layout.stack_size == 0
        || layout.heap_size < MEMBER_ENVELOPE_CAPACITY_V1
    {
        return Err(ArtifactError::InvalidHeader);
    }

    let code_span = align_page(layout.code_size)?;
    let rodata_span = align_page(layout.rodata_size)?;
    let data_span = align_page(layout.data_size)?;
    let heap_span = align_page(layout.heap_size)?;
    let stack_span = align_page(layout.stack_size)?;
    let heap_base = code_span
        .checked_add(rodata_span)
        .and_then(|value| value.checked_add(data_span))
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let envelope_end = heap_base
        .checked_add(MEMBER_ENVELOPE_CAPACITY_V1)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    let user_heap_base = align_up(envelope_end, MEMBER_ENVELOPE_ALIGNMENT_V1)?;
    let heap_end = heap_base
        .checked_add(heap_span)
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    if user_heap_base > heap_end {
        return Err(ArtifactError::InvalidHeader);
    }

    // There is no slot span in a MemberImage, but all member-region endpoints
    // must still be representable before a group composes them into a slot.
    // Include the guard page and stack in this overflow proof.
    let _member_end = heap_end
        .checked_add(PAGE_SIZE)
        .and_then(|value| value.checked_add(stack_span))
        .ok_or(ArtifactError::ArithmeticOverflow)?;
    Ok(())
}

#[inline]
fn align_page(value: u32) -> Result<u32, ArtifactError> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|rounded| rounded & !(PAGE_SIZE - 1))
        .ok_or(ArtifactError::ArithmeticOverflow)
}

#[inline]
fn align_up(value: u32, alignment: u32) -> Result<u32, ArtifactError> {
    debug_assert!(alignment != 0 && alignment.is_power_of_two());
    value
        .checked_add(alignment - 1)
        .map(|rounded| rounded & !(alignment - 1))
        .ok_or(ArtifactError::ArithmeticOverflow)
}

#[inline]
const fn version_compatible(supported: u32, required: u32) -> bool {
    let supported_major = supported >> 16;
    let required_major = required >> 16;
    supported != 0
        && required != 0
        && supported_major == required_major
        && (supported & 0xffff) >= (required & 0xffff)
}

fn write_words(words: &[u32], out: &mut [u8]) {
    for (index, word) in words.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn read_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() < N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
    }
    Some(words)
}

#[cfg(feature = "domain-image-integrity")]
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.artifact_digest_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count("sha256.artifact_digest_preimage_bytes", bytes.len());
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Hash the canonical module preimage.
///
/// `binding_count` is the number of fixed-size relocation binding records,
/// not the number of bytes in `binding_stream`.  The binding record's exact
/// field encoding is owned by the deployment/toolchain verifier, so the count
/// cannot be inferred safely from an untyped byte slice.  Keeping it explicit
/// avoids silently producing a digest for a different preimage when a future
/// binding record size changes.
#[cfg(feature = "domain-image-integrity")]
#[must_use]
pub fn canonical_module_digest(
    flat_image: &[u8],
    binding_count: u32,
    binding_stream: &[u8],
) -> [u8; 32] {
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.canonical_module_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count(
        "sha256.canonical_module_preimage_bytes",
        8 + flat_image.len() + binding_stream.len(),
    );
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update((flat_image.len() as u32).to_le_bytes());
    hasher.update(flat_image);
    hasher.update(binding_count.to_le_bytes());
    hasher.update(binding_stream);
    hasher.finalize().into()
}

#[cfg(test)]
mod gap_validation_tests;

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;

    #[test]
    fn fixed_records_have_frozen_sizes_and_le_golden() {
        assert_eq!(size_of::<ArtifactObjectHeaderV1>(), 40);
        assert_eq!(size_of::<ArtifactTableRefV1>(), 12);
        assert_eq!(size_of::<ArtifactSpanRefV1>(), 8);
        assert_eq!(size_of::<ModuleArtifactMetadataV2>(), 136);
        assert_eq!(size_of::<ModuleExportEntryV1>(), 16);
        assert_eq!(size_of::<KernelReleaseMetadataV1>(), 56);
        assert_eq!(size_of::<ArtifactRefV1>(), 16);
        assert_eq!(offset_of!(ArtifactObjectHeaderV1, payload_offset), 28);
        assert_eq!(
            ArtifactRefV1::new(1, 2).to_le_bytes()[..8],
            1u64.to_le_bytes()
        );
        assert_eq!(
            ArtifactTableRefV1::new(4, 2, 16).to_le_bytes()[..4],
            4u32.to_le_bytes()
        );
        assert_eq!(size_of::<MemberImageHeaderV1>(), 136);
        assert_eq!(size_of::<MemberImageSectionV1>(), 24);
        assert_eq!(size_of::<MemberRelocV1>(), 12);
        assert_eq!(size_of::<MemberRuntimeV1>(), 12);
        assert_eq!(
            &MemberImageHeaderV1::new(136, DomainLayoutV1::default(), 136, 0).to_le_bytes()[..4],
            &MEMBER_IMAGE_MAGIC.to_le_bytes()
        );
    }

    #[test]
    fn container_rejects_overlap_and_accepts_canonical_ranges() {
        let mut bytes = vec![0u8; 128];
        let header = ArtifactObjectHeaderV1::new(ARTIFACT_KIND_MODULE_V1, 128, 40, 32, 64, 64);
        bytes[..40].copy_from_slice(&header.to_le_bytes());
        assert_eq!(
            header.validate(&bytes),
            Err(ArtifactError::OverlappingRanges)
        );
        let header = ArtifactObjectHeaderV1::new(ARTIFACT_KIND_MODULE_V1, 128, 40, 16, 64, 64);
        bytes[..40].copy_from_slice(&header.to_le_bytes());
        assert_eq!(header.validate(&bytes), Ok(()));
        let header = ArtifactObjectHeaderV1::new(ARTIFACT_KIND_MODULE_V1, 128, 40, 16, 68, 60);
        bytes[..40].copy_from_slice(&header.to_le_bytes());
        bytes[64] = 1;
        assert_eq!(header.validate(&bytes), Err(ArtifactError::InvalidRange));
    }

    #[test]
    fn refs_are_not_runtime_u32_handles() {
        let reference = ModuleRefV1::new(7, 9);
        assert!(reference.is_valid());
        assert_eq!(
            ModuleRefV1::from_le_bytes(&reference.to_le_bytes()),
            Some(reference)
        );
        assert!(!ModuleRefV1::new(0, 9).is_valid());
    }

    #[test]
    fn metadata_and_compatibility_rules_are_explicit() {
        let metadata = ModuleArtifactMetadataV2 {
            service_requirement_table: ArtifactTableRefV1::empty(),
            metadata_version: 2,
            module_id: 3,
            module_kind: MODULE_KIND_FUNCTION_V1,
            primary_export_id: ARTIFACT_INVALID_ID_V1,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 0,
                kernel_module_abi: 1,
            },
            stack_budget: 64,
            trace_requirement: TRACE_REQUIREMENT_EFFECT_V1,
            policy_id: ARTIFACT_INVALID_ID_V1,
            ..ModuleArtifactMetadataV2::default()
        };
        assert_eq!(metadata.validate(), Ok(()));
        assert!(version_compatible(0x0001_0002, 0x0001_0001));
        assert!(!version_compatible(0x0002_0000, 0x0001_0000));
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn canonical_digest_encodes_binding_record_count_not_byte_length() {
        use sha2::{Digest, Sha256};

        let image = [0x11, 0x22, 0x33, 0x44];
        let bindings = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let actual = canonical_module_digest(&image, 2, &bindings);

        let mut preimage = vec::Vec::new();
        preimage.extend_from_slice(&(image.len() as u32).to_le_bytes());
        preimage.extend_from_slice(&image);
        preimage.extend_from_slice(&2u32.to_le_bytes());
        preimage.extend_from_slice(&bindings);
        let expected: [u8; 32] = Sha256::digest(preimage).into();
        assert_eq!(actual, expected);

        // A byte-length value used as the count must not accidentally produce
        // the same seal for this stream.
        assert_ne!(
            actual,
            canonical_module_digest(&image, bindings.len() as u32, &bindings)
        );
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn member_image_hash_validates_and_detects_payload_tamper() {
        use sha2::{Digest, Sha256};

        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 4,
            data_size: 12,
            heap_size: MEMBER_ENVELOPE_CAPACITY_V1,
            stack_size: 4096,
            ..DomainLayoutV1::default()
        };
        // Header (136) + two section rows (48) + code (4) + data template (12).
        let total_size = 200u32;
        let mut bytes = vec![0u8; total_size as usize];
        let mut header = MemberImageHeaderV1::new(total_size, layout, 136, 2);
        // The runtime record is a normalized virtual offset, not a file offset.
        header.runtime_data_offset = 4096;
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let sections = [
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_CODE_V1,
                file_offset: 184,
                file_size: 4,
                memory_size: 4,
                alignment: 4,
                ..Default::default()
            },
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_DATA_TEMPLATE_V1,
                file_offset: 188,
                file_size: 12,
                memory_size: 12,
                alignment: 4,
                ..Default::default()
            },
        ];
        for (index, section) in sections.iter().enumerate() {
            let start = 136 + index * MEMBER_IMAGE_SECTION_V1_SIZE;
            bytes[start..start + MEMBER_IMAGE_SECTION_V1_SIZE]
                .copy_from_slice(&section.to_le_bytes());
        }

        // Seal the canonical bytes: image_hash is zero in
        // the preimage, while the fixed header prefix and all metadata/payload
        // bytes remain covered.
        let mut hasher = Sha256::new();
        hasher.update(&bytes[..104]);
        hasher.update([0u8; 32]);
        hasher.update(&bytes[136..]);
        let digest: [u8; 32] = hasher.finalize().into();
        bytes[104..136].copy_from_slice(&digest);

        assert!(validate_member_image_hash(&bytes).is_ok());
        // The payload still has a structurally valid section layout, so this
        // specifically proves that the integrity check—not a range check—
        // rejects a post-seal mutation.
        bytes[184] ^= 1;
        assert_eq!(
            validate_member_image_hash(&bytes),
            Err(ArtifactError::InvalidHeader)
        );
    }

    #[test]
    fn member_image_rejects_overlapping_sections() {
        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 8,
            rodata_size: 8,
            data_size: 16,
            heap_size: 32768,
            stack_size: 4096,
            ..DomainLayoutV1::default()
        };
        let mut bytes = vec![0u8; 240];
        let mut header = MemberImageHeaderV1::new(240, layout, 136, 3);
        // align_up(code) + align_up(rodata) = 8192; the runtime record is
        // inside the normalized writable data region (the overlapping code
        // and rodata records below are rejected before this is reached).
        header.runtime_data_offset = 8192;
        bytes[..136].copy_from_slice(&header.to_le_bytes());
        let first = MemberImageSectionV1 {
            kind: MEMBER_SECTION_CODE_V1,
            file_offset: 184,
            file_size: 8,
            memory_size: 8,
            alignment: 4,
            ..Default::default()
        };
        let second = MemberImageSectionV1 {
            kind: MEMBER_SECTION_RODATA_V1,
            file_offset: 188,
            file_size: 8,
            memory_size: 8,
            alignment: 4,
            ..Default::default()
        };
        let third = MemberImageSectionV1 {
            kind: MEMBER_SECTION_DATA_TEMPLATE_V1,
            file_offset: 224,
            file_size: 16,
            memory_size: 16,
            alignment: 4,
            ..Default::default()
        };
        bytes[136..160].copy_from_slice(&first.to_le_bytes());
        bytes[160..184].copy_from_slice(&second.to_le_bytes());
        bytes[184..208].copy_from_slice(&third.to_le_bytes());
        assert_eq!(
            validate_member_image(&bytes),
            Err(ArtifactError::OverlappingRanges)
        );
    }

    #[test]
    fn member_image_keeps_metadata_tables_out_of_mapped_memory_size() {
        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 8,
            data_size: 16,
            heap_size: 32768,
            stack_size: 4096,
            ..DomainLayoutV1::default()
        };
        let mut bytes = vec![0u8; 252];
        let mut header = MemberImageHeaderV1::new(252, layout, 136, 3);
        header.runtime_data_offset = 4096;
        bytes[..136].copy_from_slice(&header.to_le_bytes());
        let code = MemberImageSectionV1 {
            kind: MEMBER_SECTION_CODE_V1,
            file_offset: 208,
            file_size: 8,
            memory_size: 8,
            alignment: 4,
            ..Default::default()
        };
        let data = MemberImageSectionV1 {
            kind: MEMBER_SECTION_DATA_TEMPLATE_V1,
            file_offset: 224,
            file_size: 16,
            memory_size: 16,
            alignment: 4,
            ..Default::default()
        };
        let reloc = MemberImageSectionV1 {
            kind: MEMBER_SECTION_RELOCATION_TABLE_V1,
            file_offset: 240,
            file_size: MEMBER_RELOC_V1_SIZE as u32,
            // Table bytes are object metadata, not a mapped image region.
            memory_size: 0,
            alignment: 4,
            ..Default::default()
        };
        bytes[136..160].copy_from_slice(&code.to_le_bytes());
        bytes[160..184].copy_from_slice(&data.to_le_bytes());
        bytes[184..208].copy_from_slice(&reloc.to_le_bytes());
        bytes[240..252].copy_from_slice(
            &MemberRelocV1 {
                target_offset: 4096,
                reloc_type: MEMBER_RELOC_BASE32_V1,
                reserved: 0,
                addend: 0,
            }
            .to_le_bytes(),
        );
        assert!(validate_member_image(&bytes).is_ok());
    }

    #[test]
    fn member_image_requires_envelope_capacity_and_aligned_total_size() {
        let valid_layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 4,
            data_size: 12,
            heap_size: MEMBER_ENVELOPE_CAPACITY_V1,
            stack_size: 4096,
            ..DomainLayoutV1::default()
        };
        let header = MemberImageHeaderV1::new(240, valid_layout, 136, 0);
        let mut bytes = vec![0u8; 240];
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        assert!(header.validate(&bytes).is_ok());

        // The fixed inbound envelope is part of every member heap, even when
        // the ordinary allocator never receives a byte of user storage.
        let mut undersized = bytes.clone();
        undersized[48..52].copy_from_slice(&(MEMBER_ENVELOPE_CAPACITY_V1 - 1).to_le_bytes());
        let decoded = MemberImageHeaderV1::from_le_bytes(&undersized).unwrap();
        assert_eq!(
            decoded.validate(&undersized),
            Err(ArtifactError::InvalidHeader)
        );

        // MemberImage records are 4-byte aligned; accepting a trailing byte
        // would create a second encoding for the same logical image/padding.
        let mut unaligned = vec![0u8; 241];
        let unaligned_header = MemberImageHeaderV1::new(241, valid_layout, 136, 0);
        unaligned[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&unaligned_header.to_le_bytes());
        assert_eq!(
            unaligned_header.validate(&unaligned),
            Err(ArtifactError::Misaligned)
        );
    }

    #[test]
    fn member_image_rejects_external_entry_outside_code_region() {
        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 4,
            data_size: 12,
            heap_size: 32768,
            stack_size: 4096,
            ..DomainLayoutV1::default()
        };
        let total_size = 232u32;
        let mut bytes = vec![0u8; total_size as usize];
        let mut header = MemberImageHeaderV1::new(total_size, layout, 136, 3);
        header.runtime_data_offset = 4096;
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let sections = [
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_CODE_V1,
                file_offset: 208,
                file_size: 4,
                memory_size: 4,
                alignment: 4,
                ..Default::default()
            },
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_DATA_TEMPLATE_V1,
                file_offset: 212,
                file_size: 12,
                memory_size: 12,
                alignment: 4,
                ..Default::default()
            },
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1,
                file_offset: 224,
                file_size: 8,
                memory_size: 0,
                alignment: 4,
                ..Default::default()
            },
        ];
        for (index, section) in sections.iter().enumerate() {
            let start = 136 + index * MEMBER_IMAGE_SECTION_V1_SIZE;
            bytes[start..start + MEMBER_IMAGE_SECTION_V1_SIZE]
                .copy_from_slice(&section.to_le_bytes());
        }
        bytes[224..232].copy_from_slice(
            &MemberExternalEntryV1 {
                entry_id: 1,
                // A complete instruction must be within [0, code_size).
                external_entry_offset: 4,
            }
            .to_le_bytes(),
        );
        assert_eq!(
            validate_member_image(&bytes),
            Err(ArtifactError::InvalidTable)
        );
    }

    fn module_artifact_bytes() -> vec::Vec<u8> {
        let metadata_offset = 40u32;
        let export_offset = metadata_offset + MODULE_ARTIFACT_METADATA_V2_SIZE as u32;
        let function_offset = export_offset + MODULE_EXPORT_ENTRY_V1_SIZE as u32;
        let error_offset = function_offset + FUNCTION_KCALL_ABI_V1_SIZE as u32;
        let payload_offset = error_offset + 4;
        let total_size = payload_offset + 4;
        let mut bytes = vec![0u8; total_size as usize];
        let header = ArtifactObjectHeaderV1::new(
            ARTIFACT_KIND_MODULE_V1,
            total_size,
            metadata_offset,
            payload_offset - metadata_offset,
            payload_offset,
            4,
        );
        bytes[..ArtifactObjectHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let metadata = ModuleArtifactMetadataV2 {
            service_requirement_table: ArtifactTableRefV1::empty(),
            metadata_version: ModuleArtifactMetadataV2::VERSION,
            module_id: 7,
            module_kind: MODULE_KIND_FUNCTION_V1,
            primary_export_id: 9,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 0,
                kernel_module_abi: 1,
            },
            policy_id: ARTIFACT_INVALID_ID_V1,
            stack_budget: 64,
            trace_requirement: TRACE_REQUIREMENT_EFFECT_V1,
            export_table: ArtifactTableRefV1::new(
                export_offset,
                1,
                MODULE_EXPORT_ENTRY_V1_SIZE as u32,
            ),
            function_kcall_abi_table: ArtifactTableRefV1::new(
                function_offset,
                1,
                FUNCTION_KCALL_ABI_V1_SIZE as u32,
            ),
            error_code_table: ArtifactTableRefV1::new(error_offset, 1, 4),
            ..ModuleArtifactMetadataV2::default()
        };
        bytes[metadata_offset as usize..]
            .get_mut(..ModuleArtifactMetadataV2::BYTE_LEN)
            .unwrap()
            .copy_from_slice(&metadata.to_le_bytes());
        bytes[export_offset as usize..]
            .get_mut(..MODULE_EXPORT_ENTRY_V1_SIZE)
            .unwrap()
            .copy_from_slice(
                &ModuleExportEntryV1 {
                    export_id: 9,
                    entry_offset: 0,
                    abi_ref: function_offset,
                    flags: 0,
                }
                .to_le_bytes(),
            );
        bytes[function_offset as usize..]
            .get_mut(..FUNCTION_KCALL_ABI_V1_SIZE)
            .unwrap()
            .copy_from_slice(
                &[
                    0u32.to_le_bytes(),
                    0u32.to_le_bytes(),
                    0u32.to_le_bytes(),
                    0u32.to_le_bytes(),
                    0u32.to_le_bytes(),
                    1u32.to_le_bytes(),
                ]
                .concat(),
            );
        bytes[error_offset as usize..error_offset as usize + 4]
            .copy_from_slice(&42u32.to_le_bytes());
        bytes
    }

    #[test]
    fn complete_module_artifact_validates_cross_references() {
        let bytes = module_artifact_bytes();
        let metadata = validate_module_artifact(&bytes).expect("valid module artifact");
        assert_eq!(metadata.module_id, 7);
        assert_eq!(
            validate_artifact(&bytes).unwrap().artifact_kind,
            ARTIFACT_KIND_MODULE_V1
        );

        // A function ABI row that is not referenced by an export is not a
        // harmless extension: it would permit a governance binding to select
        // metadata that no stable export owns.
        let mut tampered = bytes.clone();
        let export_offset = 40 + MODULE_ARTIFACT_METADATA_V2_SIZE;
        tampered[export_offset + 8..export_offset + 12].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            validate_module_artifact(&tampered),
            Err(ArtifactError::InvalidMetadata)
        ));

        // The ABI still rejects an unaligned entry, while the normalized RX
        // span/range check belongs to the deployment verifier.
        let mut out_of_payload = bytes.clone();
        let export_offset = 40 + MODULE_ARTIFACT_METADATA_V2_SIZE;
        out_of_payload[export_offset + 4..export_offset + 8].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            validate_module_artifact(&out_of_payload),
            Err(ArtifactError::InvalidMetadata)
        ));

        // A sparse ET_DYN image may place its normalized entry beyond the
        // serialized payload.  The ABI validator must leave that contextual
        // range decision to the loader rather than treating the container
        // payload length as the flat image length.
        let mut sparse_entry = bytes;
        sparse_entry[export_offset + 4..export_offset + 8]
            .copy_from_slice(&0x1000u32.to_le_bytes());
        assert!(validate_module_artifact(&sparse_entry).is_ok());
    }

    #[test]
    fn member_layout_is_nominally_owned_by_artifact_family() {
        let legacy = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 0x1000,
            rodata_size: 0x800,
            data_size: 0x400,
            heap_size: 0x2000,
            stack_size: 0x1000,
        };
        let member: MemberLayoutV1 = (&legacy).into();
        assert_eq!(member.slot_footprint(), legacy.slot_footprint());
        assert_eq!(
            MemberLayoutV1::from_le_bytes(&member.to_le_bytes()),
            Some(member)
        );
        assert_eq!(DomainLayoutV1::from(member), legacy);
        assert_eq!(size_of::<MemberLayoutV1>(), 24);
    }

    #[test]
    fn policy_and_security_artifacts_require_a_primary_export() {
        let mut bytes = module_artifact_bytes();
        let metadata_offset = 40usize;
        // Convert the synthetic function artifact to a policy artifact while
        // leaving its primary export unset.  The kind-specific metadata rule
        // must reject it.
        bytes[metadata_offset + 8..metadata_offset + 12]
            .copy_from_slice(&MODULE_KIND_POLICY_V1.to_le_bytes());
        bytes[metadata_offset + 12..metadata_offset + 16]
            .copy_from_slice(&ARTIFACT_INVALID_ID_V1.to_le_bytes());
        bytes[metadata_offset + 36..metadata_offset + 40]
            .copy_from_slice(&ARTIFACT_INVALID_ID_V1.to_le_bytes());
        assert!(matches!(
            validate_module_artifact(&bytes),
            Err(ArtifactError::InvalidMetadata)
        ));
    }

    #[test]
    fn security_module_mask_rejects_reserved_event_bits() {
        let mut metadata = ModuleArtifactMetadataV2 {
            service_requirement_table: ArtifactTableRefV1::empty(),
            metadata_version: ModuleArtifactMetadataV2::VERSION,
            module_id: 7,
            module_kind: MODULE_KIND_SECURITY_V1,
            primary_export_id: 9,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 1,
                kernel_module_abi: 1,
            },
            policy_id: ARTIFACT_INVALID_ID_V1,
            security_hook_mask: SECURITY_HOOK_MASK_V1,
            stack_budget: 64,
            trace_requirement: TRACE_REQUIREMENT_EFFECT_V1,
            ..ModuleArtifactMetadataV2::default()
        };
        assert_eq!(metadata.validate(), Ok(()));

        // Security modules may advertise only the three frozen event bits;
        // accepting a reserved bit would let a producer claim an event that
        // no hook dispatcher can interpret.
        metadata.security_hook_mask |= 1 << 31;
        assert_eq!(metadata.validate(), Err(ArtifactError::InvalidMetadata));
    }

    #[test]
    fn module_hcall_requirements_reject_the_kcall_namespace() {
        let mut bytes = [0u8; HCALL_REQUIREMENT_V1_SIZE];
        bytes[..4].copy_from_slice(&1u32.to_le_bytes()); // KCALL, not HCALL
        bytes[4..].copy_from_slice(&1u32.to_le_bytes());
        let table = ArtifactTableRefV1::new(0, 1, HCALL_REQUIREMENT_V1_SIZE as u32);
        assert_eq!(
            validate_module_hcalls(&bytes, table),
            Err(ArtifactError::InvalidMetadata)
        );
    }

    #[test]
    fn complete_kernel_release_artifact_validates_layout() {
        let metadata_offset = 40u32;
        let metadata_length = KERNEL_RELEASE_METADATA_V1_SIZE as u32;
        let payload_offset = metadata_offset + metadata_length;
        let total_size = payload_offset + 4;
        let mut bytes = vec![0u8; total_size as usize];
        let header = ArtifactObjectHeaderV1::new(
            ARTIFACT_KIND_KERNEL_RELEASE_V1,
            total_size,
            metadata_offset,
            metadata_length,
            payload_offset,
            4,
        );
        bytes[..ArtifactObjectHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let metadata = KernelReleaseMetadataV1 {
            metadata_version: KernelReleaseMetadataV1::VERSION,
            compatibility: KernelReleaseCompatibilityV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 1,
                kernel_module_abi: 1,
            },
            image_layout: KernelImageLayoutV1 {
                version: KernelImageLayoutV1::VERSION,
                kernel_span: 0x10_000,
                entry_offset: 0x100,
                stack_base_offset: 0x8_000,
                stack_size: 0x1000,
                control_page_offset: 0x9_000,
                control_page_size: CONTROL_PAGE_V1_SIZE,
                reserved: 0,
            },
        };
        bytes[metadata_offset as usize..]
            .get_mut(..KernelReleaseMetadataV1::BYTE_LEN)
            .unwrap()
            .copy_from_slice(&metadata.to_le_bytes());
        let decoded = validate_kernel_release_artifact(&bytes).expect("valid kernel artifact");
        assert_eq!(decoded.image_layout.entry_offset, 0x100);

        // V1's control page is exactly one page; accepting an arbitrary size
        // would let two hosts derive different entry mappings from one object.
        bytes[metadata_offset as usize + 48..metadata_offset as usize + 52]
            .copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(
            validate_kernel_release_artifact(&bytes),
            Err(ArtifactError::InvalidMetadata)
        );
    }
}

const _: [(); ARTIFACT_OBJECT_HEADER_V1_SIZE] = [(); size_of::<ArtifactObjectHeaderV1>()];
const _: [(); ARTIFACT_TABLE_REF_V1_SIZE] = [(); size_of::<ArtifactTableRefV1>()];
const _: [(); ARTIFACT_SPAN_REF_V1_SIZE] = [(); size_of::<ArtifactSpanRefV1>()];
const _: [(); MODULE_ARTIFACT_METADATA_V2_SIZE] = [(); size_of::<ModuleArtifactMetadataV2>()];
const _: [(); MODULE_EXPORT_ENTRY_V1_SIZE] = [(); size_of::<ModuleExportEntryV1>()];
const _: [(); KERNEL_RELEASE_METADATA_V1_SIZE] = [(); size_of::<KernelReleaseMetadataV1>()];
const _: [(); CODE_DIGEST_V1_SIZE] = [(); size_of::<CodeDigestV1>()];
const _: [(); MEMBER_IMAGE_HEADER_V1_SIZE] = [(); size_of::<MemberImageHeaderV1>()];
const _: [(); 24] = [(); size_of::<MemberLayoutV1>()];
const _: [(); MEMBER_IMAGE_SECTION_V1_SIZE] = [(); size_of::<MemberImageSectionV1>()];
const _: [(); MEMBER_RELOC_V1_SIZE] = [(); size_of::<MemberRelocV1>()];
const _: [(); MEMBER_RUNTIME_V1_SIZE] = [(); size_of::<MemberRuntimeV1>()];
const _: () = assert!(core::mem::align_of::<ArtifactRefV1>() == 4);
const _: () = assert!(core::mem::align_of::<ModuleRefV1>() == 4);
const _: () = assert!(core::mem::align_of::<KernelReleaseRefV1>() == 4);
const _: () = assert!(offset_of!(ArtifactObjectHeaderV1, magic) == 0);
const _: () = assert!(offset_of!(ModuleArtifactMetadataV2, config_bytes) == 116);

/// Immutable Core imports declared by one FUNCTION artifact.
pub fn module_service_import_at(
    object: &[u8],
    metadata: ModuleArtifactMetadataV2,
    index: u32,
) -> Option<super::context::object_services::ServiceImportV1> {
    let table = metadata.service_requirement_table;
    if index >= table.count {
        return None;
    }
    let offset = table.offset.checked_add(index.checked_mul(16)?)? as usize;
    super::context::object_services::ServiceImportV1::from_le_bytes(
        object.get(offset..offset + 16)?,
    )
}
