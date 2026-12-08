//! Frozen Domain Image V1 implementation.
//!
//! A submitted contract is an ELF32 RISC-V `ET_DYN`. The deployment verifier
//! re-parses it, recomputes the layout, checks the declared resources and emits
//! this artifact. Transaction runtime only ever consumes the artifact: it keeps
//! position-independent code and a domain-relative layout, and drops section
//! names, arbitrary symbol tables and linker metadata.
//!
//! The artifact deliberately says nothing about where it will live: no
//! `AddressSpaceProfile` version, no `user_arena_base` / `slot_span` /
//! `object_arena_base` / `kernel_base`. Final virtual addresses only exist once a
//! domain is activated, when the kernel picks a `SlotID` and the trusted host
//! instantiates writable pages against that `SlotBase`. Moving the global region
//! boundaries therefore does not invalidate an image.
//!
//! This module is the **only** definition of the TXDI wire. `abi_boot_common`
//! carried a second copy until 2026-08-19 whose header was 136 bytes because it
//! added an `address_profile_version` word at offset 24; that copy was what the
//! packer, the deployment validator and the guest actually used, so shipped
//! artifacts carried `header_size = 136` while the conformance test covered the
//! unused 132-byte copy. The artifact carries no
//! `AddressSpaceProfile` version, so the field is gone and the profile check
//! belongs to the deploy/activation path that combines `DomainLayoutV1` with the
//! live execution configuration.

use crate::protocol::stable_v1::records::core::{
    ISA_PROFILE_RV32IM_V1, IsaProfileID, PAGE_SIZE, TXPLANE_ABI_V1,
};
use crate::protocol::stable_v1::records::layout::{
    CanonicalLayoutError, LayoutSizesV1, canonical_slot_regions_at_image,
};
use crate::protocol::stable_v1::records::pool::pool_process::{PoolProcessPcb, SegmentBoundaries};
use crate::support::elf::segments::ELF_ET_DYN;

/// Wire magic `"TXDI"` (LE).
pub const DOMAIN_IMAGE_MAGIC: u32 = u32::from_le_bytes(*b"TXDI");
/// Artifact format version.
pub const DOMAIN_IMAGE_FORMAT_V1: u32 = 2;
/// `DomainLayoutV1` format version.
pub const DOMAIN_LAYOUT_VERSION_V1: u32 = 2;

/// Spelling used by the host packer / validator.
pub const DOMAIN_IMAGE_FORMAT_VERSION: u32 = DOMAIN_IMAGE_FORMAT_V1;
/// Spelling used by the host packer / validator.
pub const DOMAIN_LAYOUT_VERSION: u32 = DOMAIN_LAYOUT_VERSION_V1;

/// Fixed header length in bytes (`header_size` must equal this).
pub const DOMAIN_IMAGE_HEADER_SIZE: u32 = DomainImageHeaderV1::BYTE_LEN as u32;
/// Byte length of one [`DomainImageSectionV1`] record.
pub const DOMAIN_IMAGE_SECTION_ENTRY_SIZE: u32 = DomainImageSectionV1::BYTE_LEN as u32;
/// Byte length of one [`DomainRelocV1`] record.
pub const DOMAIN_RELOC_ENTRY_SIZE: u32 = DomainRelocV1::BYTE_LEN as u32;
/// Byte length of one [`DomainExportV1`] record.
pub const DOMAIN_EXPORT_ENTRY_SIZE: u32 = DomainExportV1::BYTE_LEN as u32;

/// Section kinds (`DomainImageSectionV1.kind`).
pub mod section_kind {
    pub const CODE: u32 = 1;
    pub const RODATA: u32 = 2;
    pub const DATA_TEMPLATE: u32 = 3;
    pub const RELOCATION_TABLE: u32 = 4;
    pub const EXPORT_TABLE: u32 = 5;
}

pub use section_kind::CODE as DOMAIN_SECTION_CODE;
pub use section_kind::DATA_TEMPLATE as DOMAIN_SECTION_DATA_TEMPLATE;
pub use section_kind::EXPORT_TABLE as DOMAIN_SECTION_EXPORT_TABLE;
pub use section_kind::RELOCATION_TABLE as DOMAIN_SECTION_RELOCATION_TABLE;
pub use section_kind::RODATA as DOMAIN_SECTION_RODATA;

/// V1 supports only base relocations written into private writable pages.
pub const DOMAIN_RELOC_BASE32: u16 = 1;

/// Sentinel: gp/tp domain offset absent in V1 TxPlane kernel packs (entry stub / unset).
pub const DOMAIN_GPR_OFFSET_UNSET: u32 = u32::MAX;

/// Header `flags` bit 0: image **claims** true PIC (`PieDyn`).
///
/// V1 fixes `flags` and every section's `flags` at zero,
/// so a conformant artifact never sets it and [`validate_domain_image`] rejects
/// it. TxPlane kernel keeps the bit for its own PIC-honesty check (T2 T2-J / I1),
/// which runs against packs the deployment validator produced, not against
/// artifacts a third party submitted.
pub const DOMAIN_IMAGE_FLAG_CLAIM_PIC: u32 = 0x1;
/// Bits [`validate_domain_image_header`] tolerates; unknown bits reject.
pub const DOMAIN_IMAGE_FLAGS_KNOWN: u32 = DOMAIN_IMAGE_FLAG_CLAIM_PIC;

/// Opaque handle for an imported, deployment-verified domain image.
///
/// A node-local value that indexes the receiver's own trusted table. It must not
/// be turned into a host address, nor take part in deterministic ordering, user
/// branching or result encoding.
pub type DomainImageHandle = u32;
pub const DOMAIN_IMAGE_HANDLE_INVALID: DomainImageHandle = 0;

/// Pack/validate PIC honesty (T2 T2-J / I1). Not a wire field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainPicClassV1 {
    /// RVA-0 `ET_EXEC` or empty reloc — Demo / today's `contract.ld`.
    Rva0Exec,
    /// `ET_DYN` **and** a non-empty `RELOCATION_TABLE` (I3 toolchain).
    PieDyn,
}

/// Classify an ELF+reloc payload. Empty reloc is never `PieDyn`, even if `e_type` is `ET_DYN`.
#[inline]
pub const fn domain_pic_class(e_type: u16, reloc_table_file_size: u32) -> DomainPicClassV1 {
    if e_type == ELF_ET_DYN && reloc_table_file_size >= DOMAIN_RELOC_ENTRY_SIZE {
        DomainPicClassV1::PieDyn
    } else {
        DomainPicClassV1::Rva0Exec
    }
}

#[inline]
pub const fn header_claims_pic(flags: u32) -> bool {
    flags & DOMAIN_IMAGE_FLAG_CLAIM_PIC != 0
}

/// Logical gp/tp offsets accompanying a TXDI (not in the wire header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainImageGprOffsetsV1 {
    pub gp_offset: u32,
    pub tp_offset: u32,
}

impl DomainImageGprOffsetsV1 {
    pub const UNSET: Self = Self {
        gp_offset: DOMAIN_GPR_OFFSET_UNSET,
        tp_offset: DOMAIN_GPR_OFFSET_UNSET,
    };

    #[inline]
    pub const fn is_unset(self) -> bool {
        self.gp_offset == DOMAIN_GPR_OFFSET_UNSET && self.tp_offset == DOMAIN_GPR_OFFSET_UNSET
    }
}

impl Default for DomainImageGprOffsetsV1 {
    fn default() -> Self {
        Self::UNSET
    }
}

/// Normalized domain-relative layout (`DomainLayoutV1`, 24 bytes).
///
/// Every field is the deployment verifier's own recomputation, never a value the
/// compiler or caller supplied: the three image sizes come from the normalized
/// `PT_LOAD` content, while `heap_size` and `stack_size` come from the deployment
/// manifest's resource request after policy clamping (they cannot be derived from
/// machine code).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainLayoutV1 {
    pub version: u32,
    pub code_size: u32,
    pub rodata_size: u32,
    pub data_size: u32,
    pub heap_size: u32,
    pub stack_size: u32,
}

impl DomainLayoutV1 {
    pub const BYTE_LEN: usize = 24;

    /// Minimum page-aligned span, including the unmapped stack guard.
    ///
    /// Each region starts on a page so that W^X holds per page: code is R|X while
    /// everything after it is R|W or R. Invalid or unrepresentable layouts return
    /// `u32::MAX` for diagnostics; admission must use [`Self::fits_slot`].
    pub fn slot_footprint(&self) -> u32 {
        if self.version != DOMAIN_LAYOUT_VERSION_V1 {
            return u32::MAX;
        }
        let largest_slot = u32::MAX & !(PAGE_SIZE - 1);
        match canonical_slot_regions_at_image(0, largest_slot, 0, &self.layout_sizes()) {
            Ok(regions) => regions.heap.end + regions.stack_guard.len() + regions.stack.len(),
            Err(_) => u32::MAX,
        }
    }

    /// Whether the image fits one slot of `slot_span`, leaving room for the
    /// image's placement offset inside the slot.
    pub fn fits_slot(&self, slot_span: u32, image_offset: u32) -> bool {
        self.version == DOMAIN_LAYOUT_VERSION_V1
            && canonical_slot_regions_at_image(0, slot_span, image_offset, &self.layout_sizes())
                .is_ok()
    }

    const fn layout_sizes(&self) -> LayoutSizesV1 {
        LayoutSizesV1 {
            code_size: self.code_size,
            rodata_size: self.rodata_size,
            data_size: self.data_size,
            heap_size: self.heap_size,
            stack_size: self.stack_size,
        }
    }

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_words(
            &mut bytes,
            0,
            &[
                self.version,
                self.code_size,
                self.rodata_size,
                self.data_size,
                self.heap_size,
                self.stack_size,
            ],
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            version: read_word(bytes, 0),
            code_size: read_word(bytes, 4),
            rodata_size: read_word(bytes, 8),
            data_size: read_word(bytes, 12),
            heap_size: read_word(bytes, 16),
            stack_size: read_word(bytes, 20),
        })
    }
}

/// One section of the artifact (`DomainImageSectionV1`, 24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainImageSectionV1 {
    pub kind: u32,
    pub flags: u32,
    pub file_offset: u32,
    pub file_size: u32,
    pub memory_size: u32,
    pub alignment: u32,
}

impl DomainImageSectionV1 {
    pub const BYTE_LEN: usize = 24;

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_words(
            &mut bytes,
            0,
            &[
                self.kind,
                self.flags,
                self.file_offset,
                self.file_size,
                self.memory_size,
                self.alignment,
            ],
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            kind: read_word(bytes, 0),
            flags: read_word(bytes, 4),
            file_offset: read_word(bytes, 8),
            file_size: read_word(bytes, 12),
            memory_size: read_word(bytes, 16),
            alignment: read_word(bytes, 20),
        })
    }

    /// Half-open file range, or `None` when it overflows.
    pub const fn file_range(&self) -> Option<(u32, u32)> {
        match self.file_offset.checked_add(self.file_size) {
            Some(end) => Some((self.file_offset, end)),
            None => None,
        }
    }
}

/// Fixed artifact header (`DomainImageHeaderV1`, 132 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainImageHeaderV1 {
    pub magic: u32,
    pub format_version: u32,
    pub header_size: u32,
    pub total_size: u32,
    pub abi_version: u32,
    pub isa_profile_id: IsaProfileID,
    pub flags: u32,
    pub layout: DomainLayoutV1,
    /// Offset of the domain entry stub inside the code region. The stub sets up
    /// `gp`/`tp`; the host never writes user GPRs directly.
    pub domain_entry_offset: u32,
    pub section_table_offset: u32,
    pub section_count: u32,
    pub section_entry_size: u32,
    /// SHA-256 of the submitted ELF.
    pub source_hash: [u8; 32],
    /// SHA-256 of the artifact with this field zeroed.
    pub image_hash: [u8; 32],
}

impl DomainImageHeaderV1 {
    pub const BYTE_LEN: usize = 132;
    /// Offset of `image_hash`, which is zeroed while the digest is computed.
    pub const IMAGE_HASH_OFFSET: usize = 100;

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_words(
            &mut bytes,
            0,
            &[
                self.magic,
                self.format_version,
                self.header_size,
                self.total_size,
                self.abi_version,
                self.isa_profile_id,
                self.flags,
            ],
        );
        bytes[28..52].copy_from_slice(&self.layout.to_le_bytes());
        write_words(
            &mut bytes,
            52,
            &[
                self.domain_entry_offset,
                self.section_table_offset,
                self.section_count,
                self.section_entry_size,
            ],
        );
        bytes[68..100].copy_from_slice(&self.source_hash);
        bytes[100..132].copy_from_slice(&self.image_hash);
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let mut source_hash = [0u8; 32];
        source_hash.copy_from_slice(&bytes[68..100]);
        let mut image_hash = [0u8; 32];
        image_hash.copy_from_slice(&bytes[100..132]);
        Some(Self {
            magic: read_word(bytes, 0),
            format_version: read_word(bytes, 4),
            header_size: read_word(bytes, 8),
            total_size: read_word(bytes, 12),
            abi_version: read_word(bytes, 16),
            isa_profile_id: read_word(bytes, 20),
            flags: read_word(bytes, 24),
            layout: DomainLayoutV1::from_le_bytes(&bytes[28..52])?,
            domain_entry_offset: read_word(bytes, 52),
            section_table_offset: read_word(bytes, 56),
            section_count: read_word(bytes, 60),
            section_entry_size: read_word(bytes, 64),
            source_hash,
            image_hash,
        })
    }
}

/// Base relocation applied to a private writable page (`DomainRelocV1`, 12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainRelocV1 {
    /// Offset within the private writable data region.
    pub target_offset: u32,
    pub reloc_type: u16,
    pub reserved: u16,
    /// Written value is `SlotBase + addend`.
    pub addend: i32,
}

impl DomainRelocV1 {
    pub const BYTE_LEN: usize = 12;

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes[0..4].copy_from_slice(&self.target_offset.to_le_bytes());
        bytes[4..6].copy_from_slice(&self.reloc_type.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.addend.to_le_bytes());
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            target_offset: read_word(bytes, 0),
            reloc_type: u16::from_le_bytes([bytes[4], bytes[5]]),
            reserved: u16::from_le_bytes([bytes[6], bytes[7]]),
            addend: read_word(bytes, 8) as i32,
        })
    }

    /// Value the host writes for a given slot base.
    pub const fn resolve(&self, slot_base: u32) -> u32 {
        slot_base.wrapping_add(self.addend as u32)
    }
}

/// Exported entry of a domain member (`DomainExportV1`, 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainExportV1 {
    pub entry_id: u32,
    pub target_offset: u32,
}

impl DomainExportV1 {
    pub const BYTE_LEN: usize = 8;

    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes[0..4].copy_from_slice(&self.entry_id.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.target_offset.to_le_bytes());
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            entry_id: read_word(bytes, 0),
            target_offset: read_word(bytes, 4),
        })
    }
}

/// Why an artifact is not a well-formed `DomainImageV1`.
///
/// The host still runs these checks on every load even though the deployment
/// verifier already passed: they catch storage corruption and implementation
/// errors, not a hostile producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainImageError {
    Truncated,
    Magic,
    FormatVersion(u32),
    HeaderSize(u32),
    /// `total_size` is smaller than the fixed header, the section table escapes
    /// it, or a complete-image integrity check receives a different buffer length.
    TotalSize(u32),
    AbiVersion(u32),
    IsaProfile(u32),
    /// V1 fixes every flag word at zero.
    ReservedFlags,
    LayoutVersion(u32),
    /// `code_size` or `stack_size` is zero: no domain can run.
    LayoutSizes,
    SectionEntrySize(u32),
    /// A section range escapes `total_size`.
    SectionRange {
        index: u32,
        kind: u32,
    },
    /// Two sections overlap.
    SectionOverlap {
        first: u32,
        second: u32,
    },
    /// A required section is missing or appears twice.
    SectionCardinality(u32),
    /// A section's `memory_size` disagrees with the layout it must match.
    SectionSize {
        kind: u32,
        expected: u32,
        found: u32,
    },
    /// `DATA_TEMPLATE.file_size` exceeds its `memory_size`.
    DataTemplateOverfull,
    /// The entry stub is not inside the code region, or is misaligned.
    EntryOffset(u32),
    /// The stored image digest does not cover the supplied artifact bytes.
    ImageHashMismatch,
    /// The artifact is self-consistent but not the image named by trusted state.
    UnexpectedImageHash,
}

/// Validate the fixed header and section table of an encoded artifact.
///
/// Checks the header identity, V1 zero flags, every
/// section inside `total_size` and mutually disjoint, `CODE`/`RODATA` sizes equal
/// to the layout, `DATA_TEMPLATE.file_size <= memory_size == data_size`, and an
/// entry stub inside the code region.
///
/// This is a **structural** check only: it does not authenticate either hash.
/// Hosts importing a complete artifact must use `validate_domain_image_integrity`
/// (feature `domain-image-integrity`), and compare against a trusted deployment
/// digest when the bytes themselves are untrusted.
pub fn validate_domain_image(bytes: &[u8]) -> Result<DomainImageHeaderV1, DomainImageError> {
    let header = DomainImageHeaderV1::from_le_bytes(bytes).ok_or(DomainImageError::Truncated)?;
    if header.magic != DOMAIN_IMAGE_MAGIC {
        return Err(DomainImageError::Magic);
    }
    if header.format_version != DOMAIN_IMAGE_FORMAT_V1 {
        return Err(DomainImageError::FormatVersion(header.format_version));
    }
    if header.header_size as usize != DomainImageHeaderV1::BYTE_LEN {
        return Err(DomainImageError::HeaderSize(header.header_size));
    }
    if header.abi_version != TXPLANE_ABI_V1 {
        return Err(DomainImageError::AbiVersion(header.abi_version));
    }
    if header.isa_profile_id != ISA_PROFILE_RV32IM_V1 {
        return Err(DomainImageError::IsaProfile(header.isa_profile_id));
    }
    if header.flags != 0 {
        return Err(DomainImageError::ReservedFlags);
    }
    if header.layout.version != DOMAIN_LAYOUT_VERSION_V1 {
        return Err(DomainImageError::LayoutVersion(header.layout.version));
    }
    if header.section_entry_size as usize != DomainImageSectionV1::BYTE_LEN {
        return Err(DomainImageError::SectionEntrySize(
            header.section_entry_size,
        ));
    }
    if header.total_size < header.header_size {
        return Err(DomainImageError::TotalSize(header.total_size));
    }
    if bytes.len() < header.total_size as usize {
        return Err(DomainImageError::Truncated);
    }

    let mut ranges: [(u32, u32); MAX_SECTIONS] = [(0, 0); MAX_SECTIONS];
    let mut kinds: [u32; MAX_SECTIONS] = [0; MAX_SECTIONS];
    let count = header.section_count as usize;
    if count > MAX_SECTIONS {
        return Err(DomainImageError::SectionCardinality(header.section_count));
    }
    let table_end = header
        .section_count
        .checked_mul(DOMAIN_IMAGE_SECTION_ENTRY_SIZE)
        .and_then(|size| header.section_table_offset.checked_add(size))
        .filter(|end| *end <= header.total_size)
        .ok_or(DomainImageError::TotalSize(header.total_size))?;
    if header.section_table_offset < header.header_size {
        return Err(DomainImageError::TotalSize(header.total_size));
    }
    for index in 0..count {
        let at = header.section_table_offset as usize + index * DomainImageSectionV1::BYTE_LEN;
        let end = at + DomainImageSectionV1::BYTE_LEN;
        if end > bytes.len() {
            return Err(DomainImageError::Truncated);
        }
        let section = DomainImageSectionV1::from_le_bytes(&bytes[at..end])
            .ok_or(DomainImageError::Truncated)?;
        if section.flags != 0 {
            return Err(DomainImageError::ReservedFlags);
        }
        let (start, stop) = section.file_range().ok_or(DomainImageError::SectionRange {
            index: index as u32,
            kind: section.kind,
        })?;
        if stop > header.total_size
            || (section.file_size > 0
                && (start < header.header_size
                    || (start < table_end && header.section_table_offset < stop)))
        {
            return Err(DomainImageError::SectionRange {
                index: index as u32,
                kind: section.kind,
            });
        }
        // Empty sections carry no bytes, so they cannot collide with anything.
        if section.file_size > 0 {
            for (earlier, (other_start, other_stop)) in ranges[..index].iter().enumerate() {
                if other_stop > other_start && start < *other_stop && *other_start < stop {
                    return Err(DomainImageError::SectionOverlap {
                        first: earlier as u32,
                        second: index as u32,
                    });
                }
            }
        }
        ranges[index] = (start, stop);
        kinds[index] = section.kind;

        match section.kind {
            section_kind::CODE if section.memory_size != header.layout.code_size => {
                return Err(DomainImageError::SectionSize {
                    kind: section.kind,
                    expected: header.layout.code_size,
                    found: section.memory_size,
                });
            }
            section_kind::RODATA if section.memory_size != header.layout.rodata_size => {
                return Err(DomainImageError::SectionSize {
                    kind: section.kind,
                    expected: header.layout.rodata_size,
                    found: section.memory_size,
                });
            }
            section_kind::DATA_TEMPLATE => {
                if section.memory_size != header.layout.data_size {
                    return Err(DomainImageError::SectionSize {
                        kind: section.kind,
                        expected: header.layout.data_size,
                        found: section.memory_size,
                    });
                }
                if section.file_size > section.memory_size {
                    return Err(DomainImageError::DataTemplateOverfull);
                }
            }
            _ => {}
        }
    }
    // CODE must exist exactly once; the others are optional but never repeated.
    for kind in [
        section_kind::CODE,
        section_kind::RODATA,
        section_kind::DATA_TEMPLATE,
        section_kind::RELOCATION_TABLE,
        section_kind::EXPORT_TABLE,
    ] {
        let seen = kinds[..count]
            .iter()
            .filter(|found| **found == kind)
            .count();
        let allowed = if kind == section_kind::CODE {
            seen == 1
        } else {
            seen <= 1
        };
        if !allowed {
            return Err(DomainImageError::SectionCardinality(kind));
        }
    }
    if header.domain_entry_offset % 4 != 0 || header.domain_entry_offset >= header.layout.code_size
    {
        return Err(DomainImageError::EntryOffset(header.domain_entry_offset));
    }
    Ok(header)
}

/// Compute SHA-256 of a complete TXDI with only `image_hash` treated as zero.
///
/// Does not mutate or copy the artifact, and uses no allocator. Checks structure
/// and the exact declared length, but deliberately does not check the stored
/// digest: producers use this function to seal an image.
#[cfg(feature = "domain-image-integrity")]
pub fn compute_domain_image_hash(bytes: &[u8]) -> Result<[u8; 32], DomainImageError> {
    validate_complete_domain_image(bytes)?;
    Ok(hash_domain_image_bytes(bytes))
}

/// Check the full structure, exact length and stored image digest before use.
///
/// Covers payloads, metadata and `source_hash`, not just the decoded layout.
/// `source_hash` cannot be independently recomputed without the original ELF.
/// A self-consistent digest detects corruption, not an attacker who can replace
/// both bytes and digest; use [`validate_domain_image_against_hash`] with trusted
/// deployment state at an untrusted storage boundary.
#[cfg(feature = "domain-image-integrity")]
pub fn validate_domain_image_integrity(
    bytes: &[u8],
) -> Result<DomainImageHeaderV1, DomainImageError> {
    let header = validate_complete_domain_image(bytes)?;
    if hash_domain_image_bytes(bytes) != header.image_hash {
        return Err(DomainImageError::ImageHashMismatch);
    }
    Ok(header)
}

/// Additionally require the image identity recorded by trusted deployment state.
/// The expected digest must not be taken from the supplied artifact itself.
#[cfg(feature = "domain-image-integrity")]
pub fn validate_domain_image_against_hash(
    bytes: &[u8],
    expected_image_hash: &[u8; 32],
) -> Result<DomainImageHeaderV1, DomainImageError> {
    let header = validate_domain_image_integrity(bytes)?;
    if &header.image_hash != expected_image_hash {
        return Err(DomainImageError::UnexpectedImageHash);
    }
    Ok(header)
}

#[cfg(feature = "domain-image-integrity")]
fn validate_complete_domain_image(bytes: &[u8]) -> Result<DomainImageHeaderV1, DomainImageError> {
    let header = validate_domain_image(bytes)?;
    if bytes.len() != header.total_size as usize {
        return Err(DomainImageError::TotalSize(header.total_size));
    }
    // In particular, no section may overflow its backing allocation; relocation
    // and export tables must contain whole records, not a silently ignored tail.
    validate_domain_image_layout_sections(bytes, &header)?;
    if header
        .domain_entry_offset
        .checked_add(4)
        .is_none_or(|end| end > header.layout.code_size)
    {
        return Err(DomainImageError::EntryOffset(header.domain_entry_offset));
    }
    Ok(header)
}

#[cfg(feature = "domain-image-integrity")]
fn hash_domain_image_bytes(bytes: &[u8]) -> [u8; 32] {
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.domain_image_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count("sha256.domain_image_preimage_bytes", bytes.len());
    use sha2::{Digest, Sha256};

    let at = DomainImageHeaderV1::IMAGE_HASH_OFFSET;
    let mut digest = Sha256::new();
    digest.update(&bytes[..at]);
    digest.update([0u8; 32]);
    digest.update(&bytes[at + 32..]);
    digest.finalize().into()
}

/// Upper bound on `section_count`: V1 defines five kinds and forbids repeats.
pub const MAX_SECTIONS: usize = 5;

// ---------------------------------------------------------------------------
// TxPlane kernel load path
//
// `validate_domain_image` is the whole-artifact structural gate. Integrity checks
// are separate so a header-only guest reader need not hash a partial image.
// The functions below are the incremental form the host
// packer, the deployment validator and the guest use: parse the fixed header
// first, then read sections on demand, because the guest reads the header out of
// slot memory before the payload is mapped.
// ---------------------------------------------------------------------------

/// Cheap magic probe used to tell a TXDI artifact from a raw ELF.
#[inline]
pub fn is_domain_image(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == DOMAIN_IMAGE_MAGIC
}

/// Parse the fixed header without validating section payloads.
pub fn parse_domain_image_header(bytes: &[u8]) -> Result<DomainImageHeaderV1, DomainImageError> {
    DomainImageHeaderV1::from_le_bytes(bytes).ok_or(DomainImageError::Truncated)
}

/// Validate header fields only (no section payload walk).
///
/// Tolerates [`DOMAIN_IMAGE_FLAGS_KNOWN`] where [`validate_domain_image`] demands
/// `flags == 0`: this path also runs over TxPlane kernel's own packs, which use the PIC
/// claim bit.
pub fn validate_domain_image_header(h: &DomainImageHeaderV1) -> Result<(), DomainImageError> {
    if h.magic != DOMAIN_IMAGE_MAGIC {
        return Err(DomainImageError::Magic);
    }
    if h.format_version != DOMAIN_IMAGE_FORMAT_V1 {
        return Err(DomainImageError::FormatVersion(h.format_version));
    }
    if h.header_size != DOMAIN_IMAGE_HEADER_SIZE {
        return Err(DomainImageError::HeaderSize(h.header_size));
    }
    if h.total_size < DOMAIN_IMAGE_HEADER_SIZE {
        return Err(DomainImageError::TotalSize(h.total_size));
    }
    if h.abi_version != TXPLANE_ABI_V1 {
        return Err(DomainImageError::AbiVersion(h.abi_version));
    }
    if h.isa_profile_id != ISA_PROFILE_RV32IM_V1 {
        return Err(DomainImageError::IsaProfile(h.isa_profile_id));
    }
    if h.flags & !DOMAIN_IMAGE_FLAGS_KNOWN != 0 {
        return Err(DomainImageError::ReservedFlags);
    }
    if h.layout.version != DOMAIN_LAYOUT_VERSION_V1 {
        return Err(DomainImageError::LayoutVersion(h.layout.version));
    }
    if h.layout.code_size == 0 || h.layout.stack_size == 0 {
        return Err(DomainImageError::LayoutSizes);
    }
    if h.domain_entry_offset >= h.layout.code_size {
        return Err(DomainImageError::EntryOffset(h.domain_entry_offset));
    }
    if h.section_entry_size != DOMAIN_IMAGE_SECTION_ENTRY_SIZE {
        return Err(DomainImageError::SectionEntrySize(h.section_entry_size));
    }
    let Some(table_bytes) = h.section_count.checked_mul(DOMAIN_IMAGE_SECTION_ENTRY_SIZE) else {
        return Err(DomainImageError::SectionCardinality(h.section_count));
    };
    let Some(table_end) = h.section_table_offset.checked_add(table_bytes) else {
        return Err(DomainImageError::TotalSize(h.total_size));
    };
    if table_end > h.total_size {
        return Err(DomainImageError::TotalSize(h.total_size));
    }
    Ok(())
}

/// Read section `index` from a validated image buffer.
pub fn read_domain_image_section(
    bytes: &[u8],
    h: &DomainImageHeaderV1,
    index: u32,
) -> Result<DomainImageSectionV1, DomainImageError> {
    if index >= h.section_count {
        return Err(DomainImageError::SectionRange { index, kind: 0 });
    }
    let at =
        h.section_table_offset
            .saturating_add(index.saturating_mul(DOMAIN_IMAGE_SECTION_ENTRY_SIZE)) as usize;
    let end = at.saturating_add(DomainImageSectionV1::BYTE_LEN);
    if end > bytes.len() {
        return Err(DomainImageError::Truncated);
    }
    DomainImageSectionV1::from_le_bytes(&bytes[at..end]).ok_or(DomainImageError::Truncated)
}

/// First section matching `kind`, if any.
pub fn find_domain_image_section(
    bytes: &[u8],
    h: &DomainImageHeaderV1,
    kind: u32,
) -> Result<Option<DomainImageSectionV1>, DomainImageError> {
    for index in 0..h.section_count {
        let section = read_domain_image_section(bytes, h, index)?;
        if section.kind == kind {
            return Ok(Some(section));
        }
    }
    Ok(None)
}

/// Check every section range and the CODE/RODATA/DATA sizes against
/// [`DomainLayoutV1`].
pub fn validate_domain_image_layout_sections(
    bytes: &[u8],
    h: &DomainImageHeaderV1,
) -> Result<(), DomainImageError> {
    validate_domain_image_header(h)?;
    let mut saw_code = false;
    for index in 0..h.section_count {
        let section = read_domain_image_section(bytes, h, index)?;
        if section.flags != 0 {
            return Err(DomainImageError::ReservedFlags);
        }
        let (_, end) = section.file_range().ok_or(DomainImageError::SectionRange {
            index,
            kind: section.kind,
        })?;
        if end > h.total_size {
            return Err(DomainImageError::SectionRange {
                index,
                kind: section.kind,
            });
        }
        if section.file_size > section.memory_size {
            return Err(DomainImageError::SectionSize {
                kind: section.kind,
                expected: section.memory_size,
                found: section.file_size,
            });
        }
        let expect = |expected: u32| {
            if section.memory_size == expected {
                Ok(())
            } else {
                Err(DomainImageError::SectionSize {
                    kind: section.kind,
                    expected,
                    found: section.memory_size,
                })
            }
        };
        match section.kind {
            section_kind::CODE => {
                saw_code = true;
                expect(h.layout.code_size)?;
            }
            section_kind::RODATA => expect(h.layout.rodata_size)?,
            section_kind::DATA_TEMPLATE => expect(h.layout.data_size)?,
            section_kind::RELOCATION_TABLE => {
                if section.memory_size != 0 && section.file_size != section.memory_size {
                    return Err(DomainImageError::SectionSize {
                        kind: section.kind,
                        expected: section.memory_size,
                        found: section.file_size,
                    });
                }
                if section.file_size % DOMAIN_RELOC_ENTRY_SIZE != 0 {
                    return Err(DomainImageError::SectionRange {
                        index,
                        kind: section.kind,
                    });
                }
            }
            section_kind::EXPORT_TABLE => {
                if section.file_size % DOMAIN_EXPORT_ENTRY_SIZE != 0 {
                    return Err(DomainImageError::SectionRange {
                        index,
                        kind: section.kind,
                    });
                }
            }
            other => return Err(DomainImageError::SectionCardinality(other)),
        }
    }
    if !saw_code {
        return Err(DomainImageError::SectionCardinality(section_kind::CODE));
    }
    Ok(())
}

/// TxPlane kernel SlotBase instantiation: CODE at `image_base`, entry = base + offset.
#[inline]
pub const fn domain_entry_va(image_base: u32, header: &DomainImageHeaderV1) -> u32 {
    image_base.wrapping_add(header.domain_entry_offset)
}

/// Derive a stable opaque handle from header fields (not cryptographic).
#[inline]
pub const fn domain_image_handle(header: &DomainImageHeaderV1) -> DomainImageHandle {
    header
        .total_size
        .wrapping_mul(0x9E37_79B9)
        .wrapping_add(header.layout.code_size)
        .wrapping_add(header.domain_entry_offset)
        | 1 // never DOMAIN_IMAGE_HANDLE_INVALID
}

/// Fill PCB segment boundaries via the unique canonical algorithm (T2-H).
///
/// Stamp contract (absolute VAs from [`crate::protocol::stable_v1::records::layout::CanonicalSlotRegionsV1`]):
/// `text_end`=code.end, `rodata_end`=data.base, `data_end`=heap.base,
/// `heap_top`=heap.end, `stack_bottom`=stack.base.
pub fn apply_domain_layout_to_pcb(
    pcb: &mut PoolProcessPcb,
    layout: &DomainLayoutV1,
    image_base: u32,
) -> Result<(), CanonicalLayoutError> {
    if layout.version != DOMAIN_LAYOUT_VERSION_V1 {
        return Err(CanonicalLayoutError::EmptyRequiredRegion);
    }
    let slot_base = pcb.addr_start;
    let slot_span = pcb.addr_end.saturating_sub(pcb.addr_start);
    let sizes = LayoutSizesV1 {
        code_size: layout.code_size,
        rodata_size: layout.rodata_size,
        data_size: layout.data_size,
        heap_size: layout.heap_size,
        stack_size: layout.stack_size,
    };
    let regions = canonical_slot_regions_at_image(slot_base, slot_span, image_base, &sizes)?;
    pcb.boundaries = SegmentBoundaries {
        text_end: regions.code.end,
        rodata_end: regions.data.base,
        data_end: regions.heap.base,
        heap_top: regions.heap.end,
        stack_bottom: regions.stack.base,
    };
    Ok(())
}

/// Store opaque handle in `pcb.reserved[0]` for GK (layout remains in `boundaries`).
#[inline]
pub fn stamp_domain_image_handle(pcb: &mut PoolProcessPcb, handle: DomainImageHandle) {
    pcb.reserved[0] = handle;
}

fn write_words(bytes: &mut [u8], at: usize, words: &[u32]) {
    for (index, value) in words.iter().enumerate() {
        let offset = at + index * 4;
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
}

fn read_word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

const _: () = assert!(core::mem::size_of::<DomainLayoutV1>() == DomainLayoutV1::BYTE_LEN);
const _: () =
    assert!(core::mem::size_of::<DomainImageSectionV1>() == DomainImageSectionV1::BYTE_LEN);
const _: () = assert!(core::mem::size_of::<DomainImageHeaderV1>() == DomainImageHeaderV1::BYTE_LEN);
const _: () = assert!(core::mem::size_of::<DomainRelocV1>() == DomainRelocV1::BYTE_LEN);
const _: () = assert!(core::mem::size_of::<DomainExportV1>() == DomainExportV1::BYTE_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::ADDRESS_SPACE_PROFILE_V1;

    fn layout() -> DomainLayoutV1 {
        DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION_V1,
            code_size: 0x40,
            rodata_size: 0x20,
            data_size: 0x30,
            heap_size: 0x1000,
            stack_size: 0x1000,
        }
    }

    /// Header, layout and section wire images round-trip at the documented sizes
    /// and offsets, so a producer and a consumer cannot disagree silently.
    #[test]
    fn wire_images_round_trip_at_the_documented_offsets() {
        let header = DomainImageHeaderV1 {
            magic: DOMAIN_IMAGE_MAGIC,
            format_version: DOMAIN_IMAGE_FORMAT_V1,
            header_size: 132,
            total_size: 0x400,
            abi_version: TXPLANE_ABI_V1,
            isa_profile_id: ISA_PROFILE_RV32IM_V1,
            flags: 0,
            layout: layout(),
            domain_entry_offset: 4,
            section_table_offset: 132,
            section_count: 1,
            section_entry_size: 24,
            source_hash: [0xAA; 32],
            image_hash: [0xBB; 32],
        };
        let bytes = header.to_le_bytes();
        assert_eq!(bytes.len(), 132);
        assert_eq!(&bytes[0..4], b"TXDI");
        assert_eq!(&bytes[28..32], &2u32.to_le_bytes(), "layout starts at 28");
        assert_eq!(&bytes[52..56], &4u32.to_le_bytes(), "entry offset at 52");
        assert_eq!(bytes[68], 0xAA, "source_hash at 68");
        assert_eq!(bytes[DomainImageHeaderV1::IMAGE_HASH_OFFSET], 0xBB);
        assert_eq!(DomainImageHeaderV1::from_le_bytes(&bytes), Some(header));

        let reloc = DomainRelocV1 {
            target_offset: 8,
            reloc_type: DOMAIN_RELOC_BASE32,
            reserved: 0,
            addend: -16,
        };
        assert_eq!(
            DomainRelocV1::from_le_bytes(&reloc.to_le_bytes()),
            Some(reloc)
        );
        assert_eq!(reloc.resolve(0x1000_0000), 0x0FFF_FFF0);
    }

    /// The V1 header is 132 bytes with `flags` at offset 24.
    /// A second copy of this wire once inserted `address_profile_version` there
    /// and shipped a 136-byte header, so pin both the length and the word that
    /// moved.
    #[test]
    fn the_header_is_132_bytes_with_flags_at_offset_24() {
        assert_eq!(DomainImageHeaderV1::BYTE_LEN, 132);
        assert_eq!(DOMAIN_IMAGE_HEADER_SIZE, 132);
        assert_eq!(DOMAIN_IMAGE_MAGIC, 0x4944_5854);

        let mut header = good_image().0;
        header.flags = 0xA5A5_A5A5;
        let bytes = header.to_le_bytes();
        assert_eq!(bytes.len(), 132);
        assert_eq!(&bytes[24..28], &0xA5A5_A5A5u32.to_le_bytes());
        assert_eq!(
            &bytes[28..32],
            &DOMAIN_LAYOUT_VERSION_V1.to_le_bytes(),
            "layout follows flags immediately: no address profile word between them"
        );
    }

    /// The probe separates a TXDI artifact from the raw ELF fallback.
    #[test]
    fn the_magic_probe_only_accepts_txdi() {
        assert!(!is_domain_image(b"\x7fELF"));
        assert!(!is_domain_image(b"TX"));
        assert!(is_domain_image(&good_image().0.to_le_bytes()));
    }

    /// The incremental load path and the one-pass conformance gate agree on a
    /// well-formed artifact, so the packer cannot satisfy one and fail the other.
    #[test]
    fn the_load_path_and_the_conformance_gate_agree() {
        let (header, sections) = good_image();
        let bytes = encode(&header, &sections);

        let parsed = parse_domain_image_header(&bytes).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(validate_domain_image_header(&parsed), Ok(()));
        assert_eq!(
            validate_domain_image_layout_sections(&bytes, &parsed),
            Ok(())
        );
        assert_eq!(validate_domain_image(&bytes), Ok(header));

        for (index, section) in sections.iter().enumerate() {
            assert_eq!(
                read_domain_image_section(&bytes, &parsed, index as u32),
                Ok(*section)
            );
        }
        assert_eq!(
            find_domain_image_section(&bytes, &parsed, section_kind::RODATA),
            Ok(Some(sections[1]))
        );
        assert_eq!(
            find_domain_image_section(&bytes, &parsed, section_kind::EXPORT_TABLE),
            Ok(None)
        );
        assert!(read_domain_image_section(&bytes, &parsed, parsed.section_count).is_err());
    }

    /// The PIC claim bit is a TxPlane kernel extension: the load path tolerates it, the
    /// V1 conformance check rejects it.
    #[test]
    fn the_pic_claim_bit_is_tolerated_only_off_the_conformance_gate() {
        use crate::support::elf::segments::ELF_ET_EXEC;
        assert_eq!(domain_pic_class(ELF_ET_EXEC, 0), DomainPicClassV1::Rva0Exec);
        assert_eq!(domain_pic_class(ELF_ET_DYN, 0), DomainPicClassV1::Rva0Exec);
        assert_eq!(
            domain_pic_class(ELF_ET_DYN, DOMAIN_RELOC_ENTRY_SIZE),
            DomainPicClassV1::PieDyn
        );
        assert!(header_claims_pic(DOMAIN_IMAGE_FLAG_CLAIM_PIC));
        assert!(!header_claims_pic(0));

        let (mut header, sections) = good_image();
        header.flags = DOMAIN_IMAGE_FLAG_CLAIM_PIC;
        assert_eq!(validate_domain_image_header(&header), Ok(()));
        assert_eq!(
            validate_domain_image(&encode(&header, &sections)),
            Err(DomainImageError::ReservedFlags)
        );

        header.flags = 0x2;
        assert_eq!(
            validate_domain_image_header(&header),
            Err(DomainImageError::ReservedFlags)
        );
    }

    /// The derived handle is stable and never collides with the invalid sentinel.
    #[test]
    fn the_derived_handle_is_never_the_invalid_sentinel() {
        let header = good_image().0;
        let handle = domain_image_handle(&header);
        assert_eq!(handle, domain_image_handle(&header));
        assert_ne!(handle, DOMAIN_IMAGE_HANDLE_INVALID);
        assert_eq!(domain_entry_va(0x1000_0000, &header), 0x1000_0000);
    }

    /// The footprint is page-aligned per region, which is what lets code stay R|X
    /// while the regions after it are writable.
    #[test]
    fn the_footprint_pads_every_region_to_a_page() {
        assert_eq!(layout().slot_footprint(), 6 * PAGE_SIZE);
        assert!(layout().fits_slot(0x0004_0000, 0x0001_0000));
        assert!(!layout().fits_slot(0x0000_6000, 0x0000_2000));
    }

    #[test]
    fn slot_fit_uses_canonical_guard_geometry_and_checked_arithmetic() {
        let baseline = layout();
        let offset = 2 * PAGE_SIZE;
        assert!(!baseline.fits_slot(offset + 5 * PAGE_SIZE, offset));
        assert!(baseline.fits_slot(offset + 6 * PAGE_SIZE, offset));
        for size in [0, 1, PAGE_SIZE, PAGE_SIZE + 1, u32::MAX - 1, u32::MAX] {
            for candidate in [
                DomainLayoutV1 {
                    code_size: size,
                    ..baseline
                },
                DomainLayoutV1 {
                    rodata_size: size,
                    ..baseline
                },
                DomainLayoutV1 {
                    data_size: size,
                    ..baseline
                },
                DomainLayoutV1 {
                    heap_size: size,
                    ..baseline
                },
                DomainLayoutV1 {
                    stack_size: size,
                    ..baseline
                },
            ] {
                for (span, image) in [
                    (0, 0),
                    (0x8000, offset),
                    (0x8000, 1),
                    (0x8000, 0x8000),
                    (u32::MAX, 0),
                ] {
                    assert_eq!(
                        candidate.fits_slot(span, image),
                        canonical_slot_regions_at_image(0, span, image, &candidate.layout_sizes())
                            .is_ok(),
                        "{candidate:?}, span={span:#x}, offset={image:#x}",
                    );
                }
            }
        }
        let oversized = DomainLayoutV1 {
            code_size: u32::MAX,
            ..baseline
        };
        assert_eq!(
            oversized.slot_footprint(),
            u32::MAX,
            "alignment must not wrap to zero"
        );
        assert!(!oversized.fits_slot(0x8000, 0));
        assert!(
            !DomainLayoutV1 {
                version: 1,
                ..baseline
            }
            .fits_slot(0x8000, 0)
        );
    }

    /// The crate is `no_std`, so the artifact is assembled in a fixed buffer.
    const IMAGE_LEN: usize = 0x200;

    fn encode(header: &DomainImageHeaderV1, sections: &[DomainImageSectionV1]) -> [u8; IMAGE_LEN] {
        let mut bytes = [0u8; IMAGE_LEN];
        bytes[..DomainImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        for (index, section) in sections.iter().enumerate() {
            let at = header.section_table_offset as usize + index * DomainImageSectionV1::BYTE_LEN;
            bytes[at..at + DomainImageSectionV1::BYTE_LEN].copy_from_slice(&section.to_le_bytes());
        }
        bytes
    }

    fn good_image() -> (DomainImageHeaderV1, [DomainImageSectionV1; 3]) {
        let sections = [
            DomainImageSectionV1 {
                kind: section_kind::CODE,
                flags: 0,
                file_offset: 0x100,
                file_size: 0x40,
                memory_size: 0x40,
                alignment: 4,
            },
            DomainImageSectionV1 {
                kind: section_kind::RODATA,
                flags: 0,
                file_offset: 0x140,
                file_size: 0x20,
                memory_size: 0x20,
                alignment: 4,
            },
            DomainImageSectionV1 {
                kind: section_kind::DATA_TEMPLATE,
                flags: 0,
                file_offset: 0x160,
                file_size: 0x10,
                memory_size: 0x30,
                alignment: 4,
            },
        ];
        let header = DomainImageHeaderV1 {
            magic: DOMAIN_IMAGE_MAGIC,
            format_version: DOMAIN_IMAGE_FORMAT_V1,
            header_size: 132,
            total_size: IMAGE_LEN as u32,
            abi_version: TXPLANE_ABI_V1,
            isa_profile_id: ISA_PROFILE_RV32IM_V1,
            flags: 0,
            layout: layout(),
            domain_entry_offset: 0,
            section_table_offset: 132,
            section_count: sections.len() as u32,
            section_entry_size: 24,
            source_hash: [0; 32],
            image_hash: [0; 32],
        };
        (header, sections)
    }

    #[test]
    fn a_well_formed_artifact_validates() {
        let (header, sections) = good_image();
        let bytes = encode(&header, &sections);
        assert_eq!(validate_domain_image(&bytes), Ok(header));
    }

    #[cfg(feature = "domain-image-integrity")]
    fn sealed_image() -> [u8; IMAGE_LEN] {
        let (mut header, sections) = good_image();
        let bytes = encode(&header, &sections);
        header.image_hash = compute_domain_image_hash(&bytes).unwrap();
        encode(&header, &sections)
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn full_integrity_uses_the_zeroed_hash_field_without_mutating_input() {
        use sha2::{Digest, Sha256};

        let (header, sections) = good_image();
        let unsealed = encode(&header, &sections);
        let expected: [u8; 32] = Sha256::digest(unsealed).into();
        assert_eq!(compute_domain_image_hash(&unsealed), Ok(expected));
        // Wire/header readers still work without pretending to verify integrity.
        assert_eq!(validate_domain_image(&unsealed), Ok(header));
        assert_eq!(
            validate_domain_image_integrity(&unsealed),
            Err(DomainImageError::ImageHashMismatch)
        );

        let sealed = sealed_image();
        let before = sealed;
        assert_eq!(compute_domain_image_hash(&sealed), Ok(expected));
        assert_eq!(
            validate_domain_image_integrity(&sealed).unwrap().image_hash,
            expected
        );
        assert!(validate_domain_image_against_hash(&sealed, &expected).is_ok());
        assert_eq!(sealed, before);
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn integrity_covers_payloads_metadata_source_digest_and_padding() {
        let sealed = sealed_image();
        // Entry remains valid, heap remains nonzero, payload edits remain structurally
        // valid: only a full digest check can reject these changes.
        for offset in [44, 52, 68, 99, 100, 131, 0x100, 0x140, 0x160, IMAGE_LEN - 1] {
            let mut corrupt = sealed;
            corrupt[offset] ^= 4;
            assert!(validate_domain_image(&corrupt).is_ok(), "offset {offset}");
            assert_eq!(
                validate_domain_image_integrity(&corrupt),
                Err(DomainImageError::ImageHashMismatch),
                "offset {offset}"
            );
        }

        let trusted = validate_domain_image_integrity(&sealed).unwrap().image_hash;
        let mut replaced = sealed;
        replaced[0x100] ^= 1;
        let attacker_hash = compute_domain_image_hash(&replaced).unwrap();
        replaced[100..132].copy_from_slice(&attacker_hash);
        assert!(validate_domain_image_integrity(&replaced).is_ok());
        assert_eq!(
            validate_domain_image_against_hash(&replaced, &trusted),
            Err(DomainImageError::UnexpectedImageHash)
        );
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn complete_images_require_exact_lengths_and_safe_section_ranges() {
        let sealed = sealed_image();
        let mut extended = [0; IMAGE_LEN + 1];
        extended[..IMAGE_LEN].copy_from_slice(&sealed);
        assert_eq!(
            validate_domain_image_integrity(&extended),
            Err(DomainImageError::TotalSize(IMAGE_LEN as u32))
        );
        assert_eq!(
            validate_domain_image_integrity(&sealed[..IMAGE_LEN - 1]),
            Err(DomainImageError::Truncated)
        );

        for (offset, value) in [
            (12, 0),          // total_size below fixed header
            (56, u32::MAX),   // overflowing table end
            (56, 4),          // table aliases header
            (132 + 8, 100),   // payload aliases image_hash
            (132 + 8, 156),   // payload aliases table
            (132 + 12, 0x41), // content exceeds backing size
            (132, 99),        // unknown section kind
        ] {
            let mut invalid = sealed;
            invalid[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
            assert!(
                compute_domain_image_hash(&invalid).is_err(),
                "offset={offset}, value={value}"
            );
            assert!(validate_domain_image_integrity(&invalid).is_err());
        }
    }

    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn integrity_covers_relocation_and_export_records() {
        let (mut header, original) = good_image();
        let mut sections = [
            original[0],
            original[1],
            original[2],
            DomainImageSectionV1 {
                kind: section_kind::RELOCATION_TABLE,
                file_offset: 0x170,
                file_size: DOMAIN_RELOC_ENTRY_SIZE,
                memory_size: DOMAIN_RELOC_ENTRY_SIZE,
                alignment: 4,
                ..Default::default()
            },
            DomainImageSectionV1 {
                kind: section_kind::EXPORT_TABLE,
                file_offset: 0x17c,
                file_size: DOMAIN_EXPORT_ENTRY_SIZE,
                memory_size: DOMAIN_EXPORT_ENTRY_SIZE,
                alignment: 4,
                ..Default::default()
            },
        ];
        header.section_count = 5;
        header.image_hash = compute_domain_image_hash(&encode(&header, &sections)).unwrap();
        let sealed = encode(&header, &sections);
        assert!(validate_domain_image_integrity(&sealed).is_ok());
        for (index, at) in [(3, 0x170), (4, 0x17c)] {
            let mut corrupt = sealed;
            corrupt[at] ^= 1;
            assert_eq!(
                validate_domain_image_integrity(&corrupt),
                Err(DomainImageError::ImageHashMismatch)
            );
            let before = sections[index];
            sections[index].file_size -= 1;
            sections[index].memory_size -= 1;
            assert!(
                compute_domain_image_hash(&encode(&header, &sections)).is_err(),
                "partial records must not be sealed"
            );
            sections[index] = before;
        }
    }

    /// Cases rejected by each V1 domain image validation rule.
    #[derive(Clone, Copy)]
    enum Violation {
        Magic,
        FormatVersion,
        HeaderFlags,
        SectionFlags,
        SectionEscapesTotal,
        SectionsOverlap,
        CodeSizeDisagrees,
        DataTemplateOverfull,
        CodeAppearsTwice,
        EntryOutsideCode,
        EntryMisaligned,
    }

    /// Every rule is enforced, so a corrupted artifact is rejected before any page
    /// is instantiated.
    #[test]
    fn every_documented_rule_rejects_its_violation() {
        use Violation::*;
        let cases = [
            (Magic, DomainImageError::Magic),
            (FormatVersion, DomainImageError::FormatVersion(1)),
            (HeaderFlags, DomainImageError::ReservedFlags),
            (SectionFlags, DomainImageError::ReservedFlags),
            (
                SectionEscapesTotal,
                DomainImageError::SectionRange { index: 0, kind: 1 },
            ),
            (
                SectionsOverlap,
                DomainImageError::SectionOverlap {
                    first: 0,
                    second: 1,
                },
            ),
            (
                CodeSizeDisagrees,
                DomainImageError::SectionSize {
                    kind: 1,
                    expected: 0x40,
                    found: 0x44,
                },
            ),
            (DataTemplateOverfull, DomainImageError::DataTemplateOverfull),
            (CodeAppearsTwice, DomainImageError::SectionCardinality(1)),
            (EntryOutsideCode, DomainImageError::EntryOffset(0x40)),
            (EntryMisaligned, DomainImageError::EntryOffset(2)),
        ];
        for (violation, expected) in cases {
            let (mut header, mut sections) = good_image();
            match violation {
                Magic => header.magic = 0,
                FormatVersion => header.format_version = 1,
                HeaderFlags => header.flags = 1,
                SectionFlags => sections[0].flags = 1,
                SectionEscapesTotal => sections[0].file_offset = IMAGE_LEN as u32 - 0x10,
                SectionsOverlap => sections[1].file_offset = 0x120,
                CodeSizeDisagrees => sections[0].memory_size = 0x44,
                DataTemplateOverfull => sections[2].file_size = 0x40,
                CodeAppearsTwice => {
                    sections[1].kind = section_kind::CODE;
                    sections[1].memory_size = header.layout.code_size;
                }
                EntryOutsideCode => header.domain_entry_offset = 0x40,
                EntryMisaligned => header.domain_entry_offset = 2,
            }
            let bytes = encode(&header, &sections);
            assert_eq!(
                validate_domain_image(&bytes),
                Err(expected),
                "violation not rejected as expected"
            );
        }
    }

    /// The artifact is placement-independent: every field is a size or an
    /// artifact-relative offset, never a global address. Checked field-wise rather
    /// than by scanning bytes, because adjacent size fields can spell a global
    /// value by accident (`heap_size` followed by `stack_size` reads as
    /// `0x1000_0000` at a one-byte shift).
    #[test]
    fn no_field_of_the_artifact_is_a_global_address() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        // `user_arena_base` is 0 in the active profile, and 0 is a legitimate size or
        // offset, so it cannot be used as a tell-tale here. Every other boundary is a
        // value no artifact field would hold by accident.
        let globals: [u32; 2] = [profile.object_arena_base, profile.kernel_base];
        let (header, sections) = good_image();
        let fields = [
            header.total_size,
            header.domain_entry_offset,
            header.section_table_offset,
            header.layout.code_size,
            header.layout.rodata_size,
            header.layout.data_size,
            header.layout.heap_size,
            header.layout.stack_size,
        ];
        for field in fields {
            assert!(
                !globals.contains(&field),
                "field holds a global 0x{field:08X}"
            );
        }
        for section in &sections {
            for field in [section.file_offset, section.file_size, section.memory_size] {
                assert!(
                    !globals.contains(&field),
                    "section field holds a global 0x{field:08X}"
                );
                assert!(
                    field <= header.total_size,
                    "section field 0x{field:08X} escapes the artifact"
                );
            }
        }
    }
}
