//! Deployment verification: submitted ELF → canonical `DomainImageV1`.
//!
//! T2 §3.5 puts this before the transaction hot path: the verifier re-parses
//! the ELF, recomputes the layout, checks the declared resources against chain
//! policy and emits an artifact. The transaction runtime then consumes only the
//! artifact — it never re-parses an ELF, and it never accepts layout fields from
//! the compiler or the caller.
//!
//! The artifact is placement-independent: sizes and
//! artifact-relative offsets only, no `SlotBase` and no global region. Final
//! virtual addresses appear later, when the kernel picks a `SlotID` and the host
//! instantiates pages against that base.

use std::collections::{BTreeMap, HashMap};

use txplane_abi::suite::stable_v1::core::{
    ISA_PROFILE_RV32IM_V1, TXPLANE_ABI_V1, is_live_opaque_id,
};
use txplane_abi::suite::stable_v1::domain_image::{
    DOMAIN_IMAGE_FORMAT_V1, DOMAIN_IMAGE_MAGIC, DOMAIN_LAYOUT_VERSION_V1, DOMAIN_RELOC_BASE32,
    DomainImageError, DomainImageHandle, DomainImageHeaderV1, DomainImageSectionV1, DomainLayoutV1,
    DomainRelocV1, compute_domain_image_hash, read_domain_image_section, section_kind,
    validate_domain_image_against_hash, validate_domain_image_integrity,
};
use txplane_abi::suite::stable_v1::trust_group::{
    LinkBindingV1, MemberGroupExportV1, TrustGroupError, domain_end_offset, link_span,
    member_placement, validate_group_exports, validate_link_bindings, validate_load_member_set,
};

use super::domain_load::{
    DomainLoadRegistrationV1, DomainLoadRegistry, RegisteredDomainLoad, RelocationPatchV1,
    VerifiedArtifactProjectionV1,
};
use super::elf_loader::ElfFile;
use super::guest_memory::GuestMemory;
use super::memory_view::{MEMORY_PAGE_SIZE, MemoryViewTable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactEncoding {
    DomainImageV1,
    MemberImageV1,
}

/// Chain policy for the resources a deployment manifest may request.
///
/// §3.1: `heap_size` and `stack_size` cannot be derived from machine code, so they
/// come from the manifest's resource request; the verifier checks them against the
/// current policy's minimum, maximum and default, and writes the accepted value
/// into the layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentPolicyV1 {
    pub heap_default: u32,
    pub heap_max: u32,
    pub stack_default: u32,
    pub stack_min: u32,
    pub stack_max: u32,
}

impl Default for DeploymentPolicyV1 {
    fn default() -> Self {
        Self {
            heap_default: 0x0001_0000,
            heap_max: 0x0010_0000,
            stack_default: 0x0001_0000,
            stack_min: 0x0000_1000,
            stack_max: 0x0010_0000,
        }
    }
}

/// Resources a deployment manifest requests. Absent fields take the policy default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceRequestV1 {
    pub heap_size: Option<u32>,
    pub stack_size: Option<u32>,
}

/// Why a submission is not deployable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployError {
    Elf(String),
    InvalidLoadSegment {
        index: usize,
        reason: &'static str,
    },
    UnsupportedElfFlags {
        flags: u32,
    },
    IllegalInstruction {
        pc: u32,
        instruction: u32,
    },
    DirectControlFlow {
        pc: u32,
        target: u32,
    },
    StaticCode(txplane_abi::support::rv32_verify::VerificationError),
    /// Contracts are submitted as `ET_DYN`.
    ///
    /// T2 §3.4 fixes the final virtual address at activation, so the submission
    /// cannot be an executable linked to run somewhere. An `ET_EXEC` based at zero
    /// happens to be position-independent in practice, but accepting it would put this
    /// verifier out of step with the chain's, which requires `ET_DYN` of every RV32 user
    /// contract kind — and a submission one side takes while the other refuses is worse
    /// than a submission both refuse.
    NotPositionIndependent {
        elf_type: u16,
        lowest_vaddr: u32,
    },
    /// A relocation V1 cannot express. Only `R_RISCV_RELATIVE` against no symbol
    /// becomes a `BASE32`; anything else would need a symbol table at load time.
    UnsupportedRelocation {
        reloc_type: u32,
        symbol: u32,
    },
    /// A relocation target outside the private writable data region — a code or
    /// read-only page in particular.
    RelocationOutsideData {
        target: u32,
    },
    /// Two relocations rewrite the same word, so the artifact does not determine its
    /// own relocated content.
    RelocationOverlap {
        target_offset: u32,
    },
    /// A dynamic-linking feature the runtime has no linker for: a shared library
    /// dependency, text relocations, or a PLT (T2 §3.4).
    DynamicFeature {
        tag: i32,
    },
    /// No R+X segment: nothing to execute.
    MissingCode,
    /// Two region classes claim the same address, so the class split is ambiguous.
    OverlappingClasses,
    /// The submission's own intra-image distances differ from the layout the loader
    /// will produce, so PC-relative code would compute wrong addresses.
    ///
    /// The canonical layout gives each class whole pages, in order, so a
    /// submission must be linked that way: a `.rodata` that merely follows `.text` by
    /// four bytes moves by nearly a page once the loader lays the image out, and every
    /// `auipc`-relative reference to it breaks. Deployment is where that has to be
    /// caught — at load time the code is already compiled around the wrong distance.
    ClassNotPagePacked {
        class: &'static str,
        submitted_offset: u32,
        canonical_offset: u32,
    },
    /// A `PT_LOAD` is both writable and executable.
    WritableExecutable {
        vaddr: u32,
    },
    /// The entry does not land in the code region.
    EntryOutsideCode {
        entry: u32,
    },
    /// A requested resource is outside chain policy.
    ResourceOutOfPolicy {
        field: &'static str,
        requested: u32,
    },
    /// The image cannot fit one slot.
    TooLargeForSlot {
        footprint: u32,
        usable: u32,
    },
    /// The verifier produced an artifact its own validator rejects.
    SelfCheck(txplane_abi::suite::stable_v1::domain_image::DomainImageError),
    Hash(String),
}

/// Backend spans holding an artifact's sections, once it has been materialized.
///
/// T2 §4.1 step 5: the host *shares* the code and read-only data pages an
/// artifact actually contains and *copies* the writable template. Sharing means
/// every slot binds these same spans, so one artifact costs one copy of its code
/// no matter how many slots run it. `0` means the artifact has no such section.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArtifactSpansV1 {
    pub code: u32,
    pub rodata: u32,
    pub data_template: u32,
}

/// A canonical artifact plus its decoded header.
///
/// Public fields allow host construction, but do not confer trust. Cache insertion
/// validates both the serialized image and its decoded header before publication.
#[derive(Debug, Clone)]
pub struct DomainArtifact {
    pub encoding: ArtifactEncoding,
    pub bytes: std::sync::Arc<[u8]>,
    pub header: DomainImageHeaderV1,
    /// Filled by [`materialize_artifacts`]; all zero until then.
    pub spans: ArtifactSpansV1,
    /// Host-only immutable material; cloned artifacts share pages, never span handles.
    pub page_templates: std::sync::Arc<std::sync::OnceLock<ArtifactPageTemplates>>,
    /// Static analysis belongs to these immutable bytes and layout, never a
    /// transaction or slot. Public fields cannot transfer it to another image.
    pub static_code: std::sync::Arc<std::sync::OnceLock<CachedStaticCode>>,
}

#[derive(Debug)]
pub struct CachedStaticCode {
    source: std::sync::Arc<[u8]>,
    header: DomainImageHeaderV1,
    encoding: ArtifactEncoding,
    summary: txplane_abi::support::rv32_verify::ScanSummary,
    // Integrity and code scanning establish different facts. Only successful full validation sets this flag.
    integrity: std::sync::OnceLock<()>,
}

#[cfg(test)]
thread_local! {
    pub(super) static CANONICAL_CODE_SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static CANONICAL_VALIDATE_INTEGRITY_RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Debug)]
pub struct ArtifactPageTemplates {
    source: std::sync::Arc<[u8]>,
    sections: BTreeMap<u32, Vec<std::sync::Arc<[u8; 4096]>>>,
}

impl DomainArtifact {
    /// Import persisted bytes using the image digest from trusted deployment state.
    pub fn from_bytes(
        bytes: impl Into<std::sync::Arc<[u8]>>,
        expected_image_hash: &[u8; 32],
    ) -> Result<Self, DomainArtifactError> {
        let bytes = bytes.into();
        let header = validate_domain_image_against_hash(&bytes, expected_image_hash)
            .map_err(DomainArtifactError::InvalidImage)?;
        let artifact = Self {
            encoding: ArtifactEncoding::DomainImageV1,
            bytes,
            header,
            spans: ArtifactSpansV1::default(),
            page_templates: Default::default(),
            static_code: Default::default(),
        };
        artifact.validate_static_code()?;
        artifact.remember_integrity();
        Ok(artifact)
    }

    pub(super) fn validate_static_code(
        &self,
    ) -> Result<txplane_abi::support::rv32_verify::ScanSummary, DomainArtifactError> {
        use txplane_abi::support::rv32_verify::{
            ExecutableRegion, Isa, MAX_ENTRIES, VerificationError, verify_regions,
        };
        let cached = || {
            self.static_code.get().map(|cached| {
                if !std::sync::Arc::ptr_eq(&cached.source, &self.bytes)
                    || cached.header != self.header
                    || cached.encoding != self.encoding
                {
                    Err(DomainArtifactError::HeaderMismatch)
                } else {
                    Ok(cached.summary)
                }
            })
        };
        if let Some(result) = cached() {
            return result;
        }
        let (code, bytes) = self
            .section(section_kind::CODE)
            .ok_or(DomainArtifactError::StaticCode(VerificationError::Limit))?;
        let mut entries = Vec::new();
        if self.encoding == ArtifactEncoding::DomainImageV1 {
            entries.push(self.header.domain_entry_offset);
        } else {
            use txplane_abi::suite::stable_v1::artifact::{
                MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1, MEMBER_SECTION_GROUP_EXPORT_TABLE_V1,
                MemberExternalEntryV1, MemberGroupExportV1,
            };
            for kind in [
                MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1,
                MEMBER_SECTION_GROUP_EXPORT_TABLE_V1,
            ] {
                if let Some((_, table)) = self.section(kind) {
                    let width = if kind == MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1 {
                        8
                    } else {
                        MemberGroupExportV1::BYTE_LEN
                    };
                    if table.len() / width > MAX_ENTRIES - entries.len() {
                        return Err(DomainArtifactError::StaticCode(VerificationError::Limit));
                    }
                    for row in table.chunks_exact(width) {
                        let offset = if kind == MEMBER_SECTION_EXTERNAL_ENTRY_TABLE_V1 {
                            MemberExternalEntryV1::from_le_bytes(row)
                                .map(|entry| entry.external_entry_offset)
                        } else {
                            MemberGroupExportV1::from_le_bytes(row)
                                .map(|entry| entry.group_entry_offset)
                        }
                        .ok_or(DomainArtifactError::HeaderMismatch)?;
                        entries.push(offset);
                    }
                }
            }
        }
        #[cfg(test)]
        CANONICAL_CODE_SCANS.with(|count| count.set(count.get() + 1));
        let summary = verify_regions(
            &[ExecutableRegion {
                address: 0,
                bytes,
                memory_size: code.memory_size,
            }],
            &entries,
            Isa::Rv32im,
            true,
        )
        .map_err(DomainArtifactError::StaticCode)?;
        let _ = self.static_code.set(CachedStaticCode {
            source: self.bytes.clone(),
            header: self.header,
            encoding: self.encoding,
            summary,
            integrity: Default::default(),
        });
        cached().expect("static code cache initialized")
    }

    /// Called only after full image validation. No view/slot-specific relocation
    /// is applied here: DATA_TEMPLATE is immutable and Kernel clones it privately.
    fn shared_templates(&self) -> Result<&ArtifactPageTemplates, String> {
        let templates = self.page_templates.get_or_init(|| {
            let mut sections = BTreeMap::new();
            for kind in [
                section_kind::CODE,
                section_kind::RODATA,
                section_kind::DATA_TEMPLATE,
            ] {
                if let Some((section, content)) = self.section(kind) {
                    let pages = (0..section.memory_size.div_ceil(MEMORY_PAGE_SIZE))
                        .map(|index| {
                            let mut page = [0u8; 4096];
                            let start = index as usize * 4096;
                            if start < content.len() {
                                let end = content.len().min(start + 4096);
                                page[..end - start].copy_from_slice(&content[start..end]);
                            }
                            std::sync::Arc::new(page)
                        })
                        .collect();
                    sections.insert(kind, pages);
                }
            }
            ArtifactPageTemplates {
                source: self.bytes.clone(),
                sections,
            }
        });
        // Public host fields cannot substitute a different valid image under an
        // already initialized page lease, even if a caller retains the old cell.
        if templates.source != self.bytes {
            return Err("cached canonical pages belong to another image".into());
        }
        Ok(templates)
    }

    pub(super) fn remember_integrity(&self) {
        let cached = self.static_code.get().expect("code must be validated before publishing the integrity cache");
        assert!(std::sync::Arc::ptr_eq(&cached.source, &self.bytes));
        assert_eq!(cached.header, self.header);
        assert_eq!(cached.encoding, self.encoding);
        let _ = cached.integrity.set(());
    }

    /// Check serialized integrity and the host's duplicate decoded metadata.
    pub fn validate(&self) -> Result<(), DomainArtifactError> {
        // The cache owns the same Arc. Public field replacement and Arc copy-on-write cannot reuse the old proof.
        if self.static_code.get().is_some_and(|cached| {
            cached.integrity.get().is_some()
                && std::sync::Arc::ptr_eq(&cached.source, &self.bytes)
                && cached.header == self.header
                && cached.encoding == self.encoding
        }) {
            return Ok(());
        }
        if self.encoding == ArtifactEncoding::MemberImageV1 {
            return self.validate_member();
        }
        #[cfg(test)]
        CANONICAL_VALIDATE_INTEGRITY_RUNS.with(|count| count.set(count.get() + 1));
        let header = validate_domain_image_integrity(&self.bytes)
            .map_err(DomainArtifactError::InvalidImage)?;
        if header != self.header {
            return Err(DomainArtifactError::HeaderMismatch);
        }
        self.validate_static_code()?;
        self.remember_integrity();
        Ok(())
    }

    /// Bytes of one section kind, or `None` when the artifact has no such section.
    /// Bounds-safe even before validation; success alone is not an integrity check.
    pub fn section(&self, kind: u32) -> Option<(DomainImageSectionV1, &[u8])> {
        for index in 0..self.header.section_count {
            let section = match self.encoding {
                ArtifactEncoding::DomainImageV1 => {
                    read_domain_image_section(&self.bytes, &self.header, index).ok()?
                }
                ArtifactEncoding::MemberImageV1 => {
                    let offset = self
                        .header
                        .section_table_offset
                        .checked_add(index.checked_mul(DomainImageSectionV1::BYTE_LEN as u32)?)?;
                    DomainImageSectionV1::from_le_bytes(self.bytes.get(offset as usize..)?)?
                }
            };
            if section.kind == kind {
                let (start, end) = section.file_range()?;
                return Some((section, self.bytes.get(start as usize..end as usize)?));
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainArtifactError {
    #[error("invalid canonical executable code: {0:?}")]
    StaticCode(txplane_abi::support::rv32_verify::VerificationError),
    #[error("invalid canonical MemberImage: {0:?}")]
    InvalidMember(txplane_abi::suite::stable_v1::artifact::ArtifactError),
    #[error("invalid DomainImage: {0:?}")]
    InvalidImage(DomainImageError),
    #[error("decoded DomainImage header differs from serialized bytes")]
    HeaderMismatch,
    #[error("image handle {0} is invalid or already registered")]
    InvalidHandle(DomainImageHandle),
    #[error("image handle space exhausted")]
    HandleExhausted,
    #[error("domain load handle {0} is invalid or already registered")]
    InvalidLoadHandle(u32),
    #[error("domain load plan is invalid: {0:?}")]
    InvalidLoadPlan(TrustGroupError),
    #[error("domain load member metadata does not match its verified artifact")]
    LoadMemberMismatch,
    #[error("domain load member registration: {0}")]
    LoadRegistration(super::domain_load::DomainLoadError),
}

/// One deployment-verified member in a host-private domain load plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLoadMemberPlan {
    pub member_index: u32,
    pub image_handle: DomainImageHandle,
    pub package_id: u64,
    pub unit_index: u32,
    pub contract_artifact_id: u64,
    pub code_artifact_id: u64,
    pub domain_image_hash: [u8; 32],
    pub layout: DomainLayoutV1,
    pub runtime_data_offset: u32,
    pub group_import_count: u32,
    pub group_exports: Vec<MemberGroupExportV1>,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

/// Stable host-private expansion of one transaction-local DomainLoadHandle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLoadPlan {
    pub domain_id: u32,
    pub domain_load_handle: u32,
    pub domain_load_key: [u8; 32],
    pub domain_binding_id: u64,
    pub members: Vec<DomainLoadMemberPlan>,
    pub link_bindings: Vec<LinkBindingV1>,
    pub load_member_set: Vec<u32>,
    pub link_span: u32,
    pub domain_span: u32,
}

/// Host-prepared dynamic-link image used by the Suite 4 prelink runner.
///
/// A BPA `.so` closure is linked before execution and retained as a normal slot
/// backing. It is not a second wire ABI: the Kernel still names the load through
/// the Ledger V4 `DomainLoadHandle`, and these rows stay interpreter-private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDomainLoad {
    pub domain_load_handle: u32,
    pub domain_load_key: [u8; 32],
    /// `(member_index, envelope_base)` in strictly increasing member order.
    pub member_envelopes: Vec<(u32, u32)>,
}

/// Host-private metadata for a Suite 4 domain that still uses the historical
/// single-image activation path instead of a sealed multi-member load plan.
///
/// The Ledger import remains the authority for the member identity and frozen
/// image placement.  Keeping those values beside the load alias lets MEMORY V4
/// publish the same Host-derived inbound-envelope row as the multi-member path;
/// the Kernel never has to reconstruct an address from guest-owned bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleMemberLoadAlias {
    pub image_handle: DomainImageHandle,
    pub member_index: u32,
    pub member_base_offset: u32,
}

/// One region class of the normalized image.
struct RegionClass {
    base: u32,
    /// Zero-padded canonical content, `memory_size` long.
    memory: Vec<u8>,
    /// How much of `memory` came from the file.
    file_size: u32,
}

/// Classify and normalize the `PT_LOAD` segments into code / rodata / data.
fn normalize_classes(
    elf: &ElfFile,
    max_region_size: u32,
) -> Result<[Option<RegionClass>; 3], DeployError> {
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    // (lowest vaddr, highest end, segment indices) per class: 0 code, 1 rodata, 2 data.
    let mut bounds: [Option<(u32, u32)>; 3] = [None; 3];
    let mut members: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut load_ranges = Vec::new();
    for (index, header) in elf.program_headers.iter().enumerate() {
        if header.r#type != PT_LOAD {
            continue;
        }
        let invalid = |reason| DeployError::InvalidLoadSegment { index, reason };
        if header.filesz > header.memsz {
            return Err(invalid("filesz exceeds memsz"));
        }
        let file_end = header
            .offset
            .checked_add(header.filesz)
            .ok_or_else(|| invalid("file range overflows"))?;
        if file_end as usize > elf.data.len() {
            return Err(invalid("file range outside ELF"));
        }
        if header.align > 1
            && (!header.align.is_power_of_two()
                || header.offset % header.align != header.vaddr % header.align)
        {
            return Err(invalid("invalid PT_LOAD alignment"));
        }
        if header.memsz == 0 {
            continue;
        }
        let executable = header.flags & PF_X != 0;
        let writable = header.flags & PF_W != 0;
        if executable && writable {
            return Err(DeployError::WritableExecutable {
                vaddr: header.vaddr,
            });
        }
        if header.flags & PF_R == 0 || header.flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(invalid("unsupported PT_LOAD permissions"));
        }
        if executable && (header.vaddr % 4 != 0 || header.filesz % 4 != 0 || header.memsz % 4 != 0)
        {
            return Err(invalid("RX segment is not RV32 instruction aligned"));
        }
        let class = if executable {
            0
        } else if writable {
            2
        } else {
            1
        };
        let end = header
            .vaddr
            .checked_add(header.memsz)
            .ok_or_else(|| invalid("virtual range overflows"))?;
        load_ranges.push((header.vaddr, end));
        bounds[class] = Some(match bounds[class] {
            Some((low, high)) => (low.min(header.vaddr), high.max(end)),
            None => (header.vaddr, end),
        });
        members[class].push(index);
    }
    if bounds[0].is_none() {
        return Err(DeployError::MissingCode);
    }
    load_ranges.sort_unstable();
    if load_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(DeployError::OverlappingClasses);
    }
    // Classes become separate page-aligned regions in the slot, so their source
    // ranges must not interleave.
    for first in 0..3 {
        for second in first + 1..3 {
            if let (Some((a_low, a_high)), Some((b_low, b_high))) = (bounds[first], bounds[second])
            {
                if a_low < b_high && b_low < a_high {
                    return Err(DeployError::OverlappingClasses);
                }
            }
        }
    }

    let mut classes: [Option<RegionClass>; 3] = [None, None, None];
    for class in 0..3 {
        let Some((low, high)) = bounds[class] else {
            continue;
        };
        let size = high - low;
        if size > max_region_size {
            return Err(DeployError::TooLargeForSlot {
                footprint: size,
                usable: max_region_size,
            });
        }
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(size as usize)
            .map_err(|_| DeployError::Elf("cannot allocate normalized segment".into()))?;
        memory.resize(size as usize, 0);
        let mut file_end = 0u32;
        for index in &members[class] {
            let header = &elf.program_headers[*index];
            let start = header.offset as usize;
            let stop = start + header.filesz as usize;
            let at = (header.vaddr - low) as usize;
            memory[at..at + header.filesz as usize].copy_from_slice(&elf.data[start..stop]);
            file_end = file_end.max(header.vaddr - low + header.filesz);
        }
        classes[class] = Some(RegionClass {
            base: low,
            memory,
            file_size: file_end,
        });
    }
    Ok(classes)
}

/// ELF32 dynamic-section and RISC-V relocation constants the verifier reads.
mod dynamic {
    pub const PT_DYNAMIC: u32 = 2;
    pub const DT_NULL: i32 = 0;
    pub const DT_NEEDED: i32 = 1;
    pub const DT_PLTRELSZ: i32 = 2;
    pub const DT_PLTGOT: i32 = 3;
    pub const DT_RELA: i32 = 7;
    pub const DT_RELASZ: i32 = 8;
    pub const DT_RELAENT: i32 = 9;
    pub const DT_REL: i32 = 17;
    pub const DT_RELSZ: i32 = 18;
    pub const DT_TEXTREL: i32 = 22;
    pub const DT_JMPREL: i32 = 23;

    /// Add the load base to a word the linker filled with a link-time address. The
    /// only relocation a base-relocation table can express, and the only one a
    /// `-pie` RV32 link needs once every cross-domain call is a KCALL stub.
    pub const R_RISCV_RELATIVE: u32 = 3;
    pub const RELA_ENTRY_LEN: u32 = 12;
}

fn word_at(bytes: &[u8], offset: u32) -> Option<u32> {
    let at = offset as usize;
    bytes
        .get(at..at + 4)
        .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

/// File offset of `vaddr`, following the `PT_LOAD` that contains it.
fn file_offset_of(elf: &ElfFile, vaddr: u32, length: u32) -> Option<u32> {
    const PT_LOAD: u32 = 1;
    for header in &elf.program_headers {
        if header.r#type != PT_LOAD {
            continue;
        }
        let end = header.vaddr.checked_add(header.filesz)?;
        if vaddr >= header.vaddr && vaddr.checked_add(length)? <= end {
            return header.offset.checked_add(vaddr - header.vaddr);
        }
    }
    None
}

/// Translate the submission's dynamic relocations into base relocations.
///
/// T2 §3.4 is what makes this the verifier's job rather than the loader's:
/// deployment resolves every intra-domain symbol to a domain-relative target and keeps
/// only the *legal base relocations*, so activation performs deterministic, artifact-constrained base binding.
/// Everything outside that narrow
/// whitelist is refused here, once, rather than being discovered per transaction.
///
/// Section 3.4 permits relocations to write only to `data`. Code and read-only pages cannot be relocated.
fn translate_relocations(
    elf: &ElfFile,
    data: Option<&RegionClass>,
) -> Result<Vec<DomainRelocV1>, DeployError> {
    use dynamic::*;

    let Some(segment) = elf
        .program_headers
        .iter()
        .find(|header| header.r#type == PT_DYNAMIC)
    else {
        return Ok(Vec::new());
    };

    // Walk `Elf32_Dyn` pairs. A `-pie` link emits a dynamic section even with nothing
    // to relocate (a symbol table and a hash table), so its mere presence says nothing;
    // what matters is which tags it carries.
    let mut rela = None;
    let mut rela_size = 0u32;
    let mut rela_entry = RELA_ENTRY_LEN;
    let mut cursor = segment.offset;
    let end = segment
        .offset
        .checked_add(segment.filesz)
        .ok_or_else(|| DeployError::Elf("PT_DYNAMIC file range overflows".to_string()))?;
    loop {
        if cursor + 8 > end {
            return Err(DeployError::Elf(
                "PT_DYNAMIC ends without a DT_NULL".to_string(),
            ));
        }
        let tag = word_at(&elf.data, cursor)
            .ok_or_else(|| DeployError::Elf("PT_DYNAMIC escapes the submission".to_string()))?
            as i32;
        let value = word_at(&elf.data, cursor + 4)
            .ok_or_else(|| DeployError::Elf("PT_DYNAMIC escapes the submission".to_string()))?;
        cursor += 8;
        match tag {
            DT_NULL => break,
            // No dynamic linker exists at runtime, so these cannot be honoured. Refusing
            // beats ignoring: an image that needs them would run with wrong addresses.
            DT_NEEDED | DT_TEXTREL | DT_JMPREL | DT_PLTGOT | DT_PLTRELSZ | DT_REL | DT_RELSZ => {
                return Err(DeployError::DynamicFeature { tag });
            }
            DT_RELA => rela = Some(value),
            DT_RELASZ => rela_size = value,
            DT_RELAENT => rela_entry = value,
            _ => {}
        }
    }

    let Some(rela) = rela.filter(|_| rela_size != 0) else {
        if rela_size != 0 {
            return Err(DeployError::Elf("DT_RELASZ without DT_RELA".to_string()));
        }
        return Ok(Vec::new());
    };
    if rela_entry != RELA_ENTRY_LEN || !rela_size.is_multiple_of(RELA_ENTRY_LEN) {
        return Err(DeployError::Elf(format!(
            "unexpected RELA geometry: entry={rela_entry} size={rela_size}"
        )));
    }
    let table = file_offset_of(elf, rela, rela_size).ok_or_else(|| {
        DeployError::Elf(format!("DT_RELA 0x{rela:08X} is in no loadable segment"))
    })?;

    let mut relocations = Vec::with_capacity((rela_size / RELA_ENTRY_LEN) as usize);
    for index in 0..rela_size / RELA_ENTRY_LEN {
        let at = table + index * RELA_ENTRY_LEN;
        let target = word_at(&elf.data, at)
            .ok_or_else(|| DeployError::Elf("RELA table escapes the submission".to_string()))?;
        let info = word_at(&elf.data, at + 4)
            .ok_or_else(|| DeployError::Elf("RELA table escapes the submission".to_string()))?;
        let addend = word_at(&elf.data, at + 8)
            .ok_or_else(|| DeployError::Elf("RELA table escapes the submission".to_string()))?;

        let reloc_type = info & 0xff;
        let symbol = info >> 8;
        if reloc_type != R_RISCV_RELATIVE || symbol != 0 {
            return Err(DeployError::UnsupportedRelocation { reloc_type, symbol });
        }
        // The target must land in the private writable region, whose base the
        // normalization already established.
        let placed = data.and_then(|data| {
            let size = data.memory.len() as u32;
            let offset = target.checked_sub(data.base)?;
            (offset.is_multiple_of(4) && offset.checked_add(4)? <= size).then_some(offset)
        });
        let target_offset = placed.ok_or(DeployError::RelocationOutsideData { target })?;
        relocations.push(DomainRelocV1 {
            target_offset,
            reloc_type: DOMAIN_RELOC_BASE32,
            reserved: 0,
            // The submission is linked at RVA 0, so the linker's addend already is the
            // image-relative address. The loader adds whichever base it placed the
            // image at; see `DomainRelocV1::addend`.
            addend: addend as i32,
        });
    }

    // Canonical order, and one writer per word: the artifact has to determine its own
    // relocated content, whatever order the linker emitted.
    relocations.sort_unstable_by_key(|reloc| reloc.target_offset);
    for pair in relocations.windows(2) {
        if pair[0].target_offset == pair[1].target_offset {
            return Err(DeployError::RelocationOverlap {
                target_offset: pair[0].target_offset,
            });
        }
    }
    Ok(relocations)
}

/// Verify a submission and emit its canonical artifact.
///
/// `slot_span` and `image_offset` come from the active execution profile and are
/// used only for the "does it fit a slot" check — neither ends up in the artifact.
pub fn verify_deployment(
    elf: &ElfFile,
    request: ResourceRequestV1,
    policy: &DeploymentPolicyV1,
    slot_span: u32,
    image_offset: u32,
) -> Result<DomainArtifact, DeployError> {
    const ET_DYN: u16 = 3;

    // Reject RVC, floating-point ABI, RVE and other non-RV32IM claims even when
    // the instruction payload happens to use only the supported subset.
    if elf.header_flags() != 0 {
        return Err(DeployError::UnsupportedElfFlags {
            flags: elf.header_flags(),
        });
    }
    let mut classes = normalize_classes(elf, slot_span.saturating_sub(image_offset))?;
    let code_base = classes[0].as_ref().expect("code class checked above").base;

    // `ET_DYN` is the only submission form: the placement is chosen at activation, and
    // both this verifier and the chain's require it of every RV32 user contract.
    let elf_type = elf.header_type();
    if elf_type != ET_DYN {
        return Err(DeployError::NotPositionIndependent {
            elf_type,
            lowest_vaddr: code_base,
        });
    }
    // The loader hands each class whole pages, in order. A submission whose classes sit
    // at other distances would have its PC-relative references broken by that packing,
    // so the two layouts have to agree before anything else is decided.
    let mut canonical = 0u32;
    let mut previous_class: Option<usize> = None;
    for (class, name) in [(0, "code"), (1, "rodata"), (2, "data")] {
        let Some(region_base) = classes[class].as_ref().map(|region| region.base) else {
            continue;
        };
        let submitted = region_base
            .checked_sub(code_base)
            .ok_or(DeployError::OverlappingClasses)?;
        if submitted > canonical
            && submitted.is_multiple_of(MEMORY_PAGE_SIZE)
            && canonical.is_multiple_of(MEMORY_PAGE_SIZE)
        {
            let gap = submitted - canonical;
            let previous = previous_class
                .and_then(|index| classes[index].as_mut())
                .ok_or(DeployError::ClassNotPagePacked {
                    class: name,
                    submitted_offset: submitted,
                    canonical_offset: canonical,
                })?;
            let padded_len = previous.memory.len().checked_add(gap as usize).ok_or(
                DeployError::TooLargeForSlot {
                    footprint: u32::MAX,
                    usable: slot_span.saturating_sub(image_offset),
                },
            )?;
            previous.memory.resize(padded_len, 0);
            canonical = submitted;
        } else if submitted != canonical {
            return Err(DeployError::ClassNotPagePacked {
                class: name,
                submitted_offset: submitted,
                canonical_offset: canonical,
            });
        }
        let region_len = classes[class]
            .as_ref()
            .expect("present class retained during normalization")
            .memory
            .len();
        canonical = canonical
            .checked_add(
                (region_len as u32)
                    .checked_add(MEMORY_PAGE_SIZE - 1)
                    .map(|size| size & !(MEMORY_PAGE_SIZE - 1))
                    .ok_or(DeployError::TooLargeForSlot {
                        footprint: u32::MAX,
                        usable: slot_span.saturating_sub(image_offset),
                    })?,
            )
            .ok_or(DeployError::TooLargeForSlot {
                footprint: u32::MAX,
                usable: slot_span.saturating_sub(image_offset),
            })?;
        previous_class = Some(class);
    }

    let code = classes[0].as_ref().expect("code class checked above");

    let relocations = translate_relocations(elf, classes[2].as_ref())?;

    let entry = elf.header.entry;
    let code_size = code.memory.len() as u32;
    let domain_entry_offset = entry
        .checked_sub(code.base)
        .filter(|offset| *offset < code_size && offset % 4 == 0)
        .ok_or(DeployError::EntryOutsideCode { entry })?;
    verify_code(code, entry)?;

    let heap_size = match request.heap_size {
        None => policy.heap_default,
        Some(requested) if requested <= policy.heap_max => requested,
        Some(requested) => {
            return Err(DeployError::ResourceOutOfPolicy {
                field: "heap_size",
                requested,
            });
        }
    };
    let stack_size = match request.stack_size {
        None => policy.stack_default,
        Some(requested) if requested >= policy.stack_min && requested <= policy.stack_max => {
            requested
        }
        Some(requested) => {
            return Err(DeployError::ResourceOutOfPolicy {
                field: "stack_size",
                requested,
            });
        }
    };

    let layout = DomainLayoutV1 {
        version: DOMAIN_LAYOUT_VERSION_V1,
        code_size,
        rodata_size: classes[1]
            .as_ref()
            .map_or(0, |class| class.memory.len() as u32),
        data_size: classes[2]
            .as_ref()
            .map_or(0, |class| class.memory.len() as u32),
        heap_size,
        stack_size,
    };
    // The deployment fit check and every loader must use the same geometry,
    // including the guard page.
    if !layout.fits_slot(slot_span, image_offset) {
        return Err(DeployError::TooLargeForSlot {
            footprint: layout.slot_footprint(),
            usable: slot_span.saturating_sub(image_offset),
        });
    }

    // Assemble: fixed header, section table, then the payloads it points at. Each entry
    // is `(kind, bytes the artifact carries, bytes the region occupies)` — the two
    // differ for `DATA_TEMPLATE`, which ships only its initialized prefix and lets the
    // loader zero the rest, so the zero fill costs no artifact bytes.
    let reloc_bytes: Vec<u8> = relocations
        .iter()
        .flat_map(|reloc| reloc.to_le_bytes())
        .collect();
    let mut present: Vec<(u32, &[u8], u32)> = Vec::new();
    for (kind, class) in [
        (section_kind::CODE, classes[0].as_ref()),
        (section_kind::RODATA, classes[1].as_ref()),
        (section_kind::DATA_TEMPLATE, classes[2].as_ref()),
    ] {
        let Some(class) = class else { continue };
        let memory_size = class.memory.len() as u32;
        let file_size = if kind == section_kind::DATA_TEMPLATE {
            class.file_size
        } else {
            memory_size
        };
        present.push((kind, &class.memory[..file_size as usize], memory_size));
    }
    if !reloc_bytes.is_empty() {
        let size = reloc_bytes.len() as u32;
        present.push((section_kind::RELOCATION_TABLE, &reloc_bytes, size));
    }

    let table_offset = DomainImageHeaderV1::BYTE_LEN as u32;
    let mut payload_offset = table_offset + (present.len() * DomainImageSectionV1::BYTE_LEN) as u32;
    let mut sections = Vec::new();
    let mut payload = Vec::new();
    for (kind, bytes, memory_size) in &present {
        sections.push(DomainImageSectionV1 {
            kind: *kind,
            flags: 0,
            file_offset: payload_offset,
            file_size: bytes.len() as u32,
            memory_size: *memory_size,
            alignment: 4,
        });
        payload.extend_from_slice(bytes);
        payload_offset += bytes.len() as u32;
    }

    let mut header = DomainImageHeaderV1 {
        magic: DOMAIN_IMAGE_MAGIC,
        format_version: DOMAIN_IMAGE_FORMAT_V1,
        header_size: DomainImageHeaderV1::BYTE_LEN as u32,
        total_size: payload_offset,
        abi_version: TXPLANE_ABI_V1,
        isa_profile_id: ISA_PROFILE_RV32IM_V1,
        flags: 0,
        layout,
        domain_entry_offset,
        section_table_offset: table_offset,
        section_count: sections.len() as u32,
        section_entry_size: DomainImageSectionV1::BYTE_LEN as u32,
        source_hash: sha256(&elf.data)?,
        image_hash: [0; 32],
    };

    let mut bytes = header.to_le_bytes().to_vec();
    for section in &sections {
        bytes.extend_from_slice(&section.to_le_bytes());
    }
    bytes.extend_from_slice(&payload);
    // Producers and consumers share the ABI's exact hash-field zeroing rule.
    header.image_hash = compute_domain_image_hash(&bytes).map_err(DeployError::SelfCheck)?;
    bytes[DomainImageHeaderV1::IMAGE_HASH_OFFSET..DomainImageHeaderV1::IMAGE_HASH_OFFSET + 32]
        .copy_from_slice(&header.image_hash);

    let decoded = validate_domain_image_integrity(&bytes).map_err(DeployError::SelfCheck)?;
    let artifact = DomainArtifact {
        encoding: ArtifactEncoding::DomainImageV1,
        bytes: bytes.into(),
        header: decoded,
        spans: ArtifactSpansV1::default(),
        page_templates: Default::default(),
        static_code: Default::default(),
    };
    artifact
        .validate_static_code()
        .map_err(|error| match error {
            DomainArtifactError::StaticCode(error) => DeployError::StaticCode(error),
            other => DeployError::Elf(format!("canonical code validation: {other}")),
        })?;
    artifact.remember_integrity();
    Ok(artifact)
}

/// Verify all RX PT_LOAD bytes, not section headers (which may be absent or
/// omit executable bytes). All-zero words are trap padding, never valid entry
/// or direct-branch targets. This does not attempt indirect-call dataflow or
/// inspect ECALL call IDs; the runtime call gate remains authoritative there.
fn verify_code(code: &RegionClass, entry: u32) -> Result<(), DeployError> {
    use txplane_abi::support::rv32_verify::{
        ExecutableRegion, Isa, VerificationError, verify_regions,
    };
    // One RegionClass is one USER member. Do not widen it to the enclosing
    // slot or a multi-member link group: direct edges remain member-local.
    verify_regions(
        &[ExecutableRegion {
            address: code.base,
            bytes: &code.memory,
            memory_size: code
                .memory
                .len()
                .try_into()
                .map_err(|_| DeployError::StaticCode(VerificationError::Limit))?,
        }],
        &[entry],
        Isa::Rv32im,
        true,
    )
    .map(|_| ())
    .map_err(|error| match error {
        VerificationError::Entry { pc } => DeployError::EntryOutsideCode { entry: pc },
        VerificationError::Instruction { pc, word } => DeployError::IllegalInstruction {
            pc,
            instruction: word,
        },
        VerificationError::DirectEdge { pc, target } => {
            DeployError::DirectControlFlow { pc, target }
        }
        other => DeployError::StaticCode(other),
    })
}

pub(super) fn sha256(data: &[u8]) -> Result<[u8; 32], DeployError> {
    #[cfg(feature = "workload-measurement")]
    let _cost = super::host_cost::span("sha256.artifact_generation_inclusive_ns");
    #[cfg(feature = "workload-measurement")]
    super::host_cost::count("sha256.artifact_generation_bytes", data.len());
    let digest = host_call::compute::host_call_sha256_impl(data).map_err(DeployError::Hash)?;
    digest
        .try_into()
        .map_err(|_| DeployError::Hash("SHA-256 digest was not 32 bytes".to_string()))
}

/// Host-side cache of deployment-verified artifacts.
///
/// This is the host's own trusted table: the kernel only ever sees the opaque
/// [`DomainImageHandle`], and pages are instantiated later, when the kernel asks
/// for a slot to be prepared. Registering an artifact binds nothing. Every entry
/// passes full integrity and decoded-header checks before it receives a handle;
/// readers get immutable references, so slot preparation cannot bypass that gate.
#[derive(Debug, Default, Clone)]
pub struct DomainImageCache {
    /// Keyed by handle rather than positional, because an embedder that builds the
    /// transaction execution input itself has already chosen the handles its
    /// `ContractImportV1`s name, and the cache has to resolve exactly those.
    artifacts: BTreeMap<DomainImageHandle, DomainArtifact>,
    /// Which domain each artifact belongs to, for `HCALL_STATE_IMPORT_TX`.
    domains: HashMap<u32, DomainImageHandle>,
    /// Canonical transaction-local plans, indexed only by opaque load handle.
    load_registry: DomainLoadRegistry,
    /// Ephemeral artifact capabilities kept outside stable registry identity.
    load_image_handles: BTreeMap<u32, Vec<DomainImageHandle>>,
    /// Suite 4 also publishes a load handle for a legacy single-member domain.
    /// Keep that capability distinct from the persistent artifact handle while
    /// resolving both to the same deployment-verified image.
    load_aliases: BTreeMap<u32, SingleMemberLoadAlias>,
    /// Dynamic-link closures whose fully relocated slot backing was prepared by
    /// the prelink loader before Kernel entry.
    prepared_loads: BTreeMap<u32, PreparedDomainLoad>,
}

impl DomainImageCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an artifact for `domain_id`, choosing the next free handle.
    ///
    /// Handles start at 1 so that `0` stays "invalid", like every other opaque id.
    pub fn insert(
        &mut self,
        domain_id: u32,
        artifact: DomainArtifact,
    ) -> Result<DomainImageHandle, DomainArtifactError> {
        let handle = self
            .artifacts
            .keys()
            .next_back()
            .map_or(Some(1), |highest| highest.checked_add(1))
            .filter(|handle| is_live_opaque_id(*handle))
            .ok_or(DomainArtifactError::HandleExhausted)?;
        self.insert_with_handle(domain_id, handle, artifact)?;
        Ok(handle)
    }

    /// Register an artifact under a handle the caller already published.
    ///
    /// # Errors
    ///
    /// An invalid/occupied handle or a corrupt artifact is rejected before either
    /// index changes. Insertion does not itself authenticate the deployment source;
    /// untrusted stored bytes must first use [`DomainArtifact::from_bytes`].
    pub fn insert_with_handle(
        &mut self,
        domain_id: u32,
        handle: DomainImageHandle,
        artifact: DomainArtifact,
    ) -> Result<(), DomainArtifactError> {
        if !is_live_opaque_id(handle) || self.artifacts.contains_key(&handle) {
            return Err(DomainArtifactError::InvalidHandle(handle));
        }
        artifact.validate()?;
        self.artifacts.insert(handle, artifact);
        self.domains.insert(domain_id, handle);
        Ok(())
    }

    pub fn resolve(&self, handle: DomainImageHandle) -> Option<&DomainArtifact> {
        self.artifacts.get(&handle).or_else(|| {
            self.load_aliases
                .get(&handle)
                .and_then(|alias| self.artifacts.get(&alias.image_handle))
        })
    }

    /// Bind a transaction-local single-member load capability to its verified
    /// artifact. Repeating the same binding is harmless; changing it is rejected.
    pub fn register_load_alias(
        &mut self,
        domain_load_handle: u32,
        image_handle: DomainImageHandle,
        member_index: u32,
        member_base_offset: u32,
    ) -> Result<(), DomainArtifactError> {
        if !is_live_opaque_id(domain_load_handle)
            || !self.artifacts.contains_key(&image_handle)
            || self.load_registry.resolve(domain_load_handle).is_some()
            || self.prepared_loads.contains_key(&domain_load_handle)
            || self.artifacts.contains_key(&domain_load_handle)
        {
            return Err(DomainArtifactError::InvalidLoadHandle(domain_load_handle));
        }
        let alias = SingleMemberLoadAlias {
            image_handle,
            member_index,
            member_base_offset,
        };
        match self.load_aliases.get(&domain_load_handle) {
            Some(existing) if *existing == alias => Ok(()),
            Some(_) => Err(DomainArtifactError::InvalidLoadHandle(domain_load_handle)),
            None => {
                self.load_aliases.insert(domain_load_handle, alias);
                Ok(())
            }
        }
    }

    pub fn register_load_plan(
        &mut self,
        plan: DomainLoadPlan,
        slot_span: u32,
    ) -> Result<(), DomainArtifactError> {
        if !is_live_opaque_id(plan.domain_load_handle)
            || self
                .load_registry
                .resolve(plan.domain_load_handle)
                .is_some()
            || self.load_aliases.contains_key(&plan.domain_load_handle)
            || self.prepared_loads.contains_key(&plan.domain_load_handle)
            || self.artifacts.contains_key(&plan.domain_load_handle)
            || plan.members.is_empty()
            || plan.domain_load_key == [0; 32]
        {
            return Err(DomainArtifactError::InvalidLoadHandle(
                plan.domain_load_handle,
            ));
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
        validate_link_bindings(&import_counts, &plan.link_bindings)
            .map_err(DomainArtifactError::InvalidLoadPlan)?;
        let mut loaded = vec![false; plan.members.len()];
        let mut previous = None;
        for &member_index in &plan.load_member_set {
            if previous.is_some_and(|value| value >= member_index) {
                return Err(DomainArtifactError::InvalidLoadPlan(
                    TrustGroupError::LoadMemberSetLengthMismatch,
                ));
            }
            let selected = loaded.get_mut(member_index as usize).ok_or(
                DomainArtifactError::InvalidLoadPlan(TrustGroupError::MemberOutOfRange),
            )?;
            *selected = true;
            previous = Some(member_index);
        }
        if !loaded.iter().any(|selected| *selected) {
            return Err(DomainArtifactError::InvalidLoadPlan(
                TrustGroupError::LoadMemberSetLengthMismatch,
            ));
        }
        validate_load_member_set(&import_counts, &loaded, &plan.link_bindings)
            .map_err(DomainArtifactError::InvalidLoadPlan)?;
        let expected_link_span =
            link_span(&import_counts).map_err(DomainArtifactError::InvalidLoadPlan)?;
        let expected_domain_span = domain_end_offset(&import_counts, &layouts, slot_span)
            .map_err(DomainArtifactError::InvalidLoadPlan)?;
        if plan.link_span != expected_link_span || plan.domain_span != expected_domain_span {
            return Err(DomainArtifactError::LoadMemberMismatch);
        }
        for (index, member) in plan.members.iter().enumerate() {
            let selected = loaded[index];
            if member.member_index as usize != index
                || (selected
                    && self.resolve(member.image_handle).is_none_or(|artifact| {
                        artifact.header.layout != member.layout
                            || artifact.header.image_hash != member.domain_image_hash
                    }))
                || (!selected && member.image_handle != 0)
            {
                return Err(DomainArtifactError::LoadMemberMismatch);
            }
            validate_group_exports(&member.group_exports, member.layout.code_size)
                .map_err(DomainArtifactError::InvalidLoadPlan)?;
            let placement =
                member_placement(&import_counts, &layouts, slot_span, member.member_index)
                    .map_err(DomainArtifactError::InvalidLoadPlan)?;
            if placement.member_base_offset != member.member_base_offset
                || placement.initial_sp_offset != member.initial_sp_offset
                || member.runtime_data_offset % 4 != 0
                || member
                    .runtime_data_offset
                    .checked_add(
                        txplane_abi::suite::stable_v1::trust_group::MemberRuntimeV1::BYTE_LEN
                            as u32,
                    )
                    .is_none_or(|end| end > member.layout.slot_footprint())
            {
                return Err(DomainArtifactError::LoadMemberMismatch);
            }
        }
        let address_profile = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
        let canonical_plan = txplane_abi::support::domain_load_key::CanonicalDomainLoadPlanV1 {
            suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            address_profile: txplane_abi::support::domain_load_key::CanonicalAddressProfileV1 {
                version: address_profile.version,
                user_arena_base: address_profile.user_arena_base,
                slot_span: address_profile.slot_span,
                object_arena_base: address_profile.object_arena_base,
                kernel_base: address_profile.kernel_base,
            },
            domain_image_abi_version: txplane_abi::suite::stable_v1::DESCRIPTOR.domain_image,
            memory_abi_version: txplane_abi::suite::stable_v1::MEMORY_VERSION,
            trust_group_abi_version: txplane_abi::suite::stable_v1::TRUST_GROUP_VERSION,
            domain_binding_id: plan.domain_binding_id,
            members: plan
                .members
                .iter()
                .map(
                    |member| txplane_abi::support::domain_load_key::CanonicalDomainLoadMemberV1 {
                        member_index: member.member_index,
                        package_id: member.package_id,
                        unit_index: member.unit_index,
                        contract_artifact_id: member.contract_artifact_id,
                        code_artifact_id: member.code_artifact_id,
                        domain_image_hash: member.domain_image_hash,
                        layout: member.layout,
                        runtime_data_offset: member.runtime_data_offset,
                        group_import_count: member.group_import_count,
                        group_exports: member.group_exports.clone(),
                        member_base_offset: member.member_base_offset,
                        initial_sp_offset: member.initial_sp_offset,
                    },
                )
                .collect(),
            load_member_set: plan.load_member_set.clone(),
            link_bindings: plan.link_bindings.clone(),
            link_span: plan.link_span,
            domain_span: plan.domain_span,
        };
        let artifacts = plan
            .load_member_set
            .iter()
            .map(|&member_index| {
                let member = plan
                    .members
                    .get(member_index as usize)
                    .ok_or(DomainArtifactError::LoadMemberMismatch)?;
                let artifact = self
                    .resolve(member.image_handle)
                    .ok_or(DomainArtifactError::LoadMemberMismatch)?;
                let data_template_len = artifact
                    .section(section_kind::DATA_TEMPLATE)
                    .map_or(0, |(_, content)| content.len());
                let relocations = artifact.section(section_kind::RELOCATION_TABLE).map_or(
                    Ok(Vec::new()),
                    |(_, relocation_bytes)| {
                        if relocation_bytes.len() % DomainRelocV1::BYTE_LEN != 0 {
                            return Err(DomainArtifactError::LoadMemberMismatch);
                        }
                        relocation_bytes
                            .chunks_exact(DomainRelocV1::BYTE_LEN)
                            .map(|bytes| {
                                let relocation = artifact
                                    .data_relocation(bytes)
                                    .ok_or(DomainArtifactError::LoadMemberMismatch)?;
                                if relocation.reloc_type != DOMAIN_RELOC_BASE32
                                    || relocation.reserved != 0
                                {
                                    return Err(DomainArtifactError::LoadMemberMismatch);
                                }
                                Ok(RelocationPatchV1::Base32 {
                                    offset: relocation.target_offset,
                                    addend: relocation.addend,
                                })
                            })
                            .collect::<Result<Vec<_>, DomainArtifactError>>()
                    },
                )?;
                Ok(VerifiedArtifactProjectionV1 {
                    member_index: member.member_index,
                    package_id: member.package_id,
                    unit_index: member.unit_index,
                    contract_artifact_id: member.contract_artifact_id,
                    code_artifact_id: member.code_artifact_id,
                    image_hash: member.domain_image_hash,
                    layout: member.layout,
                    data_template_len: u32::try_from(data_template_len)
                        .map_err(|_| DomainArtifactError::LoadMemberMismatch)?,
                    relocations,
                })
            })
            .collect::<Result<Vec<_>, DomainArtifactError>>()?;
        self.load_registry
            .register(DomainLoadRegistrationV1 {
                domain_id: plan.domain_id,
                domain_load_handle: plan.domain_load_handle,
                claimed_key: plan.domain_load_key,
                artifacts,
                canonical_plan,
            })
            .map_err(DomainArtifactError::LoadRegistration)?;
        self.load_image_handles.insert(
            plan.domain_load_handle,
            plan.members
                .iter()
                .map(|member| member.image_handle)
                .collect(),
        );
        Ok(())
    }

    pub fn register_prepared_load(
        &mut self,
        load: PreparedDomainLoad,
        slot_span: u32,
    ) -> Result<(), DomainArtifactError> {
        let handle = load.domain_load_handle;
        if !is_live_opaque_id(handle)
            || load.domain_load_key == [0; 32]
            || load.member_envelopes.is_empty()
            || self.load_registry.resolve(handle).is_some()
            || self.load_aliases.contains_key(&handle)
            || self.artifacts.contains_key(&handle)
            || self.prepared_loads.contains_key(&handle)
            || load
                .member_envelopes
                .windows(2)
                .any(|rows| rows[0].0 >= rows[1].0)
            || load.member_envelopes.iter().any(|(_, base)| {
                *base % MEMORY_PAGE_SIZE != 0
                    || base
                        .checked_add(
                            txplane_abi::suite::stable_v1::memory::MEMBER_ENVELOPE_CAPACITY_V1,
                        )
                        .is_none_or(|end| end > slot_span)
            })
        {
            return Err(DomainArtifactError::InvalidLoadHandle(handle));
        }
        self.prepared_loads.insert(handle, load);
        Ok(())
    }

    pub fn resolve_prepared_load(&self, domain_load_handle: u32) -> Option<&PreparedDomainLoad> {
        self.prepared_loads.get(&domain_load_handle)
    }


    pub fn resolve_load(&self, domain_load_handle: u32) -> Option<&RegisteredDomainLoad> {
        self.load_registry.resolve(domain_load_handle)
    }

    pub fn resolve_load_image_handle(
        &self,
        domain_load_handle: u32,
        member_index: u32,
    ) -> Option<DomainImageHandle> {
        self.load_image_handles
            .get(&domain_load_handle)?
            .get(member_index as usize)
            .copied()
    }

    pub fn resolve_load_alias(&self, domain_load_handle: u32) -> Option<&SingleMemberLoadAlias> {
        self.load_aliases.get(&domain_load_handle)
    }

    pub fn handle_for_domain(&self, domain_id: u32) -> Option<DomainImageHandle> {
        self.domains.get(&domain_id).copied()
    }

    pub fn domains(&self) -> impl Iterator<Item = (u32, DomainImageHandle)> + '_ {
        self.domains
            .iter()
            .map(|(domain, handle)| (*domain, *handle))
    }

    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }

    pub fn len(&self) -> usize {
        self.artifacts.len()
    }
}

/// Give every cached artifact backend spans for its sections.
///
/// Runs once, outside any transaction: these pages are the host's own copy of the
/// deployed code, not yet mapped anywhere. `MEM_MAP_IMAGE` later binds the code
/// and read-only spans into each slot directly — that is the sharing §4.1 step 5
/// calls for — and clones the writable template per slot.
pub fn materialize_artifacts(
    cache: &mut DomainImageCache,
    state: &mut super::vm_state::VMState,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("materialize_artifacts")?;
    materialize_artifacts_into(cache, &mut state.memory_views, &mut state.memory)
}

/// Materialize the VM's registered cache without lending out bootstrap memory.
pub fn materialize_registered_artifacts(
    state: &mut super::vm_state::VMState,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("materialize_registered_artifacts")?;
    materialize_artifacts_into(
        &mut state.domain_images,
        &mut state.memory_views,
        &mut state.memory,
    )
}

// The unchecked byte helper is module-private: production callers must present
// the owning VM so active/faulted/reclaimed Host states cannot be bypassed.
fn materialize_artifacts_into(
    cache: &mut DomainImageCache,
    tables: &mut MemoryViewTable,
    memory: &mut GuestMemory,
) -> Result<(), String> {
    // Preflight the entire cache before allocating or writing any backing. This
    // also catches internal corruption without leaving a partly materialized cache.
    for artifact in cache.artifacts.values() {
        artifact.validate().map_err(|error| error.to_string())?;
    }
    // Canonical image hash is the sharing identity. Byte equality remains a
    // collision guard before handles borrow the same immutable spans.
    let mut shared_by_hash: BTreeMap<[u8; 32], (std::sync::Arc<[u8]>, ArtifactSpansV1)> =
        BTreeMap::new();
    for artifact in cache.artifacts.values_mut() {
        if artifact.header.image_hash != [0; 32] {
            if let Some((bytes, spans)) = shared_by_hash.get(&artifact.header.image_hash) {
                if bytes == &artifact.bytes {
                    artifact.spans = *spans;
                    continue;
                }
            }
        }
        let mut spans = ArtifactSpansV1::default();
        for (kind, slot) in [
            (section_kind::CODE, &mut spans.code),
            (section_kind::RODATA, &mut spans.rodata),
            (section_kind::DATA_TEMPLATE, &mut spans.data_template),
        ] {
            let Some((section, content)) = artifact.section(kind) else {
                continue;
            };
            if section.memory_size == 0 {
                continue;
            }
            let pages = section.memory_size.div_ceil(MEMORY_PAGE_SIZE);
            let (handle, _zeroing) = tables
                .alloc_zero_span(pages)
                .map_err(|error| format!("artifact span for kind {kind}: {error:?}"))?;
            let (backend_page, _) = tables
                .span_backend_page(handle)
                .ok_or_else(|| "a fresh span must be resolvable".to_string())?;
            // One full-page write covers both the content and the zero tail, so the
            // allocator's own zeroing is redundant here.
            // Like Member, Canonical shares immutable templates so scanned executable bytes cannot acquire writable
            // backing. The Kernel still copies DATA_TEMPLATE per slot before relocation. The dense compatibility
            // entry retains its original execution checks.
            if artifact.encoding == ArtifactEncoding::MemberImageV1 || !memory.is_dense() {
                let templates = artifact.shared_templates()?;
                for (index, page) in templates.sections[&kind].iter().enumerate() {
                    memory.adopt_shared_page(backend_page + index as u32, page.clone())?;
                }
            } else {
                let mut image = vec![0u8; (pages * MEMORY_PAGE_SIZE) as usize];
                image[..content.len()].copy_from_slice(content);
                memory
                    .write_bytes(backend_page * MEMORY_PAGE_SIZE, &image)
                    .map_err(|error| format!("artifact placement: {error}"))?;
            }
            // Every slot running this domain binds these same spans, so they outlive
            // any one slot: a releasing slot must not be able to drop them.
            tables
                .retain_span(handle)
                .map_err(|error| format!("artifact span retention: {error:?}"))?;
            *slot = handle;
        }
        artifact.spans = spans;
        if artifact.header.image_hash != [0; 32] {
            shared_by_hash.insert(
                artifact.header.image_hash,
                (artifact.bytes.clone(), artifact.spans),
            );
        }
    }
    Ok(())
}

/// A `-pie`-shaped submission, for tests on both sides of the verifier.
///
/// Shaped like what a real `-pie` RV32 link produces: an RX code segment at RVA 0, a
/// read-only segment carrying the RELA table and the dynamic array — real linkers map
/// both, because a dynamic linker would have to read them — and an RW data segment the
/// relocations target.
///
/// `relocs` are raw `(r_offset, r_info, r_addend)` triples so a case can state an
/// unsupported type or an illegal target; `extra_tags` are appended to the dynamic
/// array before `DT_NULL`.
#[cfg(test)]
pub(crate) fn pie_submission(relocs: &[(u32, u32, i32)], extra_tags: &[(i32, u32)]) -> ElfFile {
    const CODE_VA: u32 = 0x0000;
    const CODE_LEN: u32 = 0x40;
    const META_VA: u32 = 0x1000;
    const DATA_VA: u32 = PIE_DATA_VA;
    const DATA_LEN: u32 = 0x40;

    let rela: Vec<u8> = relocs
        .iter()
        .flat_map(|(offset, info, addend)| {
            let mut entry = Vec::with_capacity(12);
            entry.extend_from_slice(&offset.to_le_bytes());
            entry.extend_from_slice(&info.to_le_bytes());
            entry.extend_from_slice(&addend.to_le_bytes());
            entry
        })
        .collect();

    let mut tags: Vec<(i32, u32)> = extra_tags.to_vec();
    if !rela.is_empty() {
        tags.push((dynamic::DT_RELA, META_VA));
        tags.push((dynamic::DT_RELASZ, rela.len() as u32));
        tags.push((dynamic::DT_RELAENT, dynamic::RELA_ENTRY_LEN));
    }
    tags.push((dynamic::DT_NULL, 0));
    let dyn_bytes: Vec<u8> = tags
        .iter()
        .flat_map(|(tag, value)| {
            let mut entry = Vec::with_capacity(8);
            entry.extend_from_slice(&tag.to_le_bytes());
            entry.extend_from_slice(&value.to_le_bytes());
            entry
        })
        .collect();

    let meta: Vec<u8> = rela.iter().chain(dyn_bytes.iter()).copied().collect();
    let dyn_va = META_VA + rela.len() as u32;

    // Four program headers: three PT_LOAD plus PT_DYNAMIC over the dynamic array.
    let ph_off = 52u32;
    let ph_count = 4u32;
    let payload_at = ph_off + ph_count * 32;
    let segments = [
        (1u32, CODE_VA, CODE_LEN, CODE_LEN, PF_R_X),
        (1, META_VA, meta.len() as u32, meta.len() as u32, PF_R_ONLY),
        (1, DATA_VA, DATA_LEN, DATA_LEN, PF_R_W),
        (
            dynamic::PT_DYNAMIC,
            dyn_va,
            dyn_bytes.len() as u32,
            dyn_bytes.len() as u32,
            PF_R_W,
        ),
    ];

    let mut bytes = vec![0u8; payload_at as usize];
    bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    bytes[18..20].copy_from_slice(&0xF3u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&ph_off.to_le_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&(ph_count as u16).to_le_bytes());

    // The three loadable payloads follow in vaddr order, so a file offset is the
    // payload start plus the distance from the first segment.
    let mut code = 0x0000_0013u32.to_le_bytes().repeat(CODE_LEN as usize / 4); // NOPs
    code[CODE_LEN as usize - 4..].copy_from_slice(&0x00008067u32.to_le_bytes());
    let data: Vec<u8> = (0..DATA_LEN)
        .map(|byte| 0xD0 | (byte as u8 & 0xF))
        .collect();
    let mut payload = Vec::new();
    let code_at = payload_at;
    payload.extend_from_slice(&code);
    let meta_at = payload_at + payload.len() as u32;
    payload.extend_from_slice(&meta);
    let data_at = payload_at + payload.len() as u32;
    payload.extend_from_slice(&data);
    let file_offsets = [code_at, meta_at, data_at, meta_at + rela.len() as u32];

    for (index, (kind, vaddr, filesz, memsz, flags)) in segments.iter().enumerate() {
        let base = ph_off as usize + index * 32;
        bytes[base..base + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[base + 4..base + 8].copy_from_slice(&file_offsets[index].to_le_bytes());
        bytes[base + 8..base + 12].copy_from_slice(&vaddr.to_le_bytes());
        bytes[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        bytes[base + 16..base + 20].copy_from_slice(&filesz.to_le_bytes());
        bytes[base + 20..base + 24].copy_from_slice(&memsz.to_le_bytes());
        bytes[base + 24..base + 28].copy_from_slice(&flags.to_le_bytes());
        bytes[base + 28..base + 32].copy_from_slice(&4u32.to_le_bytes());
    }
    bytes.extend_from_slice(&payload);
    crate::core::elf_loader::ElfParser::parse_data(&bytes).expect("submission must parse")
}

#[cfg(test)]
const PF_R_X: u32 = 5;
#[cfg(test)]
const PF_R_W: u32 = 6;
#[cfg(test)]
const PF_R_ONLY: u32 = 4;

/// Where [`pie_submission`] puts its writable data, so a case can name a target inside
/// it or deliberately outside it.
#[cfg(test)]
pub(crate) const PIE_DATA_VA: u32 = 0x2000;

/// `r_info` for a `R_RISCV_RELATIVE` against no symbol.
#[cfg(test)]
pub(crate) const RELATIVE_INFO: u32 = dynamic::R_RISCV_RELATIVE;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::elf_loader::ElfParser;

    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    /// Minimal ELF32 little-endian RISC-V submission.
    fn submission(elf_type: u16, entry: u32, segments: &[(u32, u32, u32, u32)]) -> ElfFile {
        let ph_off = 52usize;
        let data_off = ph_off + segments.len() * 32;
        let mut bytes = vec![0u8; data_off];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&elf_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&0xF3u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&entry.to_le_bytes());
        bytes[28..32].copy_from_slice(&(ph_off as u32).to_le_bytes());
        bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&(segments.len() as u16).to_le_bytes());

        let mut payload: Vec<u8> = Vec::new();
        for (index, (vaddr, filesz, memsz, flags)) in segments.iter().enumerate() {
            let base = ph_off + index * 32;
            let file_offset = (data_off + payload.len()) as u32;
            bytes[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&file_offset.to_le_bytes());
            bytes[base + 8..base + 12].copy_from_slice(&vaddr.to_le_bytes());
            bytes[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            bytes[base + 16..base + 20].copy_from_slice(&filesz.to_le_bytes());
            bytes[base + 20..base + 24].copy_from_slice(&memsz.to_le_bytes());
            bytes[base + 24..base + 28].copy_from_slice(&flags.to_le_bytes());
            bytes[base + 28..base + 32].copy_from_slice(&4u32.to_le_bytes());
            if flags & PF_X != 0 {
                payload.extend(
                    (0..*filesz).map(|byte| 0x0000_0013u32.to_le_bytes()[byte as usize % 4]),
                );
                if *filesz >= 4 && filesz % 4 == 0 {
                    let end = payload.len();
                    payload[end - 4..].copy_from_slice(&0x00008067u32.to_le_bytes());
                }
            } else {
                payload.extend((0..*filesz).map(|byte| (index as u8) << 4 | (byte as u8 & 0xF)));
            }
        }
        bytes.extend_from_slice(&payload);
        ElfParser::parse_data(&bytes).expect("submission must parse")
    }

    fn verify(elf: &ElfFile) -> Result<DomainArtifact, DeployError> {
        verify_deployment(
            elf,
            ResourceRequestV1::default(),
            &DeploymentPolicyV1::default(),
            0x0040_0000,
            0x0001_0000,
        )
    }

    #[test]
    fn canonical_scan_is_reused_and_cannot_follow_replaced_public_fields() {
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        let integrity_runs = CANONICAL_VALIDATE_INTEGRITY_RUNS.with(std::cell::Cell::get);
        artifact.validate().unwrap();
        assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        let artifact =
            DomainArtifact::from_bytes(artifact.bytes.clone(), &artifact.header.image_hash)
                .unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        let clone = artifact.clone();
        assert!(std::sync::Arc::ptr_eq(
            &artifact.static_code,
            &clone.static_code
        ));
        clone.validate().unwrap();
        let mut cache = DomainImageCache::new();
        cache.insert(7, clone).unwrap();
        let mut tables = MemoryViewTable::new();
        tables.configure(crate::core::memory_view::MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        let mut memory = GuestMemory::new(0x40 * MEMORY_PAGE_SIZE as usize);
        materialize_artifacts_into(&mut cache, &mut tables, &mut memory).unwrap();
        assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        assert_eq!(
            CANONICAL_VALIDATE_INTEGRITY_RUNS.with(std::cell::Cell::get),
            integrity_runs
        );
        let mut replaced = artifact.clone();
        replaced.bytes = std::sync::Arc::from(artifact.bytes.as_ref());
        assert_eq!(
            replaced.validate().unwrap_err(),
            DomainArtifactError::HeaderMismatch
        );
        let mut replaced = artifact.clone();
        replaced.header.domain_entry_offset = 4;
        assert_eq!(
            replaced.validate_static_code().unwrap_err(),
            DomainArtifactError::HeaderMismatch
        );
        assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
    }

    #[test]
    fn code_scan_alone_cannot_publish_integrity_and_cold_validation_is_reused() {
        let mut artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        artifact.static_code = Default::default();
        artifact.validate_static_code().unwrap();
        assert!(
            artifact
                .static_code
                .get()
                .unwrap()
                .integrity
                .get()
                .is_none()
        );
        let before = CANONICAL_VALIDATE_INTEGRITY_RUNS.with(std::cell::Cell::get);
        artifact.validate().unwrap();
        assert_eq!(
            CANONICAL_VALIDATE_INTEGRITY_RUNS.with(std::cell::Cell::get),
            before + 1
        );
        for _ in 0..16 {
            artifact.clone().validate().unwrap();
        }
        assert_eq!(
            CANONICAL_VALIDATE_INTEGRITY_RUNS.with(std::cell::Cell::get),
            before + 1
        );

        let mut corrupt = artifact.clone();
        std::sync::Arc::make_mut(&mut corrupt.bytes)[DomainImageHeaderV1::IMAGE_HASH_OFFSET] ^= 1;
        // With either a populated or cleared cache, static instruction validity alone cannot establish integrity.
        assert!(corrupt.validate().is_err());
        corrupt.static_code = Default::default();
        corrupt.validate_static_code().unwrap();
        assert!(corrupt.validate().is_err());
        assert!(corrupt.static_code.get().unwrap().integrity.get().is_none());
        artifact.validate().unwrap();
        let mut changed_header = artifact.clone();
        changed_header.header.domain_entry_offset = 4;
        assert!(changed_header.validate().is_err());
        let mut wrong_hash = artifact.header.image_hash;
        wrong_hash[0] ^= 1;
        assert!(DomainArtifact::from_bytes(artifact.bytes.clone(), &wrong_hash).is_err());
    }

    #[test]
    fn persisted_rehashed_code_must_pass_static_verification() {
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let (code, _) = artifact.section(section_kind::CODE).unwrap();
        let mut bytes = artifact.bytes.to_vec();
        let at = code.file_offset as usize;
        bytes[at..at + 4].copy_from_slice(&0x0400006fu32.to_le_bytes());
        let hash = compute_domain_image_hash(&bytes).unwrap();
        bytes[DomainImageHeaderV1::IMAGE_HASH_OFFSET..DomainImageHeaderV1::IMAGE_HASH_OFFSET + 32]
            .copy_from_slice(&hash);
        assert!(matches!(
            DomainArtifact::from_bytes(bytes, &hash),
            Err(DomainArtifactError::StaticCode(
                txplane_abi::support::rv32_verify::VerificationError::DirectEdge { .. }
            ))
        ));
    }

    #[test]
    fn malformed_load_ranges_are_rejected_without_panicking_or_large_allocations() {
        let base = submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)]);
        for case in 0..7 {
            let mut elf = base.clone();
            let header = &mut elf.program_headers[0];
            match case {
                0 => header.memsz = header.filesz - 1,
                1 => header.memsz = 0,
                2 => header.offset = u32::MAX - 3,
                3 => header.vaddr = u32::MAX - 15,
                4 => header.align = 3,
                5 => header.flags = PF_X,
                6 => header.memsz = 0xFFFF_F000,
                _ => unreachable!(),
            }
            assert!(verify(&elf).is_err(), "case={case}");
        }
        let mut overlap = base.clone();
        let mut duplicate = overlap.program_headers[0].clone();
        duplicate.vaddr += 4;
        overlap.program_headers.push(duplicate);
        assert_eq!(
            verify(&overlap).unwrap_err(),
            DeployError::OverlappingClasses
        );
    }

    fn code_submission(words: &[u32]) -> ElfFile {
        let mut elf = submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)]);
        let at = elf.program_headers[0].offset as usize;
        for (index, word) in words.iter().enumerate() {
            elf.data[at + 4 * index..at + 4 * index + 4].copy_from_slice(&word.to_le_bytes());
        }
        elf
    }

    #[test]
    fn sectionless_rx_scan_checks_isa_and_keeps_zero_padding_non_enterable() {
        let mut supported = vec![0x13, 0x73, 0x0000_8067, 0x0f];
        for funct3 in 0..8 {
            supported.push((1 << 25) | (funct3 << 12) | 0x33);
        }
        supported.push(0xc000_1073); // LLVM's terminal abort sentinel.
        supported.push(0); // A zero-filled tail is legal, but not an entry.
        verify(&code_submission(&supported)).unwrap();
        for instruction in [
            0xFFFF_FFFF,
            0x0001,
            0x0031_20af,
            0x3001_10f3,
            0x0010_0073,
            0x0400_1033,
            0x0000_100f,
        ] {
            assert_eq!(
                verify(&code_submission(&[0x13, instruction])).unwrap_err(),
                DeployError::IllegalInstruction { pc: 4, instruction }
            );
        }
        assert_eq!(
            verify(&code_submission(&[0])).unwrap_err(),
            DeployError::EntryOutsideCode { entry: 0 }
        );
        assert_eq!(
            verify(&code_submission(&[0xc000_1073])).unwrap_err(),
            DeployError::EntryOutsideCode { entry: 0 }
        );
        for flags in [1u32, 2, 8] {
            let mut bytes = code_submission(&[0x13]).data;
            bytes[36..40].copy_from_slice(&flags.to_le_bytes());
            let elf = ElfParser::parse_data(&bytes).unwrap();
            assert_eq!(
                verify(&elf).unwrap_err(),
                DeployError::UnsupportedElfFlags { flags }
            );
        }
    }

    #[test]
    fn direct_jumps_and_branches_require_real_in_image_instruction_targets() {
        let jal = |offset: i32| {
            let imm = offset as u32;
            ((imm >> 20) & 1) << 31
                | ((imm >> 1) & 0x3ff) << 21
                | ((imm >> 11) & 1) << 20
                | ((imm >> 12) & 0xff) << 12
                | 0x6f
        };
        let branch = |offset: i32| {
            let imm = offset as u32;
            ((imm >> 12) & 1) << 31
                | ((imm >> 5) & 0x3f) << 25
                | ((imm >> 1) & 0xf) << 8
                | ((imm >> 11) & 1) << 7
                | 0x63
        };
        for encode in [jal as fn(i32) -> u32, branch as fn(i32) -> u32] {
            verify(&code_submission(&[encode(4), encode(-4)])).unwrap();
            for offset in [2, -4, 0x40, 0x1000] {
                assert!(
                    matches!(
                        verify(&code_submission(&[encode(offset)])),
                        Err(DeployError::DirectControlFlow { .. })
                    ),
                    "offset={offset}"
                );
            }
            assert_eq!(
                verify(&code_submission(&[encode(4), 0])).unwrap_err(),
                DeployError::DirectControlFlow { pc: 0, target: 4 }
            );
        }
    }

    #[test]
    fn deployment_and_loader_agree_on_guard_page_capacity() {
        let elf = code_submission(&[0x13]);
        let policy = DeploymentPolicyV1::default();
        // Four available pages: code + heap + guard + stack fits exactly.
        let verify_heap = |heap_size| {
            verify_deployment(
                &elf,
                ResourceRequestV1 {
                    heap_size: Some(heap_size),
                    stack_size: Some(MEMORY_PAGE_SIZE),
                },
                &policy,
                0x14000,
                0x10000,
            )
        };
        let artifact = verify_heap(MEMORY_PAGE_SIZE).unwrap();
        let geometry =
            crate::core::txplane_loader::plan_slot_geometry(&artifact.header.layout, 0, 0, 0x14000)
                .unwrap();
        assert_eq!(geometry.stack_top, 0x14000);
        assert!(matches!(
            verify_heap(2 * MEMORY_PAGE_SIZE),
            Err(DeployError::TooLargeForSlot { .. })
        ));
        let mut too_big = artifact.header.layout;
        too_big.heap_size = 2 * MEMORY_PAGE_SIZE;
        assert!(crate::core::txplane_loader::plan_slot_geometry(&too_big, 0, 0, 0x14000).is_err());
        // Entry cannot land in the zero tail of the last code page.
        assert!(
            crate::core::txplane_loader::plan_slot_geometry(
                &artifact.header.layout,
                0x40,
                0,
                0x14000
            )
            .is_err()
        );
    }

    #[test]
    fn production_slot_rejects_images_that_only_fit_the_old_128_mib_geometry() {
        use txplane_abi::suite::stable_v1::layout::{
            ADDRESS_SPACE_PROFILE_V1, POOL_SLOT_IMAGE_OFFSET,
        };

        let profile = ADDRESS_SPACE_PROFILE_V1;
        assert_eq!(profile.slot_span, 16 * 1024 * 1024);
        let elf = code_submission(&[0x13]);
        // Deliberately permissive policy isolates the slot-capacity boundary
        // from the independent per-member heap resource limit.
        let policy = DeploymentPolicyV1 {
            heap_max: 128 * 1024 * 1024,
            ..DeploymentPolicyV1::default()
        };
        let heap = profile.slot_span - POOL_SLOT_IMAGE_OFFSET - 3 * MEMORY_PAGE_SIZE;
        let request = |heap_size| ResourceRequestV1 {
            heap_size: Some(heap_size),
            stack_size: Some(MEMORY_PAGE_SIZE),
        };
        let exact = verify_deployment(
            &elf,
            request(heap),
            &policy,
            profile.slot_span,
            POOL_SLOT_IMAGE_OFFSET,
        )
        .unwrap();
        let slot_base = profile.slot_base(1).unwrap();
        let geometry = crate::core::txplane_loader::plan_slot_geometry(
            &exact.header.layout,
            0,
            slot_base,
            profile.slot_span,
        )
        .unwrap();
        assert_eq!(geometry.stack_top, slot_base + profile.slot_span);

        let oversized = request(heap + MEMORY_PAGE_SIZE);
        assert!(matches!(
            verify_deployment(
                &elf,
                oversized,
                &policy,
                profile.slot_span,
                POOL_SLOT_IMAGE_OFFSET
            ),
            Err(DeployError::TooLargeForSlot { .. })
        ));
        assert!(
            verify_deployment(
                &elf,
                oversized,
                &policy,
                128 * 1024 * 1024,
                POOL_SLOT_IMAGE_OFFSET,
            )
            .is_ok()
        );
        let mut invalid_layout = exact.header.layout;
        invalid_layout.heap_size += MEMORY_PAGE_SIZE;
        assert!(
            crate::core::txplane_loader::plan_slot_geometry(
                &invalid_layout,
                0,
                slot_base,
                profile.slot_span,
            )
            .is_err()
        );
    }

    /// Normalization strips the link base: the same code linked at 0 and at 0x10000
    /// produces the same layout and the same entry offset, which is what makes the
    /// artifact placement-independent.
    #[test]
    fn normalization_removes_the_link_base() {
        let at_zero = verify(&submission(3, 0xFC, &[(0, 0x180, 0x180, PF_R | PF_X)])).unwrap();
        let at_64k = verify(&submission(
            3,
            0x1_00FC,
            &[(0x1_0000, 0x180, 0x180, PF_R | PF_X)],
        ))
        .unwrap();

        assert_eq!(at_zero.header.domain_entry_offset, 0xFC);
        assert_eq!(at_64k.header.domain_entry_offset, 0xFC);
        assert_eq!(at_zero.header.layout, at_64k.header.layout);
        assert_eq!(at_zero.header.layout.code_size, 0x180);
        // Same code bytes, so the images are byte-identical apart from the digest
        // of the differing submissions.
        assert_eq!(
            at_zero.section(section_kind::CODE).unwrap().1,
            at_64k.section(section_kind::CODE).unwrap().1
        );
    }

    /// The three classes become three sections with the layout sizes the doc fixes,
    /// and `DATA_TEMPLATE` ships only its initialized prefix.
    #[test]
    fn the_three_region_classes_become_three_sections() {
        let elf = submission(
            3,
            0,
            &[
                (0x0000, 0x40, 0x40, PF_R | PF_X),
                (0x1000, 0x20, 0x20, PF_R),
                (0x2000, 0x10, 0x30, PF_R | PF_W),
            ],
        );
        let artifact = verify(&elf).unwrap();
        assert_eq!(artifact.header.layout.code_size, 0x40);
        assert_eq!(artifact.header.layout.rodata_size, 0x20);
        assert_eq!(artifact.header.layout.data_size, 0x30);
        assert_eq!(artifact.header.section_count, 3);

        let (data, bytes) = artifact.section(section_kind::DATA_TEMPLATE).unwrap();
        assert_eq!(data.memory_size, 0x30, "bss is part of the region");
        assert_eq!(data.file_size, 0x10, "only the initialized prefix ships");
        assert_eq!(bytes.len(), 0x10);
        // Resources come from policy because this manifest requests none.
        let policy = DeploymentPolicyV1::default();
        assert_eq!(artifact.header.layout.heap_size, policy.heap_default);
        assert_eq!(artifact.header.layout.stack_size, policy.stack_default);
    }

    /// The digest covers the artifact with `image_hash` zeroed, so it is
    /// reproducible and any edit to the artifact changes it.
    #[test]
    fn the_image_hash_is_reproducible_and_covers_the_artifact() {
        let elf = submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)]);
        let artifact = verify(&elf).unwrap();

        let mut zeroed = artifact.bytes.to_vec();
        let at = DomainImageHeaderV1::IMAGE_HASH_OFFSET;
        zeroed[at..at + 32].fill(0);
        assert_eq!(sha256(&zeroed).unwrap(), artifact.header.image_hash);
        assert_eq!(
            artifact.header.source_hash,
            sha256(&elf.data).unwrap(),
            "source hash covers the submission"
        );

        let again = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        assert_eq!(again.bytes, artifact.bytes, "verification is deterministic");
    }

    #[test]
    fn t10_canonical_page_leases_share_zero_tails_and_reject_changed_source() {
        use std::sync::Arc;
        let artifact = verify(&submission(
            3,
            0,
            &[
                (0, 0x40, 0x40, PF_R | PF_X),
                (0x1000, 0x20, 0x30, PF_R | PF_W),
            ],
        ))
        .unwrap();
        let clone = artifact.clone();
        let first = &artifact.shared_templates().unwrap().sections[&section_kind::DATA_TEMPLATE][0];
        let second = &clone.shared_templates().unwrap().sections[&section_kind::DATA_TEMPLATE][0];
        assert!(
            Arc::ptr_eq(first, second),
            "a hit must not recopy page contents"
        );
        assert!(first[0x20..].iter().all(|byte| *byte == 0));
        let mut memory = GuestMemory::new_sparse(0x2000);
        memory.adopt_shared_page(1, first.clone()).unwrap();
        assert!(
            memory.write_bytes(0x1000, &[1]).is_err(),
            "no implicit CoW or mutable cache aliases"
        );
        let mut other = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        other.page_templates = clone.page_templates;
        other.validate().unwrap();
        assert!(
            other.shared_templates().is_err(),
            "a valid different image cannot inherit old pages"
        );
    }

    #[test]
    fn identical_image_hashes_share_materialized_canonical_spans() {
        use crate::core::memory_view::MemoryBackendConfig;

        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let mut cache = DomainImageCache::new();
        let first = cache.insert(7, artifact.clone()).unwrap();
        let second = cache.insert(8, artifact).unwrap();
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        let mut memory = GuestMemory::new(0x40 * MEMORY_PAGE_SIZE as usize);

        materialize_artifacts_into(&mut cache, &mut tables, &mut memory).unwrap();

        let first_spans = cache.resolve(first).unwrap().spans;
        let second_spans = cache.resolve(second).unwrap().spans;
        assert_eq!(first_spans, second_spans);
        assert_ne!(first_spans.code, 0);
        assert!(tables.span(first_spans.code).unwrap().host_retained);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_bootstrap_guard_nonempty_artifact_cache_materializes_through_owner() {
        use crate::core::memory_view::MemoryBackendConfig;
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let expected = artifact.section(section_kind::CODE).unwrap().1.to_vec();
        let mut state = crate::core::vm_state::VMState::new(0x40 * MEMORY_PAGE_SIZE as usize);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        let first = state.domain_images.insert(7, artifact.clone()).unwrap();
        let second = state.domain_images.insert(8, artifact).unwrap();
        state.initialize_host_mmu_runtime().unwrap();
        materialize_registered_artifacts(&mut state).unwrap();
        let spans = state.domain_images.resolve(first).unwrap().spans;
        assert_eq!(spans, state.domain_images.resolve(second).unwrap().spans);
        assert!(state.memory_views.span(spans.code).unwrap().host_retained);
        let page = state.memory_views.span_backend_page(spans.code).unwrap().0;
        assert_eq!(
            state
                .memory
                .read_bytes(page * MEMORY_PAGE_SIZE, expected.len())
                .unwrap(),
            expected
        );
        assert_eq!(
            state.memory_backend_state(),
            crate::core::memory_backend::MemoryBackendState::HostBootstrap
        );
    }

    #[test]
    fn canonical_sparse_code_keeps_shared_immutable_scanned_bytes() {
        use crate::core::memory_view::{MemoryBackendConfig, MemoryViewMetadata};
        use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_X};
        let artifact = verify(&submission(
            3,
            0,
            &[
                (0, 0x40, 0x40, PF_R | PF_X),
                (0x1000, 0x20, 0x20, PF_R),
                (0x2000, 0x20, 0x30, PF_R | PF_W),
            ],
        ))
        .unwrap();
        let template =
            artifact.shared_templates().unwrap().sections[&section_kind::CODE][0].clone();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        for _ in 0..2 {
            let mut cache = DomainImageCache::new();
            let handle = cache.insert(7, artifact.clone()).unwrap();
            let mut tables = MemoryViewTable::new();
            tables.configure(MemoryBackendConfig {
                backend_page_count: 0x40,
                alloc_base_page: 1,
                alloc_limit_page: 0x40,
                user_arena_base: 0x1000,
                slot_span: 0x2000,
                max_slots: 1,
            });
            let mut memory = GuestMemory::new_sparse(0x40 * MEMORY_PAGE_SIZE as usize);
            materialize_artifacts_into(&mut cache, &mut tables, &mut memory).unwrap();
            let span = cache.resolve(handle).unwrap().spans.code;
            let (page, _) = tables.span_backend_page(span).unwrap();
            let base = 0x1000;
            let view = tables
                .create_view(MemoryViewMetadata::user_slot(
                    0,
                    base,
                    base,
                    base + MEMORY_PAGE_SIZE,
                ))
                .unwrap();
            tables
                .bind_global(base, 1, span, 0, PAGE_R | PAGE_X)
                .unwrap();
            tables
                .set_view_perm(view, base, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            tables.backing_id_for_slot(0).unwrap();
            tables.publish_cold_backing(0, handle, view).unwrap();
            // Permission revocation does not mutate admitted code bytes. Guest
            // MEMORY operations still cannot create another executable alias.
            use host_call::memory::MemoryTransactionOps;
            let mut tx = crate::core::memory_txn::MemoryTransaction::begin(&tables);
            tx.set_view_perm(view, base, 1, PAGE_U | PAGE_R).unwrap();
            tx.clear_view_perm(view, base, 1).unwrap();
            assert!(tx.bind_global(base + MEMORY_PAGE_SIZE, 1, span, PAGE_R | PAGE_X).is_err());
            assert_eq!(tables.view_perm(view, base), Some(PAGE_U | PAGE_R | PAGE_X));
            let address = page * MEMORY_PAGE_SIZE;
            assert!(std::sync::Arc::ptr_eq(
                &memory.shared_page(page).unwrap(),
                &template
            ));
            assert_eq!(&*memory.copy_page(page), &*template);
            assert!(memory.store_byte(address, 1).is_err());
            assert!(memory.store_halfword(address, 1).is_err());
            assert!(memory.store_word(address, 1).is_err());
            assert!(memory.write_bytes(address, &[1; 16]).is_err());
            assert!(memory.adopt_page(page, Box::new([0; 4096])).is_err());
            assert!(memory.sparse_page_mut_ptr(page).0.is_null());
            assert!(memory.release_page(page).is_none());
            assert_eq!(&*memory.copy_page(page), &*template);
            let spans = cache.resolve(handle).unwrap().spans;
            for (kind, span) in [
                (section_kind::RODATA, spans.rodata),
                (section_kind::DATA_TEMPLATE, spans.data_template),
            ] {
                let (page, _) = tables.span_backend_page(span).unwrap();
                let template = &artifact.shared_templates().unwrap().sections[&kind][0];
                assert!(std::sync::Arc::ptr_eq(
                    &memory.shared_page(page).unwrap(),
                    template
                ));
                assert!(memory.store_word(page * MEMORY_PAGE_SIZE, 1).is_err());
                if kind == section_kind::DATA_TEMPLATE {
                    // Writes to a private copy must leave the source template and zero-filled BSS tail unchanged.
                    memory.adopt_page(0, memory.copy_page(page)).unwrap();
                    memory.store_word(0, 0xdead_beef).unwrap();
                    assert_eq!(&*memory.copy_page(page), &**template);
                    assert!(template[0x20..].iter().all(|byte| *byte == 0));
                }
            }
            assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        }
    }

    /// A `-pie` submission's `R_RISCV_RELATIVE` becomes a `BASE32` base relocation
    /// whose addend is the intra-domain address the linker wrote.
    #[test]
    fn a_pie_relocation_becomes_a_base_relocation() {
        // A static pointer at data offset 8 pointing at code offset 0x24 — exactly what
        // `static P: &T = &X;` compiles to under `relocation-model=pic`.
        let elf = pie_submission(&[(PIE_DATA_VA + 8, RELATIVE_INFO, 0x24)], &[]);
        let artifact = verify(&elf).unwrap();

        let (section, bytes) = artifact
            .section(section_kind::RELOCATION_TABLE)
            .expect("the verifier emits a relocation table");
        assert_eq!(section.file_size, DomainRelocV1::BYTE_LEN as u32);
        assert_eq!(section.memory_size, section.file_size);
        let reloc = DomainRelocV1::from_le_bytes(bytes).expect("one entry");
        assert_eq!(
            reloc,
            DomainRelocV1 {
                target_offset: 8,
                reloc_type: DOMAIN_RELOC_BASE32,
                reserved: 0,
                addend: 0x24,
            }
        );
        // The artifact names no placement: the same submission verified twice is
        // byte-identical, and nothing in it depends on a slot or a profile constant.
        assert_eq!(verify(&elf).unwrap().bytes, artifact.bytes);
        assert_eq!(reloc.resolve(0x0041_0000), 0x0041_0024);
    }

    /// A `-pie` link emits a dynamic section even with nothing to relocate — symbol and
    /// hash tables — so its presence alone must not be a rejection. This is the shape
    /// the real contract build produces.
    #[test]
    fn a_pie_without_relocations_needs_no_table() {
        const DT_SYMTAB: i32 = 6;
        const DT_SYMENT: i32 = 11;
        const DT_HASH: i32 = 4;
        let elf = pie_submission(
            &[],
            &[(DT_SYMTAB, 0x1000), (DT_SYMENT, 16), (DT_HASH, 0x1010)],
        );
        let artifact = verify(&elf).expect("a PIE with no relocations is deployable");
        assert!(
            artifact.section(section_kind::RELOCATION_TABLE).is_none(),
            "no relocations, no table"
        );
    }

    /// Everything outside the whitelist is refused at deployment: the runtime carries no
    /// linker that could resolve a symbol, so accepting one would mean loading an image
    /// whose addresses are wrong (T2 §3.4).
    #[test]
    fn a_relocation_v1_cannot_express_is_refused() {
        // R_RISCV_32 against a symbol: needs a symbol table at load time.
        const R_RISCV_32: u32 = 1;
        let symbolic = (2u32 << 8) | R_RISCV_32;
        let error = verify(&pie_submission(&[(PIE_DATA_VA, symbolic, 0)], &[])).unwrap_err();
        assert_eq!(
            error,
            DeployError::UnsupportedRelocation {
                reloc_type: R_RISCV_32,
                symbol: 2
            }
        );

        // The right type but against a symbol is still not a base relocation.
        let error = verify(&pie_submission(
            &[(PIE_DATA_VA, (1 << 8) | RELATIVE_INFO, 0)],
            &[],
        ))
        .unwrap_err();
        assert!(
            matches!(error, DeployError::UnsupportedRelocation { symbol: 1, .. }),
            "{error:?}"
        );
    }

    /// Relocations write private writable data only. A code or read-only
    /// target would need a writable code page, which W^X forbids outright.
    #[test]
    fn a_relocation_outside_the_data_region_is_refused() {
        for target in [
            0x10,               // code
            0x1000,             // the read-only segment
            PIE_DATA_VA - 4,    // just below the data region
            PIE_DATA_VA + 2,    // misaligned inside it
            PIE_DATA_VA + 0x3E, // straddling its end
        ] {
            let error = verify(&pie_submission(&[(target, RELATIVE_INFO, 0)], &[])).unwrap_err();
            assert_eq!(
                error,
                DeployError::RelocationOutsideData { target },
                "target {target:#x}"
            );
        }
    }

    /// A dynamic dependency, a text relocation or a PLT means the image expects a
    /// linker at runtime. There is none, so these are refused rather than ignored.
    #[test]
    fn dynamic_linking_features_are_refused() {
        const DT_NEEDED: i32 = 1;
        const DT_TEXTREL: i32 = 22;
        const DT_JMPREL: i32 = 23;
        for tag in [DT_NEEDED, DT_TEXTREL, DT_JMPREL] {
            let error = verify(&pie_submission(&[], &[(tag, 0)])).unwrap_err();
            assert_eq!(error, DeployError::DynamicFeature { tag });
        }
    }

    /// The table is canonical: sorted by target, and one writer per word — otherwise
    /// the artifact would not determine its own relocated content.
    #[test]
    fn the_relocation_table_is_ordered_and_writes_each_word_once() {
        let artifact = verify(&pie_submission(
            &[
                (PIE_DATA_VA + 0x20, RELATIVE_INFO, 0x30),
                (PIE_DATA_VA + 0x04, RELATIVE_INFO, 0x10),
                (PIE_DATA_VA + 0x10, RELATIVE_INFO, 0x20),
            ],
            &[],
        ))
        .unwrap();
        let (_, bytes) = artifact.section(section_kind::RELOCATION_TABLE).unwrap();
        let targets: Vec<u32> = bytes
            .chunks_exact(DomainRelocV1::BYTE_LEN)
            .map(|chunk| DomainRelocV1::from_le_bytes(chunk).unwrap().target_offset)
            .collect();
        assert_eq!(targets, vec![0x04, 0x10, 0x20]);

        let error = verify(&pie_submission(
            &[
                (PIE_DATA_VA + 0x10, RELATIVE_INFO, 0x20),
                (PIE_DATA_VA + 0x10, RELATIVE_INFO, 0x24),
            ],
            &[],
        ))
        .unwrap_err();
        assert_eq!(
            error,
            DeployError::RelocationOverlap {
                target_offset: 0x10
            }
        );
    }

    #[test]
    fn submissions_that_cannot_be_relocated_are_rejected() {
        // `ET_EXEC` is refused whatever its base — even at zero, where it happens to be
        // position-independent in practice. The chain's verifier requires `ET_DYN` of
        // every RV32 user contract kind, and a submission this side takes while the other
        // refuses is worse than one both refuse.
        for base in [0, 0x1_0000] {
            let error = verify(&submission(2, base, &[(base, 0x40, 0x40, PF_R | PF_X)]))
                .expect_err("an executable is not a submission form");
            assert_eq!(
                error,
                DeployError::NotPositionIndependent {
                    elf_type: 2,
                    lowest_vaddr: base
                }
            );
        }
    }

    /// A submission whose classes are merely 4-byte aligned is refused, because the
    /// loader's page packing would move them relative to the code that addresses them.
    ///
    /// This is the failure a real PIC contract hits: its `auipc`-relative loads name the
    /// distance the linker chose, so an image that is not linked page-per-class computes
    /// addresses inside the wrong region at runtime instead of faulting cleanly.
    #[test]
    fn classes_that_are_not_page_packed_are_rejected() {
        let elf = submission(
            3,
            0,
            &[
                (0x0000, 0x88, 0x88, PF_R | PF_X),
                // Right after the code, the way a linker with no page alignment emits it.
                (0x0088, 0x54, 0x54, PF_R),
            ],
        );
        assert_eq!(
            verify(&elf).unwrap_err(),
            DeployError::ClassNotPagePacked {
                class: "rodata",
                submitted_offset: 0x88,
                canonical_offset: 0x1000,
            }
        );

        // Page-aligning it is all the submission has to do.
        let elf = submission(
            3,
            0,
            &[
                (0x0000, 0x88, 0x88, PF_R | PF_X),
                (0x1000, 0x54, 0x54, PF_R),
                (0x2000, 0x08, 0x0C, PF_R | PF_W),
            ],
        );
        let artifact = verify(&elf).expect("a page-packed submission is deployable");
        assert_eq!(artifact.header.layout.code_size, 0x88);
        assert_eq!(artifact.header.layout.data_size, 0x0C);

        // A linker may leave complete guard/alignment pages between classes.
        // Preserve those RVAs by zero-padding the preceding canonical class;
        // unlike the 0x88 case above, no PC-relative distance changes.
        let elf = submission(
            3,
            0,
            &[
                (0x0000, 0x88, 0x88, PF_R | PF_X),
                (0x2000, 0x54, 0x54, PF_R),
                (0x3000, 0x08, 0x0C, PF_R | PF_W),
            ],
        );
        let artifact = verify(&elf).expect("page-aligned class gaps preserve PIC RVAs");
        assert_eq!(artifact.header.layout.code_size, 0x1088);
        assert_eq!(artifact.header.layout.rodata_size, 0x54);
        assert_eq!(artifact.header.layout.data_size, 0x0C);
    }

    #[test]
    fn a_writable_executable_segment_is_rejected() {
        let error = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_W | PF_X)])).unwrap_err();
        assert!(
            matches!(error, DeployError::WritableExecutable { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn resources_outside_policy_are_rejected() {
        let elf = submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)]);
        let policy = DeploymentPolicyV1::default();
        let error = verify_deployment(
            &elf,
            ResourceRequestV1 {
                heap_size: Some(policy.heap_max + 1),
                stack_size: None,
            },
            &policy,
            0x0040_0000,
            0x0001_0000,
        )
        .unwrap_err();
        assert_eq!(
            error,
            DeployError::ResourceOutOfPolicy {
                field: "heap_size",
                requested: policy.heap_max + 1
            }
        );
    }

    #[test]
    fn an_image_that_cannot_fit_a_slot_is_rejected() {
        let elf = submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)]);
        let error = verify_deployment(
            &elf,
            ResourceRequestV1::default(),
            &DeploymentPolicyV1::default(),
            0x0002_0000,
            0x0001_0000,
        )
        .unwrap_err();
        assert!(
            matches!(error, DeployError::TooLargeForSlot { .. }),
            "{error:?}"
        );
    }

    /// Registering an artifact hands out an opaque handle and binds no memory.
    #[test]
    fn the_cache_hands_out_opaque_handles() {
        let mut cache = DomainImageCache::new();
        assert!(cache.is_empty());
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let handle = cache.insert(7, artifact).unwrap();

        assert_ne!(handle, 0, "0 stays reserved for invalid");
        assert_eq!(cache.handle_for_domain(7), Some(handle));
        assert!(cache.handle_for_domain(8).is_none());
        assert!(cache.resolve(0).is_none());
        assert!(cache.resolve(handle).is_some());
        assert!(cache.resolve(handle + 1).is_none());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn cache_rejections_leave_handles_and_domain_indexes_unchanged() {
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let mut cache = DomainImageCache::new();
        let handle = cache.insert(7, artifact.clone()).unwrap();
        let before = format!("{cache:?}");
        let mut corrupt = artifact.clone();
        *std::sync::Arc::make_mut(&mut corrupt.bytes)
            .last_mut()
            .unwrap() ^= 1;
        assert_eq!(
            cache.insert(7, corrupt.clone()),
            Err(DomainArtifactError::InvalidImage(
                DomainImageError::ImageHashMismatch
            ))
        );
        assert_eq!(
            cache.insert_with_handle(8, 2, corrupt),
            Err(DomainArtifactError::InvalidImage(
                DomainImageError::ImageHashMismatch
            ))
        );
        let mut wrong_header = artifact.clone();
        wrong_header.header.layout.heap_size += 1;
        assert_eq!(
            cache.insert(8, wrong_header),
            Err(DomainArtifactError::HeaderMismatch)
        );
        for invalid in [0, handle, u32::MAX] {
            assert_eq!(
                cache.insert_with_handle(8, invalid, artifact.clone()),
                Err(DomainArtifactError::InvalidHandle(invalid))
            );
        }
        assert_eq!(format!("{cache:?}"), before);
        assert_eq!(cache.insert(8, artifact.clone()).unwrap(), handle + 1);

        cache
            .insert_with_handle(
                9,
                txplane_abi::suite::stable_v1::core::OPAQUE_ID_MAX,
                artifact.clone(),
            )
            .unwrap();
        let before = format!("{cache:?}");
        assert_eq!(
            cache.insert(10, artifact),
            Err(DomainArtifactError::HandleExhausted)
        );
        assert_eq!(format!("{cache:?}"), before);
    }

    #[test]
    fn materialization_rejects_corruption_before_any_backing_changes() {
        use crate::core::memory_view::MemoryBackendConfig;

        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let mut cache = DomainImageCache::new();
        let first = cache.insert(7, artifact.clone()).unwrap();
        let second = cache.insert(8, artifact).unwrap();
        // Fault injection into the private cache after import; no production
        // mutation hook exists. The good first entry must not be materialized.
        *std::sync::Arc::make_mut(&mut cache.artifacts.get_mut(&second).unwrap().bytes)
            .last_mut()
            .unwrap() ^= 1;
        let cache_before = format!("{cache:?}");
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        let tables_before = format!("{tables:?}");
        let mut memory = GuestMemory::new(0x40 * MEMORY_PAGE_SIZE as usize);
        let before = memory.read_bytes(0, memory.logical_len()).unwrap();
        let dirty_before: Vec<_> = (0..0x40).map(|page| memory.is_page_dirty(page)).collect();
        let error = materialize_artifacts_into(&mut cache, &mut tables, &mut memory).unwrap_err();
        assert!(error.contains("ImageHashMismatch"), "{error}");
        assert_eq!(format!("{tables:?}"), tables_before);
        assert_eq!(format!("{cache:?}"), cache_before);
        assert_eq!(memory.read_bytes(0, memory.logical_len()).unwrap(), before);
        assert_eq!(
            (0..0x40)
                .map(|page| memory.is_page_dirty(page))
                .collect::<Vec<_>>(),
            dirty_before
        );
        assert_eq!(
            cache.resolve(first).unwrap().spans,
            ArtifactSpansV1::default()
        );
    }

    #[test]
    fn section_lookup_is_bounds_safe_for_unvalidated_artifacts() {
        let artifact = verify(&submission(3, 0, &[(0, 0x40, 0x40, PF_R | PF_X)])).unwrap();
        let mut bad_table = artifact.clone();
        bad_table.header.section_table_offset = u32::MAX;
        assert!(bad_table.section(section_kind::CODE).is_none());
        let mut truncated = artifact.clone();
        truncated.bytes = truncated.bytes[..DomainImageHeaderV1::BYTE_LEN].into();
        assert!(truncated.section(section_kind::CODE).is_none());
        let mut overflow = artifact;
        let at = overflow.header.section_table_offset as usize;
        std::sync::Arc::make_mut(&mut overflow.bytes)[at + 8..at + 12]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(overflow.section(section_kind::CODE).is_none());
    }
}
