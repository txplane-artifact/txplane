//! ELF Loader Module
//!
//! Unified ELF loading for all VM implementations

use super::vm_state::VMState;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// FR-17 stable prefix for toolchain/format ELF failures (Story 5.3 / 8.2).
const ELF_LOAD_TOOLCHAIN_TAG: &str = "[toolchain/link]";
/// FR-17 stable prefix for VM loader semantic failures (Story 5.3 / 8.2).
const ELF_LOAD_VM_SEMANTIC_TAG: &str = "[VM load/semantics]";

fn toolchain_err(msg: impl std::fmt::Display) -> String {
    format!("{ELF_LOAD_TOOLCHAIN_TAG} {msg}")
}

fn vm_semantic_err(msg: impl std::fmt::Display) -> String {
    format!("{ELF_LOAD_VM_SEMANTIC_TAG} {msg}")
}

/// ELF File Header
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Fields are part of the public API
pub struct ElfHeader {
    magic: [u8; 4],
    class: u8,
    data: u8,
    version: u8,
    os_abi: u8,
    abi_version: u8,
    padding: [u8; 7],
    r#type: u16,
    machine: u16,
    version2: u32,
    pub entry: u32,
    phoff: u32,
    shoff: u32,
    flags: u32,
    ehsize: u16,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

/// Program Header Entry
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Fields are part of the public API
pub struct ProgramHeader {
    pub r#type: u32,
    pub offset: u32,
    pub vaddr: u32,
    pub paddr: u32,
    pub filesz: u32,
    pub memsz: u32,
    pub flags: u32,
    pub align: u32,
}

/// ELF File Structure
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Struct is part of the public API
pub struct ElfFile {
    pub header: ElfHeader,
    pub(crate) program_headers: Vec<ProgramHeader>,
    pub(crate) data: Vec<u8>,
}

impl ElfFile {
    #[allow(dead_code)]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Loadable-image metadata used by deployment and prelink validation.
    pub(crate) fn program_headers(&self) -> &[ProgramHeader] {
        &self.program_headers
    }

    /// `e_type`: deployment verification distinguishes `ET_DYN` submissions from
    /// `ET_EXEC` ones.
    pub fn header_type(&self) -> u16 {
        self.header.r#type
    }

    /// RISC-V ELF flags used to reject extensions outside the deployment ISA.
    pub fn header_flags(&self) -> u32 {
        self.header.flags
    }

    #[allow(dead_code)]
    pub fn entry_raw(&self) -> u32 {
        self.header.entry
    }
}

/// Resolve a prelinked DSO VA: absolute if `raw >= base`, else `base + raw` (ORIGIN-0 RVA).
#[inline]
pub fn runtime_va_for_dso(base: u32, raw: u32) -> u32 {
    if (raw as u64) >= (base as u64) {
        raw
    } else {
        base.wrapping_add(raw)
    }
}

/// Runtime entry for an ELF mapped at `image_base`.
pub fn resolve_entry_at_base(elf: &ElfFile, image_base: u32) -> u32 {
    runtime_va_for_dso(image_base, elf.header.entry)
}

/// Load PT_LOAD segments at a slot `image_base` (ORIGIN-0 / RVA-aware). Does not set PC.
pub fn load_pt_load_at_base(
    state: &mut VMState,
    elf: &ElfFile,
    image_base: u32,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("load_pt_load_at_base")?;
    const PT_LOAD: u32 = 1;
    for ph in &elf.program_headers {
        if ph.r#type != PT_LOAD || ph.memsz == 0 {
            continue;
        }
        let load_addr = runtime_va_for_dso(image_base, ph.vaddr);
        let file_start = ph.offset as usize;
        let file_end = file_start.saturating_add(ph.filesz as usize);
        if file_end > elf.data.len() {
            return Err(format!(
                "PT_LOAD file range out of bounds at base=0x{image_base:08X} vaddr=0x{:08X}",
                ph.vaddr
            ));
        }
        if ph.filesz > 0 {
            state
                .memory
                .write_bytes(load_addr, &elf.data[file_start..file_end])
                .map_err(|e| format!("load_pt_load_at_base write: {e}"))?;
        }
        if ph.memsz > ph.filesz {
            let bss_addr = load_addr.wrapping_add(ph.filesz);
            let bss_len = (ph.memsz - ph.filesz) as usize;
            state
                .memory
                .fill_bytes(bss_addr, bss_len, 0)
                .map_err(|e| format!("load_pt_load_at_base bss: {e}"))?;
        }
    }
    Ok(())
}

/// Materialize an origin-zero ELF's `PT_LOAD` segments into one flat module image.
///
/// This is used for small kernel-resident policy/security modules: the host stores the
/// returned image in a fixed executable pool and records the returned entry offset.
/// Writable+executable segments, overlapping segments, non-zero origins, and entries
/// outside an executable segment are rejected.
pub fn materialize_origin_zero_module(
    elf: &ElfFile,
    max_image_len: u32,
) -> Result<(Vec<u8>, u32), String> {
    const ET_EXEC: u16 = 2;
    materialize_module(elf, max_image_len, ET_EXEC, false).map(|(image, entry, _)| (image, entry))
}

/// Materialize a Suite 4 `ET_DYN` module that needs no runtime relocation.
///
/// All loadable content must already be immutable; relocation tables and any
/// writable segment are rejected instead of being interpreted heuristically.
pub fn materialize_position_independent_module(
    elf: &ElfFile,
    max_image_len: u32,
) -> Result<(Vec<u8>, u32), String> {
    materialize_position_independent_module_with_scan(elf, max_image_len)
        .map(|(image, entry, _)| (image, entry))
}

pub fn materialize_position_independent_module_with_scan(
    elf: &ElfFile,
    max_image_len: u32,
) -> Result<(Vec<u8>, u32, txplane_abi::support::rv32_verify::ScanSummary), String> {
    const ET_DYN: u16 = 3;
    txplane_abi::support::elf::module_linkage::verify_module_linkage(&elf.data)
        .map_err(|error| format!("module ELF linkage: {error:?}"))?;
    materialize_module(elf, max_image_len, ET_DYN, false)
}

/// Check the final immutable module bytes, rather than trusting the source
/// ELF scan. The caller retains this summary with its existing linked image.
pub fn verify_materialized_module(
    elf: &ElfFile,
    image: &[u8],
    entries: &[u32],
) -> Result<txplane_abi::support::rv32_verify::ScanSummary, String> {
    use txplane_abi::support::rv32_verify::{ExecutableRegion, Isa, verify_regions};
    let mut regions = Vec::new();
    for ph in elf
        .program_headers()
        .iter()
        .filter(|ph| ph.r#type == 1 && ph.flags & 1 != 0 && ph.memsz != 0)
    {
        if ph.flags & 2 != 0 {
            return Err("final module code is writable".into());
        }
        let end = ph
            .vaddr
            .checked_add(ph.memsz)
            .ok_or("final module extent wraps")?;
        let bytes = image
            .get(ph.vaddr as usize..end as usize)
            .ok_or("final module extent is outside image")?;
        regions.push(ExecutableRegion {
            address: ph.vaddr,
            bytes,
            memory_size: ph.memsz,
        });
    }
    verify_regions(&regions, entries, Isa::Rv32im, true)
        .map_err(|error| format!("final module static verification: {error:?}"))
}

fn materialize_module(
    elf: &ElfFile,
    max_image_len: u32,
    expected_type: u16,
    allow_writable: bool,
) -> Result<(Vec<u8>, u32, txplane_abi::support::rv32_verify::ScanSummary), String> {
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 0x1;
    const PF_W: u32 = 0x2;

    if elf.header_flags() & 1 != 0 {
        return Err("module ELF declares unsupported compressed instructions".into());
    }

    if elf.header_type() != expected_type {
        return Err(if expected_type == 2 {
            "module ELF must be ET_EXEC".to_owned()
        } else {
            "module ELF must be ET_DYN".to_owned()
        });
    }
    let mut segments: Vec<&ProgramHeader> = elf
        .program_headers
        .iter()
        .filter(|header| header.r#type == PT_LOAD && header.memsz != 0)
        .collect();
    if segments.is_empty() {
        return Err("module ELF has no PT_LOAD segment".to_owned());
    }
    segments.sort_by_key(|header| header.vaddr);
    if segments[0].vaddr != 0 {
        return Err("module ELF must be linked at origin zero".to_owned());
    }

    let mut image_len = 0u32;
    let mut previous_end = 0u32;
    let mut entry_is_executable = false;
    for header in &segments {
        if header.filesz > header.memsz {
            return Err("module ELF PT_LOAD filesz exceeds memsz".to_owned());
        }
        let file_end = header
            .offset
            .checked_add(header.filesz)
            .ok_or_else(|| "module ELF PT_LOAD file range overflows".to_owned())?;
        if file_end as usize > elf.data.len() {
            return Err("module ELF PT_LOAD file range is out of bounds".to_owned());
        }
        let memory_end = header
            .vaddr
            .checked_add(header.memsz)
            .ok_or_else(|| "module ELF PT_LOAD memory range overflows".to_owned())?;
        if header.vaddr < previous_end {
            return Err("module ELF PT_LOAD segments overlap".to_owned());
        }
        if header.flags & PF_W != 0 && header.flags & PF_X != 0 {
            return Err("module ELF PT_LOAD must not be writable and executable".to_owned());
        }
        if !allow_writable && header.flags & PF_W != 0 {
            return Err("module ELF PT_LOAD must not be writable".to_owned());
        }
        if header.flags & PF_X != 0
            && elf.entry_raw() >= header.vaddr
            && elf.entry_raw() < memory_end
        {
            entry_is_executable = true;
        }
        previous_end = memory_end;
        image_len = image_len.max(memory_end);
    }
    if !entry_is_executable {
        return Err("module ELF entry is outside executable PT_LOAD".to_owned());
    }
    if elf.entry_raw() % 4 != 0 {
        return Err("module ELF entry must be 4-byte aligned".to_owned());
    }
    if image_len > max_image_len {
        return Err("module ELF exceeds destination image pool".to_owned());
    }

    let mut image = vec![0u8; image_len as usize];
    for header in segments {
        let source_start = header.offset as usize;
        let source_end = source_start + header.filesz as usize;
        let destination_start = header.vaddr as usize;
        let destination_end = destination_start + header.filesz as usize;
        image[destination_start..destination_end]
            .copy_from_slice(&elf.data[source_start..source_end]);
    }
    let scan = verify_materialized_module(elf, &image, &[elf.entry_raw()])?;
    Ok((image, elf.entry_raw(), scan))
}

/// Return whether an origin-zero module offset lies in an executable `PT_LOAD`.
///
/// Artifact exports are independent entry points, so validating only the ELF
/// header entry would allow a configured KCALL to jump into data.
pub fn module_offset_is_executable(elf: &ElfFile, offset: u32) -> bool {
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 0x1;

    use txplane_abi::support::rv32_verify::{ExecutableRegion, Isa, is_instruction};
    offset % 4 == 0
        && elf.program_headers.iter().any(|header| {
            if header.r#type != PT_LOAD || header.flags & PF_X == 0 || header.filesz > header.memsz
            {
                return false;
            }
            let Some(end) = header.offset.checked_add(header.filesz) else {
                return false;
            };
            let Some(bytes) = elf.data.get(header.offset as usize..end as usize) else {
                return false;
            };
            ExecutableRegion {
                address: header.vaddr,
                bytes,
                memory_size: header.memsz,
            }
            .word_at(offset)
            .is_some_and(|word| is_instruction(word, Isa::Rv32im))
        })
}

/// Derive immutable module page permissions from the actual load segments.
/// The guest image layout requires separate pages for RX and R segments. This
/// describes layout only: it is not a proof permitting runtime CFI removal.
pub fn module_executable_pages(elf: &ElfFile, image_len: u32) -> Result<Vec<bool>, String> {
    const PAGE_SIZE: u32 = 0x1000;
    if image_len == 0 || image_len > super::module_runtime::MODULE_IMAGE_POOL_SIZE {
        return Err("module page layout exceeds destination image pool".into());
    }
    let page_count = image_len.div_ceil(PAGE_SIZE) as usize;
    let mut classes = vec![None; page_count];
    for header in &elf.program_headers {
        if header.r#type != 1 || header.memsz == 0 {
            continue;
        }
        let end = header
            .vaddr
            .checked_add(header.memsz)
            .filter(|end| *end <= image_len)
            .ok_or("module page layout range is out of bounds")?;
        if header.flags & 2 != 0 {
            return Err("module page layout must not be writable".into());
        }
        let executable = header.flags & 1 != 0;
        let first = (header.vaddr / PAGE_SIZE) as usize;
        let last = end.div_ceil(PAGE_SIZE) as usize;
        for class in &mut classes[first..last] {
            if class.is_some_and(|previous| previous != executable) {
                return Err("module RX and R segments share an execution page".into());
            }
            *class = Some(executable);
        }
    }
    if !module_offset_is_executable(elf, elf.entry_raw()) {
        return Err("module page layout entry is not executable".into());
    }
    Ok(classes
        .into_iter()
        .map(|class| class == Some(true))
        .collect())
}

/// Guest `(addr, len)` spans that [`load_pt_load_at_base`] writes for `image_base`.
pub fn pt_load_spans(elf: &ElfFile, image_base: u32) -> Vec<(u32, usize)> {
    const PT_LOAD: u32 = 1;
    elf.program_headers
        .iter()
        .filter(|ph| ph.r#type == PT_LOAD && ph.memsz != 0)
        .map(|ph| (runtime_va_for_dso(image_base, ph.vaddr), ph.memsz as usize))
        .collect()
}

/// Half-open page-aligned end of R+X PT_LOAD mapped at `image_base`.
pub fn executable_text_end(elf: &ElfFile, image_base: u32) -> Option<u32> {
    executable_va_ranges(elf, image_base)
        .into_iter()
        .map(|(_, hi)| hi)
        .max()
}

/// Page-aligned half-open `[lo, hi)` guest VAs for each R+X `PT_LOAD` at `image_base`.
///
/// Adjacent/overlapping ranges are merged so SoftTrap hops inside one ELF stay in one
/// I-text window when `RISCV_ITEXT=1`.
pub fn executable_va_ranges(elf: &ElfFile, image_base: u32) -> Vec<(u32, u32)> {
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 0x1;
    const PAGE: u32 = 4096;
    let mut raw: Vec<(u32, u32)> = Vec::new();
    for ph in &elf.program_headers {
        if ph.r#type != PT_LOAD || ph.memsz == 0 || (ph.flags & PF_X) == 0 {
            continue;
        }
        let start = runtime_va_for_dso(image_base, ph.vaddr);
        let end = start.wrapping_add(ph.memsz);
        let lo = start & !(PAGE - 1);
        let hi = end.wrapping_add(PAGE - 1) & !(PAGE - 1);
        if hi > lo {
            raw.push((lo, hi));
        }
    }
    merge_va_ranges(raw)
}

/// Page-aligned PT_LOAD ranges with R/W/X permission bits used by MemoryView.
pub fn loadable_va_mappings(elf: &ElfFile, image_base: u32) -> Vec<(u32, u32, u32)> {
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 0x1;
    const PF_W: u32 = 0x2;
    const PF_R: u32 = 0x4;
    const PAGE: u32 = 4096;

    elf.program_headers
        .iter()
        .filter(|header| header.r#type == PT_LOAD && header.memsz != 0)
        .filter_map(|header| {
            let start = runtime_va_for_dso(image_base, header.vaddr);
            let end = start.checked_add(header.memsz)?;
            let lo = start & !(PAGE - 1);
            let hi = end.checked_add(PAGE - 1)? & !(PAGE - 1);
            if hi <= lo {
                return None;
            }
            let permissions = u32::from(header.flags & PF_R != 0)
                | (u32::from(header.flags & PF_W != 0) << 1)
                | (u32::from(header.flags & PF_X != 0) << 2);
            Some((lo, hi, permissions))
        })
        .collect()
}

fn merge_va_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|&(lo, _)| lo);
    let mut out = Vec::with_capacity(ranges.len());
    let (mut cur_lo, mut cur_hi) = ranges[0];
    for &(lo, hi) in &ranges[1..] {
        if lo <= cur_hi {
            cur_hi = cur_hi.max(hi);
        } else {
            out.push((cur_lo, cur_hi));
            cur_lo = lo;
            cur_hi = hi;
        }
    }
    out.push((cur_lo, cur_hi));
    out
}

/// ELF Parser Error
#[derive(Debug, thiserror::Error)]
#[allow(dead_code)] // Enum is part of the public API
pub enum ElfParseError {
    #[error("Invalid ELF magic number")]
    InvalidMagic,
    #[error("Unsupported ELF class: {0}")]
    UnsupportedClass(u8),
    #[error("Unsupported ELF data encoding: {0}")]
    UnsupportedDataEncoding(u8),
    #[error("Unsupported machine type: {0}")]
    UnsupportedMachine(u16),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Invalid ELF structure")]
    InvalidStructure,
    #[error("{0}")]
    BootstrapRejected(String),
}

/// ELF Parser
#[allow(dead_code)] // Struct and methods are part of the public API
pub struct ElfParser;

#[allow(dead_code)] // Methods are part of the public API
impl ElfParser {
    /// Parse an ELF file from a file path
    pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<ElfFile, ElfParseError> {
        let mut file = File::open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        Self::parse_data(&data)
    }

    /// Parse an ELF file from raw data
    pub fn parse_data(data: &[u8]) -> Result<ElfFile, ElfParseError> {
        Self::parse_data_owned(data.to_vec())
    }

    /// Parse an ELF file, taking ownership of the backing bytes without copying again.
    pub fn parse_data_owned(data: Vec<u8>) -> Result<ElfFile, ElfParseError> {
        if data.len() < 52 {
            return Err(ElfParseError::InvalidStructure);
        }

        // Parse ELF header
        let header = Self::parse_header(&data)?;

        // Validate ELF header
        Self::validate_header(&header)?;

        // Parse program headers
        let program_headers = Self::parse_program_headers(&data, &header)?;

        Ok(ElfFile {
            header,
            program_headers,
            data,
        })
    }

    /// Parse ELF header
    fn parse_header(data: &[u8]) -> Result<ElfHeader, ElfParseError> {
        let mut offset = 0;

        // Magic number
        let magic = [
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ];
        offset += 4;

        // Class (1 = 32-bit, 2 = 64-bit)
        let class = data[offset];
        offset += 1;

        // Data encoding (1 = little endian, 2 = big endian)
        let data_encoding = data[offset];
        offset += 1;

        // Version
        let version = data[offset];
        offset += 1;

        // OS/ABI
        let os_abi = data[offset];
        offset += 1;

        // ABI version
        let abi_version = data[offset];
        offset += 1;

        // Padding
        let padding = [
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
        ];
        offset += 7;

        // Type
        let r#type = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Machine
        let machine = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Version 2
        let version2 = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Entry point
        let entry = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Program header offset
        let phoff = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Section header offset
        let shoff = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Flags
        let flags = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // ELF header size
        let ehsize = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Program header entry size
        let phentsize = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Number of program header entries
        let phnum = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Section header entry size
        let _shentsize = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Number of section header entries
        let shnum = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Section header string table index
        let shstrndx = u16::from_le_bytes([data[offset], data[offset + 1]]);

        Ok(ElfHeader {
            magic,
            class,
            data: data_encoding,
            version,
            os_abi,
            abi_version,
            padding,
            r#type,
            machine,
            version2,
            entry,
            phoff,
            shoff,
            flags,
            ehsize,
            phentsize,
            phnum,
            shentsize: 0, // Section header entry size
            shnum,
            shstrndx,
        })
    }

    /// Parse program headers
    fn parse_program_headers(
        data: &[u8],
        header: &ElfHeader,
    ) -> Result<Vec<ProgramHeader>, ElfParseError> {
        let mut program_headers = Vec::new();
        let mut offset = header.phoff as usize;

        for _ in 0..header.phnum {
            if offset + 32 > data.len() {
                return Err(ElfParseError::InvalidStructure);
            }

            let r#type = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let ph_offset = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let vaddr = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let paddr = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let filesz = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let memsz = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let flags = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            let align = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            offset += 4;

            program_headers.push(ProgramHeader {
                r#type,
                offset: ph_offset,
                vaddr,
                paddr,
                filesz,
                memsz,
                flags,
                align,
            });
        }

        Ok(program_headers)
    }

    /// Validate ELF header
    fn validate_header(header: &ElfHeader) -> Result<(), ElfParseError> {
        // Check magic number
        if header.magic != [0x7f, 0x45, 0x4c, 0x46] {
            return Err(ElfParseError::InvalidMagic);
        }

        // Check class (32-bit)
        if header.class != 1 {
            return Err(ElfParseError::UnsupportedClass(header.class));
        }

        // Check data encoding (little endian)
        if header.data != 1 {
            return Err(ElfParseError::UnsupportedDataEncoding(header.data));
        }

        // Check machine type (RISC-V)
        if header.machine != 0xf3 {
            return Err(ElfParseError::UnsupportedMachine(header.machine));
        }

        Ok(())
    }

    /// Load ELF file into VM memory
    pub fn load_into_memory(elf_file: &ElfFile, state: &mut VMState) -> Result<(), ElfParseError> {
        state
            .ensure_bootstrap_memory("ElfParser::load_into_memory")
            .map_err(ElfParseError::BootstrapRejected)?;
        state.pc = elf_file.header.entry;

        // Load loadable segments
        for ph in &elf_file.program_headers {
            if ph.r#type == 1 {
                // PT_LOAD
                let start = ph.vaddr;
                let end = (ph.vaddr as u64).saturating_add(ph.memsz as u64);
                if end > state.memory.logical_len() as u64 {
                    return Err(ElfParseError::InvalidStructure);
                }

                let file_start = ph.offset as usize;
                let file_end = file_start + ph.filesz as usize;
                if file_end > elf_file.data.len() {
                    return Err(ElfParseError::InvalidStructure);
                }

                if state
                    .memory
                    .write_bytes(start, &elf_file.data[file_start..file_end])
                    .is_err()
                {
                    return Err(ElfParseError::InvalidStructure);
                }

                if ph.memsz > ph.filesz {
                    let bss_addr = start.wrapping_add(ph.filesz);
                    let bss_len = (ph.memsz - ph.filesz) as usize;
                    if state.memory.fill_bytes(bss_addr, bss_len, 0).is_err() {
                        return Err(ElfParseError::InvalidStructure);
                    }
                }
            }
        }

        Ok(())
    }
}

/// ELF Loader trait
#[allow(dead_code)] // Trait is part of the public API
pub trait ElfLoader {
    /// Load an ELF file into VM memory
    fn load_elf(&mut self, elf_file: &str, state: &mut VMState) -> Result<(), String>;
}

/// Base ELF Loader
#[allow(dead_code)] // Struct is part of the public API
pub struct BaseElfLoader;

#[allow(dead_code)] // Trait implementation methods are part of the public API
impl ElfLoader for BaseElfLoader {
    fn load_elf(&mut self, elf_file: &str, state: &mut VMState) -> Result<(), String> {
        state.ensure_bootstrap_memory("BaseElfLoader::load_elf")?;
        println!("Loading ELF file: {}", elf_file);

        let data = std::fs::read(elf_file)
            .map_err(|e| toolchain_err(format!("Failed to read ELF file {elf_file}: {e}")))?;
        load_elf_bytes(&data, state)
            .map_err(|e| format!("Failed to load ELF file {elf_file}: {e}"))?;
        println!("Successfully loaded ELF file: {elf_file}");
        println!("Entry point: 0x{:08X}", state.pc);
        Ok(())
    }
}

/// Load an ELF image from memory (chain / embedded kernel bytes).
pub fn load_elf_bytes(data: &[u8], state: &mut VMState) -> Result<(), String> {
    state.ensure_bootstrap_memory("load_elf_bytes")?;
    let elf_file_data = ElfParser::parse_data(data)
        .map_err(|e| toolchain_err(format!("Failed to parse ELF bytes: {e}")))?;
    ElfParser::load_into_memory(&elf_file_data, state)
        .map_err(|e| vm_semantic_err(format!("Failed to load ELF bytes into memory: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn write_temp_elf(data: &[u8]) -> PathBuf {
        // Unique per call: tests run in parallel and delete their own file.
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "generated-vm-elf-test-{}-{seq}.elf",
            std::process::id()
        ));
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(data).unwrap();
        file.flush().unwrap();
        path
    }

    fn remove_temp(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    /// Create a minimal valid ELF file header (32-bit, little endian, RISC-V)
    fn create_minimal_elf_header() -> Vec<u8> {
        let mut data = Vec::new();

        // ELF magic number: 0x7F, 'E', 'L', 'F'
        data.extend_from_slice(&[0x7F, 0x45, 0x4C, 0x46]);

        // Class: 1 (32-bit)
        data.push(1);

        // Data encoding: 1 (little endian)
        data.push(1);

        // Version: 1
        data.push(1);

        // OS/ABI: 0 (System V)
        data.push(0);

        // ABI version: 0
        data.push(0);

        // Padding: 7 bytes
        data.extend_from_slice(&[0; 7]);

        // Type: 2 (Executable)
        data.extend_from_slice(&2u16.to_le_bytes());

        // Machine: 0xF3 (RISC-V)
        data.extend_from_slice(&0xF3u16.to_le_bytes());

        // Version 2: 1
        data.extend_from_slice(&1u32.to_le_bytes());

        // Entry point: 0x1000
        data.extend_from_slice(&0x1000u32.to_le_bytes());

        // Program header offset: 52 (right after ELF header)
        data.extend_from_slice(&52u32.to_le_bytes());

        // Section header offset: 0 (no sections)
        data.extend_from_slice(&0u32.to_le_bytes());

        // Flags: 0
        data.extend_from_slice(&0u32.to_le_bytes());

        // ELF header size: 52
        data.extend_from_slice(&52u16.to_le_bytes());

        // Program header entry size: 32
        data.extend_from_slice(&32u16.to_le_bytes());

        // Number of program header entries: 1
        data.extend_from_slice(&1u16.to_le_bytes());

        // Section header entry size: 0
        data.extend_from_slice(&0u16.to_le_bytes());

        // Number of section header entries: 0
        data.extend_from_slice(&0u16.to_le_bytes());

        // Section header string table index: 0
        data.extend_from_slice(&0u16.to_le_bytes());

        data
    }

    /// Create a minimal program header (PT_LOAD)
    fn create_program_header() -> Vec<u8> {
        let mut data = Vec::new();

        // Type: 1 (PT_LOAD)
        data.extend_from_slice(&1u32.to_le_bytes());

        // Offset: 84 (after ELF header + program header)
        data.extend_from_slice(&84u32.to_le_bytes());

        // Virtual address: 0x1000
        data.extend_from_slice(&0x1000u32.to_le_bytes());

        // Physical address: 0x1000
        data.extend_from_slice(&0x1000u32.to_le_bytes());

        // File size: 16 bytes
        data.extend_from_slice(&16u32.to_le_bytes());

        // Memory size: 16 bytes
        data.extend_from_slice(&16u32.to_le_bytes());

        // Flags: 7 (RWE - Read, Write, Execute)
        data.extend_from_slice(&7u32.to_le_bytes());

        // Alignment: 0x1000
        data.extend_from_slice(&0x1000u32.to_le_bytes());

        data
    }

    /// Create a minimal valid ELF file
    fn create_minimal_elf_file() -> Vec<u8> {
        let mut data = create_minimal_elf_header();
        data.extend_from_slice(&create_program_header());

        // Add some program data
        data.extend_from_slice(&[
            0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]);

        data
    }

    fn create_origin_zero_module_elf() -> Vec<u8> {
        let mut data = create_minimal_elf_file();
        data[24..28].copy_from_slice(&0u32.to_le_bytes()); // e_entry
        data[60..64].copy_from_slice(&0u32.to_le_bytes()); // p_vaddr
        data[64..68].copy_from_slice(&0u32.to_le_bytes()); // p_paddr
        data[76..80].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        let end = data.len();
        data[end - 4..].copy_from_slice(&0x00008067u32.to_le_bytes());
        data
    }

    #[test]
    fn materializes_origin_zero_module_pt_load_and_entry() {
        let elf = ElfParser::parse_data(&create_origin_zero_module_elf()).expect("module ELF");
        let (image, entry_off) = materialize_origin_zero_module(&elf, 16).expect("materialize");
        assert_eq!(entry_off, 0);
        assert_eq!(image.len(), 16);
        assert_eq!(&image[..4], &[0x13, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn materializes_position_independent_module_without_relocations() {
        let mut data = create_origin_zero_module_elf();
        data[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        let elf = ElfParser::parse_data(&data).expect("position-independent module ELF");
        let (image, entry_off) =
            materialize_position_independent_module(&elf, 16).expect("materialize ET_DYN");
        assert_eq!(entry_off, 0);
        assert_eq!(&image[..4], &[0x13, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn module_materialization_rejects_unresolved_symbols_before_publication() {
        let mut bytes = create_origin_zero_module_elf();
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes.resize(352, 0);
        bytes[46..50].copy_from_slice(&[40, 0, 3, 0]);
        for (at, value) in [
            (32, 176u32),
            (220, 2),
            (232, 304),
            (236, 32),
            (240, 2),
            (252, 16),
            (260, 3),
            (272, 336),
            (276, 5),
            (320, 1),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[336..341].copy_from_slice(b"\0foo\0");
        let elf = ElfParser::parse_data(&bytes).unwrap();
        assert!(
            materialize_position_independent_module(&elf, 16)
                .unwrap_err()
                .contains("UndefinedSymbol")
        );
        bytes[334..336].copy_from_slice(&0xfff1u16.to_le_bytes());
        let elf = ElfParser::parse_data(&bytes).unwrap();
        materialize_position_independent_module(&elf, 16).unwrap();
    }

    #[test]
    fn final_module_verification_reads_materialized_bytes_and_entries() {
        let mut data = create_origin_zero_module_elf();
        data[16..18].copy_from_slice(&3u16.to_le_bytes());
        let elf = ElfParser::parse_data(&data).unwrap();
        let (mut image, entry) = materialize_position_independent_module(&elf, 16).unwrap();
        image[12..16].copy_from_slice(&0x00008067u32.to_le_bytes());
        let summary = verify_materialized_module(&elf, &image, &[entry]).unwrap();
        assert_eq!(summary.bytes, 16);
        image[0..4].copy_from_slice(&0x0200006fu32.to_le_bytes());
        assert!(
            verify_materialized_module(&elf, &image, &[entry])
                .unwrap_err()
                .contains("DirectEdge")
        );
        image[0..4].copy_from_slice(&0x13u32.to_le_bytes());
        image[4..8].fill(0);
        assert!(
            verify_materialized_module(&elf, &image, &[entry, 4])
                .unwrap_err()
                .contains("Entry")
        );
        image[12..16].copy_from_slice(&0x13u32.to_le_bytes());
        assert!(
            verify_materialized_module(&elf, &image, &[entry])
                .unwrap_err()
                .contains("Continuation")
        );
    }

    #[test]
    fn module_pages_preserve_disjoint_rx_and_r_and_reject_mixed_pages() {
        let mut elf = ElfParser::parse_data(&create_origin_zero_module_elf()).unwrap();
        let mut data = elf.program_headers[0].clone();
        data.vaddr = 0x1000;
        data.flags = 4;
        data.memsz = 16;
        elf.program_headers.push(data.clone());
        let mut code = elf.program_headers[0].clone();
        code.vaddr = 0x2000;
        elf.program_headers.push(code);
        assert_eq!(
            module_executable_pages(&elf, 0x2010).unwrap(),
            [true, false, true]
        );
        elf.program_headers[1].vaddr = 16;
        assert!(
            module_executable_pages(&elf, 0x2010)
                .unwrap_err()
                .contains("share")
        );
        elf.program_headers[1] = data;
        elf.program_headers[0].memsz = 0x1000;
        assert_eq!(
            module_executable_pages(&elf, 0x2010).unwrap(),
            [true, false, true]
        );
        elf.program_headers[0].memsz += 1;
        assert!(module_executable_pages(&elf, 0x2010).is_err());
    }

    #[test]
    fn module_pages_reject_overflow_truncation_writable_and_data_entry() {
        let elf = ElfParser::parse_data(&create_origin_zero_module_elf()).unwrap();
        for len in [0, 4, u32::MAX] {
            assert!(module_executable_pages(&elf, len).is_err());
        }
        let mut invalid = elf.clone();
        invalid.program_headers[0].vaddr = u32::MAX - 3;
        assert!(module_executable_pages(&invalid, 16).is_err());
        for flags in [4, 6, 7] {
            let mut invalid = elf.clone();
            invalid.program_headers[0].flags = flags;
            assert!(module_executable_pages(&invalid, 16).is_err());
        }
    }

    #[test]
    fn rejects_writable_executable_module_segment() {
        let mut data = create_origin_zero_module_elf();
        data[76..80].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
        let elf = ElfParser::parse_data(&data).expect("module ELF");
        let error = materialize_origin_zero_module(&elf, 16).expect_err("W+X must fail");
        assert!(error.contains("must not be writable"));
    }

    #[test]
    fn test_elf_parser_parse_data_valid() {
        let elf_data = create_minimal_elf_file();
        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_ok());
        let elf_file = result.unwrap();
        assert_eq!(elf_file.header.entry, 0x1000);
        assert_eq!(elf_file.program_headers.len(), 1);
    }

    #[test]
    fn test_elf_parser_parse_data_too_short() {
        let data = vec![0u8; 10];
        let result = ElfParser::parse_data(&data);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ElfParseError::InvalidStructure
        ));
    }

    #[test]
    fn test_elf_parser_parse_data_invalid_magic() {
        let mut elf_data = create_minimal_elf_header();
        elf_data[0] = 0x00; // Invalid magic
        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ElfParseError::InvalidMagic));
    }

    #[test]
    fn test_elf_parser_parse_data_unsupported_class() {
        let mut elf_data = create_minimal_elf_header();
        elf_data[4] = 2; // 64-bit (unsupported)
        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_err());
        if let Err(ElfParseError::UnsupportedClass(class)) = result {
            assert_eq!(class, 2);
        } else {
            panic!("Expected UnsupportedClass error");
        }
    }

    #[test]
    fn test_elf_parser_parse_data_unsupported_data_encoding() {
        let mut elf_data = create_minimal_elf_header();
        elf_data[5] = 2; // Big endian (unsupported)
        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_err());
        if let Err(ElfParseError::UnsupportedDataEncoding(encoding)) = result {
            assert_eq!(encoding, 2);
        } else {
            panic!("Expected UnsupportedDataEncoding error");
        }
    }

    #[test]
    fn test_elf_parser_parse_data_unsupported_machine() {
        let mut elf_data = create_minimal_elf_header();
        // Change machine type to something other than RISC-V (0xF3)
        let machine_bytes = 0x0003u16.to_le_bytes(); // x86
        elf_data[18] = machine_bytes[0];
        elf_data[19] = machine_bytes[1];
        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_err());
        if let Err(ElfParseError::UnsupportedMachine(machine)) = result {
            assert_eq!(machine, 0x0003);
        } else {
            panic!("Expected UnsupportedMachine error");
        }
    }

    #[test]
    fn test_elf_parser_parse_file() {
        let elf_data = create_minimal_elf_file();
        let path = write_temp_elf(&elf_data);

        let result = ElfParser::parse_file(&path);
        remove_temp(&path);
        assert!(result.is_ok());
        let elf_file = result.unwrap();
        assert_eq!(elf_file.header.entry, 0x1000);
    }

    #[test]
    fn test_elf_parser_parse_file_not_found() {
        let result = ElfParser::parse_file("/nonexistent/path/to/file.elf");
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ElfParseError::IoError(_)));
    }

    #[test]
    fn test_elf_parser_parse_program_headers_invalid_structure() {
        let mut elf_data = create_minimal_elf_header();
        // Set phoff to point beyond the data
        let phoff_bytes = (elf_data.len() + 100) as u32;
        let phoff_offset = 28; // phoff is at offset 28 in ELF header
        let phoff_le = phoff_bytes.to_le_bytes();
        elf_data[phoff_offset] = phoff_le[0];
        elf_data[phoff_offset + 1] = phoff_le[1];
        elf_data[phoff_offset + 2] = phoff_le[2];
        elf_data[phoff_offset + 3] = phoff_le[3];

        let result = ElfParser::parse_data(&elf_data);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ElfParseError::InvalidStructure
        ));
    }

    #[test]
    fn test_elf_parser_load_into_memory() {
        let elf_data = create_minimal_elf_file();
        let elf_file = ElfParser::parse_data(&elf_data).unwrap();

        let mut state = VMState::new(0x2000);
        let result = ElfParser::load_into_memory(&elf_file, &mut state);

        assert!(result.is_ok());
        assert_eq!(state.pc, 0x1000);
    }

    #[test]
    fn test_elf_parser_load_into_memory_insufficient_memory() {
        let elf_data = create_minimal_elf_file();
        let elf_file = ElfParser::parse_data(&elf_data).unwrap();

        // Create state with insufficient memory
        let mut state = VMState::new(0x500); // Less than 0x1000 + 16
        let result = ElfParser::load_into_memory(&elf_file, &mut state);

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ElfParseError::InvalidStructure
        ));
    }

    #[test]
    fn test_elf_parser_load_into_memory_zero_padding() {
        let mut elf_data = create_minimal_elf_header();
        let mut ph = create_program_header();

        // Set memsz > filesz to test zero padding
        let memsz_bytes = 32u32.to_le_bytes(); // memsz = 32
        let filesz_bytes = 16u32.to_le_bytes(); // filesz = 16
        ph[16] = filesz_bytes[0];
        ph[17] = filesz_bytes[1];
        ph[18] = filesz_bytes[2];
        ph[19] = filesz_bytes[3];
        ph[20] = memsz_bytes[0];
        ph[21] = memsz_bytes[1];
        ph[22] = memsz_bytes[2];
        ph[23] = memsz_bytes[3];

        elf_data.extend_from_slice(&ph);
        elf_data.extend_from_slice(&[0x13; 16]); // Program data

        let elf_file = ElfParser::parse_data(&elf_data).unwrap();
        let mut state = VMState::new(0x2000);
        let result = ElfParser::load_into_memory(&elf_file, &mut state);

        assert!(result.is_ok());
        // Check that memory after filesz is zeroed
        assert_eq!(state.load_byte(0x1010).unwrap(), 0);
    }

    #[test]
    fn test_base_elf_loader_load_elf() {
        let elf_data = create_minimal_elf_file();
        let path = write_temp_elf(&elf_data);

        let mut loader = BaseElfLoader;
        let mut state = VMState::new(0x2000);

        let result = loader.load_elf(path.to_str().unwrap(), &mut state);
        remove_temp(&path);
        assert!(result.is_ok());
        assert_eq!(state.pc, 0x1000);
    }

    #[test]
    fn test_base_elf_loader_load_elf_file_not_found() {
        let mut loader = BaseElfLoader;
        let mut state = VMState::new(0x2000);

        let result = loader.load_elf("/nonexistent/file.elf", &mut state);
        assert!(result.is_err());
        let err = result.unwrap_err();
        // Missing path fails at fs::read, before parse.
        assert!(
            err.contains("Failed to read ELF file"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_elf_header_clone() {
        let elf_data = create_minimal_elf_file();
        let elf_file = ElfParser::parse_data(&elf_data).unwrap();
        let cloned_header = elf_file.header.clone();
        assert_eq!(cloned_header.entry, elf_file.header.entry);
    }

    #[test]
    fn test_program_header_clone() {
        let elf_data = create_minimal_elf_file();
        let elf_file = ElfParser::parse_data(&elf_data).unwrap();
        let cloned_ph = elf_file.program_headers[0].clone();
        assert_eq!(cloned_ph.r#type, elf_file.program_headers[0].r#type);
    }

    #[test]
    fn test_elf_file_clone() {
        let elf_data = create_minimal_elf_file();
        let elf_file = ElfParser::parse_data(&elf_data).unwrap();
        let cloned = elf_file.clone();
        assert_eq!(cloned.header.entry, elf_file.header.entry);
        assert_eq!(cloned.program_headers.len(), elf_file.program_headers.len());
    }

    #[test]
    fn test_elf_parse_error_display() {
        let error = ElfParseError::InvalidMagic;
        let error_str = format!("{}", error);
        assert!(error_str.contains("Invalid ELF magic"));

        let error = ElfParseError::UnsupportedClass(2);
        let error_str = format!("{}", error);
        assert!(error_str.contains("Unsupported ELF class"));

        let error = ElfParseError::UnsupportedDataEncoding(2);
        let error_str = format!("{}", error);
        assert!(error_str.contains("Unsupported ELF data encoding"));

        let error = ElfParseError::UnsupportedMachine(0x0003);
        let error_str = format!("{}", error);
        assert!(error_str.contains("Unsupported machine type"));

        let error = ElfParseError::InvalidStructure;
        let error_str = format!("{}", error);
        assert!(error_str.contains("Invalid ELF structure"));
    }
}
