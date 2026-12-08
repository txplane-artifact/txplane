//! Deterministic, in-memory RV32IM deployment verification.
//!
//! This production verifier never reads files or trusts a developer-produced
//! report. The active execution profile selects the policy, and deploy verifies
//! the exact bytes which will be committed to the ledger.
//!
//! Besides RV32IM / W+X / reloc checks, publish-time CFI rejects:
//! - PC-relative `jal` / branches whose target is not an instruction in this image
//! - statically-resolved absolute `jalr` (`lui` / `x0`) into the kernel-reserved
//!   low VA window (`[0, GUEST_USER_BASE)`)

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use txplane_abi::support::rv32_verify::{self, ExecutableRegion, Isa};

use crate::{
    abi::VmKind,
    error::{ChainError, ErrorCode},
};

const ELF_HEADER_SIZE: usize = 52;
const PROGRAM_HEADER_SIZE: usize = 32;
const SECTION_HEADER_SIZE: usize = 40;
const ET_DYN: u16 = 3;
const EM_RISCV: u16 = 243;
/// `EF_RISCV_RVC` in `e_flags`: the image contains compressed instructions.
const EF_RISCV_RVC: u32 = 0x1;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHF_EXECINSTR: u32 = 0x4;

/// Guest contracts load at `USER_LIB_BASE_0`. Absolute targets below this are
/// reserved for kernel / `kcall_handler` / pool ABI.
const GUEST_USER_BASE: u32 = 0x7000_0000;
const CFI_RESOLVE_WINDOW: usize = 12;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentPolicy {
    pub version: u32,
    pub isa_profile: String,
    pub max_image_size: u64,
    #[serde(default)]
    pub executable_ranges: Vec<AddressRange>,
    #[serde(default)]
    pub writable_ranges: Vec<AddressRange>,
    #[serde(default)]
    pub reserved_ranges: Vec<AddressRange>,
    #[serde(default)]
    pub allowed_relocations: Vec<u32>,
    #[serde(default)]
    pub allowed_needed: Vec<String>,
    #[serde(default)]
    pub allow_dynamic_kcalls: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddressRange {
    pub start: u32,
    pub end: u32,
}

impl AddressRange {
    fn contains(self, start: u32, end: u32) -> bool {
        self.start <= start && end <= self.end
    }

    fn overlaps(self, start: u32, end: u32) -> bool {
        self.start < end && start < self.end
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationSummary {
    pub policy_hash: String,
    pub elf_hash: String,
    pub load_segments: usize,
}

// The genesis runtime is the stripped SDK reference build. Its checksum is
// shared with the SDK regression gate and is independent of local build outputs.
const RUNTIME_LEN: usize = 5_132;
const RUNTIME_PIN: &str = include_str!("../../../sdk-and-tools/crates/system-bpa/runtime.sha256");

/// Identify the pinned SDK runtime admitted by the RV32 deployment profile.
#[must_use]
pub fn trusted_system_library(code: &[u8]) -> Option<&'static str> {
    if code.len() == RUNTIME_LEN && RUNTIME_PIN.split_whitespace().next() == Some(hex_digest(code).as_str()) {
        Some("libtxplane_runtime.so")
    } else {
        None
    }
}

/// Return the profile-fixed policy used for RV32 deployment verification.
///
/// The current RV32 profiles all map contract DSOs at origin zero before the
/// prelink loader adds the guest base.  The policy is deliberately permissive
/// about virtual ranges, but still rejects malformed ELF, W+X mappings,
/// overlapping segments, instructions outside the selected RV32I/RV32IM profile,
/// unsupported relocations, and
/// statically-resolved jumps into the kernel-reserved low VA window.
pub fn policy_for_profile(vm_kind: VmKind) -> Option<DeploymentPolicy> {
    match vm_kind {
        VmKind::TxPlaneRv32 => Some(DeploymentPolicy {
            version: 1,
            isa_profile: "rv32im".to_owned(),
            max_image_size: 16 * 1024 * 1024,
            executable_ranges: vec![AddressRange {
                start: 0,
                end: u32::MAX,
            }],
            writable_ranges: vec![AddressRange {
                start: 0,
                end: u32::MAX,
            }],
            reserved_ranges: Vec::new(),
            allowed_relocations: vec![1, 3, 5],
            allowed_needed: vec!["libtxplane_runtime.so".to_owned()],
            allow_dynamic_kcalls: true,
        }),
        _ => None,
    }
}

/// Parse and validate the policy bytes pinned by an execution profile.
pub fn parse_profile_policy(source: &str) -> Result<DeploymentPolicy, ChainError> {
    let policy = toml::from_str(source)
        .map_err(|error| invalid(format!("E-POLICY-005: invalid TOML policy: {error}")))?;
    validate_policy(&policy)?;
    Ok(policy)
}

/// Serialize the built-in compatibility policy for explicit profile pinning.
#[must_use]
pub fn default_profile_policy_source(vm_kind: VmKind) -> Option<String> {
    policy_for_profile(vm_kind).and_then(|policy| toml::to_string(&policy).ok())
}

/// Verify the exact ELF bytes to be committed by a RV32 deployment.
pub fn verify_deployment(
    elf: &[u8],
    policy: &DeploymentPolicy,
) -> Result<VerificationSummary, ChainError> {
    validate_policy(policy)?;
    if elf.len() < ELF_HEADER_SIZE {
        return reject("E-ELF-001: ELF header is truncated");
    }
    if &elf[..4] != b"\x7fELF" || elf[4] != 1 || elf[5] != 1 {
        return reject("E-ELF-001: expected ELF32 little-endian image");
    }
    if le_u16(elf, 16)? != ET_DYN || le_u16(elf, 18)? != EM_RISCV {
        return reject("E-ELF-002: expected ET_DYN EM_RISCV image");
    }
    // The instruction scan below reads one 4-byte word at a time. That is only a scan
    // of instructions if every instruction is 4 bytes: with RVC, two 2-byte operations
    // sit inside one word, and the scan would decode the pair as a single word that may
    // well pass. So an image that declares RVC is refused here rather than walked with
    // a reader that cannot see what is in it.
    if le_u32(elf, 36)? & EF_RISCV_RVC != 0 {
        return reject(format!(
            "E-ISA-004: compressed instructions are outside the {} profile",
            policy.isa_profile.to_ascii_uppercase()
        ));
    }
    let phoff = usize::try_from(le_u32(elf, 28)?)
        .map_err(|_| invalid("E-ELF-003: invalid program header offset"))?;
    let phentsize = usize::from(le_u16(elf, 42)?);
    let phnum = usize::from(le_u16(elf, 44)?);
    if phentsize != PROGRAM_HEADER_SIZE {
        return reject("E-ELF-003: unsupported program header size");
    }
    let ph_table_len = phentsize
        .checked_mul(phnum)
        .ok_or_else(|| invalid("E-ELF-003: program header table overflows"))?;
    if phoff
        .checked_add(ph_table_len)
        .is_none_or(|end| end > elf.len())
    {
        return reject("E-ELF-003: program header table is outside ELF");
    }

    let mut loads = Vec::new();
    let mut total_memory = 0u64;
    for index in 0..phnum {
        let offset = phoff + index * PROGRAM_HEADER_SIZE;
        if le_u32(elf, offset)? != PT_LOAD {
            continue;
        }
        let file_offset = le_u32(elf, offset + 4)?;
        let vaddr = le_u32(elf, offset + 8)?;
        let filesz = le_u32(elf, offset + 16)?;
        let memsz = le_u32(elf, offset + 20)?;
        let flags = le_u32(elf, offset + 24)?;
        let align = le_u32(elf, offset + 28)?;
        if filesz > memsz || align == 0 || !align.is_power_of_two() {
            return reject("E-MEM-001: invalid PT_LOAD sizes or alignment");
        }
        if align > 1 && file_offset % align != vaddr % align {
            return reject("E-MEM-001: PT_LOAD file/virtual alignment mismatch");
        }
        let file_end = u64::from(file_offset) + u64::from(filesz);
        if file_end > elf.len() as u64 {
            return reject("E-MEM-002: PT_LOAD file range is outside ELF");
        }
        let end = vaddr
            .checked_add(memsz)
            .ok_or_else(|| invalid("E-MEM-003: PT_LOAD virtual range overflows"))?;
        if flags & PF_X != 0 && flags & PF_W != 0 {
            return reject("E-MEM-004: writable and executable PT_LOAD mapping");
        }
        if u64::from(memsz) > policy.max_image_size {
            return reject("E-MEM-005: PT_LOAD exceeds policy maximum image size");
        }
        total_memory += u64::from(memsz);
        if total_memory > policy.max_image_size {
            return reject("E-MEM-005: total PT_LOAD memory exceeds policy maximum image size");
        }
        if flags & PF_X != 0 && !in_ranges(&policy.executable_ranges, vaddr, end) {
            return reject("E-MEM-006: executable PT_LOAD outside policy range");
        }
        if flags & PF_W != 0 && !in_ranges(&policy.writable_ranges, vaddr, end) {
            return reject("E-MEM-007: writable PT_LOAD outside policy range");
        }
        if policy
            .reserved_ranges
            .iter()
            .any(|range| range.overlaps(vaddr, end))
        {
            return reject("E-MEM-008: PT_LOAD overlaps reserved policy range");
        }
        loads.push(LoadSegment {
            vaddr,
            end,
            file_offset,
            filesz,
            flags,
        });
    }
    if loads.is_empty() {
        return reject("E-MEM-009: ELF has no PT_LOAD segment");
    }
    loads.sort_by_key(|segment| segment.vaddr);
    if loads.windows(2).any(|pair| pair[0].end > pair[1].vaddr) {
        return reject("E-MEM-009: PT_LOAD virtual ranges overlap");
    }
    verify_dynamic_needed(elf, phoff, phnum, &loads, policy)?;
    verify_executable_mapping(elf, &loads, policy)?;

    Ok(VerificationSummary {
        policy_hash: hex_digest(
            toml::to_string(policy)
                .map_err(|error| invalid(format!("E-POLICY-005: {error}")))?
                .as_bytes(),
        ),
        elf_hash: hex_digest(elf),
        load_segments: loads.len(),
    })
}

#[derive(Clone, Copy)]
struct LoadSegment {
    vaddr: u32,
    end: u32,
    file_offset: u32,
    filesz: u32,
    flags: u32,
}

fn verify_dynamic_needed(
    elf: &[u8],
    phoff: usize,
    phnum: usize,
    loads: &[LoadSegment],
    policy: &DeploymentPolicy,
) -> Result<(), ChainError> {
    let mut strtab = None;
    let mut strsz = None;
    let mut needed = Vec::new();
    for index in 0..phnum {
        let offset = phoff + index * PROGRAM_HEADER_SIZE;
        if le_u32(elf, offset)? != PT_DYNAMIC {
            continue;
        }
        let file_offset = usize::try_from(le_u32(elf, offset + 4)?)
            .map_err(|_| invalid("E-ELF-005: dynamic offset overflows"))?;
        let filesz = usize::try_from(le_u32(elf, offset + 16)?)
            .map_err(|_| invalid("E-ELF-005: dynamic size overflows"))?;
        let end = file_offset
            .checked_add(filesz)
            .filter(|end| *end <= elf.len())
            .ok_or_else(|| invalid("E-ELF-005: dynamic table is outside ELF"))?;
        if filesz % 8 != 0 {
            return reject("E-ELF-005: malformed dynamic table");
        }
        for entry in elf[file_offset..end].chunks_exact(8) {
            let tag = i32::from_le_bytes(entry[..4].try_into().expect("entry"));
            let value = u32::from_le_bytes(entry[4..].try_into().expect("entry"));
            match tag {
                0 => break,
                1 => needed.push(value),
                5 => strtab = Some(value),
                10 => strsz = Some(value),
                _ => {}
            }
        }
    }
    if needed.is_empty() {
        return Ok(());
    }
    let strtab = strtab.ok_or_else(|| invalid("E-ELF-006: DT_NEEDED lacks DT_STRTAB"))?;
    let strsz = strsz.ok_or_else(|| invalid("E-ELF-006: DT_NEEDED lacks DT_STRSZ"))?;
    let strings = va_file_slice(elf, loads, strtab, strsz)
        .ok_or_else(|| invalid("E-ELF-006: dynamic string table is outside PT_LOAD"))?;
    for offset in needed {
        let name = strings
            .get(
                usize::try_from(offset)
                    .map_err(|_| invalid("E-ELF-006: needed offset overflows"))?..,
            )
            .and_then(|tail| tail.split(|byte| *byte == 0).next())
            .and_then(|name| std::str::from_utf8(name).ok())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| invalid("E-ELF-006: malformed DT_NEEDED string"))?;
        if !policy.allowed_needed.iter().any(|allowed| allowed == name) {
            return reject(format!("E-RELOC-004: DT_NEEDED '{name}' is not allowed"));
        }
    }
    Ok(())
}

fn va_file_slice<'a>(
    elf: &'a [u8],
    loads: &[LoadSegment],
    vaddr: u32,
    size: u32,
) -> Option<&'a [u8]> {
    let end = vaddr.checked_add(size)?;
    let load = loads.iter().find(|load| {
        load.vaddr <= vaddr
            && load
                .vaddr
                .checked_add(load.filesz)
                .is_some_and(|load_end| end <= load_end)
    })?;
    let start = usize::try_from(load.file_offset.checked_add(vaddr - load.vaddr)?).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    elf.get(start..end)
}

/// Scan the actual executable mapping, including zero-initialized bytes.
/// Section headers are optional metadata, never the authority for coverage.
fn verify_executable_mapping(
    elf: &[u8],
    loads: &[LoadSegment],
    policy: &DeploymentPolicy,
) -> Result<(), ChainError> {
    let section_offset = usize::try_from(le_u32(elf, 32)?)
        .map_err(|_| invalid("E-ELF-004: invalid section header offset"))?;
    let section_size = usize::from(le_u16(elf, 46)?);
    let section_count = usize::from(le_u16(elf, 48)?);
    if section_count == 0 && section_offset != 0 {
        return reject("E-ELF-004: extended section counts are unsupported");
    }
    if section_count != 0 && section_size != SECTION_HEADER_SIZE {
        return reject("E-ELF-004: unsupported section header size");
    }
    let table_size = section_size
        .checked_mul(section_count)
        .ok_or_else(|| invalid("E-ELF-004: section table overflows"))?;
    if section_offset
        .checked_add(table_size)
        .is_none_or(|end| end > elf.len())
    {
        return reject("E-ELF-004: section header table is outside ELF");
    }
    // If labels are present, reject claims inconsistent with the actual mapping.
    for index in 0..section_count {
        let offset = section_offset + index * SECTION_HEADER_SIZE;
        let flags = le_u32(elf, offset + 8)?;
        if flags & SHF_EXECINSTR == 0 {
            continue;
        }
        let vaddr = le_u32(elf, offset + 12)?;
        let file_offset = le_u32(elf, offset + 16)?;
        let filesz = le_u32(elf, offset + 20)?;
        let end = vaddr
            .checked_add(filesz)
            .ok_or_else(|| invalid("E-ISA-001: executable section overflows"))?;
        let mapped = loads.iter().any(|load| {
            let Some(load_file_end) = load.vaddr.checked_add(load.filesz) else {
                return false;
            };
            let expected_file_offset = load
                .file_offset
                .checked_add(vaddr.saturating_sub(load.vaddr));
            load.flags & PF_X != 0
                && load.vaddr <= vaddr
                && end <= load_file_end
                && expected_file_offset == Some(file_offset)
        });
        if !mapped {
            return reject(
                "E-MEM-009: executable section does not match its file-backed RX PT_LOAD mapping",
            );
        }
    }
    let regions: Vec<_> = loads
        .iter()
        .filter(|load| load.flags & PF_X != 0)
        .map(|load| {
            let start = load.file_offset as usize;
            let end = start
                .checked_add(load.filesz as usize)
                .ok_or_else(|| invalid("E-ELF-004: executable file range overflow"))?;
            Ok(ExecutableRegion {
                address: load.vaddr,
                bytes: elf
                    .get(start..end)
                    .ok_or_else(|| invalid("E-ELF-004: executable file range outside ELF"))?,
                memory_size: load.end - load.vaddr,
            })
        })
        .collect::<Result<_, ChainError>>()?;
    // Enforce the common scan and edge budget before allocating the legacy
    // JALR diagnostic's word list. This also checks sequential continuations.
    rv32_verify::verify_regions(
        &regions,
        &[le_u32(elf, 24)?],
        if policy.isa_profile == "rv32i" {
            Isa::Rv32i
        } else {
            Isa::Rv32im
        },
        policy.allow_dynamic_kcalls,
    )
    .map_err(|error| {
        use rv32_verify::VerificationError as E;
        match error {
            E::Instruction { pc, .. } => invalid(format!(
                "E-ISA-003: illegal or non-{} instruction at 0x{pc:08x}",
                policy.isa_profile.to_ascii_uppercase()
            )),
            E::DirectEdge { .. } | E::Continuation { .. } => invalid(format!(
                "E-CFI-001: invalid static control-flow edge: {error:?}"
            )),
            E::System { .. } => invalid(format!(
                "E-CSR-001: disallowed system instruction: {error:?}"
            )),
            E::Region { .. } => invalid(format!("E-ISA-002: invalid executable region: {error:?}")),
            E::Limit => invalid("E-MEM-005: static verification resource limit exceeded"),
            E::Overlap { .. } => invalid(format!(
                "E-MEM-009: overlapping executable regions: {error:?}"
            )),
            E::Entry { .. } => invalid(format!("E-ISA-003: invalid instruction entry: {error:?}")),
        }
    })?;
    let mut words = Vec::new();
    for load in loads.iter().filter(|load| load.flags & PF_X != 0) {
        words.extend(decode_rv32_mapping(
            elf,
            load.vaddr,
            load.file_offset,
            load.filesz,
            load.end - load.vaddr,
            policy,
        )?);
    }
    if words.is_empty() {
        return reject("E-ISA-001: ELF has no executable instructions");
    }
    words.sort_by_key(|(pc, _)| *pc);
    verify_control_flow(&words)
}

fn decode_rv32_mapping(
    elf: &[u8],
    vaddr: u32,
    file_offset: u32,
    filesz: u32,
    memsz: u32,
    policy: &DeploymentPolicy,
) -> Result<Vec<(u32, u32)>, ChainError> {
    if vaddr % 4 != 0 || memsz % 4 != 0 {
        return reject("E-ISA-002: executable segment is not RV32 word aligned");
    }
    let start =
        usize::try_from(file_offset).map_err(|_| invalid("E-ISA-002: file offset overflow"))?;
    let end = start
        .checked_add(usize::try_from(filesz).map_err(|_| invalid("E-ISA-002: file size overflow"))?)
        .ok_or_else(|| invalid("E-ISA-002: file range overflow"))?;
    if end > elf.len() {
        return reject("E-ISA-002: executable section is outside ELF");
    }
    let mut words = Vec::new();
    for offset in (0..memsz).step_by(4) {
        // Match PT_LOAD materialization even when filesz ends inside a word.
        // The remaining memsz bytes are zeros, without allocating a BSS image.
        let mut word = [0; 4];
        let file_bytes = filesz.saturating_sub(offset).min(4) as usize;
        if file_bytes != 0 {
            let at = start + offset as usize;
            word[..file_bytes].copy_from_slice(&elf[at..at + file_bytes]);
        }
        let instruction = u32::from_le_bytes(word);
        let pc = vaddr + offset;
        // A linker pads an executable section out to its alignment with zeros, and a
        // section holding 0x28 bytes of code in a 0x1000-byte slot is ordinary rather
        // than suspicious. Zero is also the one word RISC-V guarantees will always be
        // illegal, so nothing can be smuggled in as padding: reaching it traps, which
        // is the outcome this scan exists to produce anyway.
        if instruction == 0 {
            continue;
        }
        // LLVM lowers an explicit abort/unreachable path to the canonical
        // RISC-V `unimp` word below. It writes the read-only cycle CSR, so it
        // deterministically traps at every privilege level and cannot perform
        // a privileged operation. Treat it as a terminal failure sentinel,
        // not as an executable CSR instruction; every other SYSTEM encoding
        // remains rejected by the decoder and policy below.
        if instruction == 0xc000_1073 {
            words.push((pc, instruction));
            continue;
        }
        let valid_instruction = match policy.isa_profile.as_str() {
            "rv32i" => is_rv32i_instruction(instruction),
            "rv32im" => is_rv32im_instruction(instruction),
            _ => false, // validate_policy rejects unsupported profiles first.
        };
        if !valid_instruction {
            return reject(format!(
                "E-ISA-003: illegal or non-{} instruction at 0x{pc:08x}",
                policy.isa_profile.to_ascii_uppercase()
            ));
        }
        if instruction & 0x7f == 0x73 && !policy.allow_dynamic_kcalls {
            return reject(format!(
                "E-CSR-001: disallowed system instruction at 0x{pc:08x}"
            ));
        }
        words.push((pc, instruction));
    }
    Ok(words)
}

/// Origin of a statically recovered register value.
#[derive(Clone, Copy)]
enum Resolved {
    /// `lui` / `x0`: a runtime absolute VA.
    Absolute(u32),
    /// `auipc`: ELF-linked PC-relative VA.
    Relative(u32),
}

impl Resolved {
    fn wrapping_add(self, imm: u32) -> Self {
        match self {
            Self::Absolute(value) => Self::Absolute(value.wrapping_add(imm)),
            Self::Relative(value) => Self::Relative(value.wrapping_add(imm)),
        }
    }

    fn bits(self) -> u32 {
        match self {
            Self::Absolute(value) | Self::Relative(value) => value,
        }
    }
}

/// Publish-time CFI for intentional jumps out of the contract image.
///
/// Unresolved `jalr` (returns, GOT) is deferred to runtime. Absolute `lui`+`jalr`
/// into `[0, GUEST_USER_BASE)` is rejected here so it never reaches the VM.
fn verify_control_flow(words: &[(u32, u32)]) -> Result<(), ChainError> {
    let starts: BTreeSet<u32> = words.iter().map(|(pc, _)| *pc).collect();
    for (index, (pc, instruction)) in words.iter().enumerate() {
        let opcode = instruction & 0x7f;
        // Direct and sequential edges are handled by the shared full scan.
        // Preserve the existing USER-only reserved-address JALR diagnostic.
        if opcode == 0x67 {
            let rs1 = ((instruction >> 15) & 0x1f) as usize;
            let imm = sign_extend(instruction >> 20, 12) as u32;
            let Some(base) = resolve_register_before(index, words, rs1) else {
                continue;
            };
            let target = base.wrapping_add(imm).bits() & !1;
            match base {
                Resolved::Absolute(_) if target < GUEST_USER_BASE => {
                    return reject(format!(
                        "E-CFI-003: jalr at 0x{pc:08x} statically jumps to kernel-reserved 0x{target:08x}"
                    ));
                }
                Resolved::Relative(_) if target % 4 != 0 || !starts.contains(&target) => {
                    return reject(format!(
                        "E-CFI-003: jalr at 0x{pc:08x} targets 0x{target:08x}, which is not an instruction in this image"
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn resolve_register_before(
    instruction_index: usize,
    words: &[(u32, u32)],
    register: usize,
) -> Option<Resolved> {
    if register == 0 {
        return Some(Resolved::Absolute(0));
    }
    let start = instruction_index.saturating_sub(CFI_RESOLVE_WINDOW);
    let mut registers = [None; 32];
    registers[0] = Some(Resolved::Absolute(0));
    for (pc, word) in &words[start..instruction_index] {
        let opcode = word & 0x7f;
        let rd = ((word >> 7) & 0x1f) as usize;
        let funct3 = (word >> 12) & 7;
        let rs1 = ((word >> 15) & 0x1f) as usize;
        if rd == 0 {
            continue;
        }
        registers[rd] = match opcode {
            0x37 => Some(Resolved::Absolute(word & 0xffff_f000)),
            0x17 => Some(Resolved::Relative(pc.wrapping_add(word & 0xffff_f000))),
            0x13 if funct3 == 0 => {
                registers[rs1].map(|value| value.wrapping_add(sign_extend(word >> 20, 12) as u32))
            }
            _ => None,
        };
    }
    registers[register]
}

fn sign_extend(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

fn is_rv32i_instruction(instruction: u32) -> bool {
    rv32_verify::is_instruction(instruction, Isa::Rv32i)
}

fn is_rv32im_instruction(instruction: u32) -> bool {
    rv32_verify::is_instruction(instruction, Isa::Rv32im)
}

fn validate_policy(policy: &DeploymentPolicy) -> Result<(), ChainError> {
    if policy.version != 1
        || !matches!(policy.isa_profile.as_str(), "rv32i" | "rv32im")
        || policy.max_image_size == 0
    {
        return reject("E-POLICY-001: unsupported deployment policy");
    }
    for ranges in [
        &policy.executable_ranges,
        &policy.writable_ranges,
        &policy.reserved_ranges,
    ] {
        if ranges.iter().any(|range| range.start >= range.end) {
            return reject("E-POLICY-003: invalid policy address range");
        }
    }
    Ok(())
}

fn in_ranges(ranges: &[AddressRange], start: u32, end: u32) -> bool {
    ranges.iter().any(|range| range.contains(start, end))
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16, ChainError> {
    bytes
        .get(offset..offset + 2)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| invalid("E-ELF-001: truncated ELF table"))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, ChainError> {
    bytes
        .get(offset..offset + 4)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| invalid("E-ELF-001: truncated ELF table"))
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn invalid(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::InvalidTransaction, message)
}

fn reject<T>(message: impl Into<String>) -> Result<T, ChainError> {
    Err(invalid(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_system_library_requires_exact_bytes() {
        assert_eq!(trusted_system_library(&vec![0; RUNTIME_LEN]), None);
        assert_eq!(trusted_system_library(&[]), None);
    }

    fn check_exact_system_library(bytes: &[u8], name: &str) {
        assert_eq!(trusted_system_library(bytes), Some(name));
        let mut changed = bytes.to_vec();
        changed[bytes.len() / 2] ^= 1;
        assert_eq!(trusted_system_library(&changed), None);
        assert_eq!(trusted_system_library(&bytes[..bytes.len() - 1]), None);
        let mut padded = bytes.to_vec();
        padded.push(0);
        assert_eq!(trusted_system_library(&padded), None);
    }

    #[test]
    #[ignore = "requires make -C sdk-and-tools/crates build"]
    fn trusted_system_library_recognizes_sdk_runtime() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../sdk-and-tools/crates/prebuilt/libtxplane_runtime.so");
        let runtime = std::fs::read(path).expect("build the SDK runtime first");
        check_exact_system_library(&runtime, "libtxplane_runtime.so");
    }

    #[test]
    fn rejects_writable_executable_load() {
        let mut elf = vec![0; ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE + 4];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_HEADER_SIZE as u32).to_le_bytes());
        elf[42..44].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        let ph = ELF_HEADER_SIZE;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8]
            .copy_from_slice(&((ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE) as u32).to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&(PF_X | PF_W).to_le_bytes());
        elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());

        let error = verify_deployment(&elf, &policy_for_profile(VmKind::TxPlaneRv32).unwrap())
            .expect_err("W+X must be rejected");
        assert!(error.message.contains("E-MEM-004"));
    }

    /// One executable section holding `code`, padded out to `section_size` with zeros.
    ///
    /// Padding is the point: real toolchains align `.text` to a page, so a section with
    /// 40 bytes of code in a 4 KiB slot is the normal case rather than a corner one.
    fn elf_with_text(code: &[u8], section_size: usize, flags: u32) -> Vec<u8> {
        let text_offset = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE;
        let shoff = text_offset + section_size;
        let mut elf = vec![0; shoff + 2 * SECTION_HEADER_SIZE];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_HEADER_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[36..40].copy_from_slice(&flags.to_le_bytes());
        elf[42..44].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[46..48].copy_from_slice(&(SECTION_HEADER_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&2u16.to_le_bytes());

        let ph = ELF_HEADER_SIZE;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(text_offset as u32).to_le_bytes());
        elf[ph + 8..ph + 12].copy_from_slice(&0u32.to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&(section_size as u32).to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&(section_size as u32).to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&PF_X.to_le_bytes());
        elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());

        // Section 0 stays the null entry; section 1 is `.text`.
        let sh = shoff + SECTION_HEADER_SIZE;
        elf[sh + 8..sh + 12].copy_from_slice(&SHF_EXECINSTR.to_le_bytes());
        elf[sh + 12..sh + 16].copy_from_slice(&0u32.to_le_bytes());
        elf[sh + 16..sh + 20].copy_from_slice(&(text_offset as u32).to_le_bytes());
        elf[sh + 20..sh + 24].copy_from_slice(&(section_size as u32).to_le_bytes());

        elf[text_offset..text_offset + code.len()].copy_from_slice(code);
        elf
    }

    #[test]
    fn zero_padding_after_the_last_instruction_is_not_an_illegal_instruction() {
        // ecall, then 4 KiB of the zeros a linker leaves behind.
        let elf = elf_with_text(&0x0000_0073u32.to_le_bytes(), 4096, 0);
        assert!(
            verify_deployment(&elf, &policy_for_profile(VmKind::TxPlaneRv32).unwrap()).is_ok(),
            "a padded .text is the normal shape of a small contract"
        );
    }

    #[test]
    fn llvm_abort_sentinel_is_accepted_but_arbitrary_csrs_remain_rejected() {
        let mut code = Vec::new();
        code.extend_from_slice(&0x0000_0073u32.to_le_bytes());
        code.extend_from_slice(&0xc000_1073u32.to_le_bytes());
        let elf = elf_with_text(&code, code.len(), 0);
        assert!(verify_deployment(&elf, &policy_for_profile(VmKind::TxPlaneRv32).unwrap()).is_ok());

        let csr = elf_with_text(&0x3001_10f3u32.to_le_bytes(), 4, 0);
        assert!(
            verify_deployment(&csr, &policy_for_profile(VmKind::TxPlaneRv32).unwrap()).is_err()
        );
    }

    #[test]
    fn an_image_declaring_compressed_instructions_is_refused() {
        // The scan reads 4-byte words, so it cannot see the 2-byte instructions this
        // flag promises. Refusing beats walking the section with the wrong stride.
        let elf = elf_with_text(&0x0000_0073u32.to_le_bytes(), 4096, EF_RISCV_RVC);
        let error = verify_deployment(&elf, &policy_for_profile(VmKind::TxPlaneRv32).unwrap())
            .expect_err("RVC is outside the rv32im profile");
        assert!(error.message.contains("E-ISA-004"), "{}", error.message);
    }

    #[test]
    fn the_txplane_profile_verifies_rather_than_waves_through() {
        let policy = policy_for_profile(VmKind::TxPlaneRv32)
            .expect("a TxPlaneRv32 deploy must meet the RV32 deployment policy");
        assert_eq!(policy.isa_profile, "rv32im");
    }

    #[test]
    fn rv32im_decoder_accepts_all_m_operations_but_not_other_extensions() {
        for funct3 in 0..=7 {
            let instruction = rv32m_op(funct3);
            assert!(
                is_rv32im_instruction(instruction),
                "RV32M funct3={funct3} must be accepted"
            );
            assert!(
                !is_rv32i_instruction(instruction),
                "the strict RV32I profile must still reject funct3={funct3}"
            );
        }

        // A reserved OP encoding and AMOADD.W (A extension) remain outside RV32IM.
        assert!(!is_rv32im_instruction(rv32_op(0x02, 0)));
        assert!(!is_rv32im_instruction(0x0031_20af));
        // Only the exact ECALL encoding is allowed; CSRs and reserved SYSTEM
        // encodings remain unavailable to contracts.
        assert!(is_rv32im_instruction(0x0000_0073));
        assert!(!is_rv32im_instruction(0x3001_10f3)); // CSRRW x1, mstatus, x2
        assert!(!is_rv32im_instruction(0x0000_00f3)); // reserved SYSTEM, rd != x0
    }

    fn elf_with_code(code: &[u8]) -> Vec<u8> {
        assert_eq!(code.len() % 4, 0);
        let code_off = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE;
        let shoff = code_off + code.len();
        let mut elf = vec![0u8; shoff + SECTION_HEADER_SIZE];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_HEADER_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[46..48].copy_from_slice(&(SECTION_HEADER_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&1u16.to_le_bytes());
        let ph = ELF_HEADER_SIZE;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(code_off as u32).to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&(code.len() as u32).to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&PF_X.to_le_bytes());
        elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
        elf[code_off..code_off + code.len()].copy_from_slice(code);
        let sh = shoff;
        elf[sh + 8..sh + 12].copy_from_slice(&SHF_EXECINSTR.to_le_bytes());
        elf[sh + 16..sh + 20].copy_from_slice(&(code_off as u32).to_le_bytes());
        elf[sh + 20..sh + 24].copy_from_slice(&(code.len() as u32).to_le_bytes());
        elf[sh + 32..sh + 36].copy_from_slice(&4u32.to_le_bytes());
        elf
    }

    fn lui(rd: u32, imm20: u32) -> u32 {
        (imm20 << 12) | (rd << 7) | 0x37
    }

    fn auipc(rd: u32, imm20: u32) -> u32 {
        (imm20 << 12) | (rd << 7) | 0x17
    }

    fn jalr(rd: u32, rs1: u32, imm: i32) -> u32 {
        ((imm as u32 & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x67
    }

    fn jal(rd: u32, imm: i32) -> u32 {
        let imm = imm as u32;
        ((imm >> 20) & 1) << 31
            | ((imm >> 1) & 0x3ff) << 21
            | ((imm >> 11) & 1) << 20
            | ((imm >> 12) & 0xff) << 12
            | (rd & 0x1f) << 7
            | 0x6f
    }

    fn rv32_op(funct7: u32, funct3: u32) -> u32 {
        let rd = 1;
        let rs1 = 2;
        let rs2 = 3;
        (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | 0x33
    }

    fn rv32m_op(funct3: u32) -> u32 {
        rv32_op(0x01, funct3)
    }

    fn le_words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn verify_code(code: &[u8]) -> Result<VerificationSummary, ChainError> {
        verify_deployment(
            &elf_with_code(code),
            &policy_for_profile(VmKind::TxPlaneRv32).unwrap(),
        )
    }

    fn without_section_table(mut elf: Vec<u8>) -> Vec<u8> {
        elf[32..36].copy_from_slice(&0u32.to_le_bytes());
        elf[46..48].copy_from_slice(&0u16.to_le_bytes());
        elf[48..50].copy_from_slice(&0u16.to_le_bytes());
        elf[50..52].copy_from_slice(&0u16.to_le_bytes());
        elf
    }

    #[test]
    fn deployment_accepts_all_eight_rv32m_instructions() {
        for funct3 in 0..=7 {
            verify_code(&le_words(&[rv32m_op(funct3), 0]))
                .unwrap_or_else(|error| panic!("RV32M funct3={funct3}: {}", error.message));
        }
    }

    #[test]
    fn sequential_edges_require_an_explicit_terminal_or_mapped_successor() {
        let error = verify_code(&le_words(&[0x13])).unwrap_err();
        assert!(error.message.contains("Continuation"));
        verify_code(&le_words(&[0x13, 0])).unwrap();
        verify_code(&le_words(&[0x13, 0xc0001073])).unwrap();
        for terminal in [0, 0xc0001073] {
            let error = verify_code(&le_words(&[terminal])).unwrap_err();
            assert!(error.message.contains("Entry"));
        }
    }

    #[test]
    fn sectionless_rx_load_still_enforces_isa_policy() {
        let elf = without_section_table(elf_with_code(&le_words(&[rv32m_op(0), 0])));
        let mut policy = policy_for_profile(VmKind::TxPlaneRv32).unwrap();
        verify_deployment(&elf, &policy).expect("sectionless RV32IM remains valid");
        policy.isa_profile = "rv32i".to_owned();
        let error = verify_deployment(&elf, &policy)
            .expect_err("stripping section headers must not bypass the RV32I policy");
        assert!(error.message.contains("non-RV32I"), "{}", error.message);
        let illegal = without_section_table(elf_with_code(&le_words(&[0xffff_ffff])));
        let error = verify_deployment(&illegal, &policy)
            .expect_err("stripping section headers must not hide illegal instructions");
        assert!(error.message.contains("E-ISA-003"), "{}", error.message);
    }

    #[test]
    fn explicit_rv32i_policy_remains_strict() {
        let mut policy = policy_for_profile(VmKind::TxPlaneRv32).unwrap();
        policy.isa_profile = "rv32i".to_owned();
        let error = verify_deployment(&elf_with_code(&le_words(&[rv32m_op(0)])), &policy)
            .expect_err("MUL must remain outside an explicit RV32I policy");
        assert!(error.message.contains("non-RV32I"), "{}", error.message);
    }

    #[test]
    fn rejects_lui_jalr_to_kernel_reserved() {
        // lui t0, 16; jalr x0, t0, 0  → 0x10000 (kcall_handler window)
        let t0 = 5;
        let error = verify_code(&le_words(&[lui(t0, 16), jalr(0, t0, 0)]))
            .expect_err("absolute jalr into kernel reserved must be rejected");
        assert!(
            error.message.contains("E-CFI-003"),
            "unexpected rejection: {}",
            error.message
        );
    }

    #[test]
    fn accepts_auipc_jalr_inside_image() {
        let t0 = 5;
        verify_code(&le_words(&[auipc(t0, 0), jalr(0, t0, 4)]))
            .expect("PIC jalr to an instruction in this image");
    }

    #[test]
    fn accepts_unresolved_jalr_return() {
        let ra = 1;
        verify_code(&le_words(&[jalr(0, ra, 0)])).expect("return jalr is not statically resolved");
    }

    #[test]
    fn rx_mapping_is_scanned_when_sections_hide_control_flow_or_illegal_words() {
        let policy = policy_for_profile(VmKind::TxPlaneRv32).unwrap();
        for hidden in [jal(0, 12), 0xffff_ffff] {
            let mut elf = elf_with_code(&le_words(&[0x0000_0073, 0, 0, hidden]));
            let shoff = le_u32(&elf, 32).unwrap() as usize;
            elf[shoff + 20..shoff + 24].copy_from_slice(&4u32.to_le_bytes());
            let error = verify_deployment(&elf, &policy).unwrap_err();
            assert!(
                error.message.contains(if hidden == 0xffff_ffff {
                    "E-ISA-003"
                } else {
                    "E-CFI-001"
                }),
                "{}",
                error.message
            );
        }
        let mut legal = elf_with_code(&le_words(&[0x0000_0073, 0, 0, jal(0, -12)]));
        let shoff = le_u32(&legal, 32).unwrap() as usize;
        legal[shoff + 20..shoff + 24].copy_from_slice(&4u32.to_le_bytes());
        verify_deployment(&legal, &policy).unwrap();
    }

    fn elf_with_loads(loads: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
        let mut elf = vec![0; ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE * loads.len()];
        elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_HEADER_SIZE as u32).to_le_bytes());
        elf[42..44].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&(loads.len() as u16).to_le_bytes());
        for (index, &(address, memory, flags, bytes)) in loads.iter().enumerate() {
            let ph = ELF_HEADER_SIZE + index * PROGRAM_HEADER_SIZE;
            let offset = elf.len() as u32;
            for (field, value) in [
                (0, PT_LOAD),
                (4, offset),
                (8, address),
                (16, bytes.len() as u32),
                (20, memory),
                (24, flags),
                (28, 1),
            ] {
                elf[ph + field..ph + field + 4].copy_from_slice(&value.to_le_bytes());
            }
            elf.extend_from_slice(bytes);
        }
        elf
    }

    #[test]
    fn sectionless_elf_uses_rx_mapping_and_zero_initialization() {
        let policy = policy_for_profile(VmKind::TxPlaneRv32).unwrap();
        // filesz ends within an instruction, whose last byte is initialized to zero.
        let legal = elf_with_loads(&[(0, 4096, PF_X, &[0x73, 0, 0])]);
        verify_deployment(&legal, &policy).unwrap();
        let hidden = elf_with_loads(&[(0, 8, PF_X, &le_words(&[0x73, jal(0, 12)]))]);
        assert!(
            verify_deployment(&hidden, &policy)
                .unwrap_err()
                .message
                .contains("E-CFI-001")
        );
        let unaligned = elf_with_loads(&[(0, 6, PF_X, &[0x73, 0, 0])]);
        assert!(
            verify_deployment(&unaligned, &policy)
                .unwrap_err()
                .message
                .contains("E-ISA-002")
        );
        // A direct target in zero-initialized memory is not an instruction start.
        let bss_jump = elf_with_loads(&[(0, 4096, PF_X, &jal(0, 4).to_le_bytes())]);
        assert!(
            verify_deployment(&bss_jump, &policy)
                .unwrap_err()
                .message
                .contains("E-CFI-001")
        );
    }

    #[test]
    fn rejects_aggregate_load_budget_and_wrapping_direct_targets() {
        let mut policy = policy_for_profile(VmKind::TxPlaneRv32).unwrap();
        let instruction = 0x0000_8067u32.to_le_bytes(); // terminal return, no fallthrough
        let image = elf_with_loads(&[(0, 4, PF_X, &instruction), (4096, 4, PF_X, &instruction)]);
        policy.max_image_size = 4;
        assert!(
            verify_deployment(&image, &policy)
                .unwrap_err()
                .message
                .contains("E-MEM-005")
        );
        policy.max_image_size = 8;
        verify_deployment(&image, &policy).unwrap();
        let wrapping = elf_with_loads(&[
            (0, 4, PF_X, &jal(0, -8).to_le_bytes()),
            (0xffff_fff8, 4, PF_X, &instruction),
        ]);
        assert!(
            verify_deployment(&wrapping, &policy)
                .unwrap_err()
                .message
                .contains("E-CFI-001")
        );
    }

    #[test]
    fn accepts_published_fib_contract() {
        let package = crate::bpa::read_verified_package(crate::test_fixtures::fib_bundle())
            .expect("source-built Fib BPA must verify");
        let fib = package
            .modules
            .iter()
            .find(|module| module.name == "fib")
            .expect("Fib fixture must contain the fib module");
        verify_deployment(&fib.elf, &policy_for_profile(VmKind::TxPlaneRv32).unwrap())
            .unwrap_or_else(|error| panic!("fib.so must still publish: {}", error.message));
    }

    #[test]
    fn rejects_direct_jal_unaligned_target() {
        let error =
            verify_code(&le_words(&[jal(0, 2)])).expect_err("unaligned jal must be rejected");
        assert!(
            error.message.contains("E-CFI-001"),
            "unexpected rejection: {}",
            error.message
        );
    }
}
