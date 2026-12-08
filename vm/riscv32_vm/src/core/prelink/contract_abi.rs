//! The contract ABI v1 boot layout, as the Rust SDK guest actually reads it.
//!
//! This is the authoritative layout, mirrored from
//! `rust-sdk/crates/txplane-runtime/src/abi_guest.rs`. It is what an SDK contract
//! entry requires: the generated wrapper always parses the ABI image and asserts
//! `"entry: ABI parse failed"` if the header is missing, even for an entry that
//! takes no arguments.
//!
//! Two things make up the contract:
//!
//! 1. **Boot info via auxv.** The guest does not walk `sp`; it scans a *fixed*
//!    address, [`SYNTHETIC_AUXV_START`], derived from [`USER_STACK_TOP`] by
//!    `synthetic_auxv_start()`. Entries are `(u32 tag, u32 value)` pairs ending at
//!    a zero tag, and only the `AT_ABI_*` tags matter.
//! 2. **The ABI image**, a self-describing slab at `abi_base`:
//!
//! ```text
//! +0x00  AbiHeaderV1            64 B   magic "ABI1", offsets/sizes of everything below
//! +0x40  region index            6 × 24 B   one row per region kind, empty rows included
//! +0xD0  argument index    count × 32 B
//!        REF_INPUT | VALUE_INPUT | RETURN_VALUE | RETURN_INDEX | WRITEBACK | SCRATCH
//! ```
//!
//! Zero-argument and parameterized shapes are both built here. Input payloads land
//! in `REF_INPUT` / `VALUE_INPUT`; return/writeback/scratch regions are always
//! fully formed because the entry wrapper writes a return descriptor before exiting.
//!
//! [`super::abi`] is a separate linker-diagnostic layout and is not the contract
//! prelinked path; the two are not interchangeable.

use txplane_abi::suite::stable_v1::abi_image;

use crate::core::guest_memory::GuestMemory;
use crate::core::vm_state::VMState;

use super::PrelinkedRunError;

/// `"ABI1"` little-endian.
pub const ABI_V1_MAGIC: u32 = 0x3149_4241;
pub const ABI_V1_VERSION: u32 = 1;
pub const ABI_V1_HEADER_SIZE: u32 = 64;
pub const ABI_V1_REGION_DESCRIPTOR_SIZE: u32 = 24;
pub const ABI_V1_ARGUMENT_DESCRIPTOR_SIZE: u32 = 32;
pub const ABI_V1_WRITEBACK_ENTRY_SIZE: u32 = 12;
pub const ABI_V1_WRITEBACK_COUNT_SIZE: u32 = 4;

const ABI_PASS_MODE_BY_VALUE: u32 = 0;
const ABI_PASS_MODE_BY_IMMUTABLE_REF: u32 = 1;

const ABI_REGION_KIND_REF_INPUT: u32 = 1;
const ABI_REGION_KIND_VALUE_INPUT: u32 = 2;
const ABI_REGION_KIND_RETURN_VALUE: u32 = 3;
const ABI_REGION_KIND_RETURN_INDEX: u32 = 4;
const ABI_REGION_KIND_WRITEBACK: u32 = 5;
const ABI_REGION_KIND_SCRATCH: u32 = 6;

const PERM_READ: u32 = 1;
const PERM_READ_WRITE: u32 = 3;

pub const AT_ABI_BASE: u32 = abi_image::AT_TXPLANE_ABI_BASE as u32;
pub const AT_ABI_SIZE: u32 = abi_image::AT_TXPLANE_ABI_SIZE as u32;
pub const AT_ABI_VERSION: u32 = abi_image::AT_TXPLANE_ABI_VERSION as u32;
pub const AT_ABI_FLAGS: u32 = abi_image::AT_TXPLANE_ABI_FLAGS as u32;

/// Must match `abi_guest::USER_STACK_TOP`; the auxv address derives from it.
pub const USER_STACK_TOP: u32 = 0x77FF_E4C0;
const SYNTHETIC_ENVP_PADDING_WORDS: u32 = 81;
const SYNTHETIC_ARGC_WORDS: u32 = 1;
const SYNTHETIC_ARGV_WORDS: u32 = 2;
const SYNTHETIC_ENVP_NULL_WORDS: u32 = 1;

/// Fixed address the guest scans for boot info, `abi_guest::synthetic_auxv_start()`.
pub const SYNTHETIC_AUXV_START: u32 = USER_STACK_TOP
    + 4 * (SYNTHETIC_ARGC_WORDS
        + SYNTHETIC_ARGV_WORDS
        + SYNTHETIC_ENVP_NULL_WORDS
        + SYNTHETIC_ENVP_PADDING_WORDS);

/// Guest address the ABI image is written to; clear of the library map and stack.
pub const ABI_IMAGE_BASE: u32 = 0x0100_0000;

const RETURN_VALUE_SIZE: u32 = 4096;
const RETURN_INDEX_SIZE: u32 = 8;
const WRITEBACK_CAPACITY: u32 = 8;
const SCRATCH_SIZE: u32 = 4096;
const REGION_ALIGN: u32 = 16;

/// Must match `abi_guest::TYPE_LAYOUT_ID_*`.
pub const TYPE_LAYOUT_ID_U32: u32 = 0x1001;
pub const TYPE_LAYOUT_ID_MODULE_NAME: u32 = 0x1002;
pub const TYPE_LAYOUT_ID_FUNCTION_NAME: u32 = 0x1003;

/// One argument staged in a contract ABI v1 image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractAbiArgument {
    pub argument_index: u32,
    pub pass_mode: u32,
    pub region_kind: u32,
    pub type_layout_id: u32,
    pub payload: Vec<u8>,
}

impl ContractAbiArgument {
    pub fn module_name(name: &str) -> Self {
        Self {
            argument_index: 0,
            pass_mode: ABI_PASS_MODE_BY_IMMUTABLE_REF,
            region_kind: ABI_REGION_KIND_REF_INPUT,
            type_layout_id: TYPE_LAYOUT_ID_MODULE_NAME,
            payload: name.as_bytes().to_vec(),
        }
    }

    pub fn function_name(name: &str) -> Self {
        Self {
            argument_index: 1,
            pass_mode: ABI_PASS_MODE_BY_IMMUTABLE_REF,
            region_kind: ABI_REGION_KIND_REF_INPUT,
            type_layout_id: TYPE_LAYOUT_ID_FUNCTION_NAME,
            payload: name.as_bytes().to_vec(),
        }
    }

    pub fn u32_value(index: u32, value: u32) -> Self {
        Self {
            argument_index: index,
            pass_mode: ABI_PASS_MODE_BY_VALUE,
            region_kind: ABI_REGION_KIND_VALUE_INPUT,
            type_layout_id: TYPE_LAYOUT_ID_U32,
            payload: value.to_le_bytes().to_vec(),
        }
    }
}

/// Prefix every direct contract entry expects before business arguments.
pub fn contract_entry_prefix(module: &str, function: &str) -> [ContractAbiArgument; 2] {
    [
        ContractAbiArgument::module_name(module),
        ContractAbiArgument::function_name(function),
    ]
}

/// Where the ABI image landed, for the auxv entries and for reading results back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractAbiImage {
    pub base: u32,
    pub total_size: u32,
    /// Absolute address of the `RETURN_VALUE` region.
    pub return_value: u32,
    /// Absolute address of the `RETURN_INDEX` region (an `AbiReturnDescriptorV1`).
    pub return_index: u32,
}

impl ContractAbiImage {
    /// `(offset, len)` the guest reported for the primary return value.
    pub fn read_return(&self, memory: &GuestMemory) -> Result<(u32, u32), PrelinkedRunError> {
        let offset = load(memory, self.return_index)?;
        let len = load(memory, self.return_index + 4)?;
        Ok((offset, len))
    }

    /// The primary return bytes the guest wrote, per its own return descriptor.
    pub fn read_return_bytes(&self, memory: &GuestMemory) -> Result<Vec<u8>, PrelinkedRunError> {
        let (offset, len) = self.read_return(memory)?;
        (0..len)
            .map(|i| {
                let addr = self.return_value + offset + i;
                memory.load_byte(addr).map_err(|e| {
                    PrelinkedRunError::Memory(format!("ABI read at 0x{addr:08X}: {e}"))
                })
            })
            .collect()
    }
}

fn load(memory: &GuestMemory, addr: u32) -> Result<u32, PrelinkedRunError> {
    memory
        .load_word(addr)
        .map_err(|e| PrelinkedRunError::Memory(format!("ABI read at 0x{addr:08X}: {e}")))
}

fn store(state: &mut VMState, addr: u32, value: u32) -> Result<(), PrelinkedRunError> {
    state
        .store_word(addr, value)
        .map_err(|e| PrelinkedRunError::Memory(format!("ABI write at 0x{addr:08X}: {e}")))
}

fn store_bytes(state: &mut VMState, addr: u32, bytes: &[u8]) -> Result<(), PrelinkedRunError> {
    state
        .memory
        .write_bytes(addr, bytes)
        .map_err(|e| PrelinkedRunError::Memory(format!("ABI write at 0x{addr:08X}: {e}")))
}

/// One row of the region index.
#[derive(Clone, Copy)]
struct Region {
    kind: u32,
    permissions: u32,
    offset: u32,
    size: u32,
}

fn region_payload_size(args: &[ContractAbiArgument], region_kind: u32) -> u32 {
    args.iter()
        .filter(|arg| arg.region_kind == region_kind)
        .map(|arg| arg.payload.len() as u32)
        .sum()
}

/// Write an ABI v1 image at `base`. Pass an empty slice for a zero-argument entry.
pub fn write_abi_image(
    state: &mut VMState,
    base: u32,
    args: &[ContractAbiArgument],
) -> Result<ContractAbiImage, PrelinkedRunError> {
    write_abi_image_checked(state, base, args, |_, _| Ok(()))
}

pub(super) fn write_abi_image_checked(
    state: &mut VMState,
    base: u32,
    args: &[ContractAbiArgument],
    validate_destination: impl FnOnce(u32, usize) -> Result<(), PrelinkedRunError>,
) -> Result<ContractAbiImage, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::write_abi_image")
        .map_err(PrelinkedRunError::Memory)?;
    let argument_count = u32::try_from(args.len())
        .map_err(|_| PrelinkedRunError::Memory("too many ABI arguments".into()))?;

    let region_index_offset = ABI_V1_HEADER_SIZE;
    let argument_index_offset = region_index_offset + 6 * ABI_V1_REGION_DESCRIPTOR_SIZE;
    let writeback_size =
        ABI_V1_WRITEBACK_COUNT_SIZE + WRITEBACK_CAPACITY * ABI_V1_WRITEBACK_ENTRY_SIZE;
    let ref_input_size = region_payload_size(args, ABI_REGION_KIND_REF_INPUT);
    let value_input_size = region_payload_size(args, ABI_REGION_KIND_VALUE_INPUT);

    let mut cursor = align_up(
        argument_index_offset + argument_count * ABI_V1_ARGUMENT_DESCRIPTOR_SIZE,
        REGION_ALIGN,
    );
    let mut regions = Vec::with_capacity(6);
    for (kind, permissions, size) in [
        (ABI_REGION_KIND_REF_INPUT, PERM_READ, ref_input_size),
        (ABI_REGION_KIND_VALUE_INPUT, PERM_READ, value_input_size),
        (
            ABI_REGION_KIND_RETURN_VALUE,
            PERM_READ_WRITE,
            RETURN_VALUE_SIZE,
        ),
        (
            ABI_REGION_KIND_RETURN_INDEX,
            PERM_READ_WRITE,
            RETURN_INDEX_SIZE,
        ),
        (ABI_REGION_KIND_WRITEBACK, PERM_READ_WRITE, writeback_size),
        (ABI_REGION_KIND_SCRATCH, PERM_READ_WRITE, SCRATCH_SIZE),
    ] {
        regions.push(Region {
            kind,
            permissions,
            offset: cursor,
            size,
        });
        cursor = align_up(cursor + size, REGION_ALIGN);
    }
    let total_size = cursor;
    validate_destination(base, total_size as usize)?;

    let region_offset = |kind: u32| {
        regions
            .iter()
            .find(|r| r.kind == kind)
            .map(|r| r.offset)
            .expect("every region kind is present")
    };

    let header = [
        ABI_V1_MAGIC,
        ABI_V1_VERSION,
        ABI_V1_HEADER_SIZE,
        0, // reserved0
        region_index_offset,
        ABI_V1_REGION_DESCRIPTOR_SIZE,
        regions.len() as u32,
        argument_index_offset,
        ABI_V1_ARGUMENT_DESCRIPTOR_SIZE,
        argument_count,
        region_offset(ABI_REGION_KIND_RETURN_INDEX),
        total_size,
        region_offset(ABI_REGION_KIND_WRITEBACK),
        ABI_V1_WRITEBACK_ENTRY_SIZE,
        WRITEBACK_CAPACITY,
        0, // reserved1
    ];
    for (i, word) in header.iter().enumerate() {
        store(state, base + (i as u32) * 4, *word)?;
    }

    for (i, region) in regions.iter().enumerate() {
        let at = base + region_index_offset + (i as u32) * ABI_V1_REGION_DESCRIPTOR_SIZE;
        for (j, word) in [
            region.kind,
            region.permissions,
            region.offset,
            region.size,
            REGION_ALIGN,
            0, // flags
        ]
        .iter()
        .enumerate()
        {
            store(state, at + (j as u32) * 4, *word)?;
        }
    }

    let mut ref_cursor = 0u32;
    let mut value_cursor = 0u32;
    for (index, arg) in args.iter().enumerate() {
        let region_relative_offset = match arg.region_kind {
            ABI_REGION_KIND_REF_INPUT => {
                let offset = ref_cursor;
                ref_cursor = ref_cursor.saturating_add(arg.payload.len() as u32);
                offset
            }
            ABI_REGION_KIND_VALUE_INPUT => {
                let offset = value_cursor;
                value_cursor = value_cursor.saturating_add(arg.payload.len() as u32);
                offset
            }
            other => {
                return Err(PrelinkedRunError::Memory(format!(
                    "unsupported ABI input region kind {other}"
                )));
            }
        };

        let descriptor_base =
            base + argument_index_offset + (index as u32) * ABI_V1_ARGUMENT_DESCRIPTOR_SIZE;
        for (j, word) in [
            arg.argument_index,
            arg.pass_mode,
            arg.region_kind,
            arg.type_layout_id,
            region_relative_offset,
            arg.payload.len() as u32,
            0, // flags
            0, // reserved
        ]
        .iter()
        .enumerate()
        {
            store(state, descriptor_base + (j as u32) * 4, *word)?;
        }

        if !arg.payload.is_empty() {
            let payload_base = base + region_offset(arg.region_kind) + region_relative_offset;
            store_bytes(state, payload_base, &arg.payload)?;
        }
    }

    Ok(ContractAbiImage {
        base,
        total_size,
        return_value: base + region_offset(ABI_REGION_KIND_RETURN_VALUE),
        return_index: base + region_offset(ABI_REGION_KIND_RETURN_INDEX),
    })
}

/// Build the musl-shaped boot stack and the synthetic auxv, returning the initial `sp`.
///
/// The guest reads the auxv from [`SYNTHETIC_AUXV_START`], not from `sp`, so the
/// padding words between the two must be laid out exactly.
pub fn build_boot_stack(
    state: &mut VMState,
    image: &ContractAbiImage,
) -> Result<u32, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::build_boot_stack")
        .map_err(PrelinkedRunError::Memory)?;
    let sp = USER_STACK_TOP;

    // argc, argv[0], argv NULL, envp NULL, then the padding the guest skips over.
    let head_words = SYNTHETIC_ARGC_WORDS
        + SYNTHETIC_ARGV_WORDS
        + SYNTHETIC_ENVP_NULL_WORDS
        + SYNTHETIC_ENVP_PADDING_WORDS;
    for i in 0..head_words {
        store(state, sp + i * 4, 0)?;
    }

    let auxv = [
        (AT_ABI_BASE, image.base),
        (AT_ABI_SIZE, image.total_size),
        (AT_ABI_VERSION, ABI_V1_VERSION),
        (AT_ABI_FLAGS, 0),
        (0, 0), // AT_NULL
    ];
    for (i, (tag, value)) in auxv.iter().enumerate() {
        let at = SYNTHETIC_AUXV_START + (i as u32) * 8;
        store(state, at, *tag)?;
        store(state, at + 4, *value)?;
    }

    Ok(sp)
}

fn align_up(value: u32, align: u32) -> u32 {
    value.div_ceil(align) * align
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> VMState {
        VMState::new(1usize << 32)
    }

    #[test]
    fn auxv_lands_where_the_guest_scans() {
        // `synthetic_auxv_start(USER_STACK_TOP)` in abi_guest.rs.
        assert_eq!(SYNTHETIC_AUXV_START, USER_STACK_TOP + 4 * 85);
        assert_eq!(SYNTHETIC_AUXV_START, 0x77FF_E614);
    }

    #[test]
    fn header_describes_the_image_the_guest_expects() {
        let mut state = state();
        let image = write_abi_image(&mut state, ABI_IMAGE_BASE, &[]).unwrap();

        let field = |i: u32| state.load_word(ABI_IMAGE_BASE + i * 4).unwrap();
        assert_eq!(field(0), ABI_V1_MAGIC);
        assert_eq!(field(1), ABI_V1_VERSION);
        assert_eq!(field(2), ABI_V1_HEADER_SIZE);
        assert_eq!(field(5), ABI_V1_REGION_DESCRIPTOR_SIZE);
        assert_eq!(field(6), 6, "all six region rows are present");
        assert_eq!(field(8), ABI_V1_ARGUMENT_DESCRIPTOR_SIZE);
        assert_eq!(field(9), 0, "zero-argument image");
        assert_eq!(field(13), ABI_V1_WRITEBACK_ENTRY_SIZE);
        assert_eq!(image.total_size, field(11));
    }

    #[test]
    fn every_region_kind_has_a_row() {
        let mut state = state();
        write_abi_image(&mut state, ABI_IMAGE_BASE, &[]).unwrap();

        let index = ABI_IMAGE_BASE + ABI_V1_HEADER_SIZE;
        let kinds: Vec<u32> = (0..6)
            .map(|i| {
                state
                    .load_word(index + i * ABI_V1_REGION_DESCRIPTOR_SIZE)
                    .unwrap()
            })
            .collect();
        assert_eq!(kinds, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn regions_do_not_overlap_and_stay_inside_the_image() {
        let mut state = state();
        let image = write_abi_image(&mut state, ABI_IMAGE_BASE, &[]).unwrap();

        let index = ABI_IMAGE_BASE + ABI_V1_HEADER_SIZE;
        let mut end = ABI_V1_HEADER_SIZE + 6 * ABI_V1_REGION_DESCRIPTOR_SIZE;
        for i in 0..6 {
            let row = index + i * ABI_V1_REGION_DESCRIPTOR_SIZE;
            let offset = state.load_word(row + 8).unwrap();
            let size = state.load_word(row + 12).unwrap();
            assert!(offset >= end, "region {i} overlaps the previous one");
            end = offset + size;
            assert!(end <= image.total_size, "region {i} runs past the image");
        }
    }

    #[test]
    fn boot_stack_publishes_the_image_through_auxv() {
        let mut state = state();
        let image = write_abi_image(&mut state, ABI_IMAGE_BASE, &[]).unwrap();

        let sp = build_boot_stack(&mut state, &image).unwrap();

        assert_eq!(sp, USER_STACK_TOP);
        // These are the published RV32 words consumed by existing contract ELFs.
        let expected = [
            0x5000,
            image.base,
            0x5001,
            image.total_size,
            0x5002,
            ABI_V1_VERSION,
            0x5003,
            0,
            0,
            0,
        ];
        for (i, word) in expected.into_iter().enumerate() {
            assert_eq!(
                state
                    .load_word(SYNTHETIC_AUXV_START + i as u32 * 4)
                    .unwrap(),
                word
            );
        }
    }
}
