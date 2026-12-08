//! TxPlane contract guest boot ABI v1: layout, auxv, load_arguments, return / writeback.

#![allow(dead_code)]

use core::mem::offset_of;

use crate::{gr_assert, gr_assert_eq};

use crate::option::{self, Option};
use crate::vector::Vec;

// Keep the public `txplane_runtime::abi_guest::*` surface used by generated
// entry adapters, but obtain every wire constant and repr(C) type from the
// shared ABI crate. The SDK must not carry a second wire definition.
pub use txplane_abi::suite::stable_v1::abi_image::abi_probe_flags::*;
pub use txplane_abi::suite::stable_v1::abi_image::*;
pub use txplane_abi::suite::stable_v1::abi_image::{
    synthetic_auxv_start, AT_TXPLANE_ABI_BASE, AT_TXPLANE_ABI_FLAGS, AT_TXPLANE_ABI_SIZE, AT_TXPLANE_ABI_VERSION,
    SYNTHETIC_ENVP_PADDING_WORDS, USER_STACK_TOP,
};

/// Fixed ABI pool indices (routing slots at 0/1; business args start at 2).
pub const ABI_POOL_INDEX_MODULE: u32 = 0;
pub const ABI_POOL_INDEX_FUNCTION: u32 = 1;
pub const ABI_POOL_INDEX_BUSINESS_BASE: u32 = 2;

// =============================================================================
// Guest runtime: auxv, load_arguments, return / writeback
// =============================================================================

// Keep these values aligned with the ABI layout probe in the RV32 VM.
pub const TYPE_LAYOUT_ID_U32: u32 = 0x1001;
pub const TYPE_LAYOUT_ID_MODULE_NAME: u32 = 0x1002;
pub const TYPE_LAYOUT_ID_FUNCTION_NAME: u32 = 0x1003;

pub struct ParsedAbi {
    pub base: u32,
    pub header: AbiHeaderV1,
}

/// Return type of [`parse_args_from_auxv`] (shared with `std::abi_guest` / `move_stdlib.json`).
pub struct ParsedContractArgs {
    pub module_name: Vec<u8>,
    pub function_name: Vec<u8>,
    pub parsed: ParsedAbi,
    pub rest: Vec<(AbiArgumentDescriptorV1, Vec<u8>)>,
}

#[inline]
fn read_u32(addr: u32) -> u32 {
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}

#[inline]
fn write_u32(addr: u32, value: u32) {
    unsafe { core::ptr::write_unaligned(addr as *mut u32, value) }
}

#[inline]
fn read_struct<T: Copy>(addr: u32) -> T {
    unsafe { core::ptr::read_unaligned(addr as *const T) }
}

fn write_bytes(addr: u32, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        unsafe { core::ptr::write_volatile((addr + i as u32) as *mut u8, *b) };
    }
}

#[inline]
pub fn current_frame_id() -> u32 {
    let frame_id: u32;
    unsafe {
        core::arch::asm!(
            "mv {frame_id}, x27",
            frame_id = lateout(reg) frame_id,
            options(nostack, preserves_flags)
        );
    }
    frame_id
}

#[inline]
pub fn current_active_abi_base() -> u32 {
    let boot = read_boot_info_from_auxv();
    let abi_base: u32;
    unsafe {
        core::arch::asm!(
            "mv {out}, x26",
            out = out(reg) abi_base,
            options(nostack, preserves_flags)
        );
    }
    let abi_end = boot.abi_base.saturating_add(boot.abi_size);
    let abi_base_in_pool =
        abi_base >= boot.abi_base && abi_base <= abi_end.saturating_sub(ABI_V1_HEADER_SIZE);
    if abi_base_in_pool && read_u32(abi_base) == ABI_V1_MAGIC {
        return abi_base;
    }
    boot.abi_base
}

pub fn read_boot_info_from_auxv() -> AbiBootInfoV1 {
    let mut boot = AbiBootInfoV1 {
        abi_base: 0,
        abi_size: 0,
        abi_version: 0,
        abi_boot_flags: 0,
    };
    let mut auxv = synthetic_auxv_start(USER_STACK_TOP);
    loop {
        let kind = read_u32(auxv) as usize;
        let value = read_u32(auxv + 4);
        if kind == 0 {
            break;
        }
        match kind {
            AT_TXPLANE_ABI_BASE => boot.abi_base = value,
            AT_TXPLANE_ABI_SIZE => boot.abi_size = value,
            AT_TXPLANE_ABI_VERSION => boot.abi_version = value,
            AT_TXPLANE_ABI_FLAGS => boot.abi_boot_flags = value,
            _ => {}
        }
        auxv += 8;
    }
    boot
}

fn parse_abi_header_v1(abi_base: u32) -> Option<AbiHeaderV1> {
    let header = read_struct::<AbiHeaderV1>(abi_base);
    if header.magic == 0 {
        return option::none();
    }
    gr_assert_eq!(header.magic, ABI_V1_MAGIC, "Unsupported ABI magic");
    gr_assert_eq!(header.version, ABI_V1_VERSION, "Unsupported ABI version");
    gr_assert_eq!(
        header.header_size,
        ABI_V1_HEADER_SIZE,
        "ABI header_size mismatch"
    );
    gr_assert_eq!(
        header.region_index_entry_size,
        ABI_V1_REGION_DESCRIPTOR_SIZE,
        "ABI region_index_entry_size mismatch"
    );
    gr_assert_eq!(
        header.argument_index_entry_size,
        ABI_V1_ARGUMENT_DESCRIPTOR_SIZE,
        "ABI argument_index_entry_size mismatch"
    );
    option::some(header)
}

pub fn try_parse_parsed_abi_at(abi_base: u32) -> Option<ParsedAbi> {
    if abi_base == 0 {
        return option::none();
    }
    let header_opt = parse_abi_header_v1(abi_base);
    if header_opt.vec.is_empty() {
        return option::none();
    }
    let header = header_opt.get_with_default(AbiHeaderV1::default());
    option::some(ParsedAbi {
        base: abi_base,
        header,
    })
}

pub fn try_parse_parsed_abi(boot: &AbiBootInfoV1) -> Option<ParsedAbi> {
    try_parse_parsed_abi_at(boot.abi_base)
}

/// First arg is the module name (`TYPE_LAYOUT_ID_MODULE_NAME`), second is the function name
/// (`TYPE_LAYOUT_ID_FUNCTION_NAME`), and remaining args are business parameters; does **not** change
/// each descriptor's `argument_index` (Host contract: reuse as-is on writeback).
pub fn split_module_function_entry_args(
    abi_args: &[(AbiArgumentDescriptorV1, Vec<u8>)],
) -> (Vec<u8>, Vec<u8>, Vec<(AbiArgumentDescriptorV1, Vec<u8>)>) {
    gr_assert!(
        abi_args.len() >= 2,
        "probe: need module name, function name, then call args"
    );
    let (d0, module_bytes) = &abi_args[0];
    let (d1, function_bytes) = &abi_args[1];
    gr_assert_eq!(
        d0.type_layout_id,
        TYPE_LAYOUT_ID_MODULE_NAME,
        "arg0: expected module name slot"
    );
    gr_assert_eq!(
        d1.type_layout_id,
        TYPE_LAYOUT_ID_FUNCTION_NAME,
        "arg1: expected function name slot"
    );
    let mut rest: Vec<(AbiArgumentDescriptorV1, Vec<u8>)> = Vec::with_capacity(abi_args.len() - 2);
    let mut j = 2usize;
    while j < abi_args.len() {
        let (d, pl) = &abi_args[j];
        rest.push((*d, pl.clone()));
        j += 1;
    }
    (module_bytes.clone(), function_bytes.clone(), rest)
}

fn find_region_descriptor(
    abi_base: u32,
    h: &AbiHeaderV1,
    region_kind: u32,
) -> Option<AbiRegionDescriptorV1> {
    let region_index_base = abi_base.wrapping_add(h.region_index_offset);
    for i in 0u32..h.region_index_count {
        let base = region_index_base.wrapping_add(i.wrapping_mul(h.region_index_entry_size));
        let desc = read_struct::<AbiRegionDescriptorV1>(base);
        if desc.kind == region_kind {
            return option::some(desc);
        }
    }
    option::none()
}

fn arg_descriptor(abi_base: u32, h: &AbiHeaderV1, index: u32) -> Option<AbiArgumentDescriptorV1> {
    if index >= h.argument_count {
        return option::none();
    }
    let base = abi_base
        .wrapping_add(h.argument_index_offset)
        .wrapping_add(index.wrapping_mul(h.argument_index_entry_size));
    option::some(read_struct::<AbiArgumentDescriptorV1>(base))
}

fn read_payload_at_descriptor(
    abi_base: u32,
    h: &AbiHeaderV1,
    d: &AbiArgumentDescriptorV1,
) -> Vec<u8> {
    let region_opt = find_region_descriptor(abi_base, h, d.region_kind);
    if region_opt.vec.is_empty() {
        return Vec::new();
    };
    let region = region_opt.get_with_default(AbiRegionDescriptorV1::default());
    let region_base = abi_base.wrapping_add(region.region_offset);
    let addr = region_base.wrapping_add(d.region_relative_offset);
    if d.region_relative_offset.saturating_add(d.byte_len) > region.region_size {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(d.byte_len as usize);
    let word_len = (d.byte_len as usize).div_ceil(4);
    for i in 0..word_len {
        let word = read_u32(addr + (i as u32) * 4).to_le_bytes();
        for b in word {
            if out.len() < d.byte_len as usize {
                out.push(b);
            }
        }
    }
    out
}

pub fn load_abi_arguments(parsed: &ParsedAbi) -> Vec<(AbiArgumentDescriptorV1, Vec<u8>)> {
    let mut out = Vec::with_capacity(parsed.header.argument_count as usize);
    for i in 0u32..parsed.header.argument_count {
        let desc = arg_descriptor(parsed.base, &parsed.header, i).extract();
        let bytes = read_payload_at_descriptor(parsed.base, &parsed.header, &desc);
        out.push((desc, bytes));
    }
    out
}

pub fn assert_pass_mode_region(desc: &AbiArgumentDescriptorV1) {
    match desc.pass_mode {
        ABI_PASS_MODE_BY_VALUE => {
            gr_assert_eq!(
                desc.region_kind,
                ABI_REGION_KIND_VALUE_INPUT,
                "ByValue region mismatch"
            );
        }
        ABI_PASS_MODE_BY_IMMUTABLE_REF => {
            gr_assert_eq!(
                desc.region_kind,
                ABI_REGION_KIND_REF_INPUT,
                "ByRef region mismatch"
            );
        }
        ABI_PASS_MODE_BY_MUTABLE_REF => {
            gr_assert_eq!(
                desc.region_kind,
                ABI_REGION_KIND_REF_INPUT,
                "ByMut uses ref_input (read-only snapshot)"
            );
        }
        _ => gr_assert!(false, "Unknown ABI pass mode"),
    }
}

/// Raw `&[u8]` / `[u8]` entry parameters (`read_payload_at_descriptor`-style): same contract as
/// `abi_probe` manual parsing — validate `pass_mode` ↔ `region_kind`, then allow either
/// **BY_VALUE + VALUE_INPUT** (Move `vector<u8>`) or **BY_IMMUTABLE_REF + REF_INPUT** (Move
/// `&vector<u8>`). Host `build_rust_args` chooses the latter for reference-typed Move params.
pub fn assert_pass_mode_for_slice_u8(desc: &AbiArgumentDescriptorV1) {
    assert_pass_mode_region(desc);
    gr_assert!(
        desc.pass_mode == ABI_PASS_MODE_BY_VALUE
            || desc.pass_mode == ABI_PASS_MODE_BY_IMMUTABLE_REF,
        "slice &[u8]: pass_mode must be ByValue or ByImmRef",
    );
}

fn region_base_addr(abi_base: u32, h: &AbiHeaderV1, region_kind: u32) -> Option<u32> {
    find_region_descriptor(abi_base, h, region_kind)
        .map(|desc| abi_base.wrapping_add(desc.region_offset))
}

pub fn write_return_descriptor(abi_base: u32, h: &AbiHeaderV1, return_bytes: &[u8]) {
    let return_value_base = region_base_addr(abi_base, h, ABI_REGION_KIND_RETURN_VALUE).extract();
    let return_index_base = region_base_addr(abi_base, h, ABI_REGION_KIND_RETURN_INDEX).extract();
    write_bytes(return_value_base, return_bytes);
    write_u32(
        return_index_base + offset_of!(AbiReturnDescriptorV1, return_region_relative_offset) as u32,
        0,
    );
    write_u32(
        return_index_base + offset_of!(AbiReturnDescriptorV1, byte_len) as u32,
        return_bytes.len() as u32,
    );
}

fn writeback_payload_base_offset(h: &AbiHeaderV1) -> u32 {
    gr_assert_eq!(
        h.writeback_entry_size,
        ABI_V1_WRITEBACK_ENTRY_SIZE,
        "ABI writeback_entry_size mismatch"
    );
    ABI_V1_WRITEBACK_COUNT_SIZE
        .saturating_add(h.writeback_capacity.wrapping_mul(h.writeback_entry_size))
}

fn read_writeback_entry_byte_len(abi_base: u32, h: &AbiHeaderV1, index: u32) -> u32 {
    let count_addr = abi_base.wrapping_add(h.writeback_region_offset);
    let entries_start = count_addr.wrapping_add(ABI_V1_WRITEBACK_COUNT_SIZE);
    let entry_addr = entries_start.wrapping_add(index.wrapping_mul(h.writeback_entry_size));
    read_u32(entry_addr.wrapping_add(offset_of!(AbiWritebackEntryV1, byte_len) as u32))
}

/// Byte offset within the writeback region for the next payload (after count + entry table).
fn next_writeback_payload_offset(parsed: &ParsedAbi) -> u32 {
    let h = &parsed.header;
    let base = writeback_payload_base_offset(h);
    let count_addr = parsed.base.wrapping_add(h.writeback_region_offset);
    let count = read_u32(count_addr);
    let mut off = base;
    let mut i = 0u32;
    while i < count {
        off = off.saturating_add(read_writeback_entry_byte_len(parsed.base, h, i));
        i += 1;
    }
    off
}

fn append_writeback_entry(
    abi_base: u32,
    h: &AbiHeaderV1,
    argument_index: u32,
    payload_offset: u32,
    byte_len: u32,
) {
    gr_assert!(
        h.writeback_capacity > 0,
        "ABI writeback_capacity is zero; host must reserve WRITEBACK slab for mutable-ref writeback"
    );
    let count_addr = abi_base.wrapping_add(h.writeback_region_offset);
    let count = read_u32(count_addr);
    gr_assert!(count < h.writeback_capacity, "ABI writeback table overflow");
    let entry_addr = count_addr
        .wrapping_add(ABI_V1_WRITEBACK_COUNT_SIZE)
        .wrapping_add(count.wrapping_mul(h.writeback_entry_size));
    write_u32(
        entry_addr + offset_of!(AbiWritebackEntryV1, argument_index) as u32,
        argument_index,
    );
    write_u32(
        entry_addr + offset_of!(AbiWritebackEntryV1, writeback_region_relative_offset) as u32,
        payload_offset,
    );
    write_u32(
        entry_addr + offset_of!(AbiWritebackEntryV1, byte_len) as u32,
        byte_len,
    );
    write_u32(count_addr, count + 1);
}

/// Append one writeback segment (supports multiple mutable refs per entry function).
pub fn append_writeback_payload(
    parsed: &ParsedAbi,
    source_desc: &AbiArgumentDescriptorV1,
    payload: &[u8],
) {
    let wb_region =
        find_region_descriptor(parsed.base, &parsed.header, ABI_REGION_KIND_WRITEBACK).extract();
    let wb_base = parsed.base.wrapping_add(wb_region.region_offset);
    let payload_offset = next_writeback_payload_offset(parsed);
    gr_assert!(
        payload_offset.saturating_add(payload.len() as u32) <= wb_region.region_size,
        "writeback payload exceeds writeback region"
    );
    write_bytes(wb_base.wrapping_add(payload_offset), payload);
    append_writeback_entry(
        parsed.base,
        &parsed.header,
        source_desc.argument_index,
        payload_offset,
        payload.len() as u32,
    );
}

pub fn write_single_writeback_payload(
    parsed: &ParsedAbi,
    source_desc: &AbiArgumentDescriptorV1,
    payload: &[u8],
) {
    append_writeback_payload(parsed, source_desc, payload);
}

pub fn decode_u32_payload(bytes: &[u8]) -> u32 {
    gr_assert_eq!(bytes.len(), 4, "u32 payload length mismatch");
    u32::from_le_bytes(bytes.try_into().expect("u32 payload"))
}

pub fn decode_u64_payload(bytes: &[u8]) -> u64 {
    gr_assert_eq!(bytes.len(), 8, "u64 payload length mismatch");
    u64::from_le_bytes(bytes.try_into().expect("u64 payload"))
}

pub fn parse_args_from_auxv() -> Option<ParsedContractArgs> {
    let boot = read_boot_info_from_auxv();
    if boot.abi_base == 0 {
        return option::none();
    }
    let parsed = try_parse_parsed_abi(&boot).extract();
    let abi_args = load_abi_arguments(&parsed);
    let (module_name, function_name, rest) = split_module_function_entry_args(&abi_args);
    option::some(ParsedContractArgs {
        module_name,
        function_name,
        parsed,
        rest,
    })
}

// Typed ordinary-value encoding shared with transaction builders.
pub use txplane_abi::suite::stable_v1::entry_abi::{encode_vector_u32, vector_u32_encoded_len, VectorU32View, VECTOR_U32_MAX_ELEMENTS};
