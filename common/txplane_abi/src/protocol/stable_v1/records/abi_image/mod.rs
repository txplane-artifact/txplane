//! Frozen ABI Image V1 wire and synthetic guest-entry metadata.

use core::mem::size_of;

pub const ABI_V1_MAGIC: u32 = 0x3149_4241;
pub const ABI_V1_VERSION: u32 = 1;
pub const ABI_V1_HEADER_SIZE: u32 = 64;
pub const ABI_V1_REGION_DESCRIPTOR_SIZE: u32 = 24;
pub const ABI_V1_ARGUMENT_DESCRIPTOR_SIZE: u32 = 32;
pub const ABI_V1_RETURN_DESCRIPTOR_SIZE: u32 = 8;
pub const ABI_V1_WRITEBACK_ENTRY_SIZE: u32 = 12;
pub const ABI_V1_WRITEBACK_COUNT_SIZE: u32 = 4;

pub const ABI_PASS_MODE_BY_VALUE: u32 = 0;
pub const ABI_PASS_MODE_BY_IMMUTABLE_REF: u32 = 1;
pub const ABI_PASS_MODE_BY_MUTABLE_REF: u32 = 2;

pub const ABI_REGION_KIND_REF_INPUT: u32 = 1;
pub const ABI_REGION_KIND_VALUE_INPUT: u32 = 2;
pub const ABI_REGION_KIND_RETURN_VALUE: u32 = 3;
pub const ABI_REGION_KIND_RETURN_INDEX: u32 = 4;
pub const ABI_REGION_KIND_WRITEBACK: u32 = 5;
pub const ABI_REGION_KIND_SCRATCH: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbiBootInfoV1 {
    pub abi_base: u32,
    pub abi_size: u32,
    pub abi_version: u32,
    pub abi_boot_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiHeaderV1 {
    pub magic: u32,
    pub version: u32,
    pub header_size: u32,
    pub reserved0: u32,
    pub region_index_offset: u32,
    pub region_index_entry_size: u32,
    pub region_index_count: u32,
    pub argument_index_offset: u32,
    pub argument_index_entry_size: u32,
    pub argument_count: u32,
    pub return_index_offset: u32,
    pub payload_total_size: u32,
    pub writeback_region_offset: u32,
    pub writeback_entry_size: u32,
    pub writeback_capacity: u32,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiRegionDescriptorV1 {
    pub kind: u32,
    pub permissions: u32,
    pub region_offset: u32,
    pub region_size: u32,
    pub alignment: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiArgumentDescriptorV1 {
    pub argument_index: u32,
    pub pass_mode: u32,
    pub region_kind: u32,
    pub type_layout_id: u32,
    pub region_relative_offset: u32,
    pub byte_len: u32,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiReturnDescriptorV1 {
    pub return_region_relative_offset: u32,
    pub byte_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiWritebackEntryV1 {
    pub argument_index: u32,
    pub writeback_region_relative_offset: u32,
    pub byte_len: u32,
}

const _: [(); ABI_V1_HEADER_SIZE as usize] = [(); size_of::<AbiHeaderV1>()];
const _: [(); ABI_V1_REGION_DESCRIPTOR_SIZE as usize] = [(); size_of::<AbiRegionDescriptorV1>()];
const _: [(); ABI_V1_ARGUMENT_DESCRIPTOR_SIZE as usize] =
    [(); size_of::<AbiArgumentDescriptorV1>()];
const _: [(); ABI_V1_RETURN_DESCRIPTOR_SIZE as usize] = [(); size_of::<AbiReturnDescriptorV1>()];
const _: [(); 16] = [(); size_of::<AbiBootInfoV1>()];
const _: [(); ABI_V1_WRITEBACK_ENTRY_SIZE as usize] = [(); size_of::<AbiWritebackEntryV1>()];

pub mod abi_probe_flags {
    pub const ABI_PROBE_FLAG_KIND_PURE: u32 = 1 << 0;
    pub const ABI_PROBE_FLAG_KIND_IMMUTABLE: u32 = 1 << 1;
    pub const ABI_PROBE_FLAG_KIND_MUTABLE: u32 = 1 << 2;
    pub const ABI_PROBE_FLAG_KIND_RECEIVING: u32 = 1 << 3;

    pub const ABI_PROBE_FLAG_WRITE_OUTPUT: u32 = 1 << 8;
    pub const ABI_PROBE_FLAG_MUTATE_MUT_REF: u32 = 1 << 9;
    pub const ABI_PROBE_FLAG_TRY_WRITE_REF: u32 = 1 << 10;
    pub const ABI_PROBE_FLAG_TRY_WRITE_CODE: u32 = 1 << 11;
}

pub const USER_STACK_TOP: u32 = 0x77FF_E4C0;
pub const SYNTHETIC_ENVP_PADDING_WORDS: u32 = 81;
pub const AT_TXPLANE_ABI_BASE: usize = 0x5000;
pub const AT_TXPLANE_ABI_SIZE: usize = 0x5001;
pub const AT_TXPLANE_ABI_VERSION: usize = 0x5002;
pub const AT_TXPLANE_ABI_FLAGS: usize = 0x5003;

const STACK_WORD_SIZE: u32 = 4;
const SYNTHETIC_ARGC_WORDS: u32 = 1;
const SYNTHETIC_ARGV_WORDS: u32 = 2;
const SYNTHETIC_ENVP_NULL_WORDS: u32 = 1;

#[inline(always)]
pub const fn synthetic_auxv_start(user_stack_top: u32) -> u32 {
    user_stack_top
        + STACK_WORD_SIZE
            * (SYNTHETIC_ARGC_WORDS
                + SYNTHETIC_ARGV_WORDS
                + SYNTHETIC_ENVP_NULL_WORDS
                + SYNTHETIC_ENVP_PADDING_WORDS)
}
