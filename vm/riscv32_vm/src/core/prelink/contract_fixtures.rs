//! Shared fixtures for SDK contract end-to-end tests.

#[path = "../../../../tests/fixtures/source.rs"]
mod source;

use std::sync::OnceLock;

use super::contract_abi::{self, ContractAbiArgument};
use super::layout::{PrelinkBaseLayout, assign_library_bases};
use super::{FIXED_PRELINK_BASES, LinkPlan, USER_LIB_BASE_0};

pub const FIB_BASE: u32 = USER_LIB_BASE_0;
pub const RUNTIME_BASE: u32 = FIXED_PRELINK_BASES[1];

pub const ENTRY_SYMBOL_WITH_PARAMS: &str = "entry_fib_fib_boot_with_params";

pub const ENTRY_BUNDLE: &str = "txplane_fib_entry.bpa";

pub(crate) fn artifact_bytes(name: &str) -> &'static [u8] {
    static BUNDLE: OnceLock<Vec<u8>> = OnceLock::new();
    static RUNTIME: OnceLock<Vec<u8>> = OnceLock::new();
    static LIBC: OnceLock<Vec<u8>> = OnceLock::new();
    let slot = match name {
        ENTRY_BUNDLE => &BUNDLE,
        "libtxplane_runtime.so" => &RUNTIME,
        "libc.so" => &LIBC,
        _ => panic!("unknown prelink fixture {name}"),
    };
    slot.get_or_init(|| source::build(name))
}

pub(crate) fn read_contract_artifact(name: &str) -> Vec<u8> {
    super::bpa::read_image_from_artifact(artifact_bytes(name))
        .unwrap_or_else(|e| panic!("cannot unpack source-built {name}: {e}"))
}

pub fn fib_libraries_for_layout(layout: PrelinkBaseLayout) -> Vec<(String, Vec<u8>, u64)> {
    let names = [ENTRY_BUNDLE, "libtxplane_runtime.so", "libc.so"];
    let bytes: Vec<Vec<u8>> = names
        .iter()
        .map(|name| read_contract_artifact(name))
        .collect();
    let elves: Vec<_> = bytes
        .iter()
        .map(|blob| {
            super::parse_libraries(vec![("x".to_string(), blob.clone(), 0)]).expect("fixture ELF")
                [0]
            .elf
            .clone()
        })
        .collect();
    let refs: Vec<_> = elves.iter().map(|elf| elf.as_ref()).collect();
    let bases = assign_library_bases(layout, &refs).expect("assign bases");
    names
        .iter()
        .zip(bytes)
        .zip(bases)
        .map(|((name, blob), base)| (name.to_string(), blob, u64::from(base)))
        .collect()
}

pub fn fib_libraries() -> Vec<(String, Vec<u8>, u64)> {
    fib_libraries_for_layout(PrelinkBaseLayout::Fixed)
}

pub fn plan_for(symbol: &str) -> LinkPlan {
    LinkPlan::dynamic(symbol).tolerating_host_symbols()
}

pub fn plan_for_u32_param(symbol: &str, module: &str, function: &str, n: u32) -> LinkPlan {
    let mut args: Vec<ContractAbiArgument> = contract_abi::contract_entry_prefix(module, function)
        .into_iter()
        .collect();
    args.push(ContractAbiArgument::u32_value(2, n));
    plan_for(symbol).with_contract_abi_args(args)
}

pub fn assert_entry_came_from_the_symbol_table(entry_point: u32, runtime_base: u32) {
    assert_ne!(
        entry_point, FIB_BASE,
        "entry fell back to `e_entry` instead of the symbol table"
    );
    assert!(
        (FIB_BASE..runtime_base).contains(&entry_point),
        "entry 0x{entry_point:08X} lies outside the entry bundle image (runtime @ 0x{runtime_base:08X})"
    );
}
