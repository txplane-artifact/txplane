//! Independent constant-product AMM A, with its own bound liquidity pool.
#![no_std]
#![no_main]
mod app_flash_dex_a {
    include!("../../../dex.rs");
    #[txplane_runtime::entry(module=app_flash_dex_a)]
    pub fn run(value: u32) -> u32 {
        swap(value, false)
    }
    #[txplane_runtime::entry(module=app_flash_dex_a)]
    pub fn inspect(_: u32) -> u32 {
        0
    }
    txplane_runtime::txplane_domain_entry!(module="app_flash_dex_a",entries {
        0=>run {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
        1=>inspect {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
    });
}
