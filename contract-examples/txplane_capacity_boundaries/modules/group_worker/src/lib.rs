//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod group_worker {
    // A group-only member: consumes one ContractImport but zero external entries.
    #[txplane_runtime::group_export(module = group_worker)]
    pub fn forward(value: u32) -> u32 {
        txplane_runtime::group_call!(group_tail::add_one(value)) + 1
    }
}
