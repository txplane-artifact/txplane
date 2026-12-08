//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_1 {
    #[txplane_runtime::entry(module = leaf_1)]
    fn value() -> u32 {
        1
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_1",
        entries {
            0 => value(),
        }
    );
}
