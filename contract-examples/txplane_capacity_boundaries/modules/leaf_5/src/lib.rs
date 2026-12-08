//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_5 {
    #[txplane_runtime::entry(module = leaf_5)]
    fn value() -> u32 {
        5
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_5",
        entries {
            0 => value(),
        }
    );
}
