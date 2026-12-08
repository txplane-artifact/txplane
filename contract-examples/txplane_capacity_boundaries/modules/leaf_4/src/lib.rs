//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_4 {
    #[txplane_runtime::entry(module = leaf_4)]
    fn value() -> u32 {
        4
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_4",
        entries {
            0 => value(),
        }
    );
}
