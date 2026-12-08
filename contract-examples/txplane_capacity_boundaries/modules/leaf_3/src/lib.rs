//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_3 {
    #[txplane_runtime::entry(module = leaf_3)]
    fn value() -> u32 {
        3
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_3",
        entries {
            0 => value(),
        }
    );
}
