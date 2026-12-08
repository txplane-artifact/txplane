//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_2 {
    #[txplane_runtime::entry(module = leaf_2)]
    fn value() -> u32 {
        2
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_2",
        entries {
            0 => value(),
        }
    );
}
