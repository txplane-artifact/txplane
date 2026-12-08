//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_6 {
    #[txplane_runtime::entry(module = leaf_6)]
    fn value() -> u32 {
        6
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_6",
        entries {
            0 => value(),
        }
    );
}
