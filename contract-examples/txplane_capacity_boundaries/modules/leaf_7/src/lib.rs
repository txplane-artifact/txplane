//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod leaf_7 {
    #[txplane_runtime::entry(module = leaf_7)]
    fn value() -> u32 {
        7
    }

    txplane_runtime::txplane_domain_entry!(
        module = "leaf_7",
        entries {
            0 => value(),
        }
    );
}
