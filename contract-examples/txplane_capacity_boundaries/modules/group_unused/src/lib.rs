//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod group_unused {
    // Frozen MemberIndex 2 leaves an address hole when group_root is invoked.
    #[txplane_runtime::entry(module = group_unused)]
    fn run() -> u32 {
        txplane_runtime::println!("capacity UNEXPECTED group_unused");
        99
    }

    txplane_runtime::txplane_domain_entry!(
        module = "group_unused",
        entries { 0 => run(), }
    );
}
