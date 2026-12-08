//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod entry_bank {
    #[txplane_runtime::entry(module = entry_bank)]
    fn value() -> u32 {
        40
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_1() -> u32 {
        1
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_2() -> u32 {
        2
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_3() -> u32 {
        3
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_4() -> u32 {
        4
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_5() -> u32 {
        5
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_6() -> u32 {
        6
    }

    #[txplane_runtime::entry(module = entry_bank)]
    fn spare_7() -> u32 {
        7
    }

    txplane_runtime::txplane_domain_entry!(
        module = "entry_bank",
        entries {
            0 => value(),
            1 => spare_1(),
            2 => spare_2(),
            3 => spare_3(),
            4 => spare_4(),
            5 => spare_5(),
            6 => spare_6(),
            7 => spare_7(),
        }
    );
}
