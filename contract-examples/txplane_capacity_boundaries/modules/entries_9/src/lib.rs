//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod entries_9 {
    #[txplane_runtime::entry(module = entries_9)]
    fn run() -> u32 {
        let result = invoke(0);
        if result != 40 {
            txplane_runtime::fail(0xCB02, b"capacity result mismatch");
        }
        txplane_runtime::println!("capacity entries_9 result={}", result);
        result
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_1() -> u32 {
        1
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_2() -> u32 {
        2
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_3() -> u32 {
        3
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_4() -> u32 {
        4
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_5() -> u32 {
        5
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_6() -> u32 {
        6
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_7() -> u32 {
        7
    }

    #[txplane_runtime::entry(module = entries_9)]
    fn spare_8() -> u32 {
        8
    }

    // import_id is the explicit CallImport row in this member's Cargo.toml.
    fn invoke(import_id: u32) -> u32 {
        let mut output = [0u8; 4];
        match txplane_runtime::call::invoke(import_id, &[], &mut output) {
            Ok(4) => u32::from_le_bytes(output),
            _ => txplane_runtime::fail(0xCB01, b"capacity peer call"),
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "entries_9",
        entries {
            0 => run(),
            1 => spare_1(),
            2 => spare_2(),
            3 => spare_3(),
            4 => spare_4(),
            5 => spare_5(),
            6 => spare_6(),
            7 => spare_7(),
            8 => spare_8(),
        }
    );
}
