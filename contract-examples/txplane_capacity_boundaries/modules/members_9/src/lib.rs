//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod members_9 {
    #[txplane_runtime::entry(module = members_9)]
    fn run() -> u32 {
        let result = invoke(0) + 1;
        if result != 29 {
            txplane_runtime::fail(0xCB02, b"capacity result mismatch");
        }
        txplane_runtime::println!("capacity members_9 result={}", result);
        result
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
        module = "members_9",
        entries {
            0 => run(),
        }
    );
}
