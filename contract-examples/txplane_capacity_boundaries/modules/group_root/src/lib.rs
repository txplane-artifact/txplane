//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod group_root {
    #[txplane_runtime::entry(module = group_root)]
    fn run() -> u32 {
        let group = txplane_runtime::group_call!(group_worker::forward(40));
        let result = group + invoke_leaf();
        if result != 43 {
            txplane_runtime::fail(0xCB02, b"capacity group result");
        }
        txplane_runtime::println!("capacity group_root result={}", result);
        result
    }

    // CallImport 0 targets leaf_1::value in a different domain.
    fn invoke_leaf() -> u32 {
        let mut output = [0u8; 4];
        match txplane_runtime::call::invoke(0, &[], &mut output) {
            Ok(4) => u32::from_le_bytes(output),
            _ => txplane_runtime::fail(0xCB01, b"capacity leaf call"),
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "group_root",
        entries { 0 => run(), }
    );
}
