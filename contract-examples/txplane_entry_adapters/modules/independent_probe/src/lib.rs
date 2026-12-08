#![no_std]
#![no_main]

mod independent_probe {
    use txplane_runtime::{call, fail, println};

    // Deliberately place sum before ping in Rust: EntryIDs come from the table,
    // never from function-definition order in package.abi.
    #[txplane_runtime::entry(module = independent_probe)]
    fn sum(left: u32, right: u32) -> u32 {
        let result = left
            .checked_add(right)
            .unwrap_or_else(|| fail(0xE001, b"sum overflow"));
        println!("sum result={}", result);
        result
    }

    #[txplane_runtime::entry(module = independent_probe)]
    fn ping() -> u32 {
        println!("ping result=7");
        7
    }

    #[txplane_runtime::entry(module = independent_probe)]
    fn call_peer(value: u32) -> u32 {
        const PEER_SUM_IMPORT: u32 = 0; // Cargo.toml call_imports[0], peer sum EntryID=1.
        let mut arguments = [0u8; 8];
        arguments[..4].copy_from_slice(&value.to_le_bytes());
        arguments[4..].copy_from_slice(&1u32.to_le_bytes());
        let mut output = [0u8; 4];
        match call::invoke(PEER_SUM_IMPORT, &arguments, &mut output) {
            Ok(4) => {}
            _ => fail(0xE002, b"peer sum failed"),
        }
        let result = u32::from_le_bytes(output);
        match value.checked_add(1) {
            Some(expected) if expected == result => {}
            _ => fail(0xE003, b"peer result mismatch"),
        }
        println!("peer result={}", result);
        result
    }

    txplane_runtime::txplane_domain_entry!(
        module = "independent_probe",
        mode = independent,
        entries {
            0 => ping(),
            1 => sum(u32, u32),
            2 => call_peer(u32),
        }
    );
}
