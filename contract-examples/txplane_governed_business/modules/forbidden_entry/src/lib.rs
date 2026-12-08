#![no_std]
#![no_main]

mod forbidden_entry {
    #[txplane_runtime::entry(module = forbidden_entry)]
    fn accept(value: u32) -> u32 {
        // A committed event here is a failure of the negative scenario.
        if txplane_runtime::call::emit_event(24, b"k24", &value.to_le_bytes()).is_err() {
            txplane_runtime::fail(0xC240, b"K24 business event");
        }
        value
    }

    txplane_runtime::txplane_domain_entry!(
        module = "forbidden_entry",
        entries { 0 => accept(u32) }
    );
}
