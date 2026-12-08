#![no_std]
#![no_main]

mod kcall_business {
    // This entry has NO entry security binding. The governance KCallID=4
    // binding checks KCALL_EVENT only. Its input is 12 + 3 + 4 = 19 bytes.
    #[txplane_runtime::entry(module = kcall_business)]
    fn emit_marker(value: u32) -> u32 {
        if txplane_runtime::call::emit_event(24, b"k24", &value.to_le_bytes()).is_err() {
            txplane_runtime::fail(0xC240, b"K24 business event");
        }
        value
    }

    txplane_runtime::txplane_domain_entry!(
        module = "kcall_business",
        entries { 0 => emit_marker(u32) }
    );
}
