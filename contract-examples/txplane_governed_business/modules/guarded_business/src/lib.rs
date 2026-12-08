#![no_std]
#![no_main]

mod guarded_business {
    // No business-side range check: ALLOW/DENY must come from the configured
    // SECURITY module. The receipt event proves the body actually executed.
    fn record(value: u32) -> u32 {
        if txplane_runtime::call::emit_event(24, b"k24", &value.to_le_bytes()).is_err() {
            txplane_runtime::fail(0xC240, b"K24 business event");
        }
        value
    }

    #[txplane_runtime::entry(module = guarded_business)]
    fn accept(value: u32) -> u32 {
        record(value)
    }

    #[txplane_runtime::entry(module = guarded_business)]
    fn narrow(value: u32) -> u32 {
        record(value)
    }

    #[txplane_runtime::entry(module = guarded_business)]
    fn missing_config(value: u32) -> u32 {
        record(value)
    }

    #[txplane_runtime::entry(module = guarded_business)]
    fn short_config(value: u32) -> u32 {
        record(value)
    }

    #[txplane_runtime::entry(module = guarded_business)]
    fn long_config(value: u32) -> u32 {
        record(value)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "guarded_business",
        entries {
            0 => accept(u32),
            1 => narrow(u32),
            2 => missing_config(u32),
            3 => short_config(u32),
            4 => long_config(u32),
        }
    );
}
