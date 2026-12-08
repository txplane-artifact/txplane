//! Cross-domain callee in the independent T7 direct/IPC comparison fixture.

#![no_std]
#![no_main]

pub mod ipc_callee {
    const CALLEE_BIAS: u32 = 0x76;

    #[txplane_runtime::entry(module = ipc_callee)]
    pub fn ipc_ping(value: u32) -> u32 {
        let result = value.wrapping_add(CALLEE_BIAS);
        txplane_runtime::println!("trust group IPC callee value={} result={}", value, result);
        result
    }

    txplane_runtime::txplane_domain_entry!(
        module = "ipc_callee",
        entries {
            0 => ipc_ping(u32),
        }
    );
}
