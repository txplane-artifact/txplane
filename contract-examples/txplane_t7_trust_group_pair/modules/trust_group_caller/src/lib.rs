//! Caller in the independent T7 closed-trust-group pair.

#![no_std]
#![no_main]

mod trust_group_caller {
    use txplane_runtime::{call, fail};

    const DIRECT_IMPORT: u32 = 0;
    const IPC_IMPORT: u32 = 0;
    const CALL_FAILED: u32 = 0x7601;
    const BAD_RETURN: u32 = 0x7602;

    /// Uses the deployment-frozen group link table and ordinary `jalr`; this
    /// path must not allocate a FrameID or dispatch CALL_ENTER.
    #[txplane_runtime::entry(module = trust_group_caller)]
    pub fn direct_call(value: u32) -> u32 {
        let result = call::invoke_group_u32(DIRECT_IMPORT, value);
        txplane_runtime::println!("trust group direct value={} result={}", value, result);
        result
    }

    /// Comparison route through KCALL_CALL. When the same two members are
    /// deployed in separate domains, this route must dispatch CALL_ENTER.
    #[txplane_runtime::entry(module = trust_group_caller)]
    pub fn ipc_call(value: u32) -> u32 {
        let mut output = [0u8; 16];
        let length = match call::invoke(IPC_IMPORT, &value.to_le_bytes(), &mut output) {
            Ok(length) => length,
            Err(_) => fail(CALL_FAILED, b"trust group ipc call"),
        };
        let result = match length {
            4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            6 if output[0] == 1 && output[1] == 4 => {
                u32::from_le_bytes([output[2], output[3], output[4], output[5]])
            }
            _ => fail(BAD_RETURN, b"trust group ipc return"),
        };
        txplane_runtime::println!("trust group ipc value={} result={}", value, result);
        result
    }

    txplane_runtime::txplane_domain_entry!(
        module = "trust_group_caller",
        entries {
            0 => direct_call(u32),
            1 => ipc_call(u32),
        }
    );
}
