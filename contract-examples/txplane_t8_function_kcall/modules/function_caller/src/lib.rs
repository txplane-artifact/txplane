#![no_std]
#![no_main]

mod function_caller {
    use txplane_runtime::{fail, function};

    /// Frozen by the T8 fixture's KernelDomainConfig activation.
    const MERKLE_VERIFY_KCALL: u32 = 0x830;
    const CALL_FAILED: u32 = 0xA811;
    const INVALID_RESULT: u32 = 0xA812;
    const SHA256_64_ZERO_BYTES: [u8; 32] = [
        0xf5, 0xa5, 0xfd, 0x42, 0xd1, 0x6a, 0x20, 0x30, 0x27, 0x98, 0xef, 0x6e, 0xd3, 0x09,
        0x97, 0x9b, 0x43, 0x00, 0x3d, 0x23, 0x20, 0xd9, 0xf0, 0xe8, 0xea, 0x98, 0x31, 0xa9,
        0x27, 0x59, 0xfb, 0x4b,
    ];

    /// Ordinary user-contract entry -> dynamic KCALL -> FUNCTION module.
    #[txplane_runtime::entry(module = function_caller)]
    pub fn verify_known_pair() {
        verify_at(MERKLE_VERIFY_KCALL);
    }

    /// Benchmark governance may append a new binding; do not fake its activation
    /// by calling the already active fixed KCALL instead.
    #[txplane_runtime::entry(module = function_caller)]
    pub fn verify_at(kcall: u32) {
        let mut request = [0u8; 96];
        request[64..].copy_from_slice(&SHA256_64_ZERO_BYTES);
        let mut result = [0u8; 1];
        match function::invoke(kcall, &request, &mut result) {
            Ok(1) if result[0] == 1 => {}
            Ok(_) => fail(INVALID_RESULT, b"function KCALL returned invalid proof result"),
            Err(_) => fail(CALL_FAILED, b"function KCALL invocation failed"),
        }
        txplane_runtime::println!("FunctionKCall merkle verification passed");
    }

    txplane_runtime::txplane_domain_entry!(
        module = "function_caller",
        entries {
            0 => verify_known_pair(),
            1 => verify_at(u32),
        }
    );
}
