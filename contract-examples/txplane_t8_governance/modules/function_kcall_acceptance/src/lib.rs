#![no_std]
#![no_main]

mod function_kcall_acceptance {
    use txplane_runtime::{call, fail};

    const MERKLE_VERIFY_KCALL_ID: u32 = 100;
    const UNKNOWN_KCALL_ID: u32 = 101;
    const CALL_FAILED: u32 = 0xA811;
    const BAD_RESULT: u32 = 0xA812;
    const EXPECTED_ROOT: [u8; 32] = [
        0x51, 0x89, 0xc7, 0x7d, 0x29, 0xfe, 0x5d, 0x54, 0x6a, 0x04, 0x5e, 0xc4, 0x69, 0x86, 0x85,
        0x27, 0x85, 0xfe, 0xa5, 0xc1, 0x3a, 0xc7, 0xda, 0x9c, 0x11, 0x5f, 0xf5, 0xfb, 0x6e, 0xdf,
        0x81, 0x7c,
    ];

    fn request() -> [u8; 96] {
        let mut request = [0; 96];
        request[..32].fill(0x11);
        request[32..64].fill(0x22);
        request[64..].copy_from_slice(&EXPECTED_ROOT);
        request
    }

    fn invoke_probe(first_byte: u8) {
        let mut request = request();
        request[0] = first_byte;
        let mut result = [0; 1];
        let _ = call::invoke_function::<MERKLE_VERIFY_KCALL_ID>(&request, &mut result);
        fail(BAD_RESULT, b"function failure probe resumed caller");
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn old_abi() -> u32 { 7 }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn verify_known_pair() -> u32 {
        let mut result = [0; 1];
        match call::invoke_function::<MERKLE_VERIFY_KCALL_ID>(&request(), &mut result) {
            Ok(1) if result[0] == 1 => 1,
            Ok(_) => fail(BAD_RESULT, b"function kcall returned wrong result"),
            Err(_) => fail(CALL_FAILED, b"function kcall failed"),
        }
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn invalid_request() {
        let mut result = [0; 1];
        let _ = call::invoke_function::<MERKLE_VERIFY_KCALL_ID>(&request()[..95], &mut result);
        fail(BAD_RESULT, b"invalid function request resumed caller");
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn unknown_selector() {
        let mut result = [0; 1];
        let _ = call::invoke_function::<UNKNOWN_KCALL_ID>(&request(), &mut result);
        fail(BAD_RESULT, b"unknown function kcall resumed caller");
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn handler_fault() {
        invoke_probe(0xfd);
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn illegal_hcall() {
        invoke_probe(0xfc);
    }

    #[txplane_runtime::entry(module = function_kcall_acceptance)]
    pub fn gas_exhaustion() { invoke_probe(0xfb); }

    txplane_runtime::txplane_domain_entry!(
        module = "function_kcall_acceptance",
        entries {
            0 => verify_known_pair(),
            1 => invalid_request(),
            2 => unknown_selector(),
            3 => handler_fault(),
            4 => illegal_hcall(),
            5 => old_abi(),
            6 => gas_exhaustion(),
        }
    );
}
