#![no_std]
#![no_main]

use txplane_function_sdk::{compute_sha256, error, ok, request_slice, result_slice};

const REQUEST_BYTES: usize = 96;
const RESULT_BYTES: usize = 1;
const INVALID_REQUEST: u32 = 0x8301;
const HASH_FAILED: u32 = 0x8302;
const REQUEST_HANDLER_FAULT: u8 = 0xfd;
const REQUEST_GAS_EXHAUSTION: u8 = 0xfb;
const REQUEST_ILLEGAL_HCALL: u8 = 0xfc;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Verify a compact two-leaf proof using the stable SHA-256 HCALL.
///
/// The request is `[leaf:32][sibling:32][expected_root:32]`; the result is
/// one byte (`1` when SHA-256(leaf || sibling) matches the expected root,
/// otherwise `0`).  The Mini-kernel supplies already-checked request/result
/// views according to FunctionKCallAbiV1.
#[no_mangle]
pub unsafe extern "C" fn merkle_verify(
    request_address: u32,
    request_length: u32,
    result_address: u32,
    result_capacity: u32,
) -> u64 {
    let Some(request) = (unsafe { request_slice(request_address, request_length) }) else {
        return error(INVALID_REQUEST);
    };
    let Some(result) = (unsafe { result_slice(result_address, result_capacity) }) else {
        return error(INVALID_REQUEST);
    };
    if request.len() != REQUEST_BYTES || result.len() < RESULT_BYTES {
        return error(INVALID_REQUEST);
    }
    if request[0] == REQUEST_GAS_EXHAUSTION {
        // E05 probe: charge real FUNCTION instructions until the existing Gas
        // boundary terminates execution; no host-synthesized exhaustion.
        loop { core::hint::spin_loop(); }
    }
    if request[0] == REQUEST_HANDLER_FAULT {
        // Deliberate acceptance probe: a trusted Function module fault must
        // terminate the transaction as KernelFault, never resume the caller.
        // An explicit LLVM unconditional trap sentinel can terminate an edge. Zero padding cannot serve as a direct
        // target.
        unsafe { core::arch::asm!(".word 0xc0001073", options(noreturn)) }
    }
    if request[0] == REQUEST_ILLEGAL_HCALL {
        // Deliberate acceptance probe: this HCALL is outside the frozen Suite
        // 4 surface and must fail closed in the VM while executing module code.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a7") 0x84ff_fffe_u32,
                lateout("a0") _,
                lateout("a1") _,
                options(nostack),
            )
        }
        return error(HASH_FAILED);
    }

    let mut pair = [0u8; 64];
    pair.copy_from_slice(&request[..64]);
    let mut digest = [0u8; 32];
    if compute_sha256(&pair, &mut digest).is_err() {
        return error(HASH_FAILED);
    }
    result[0] = u8::from(digest.as_slice() == &request[64..]);
    ok(RESULT_BYTES as u32)
}
