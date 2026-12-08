#![no_std]
use txplane_function_sdk::{compute_sha256, error, ok, request_slice, result_slice};

// The ELF entry name is shared by this workspace's linker script; the TXAR
// kind/export table, not the spelling of the symbol, defines FUNCTION ABI.
#[no_mangle]
pub unsafe extern "C" fn security_hook_entry(
    request_addr: u32,
    request_len: u32,
    result_addr: u32,
    result_capacity: u32,
) -> u64 {
    if !matches!(request_len, 64 | 256 | 1024) || result_capacity < 32 {
        return error(0x9435);
    }
    let Some(request) = request_slice(request_addr, request_len) else {
        return error(0x9435);
    };
    let Some(result) = result_slice(result_addr, result_capacity) else {
        return error(0x9435);
    };
    let mut digest = [0u8; 32];
    if compute_sha256(request, &mut digest).is_err() {
        return error(0x9436);
    }
    result[..32].copy_from_slice(&digest);
    ok(32)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
