//! N17-only artifact: valid packaging and entry ABI, deliberately invalid result.
#![no_std]

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[repr(u32)]
enum ProbeDecision {
    Invalid = u32::MAX,
}

/// Bypass the SDK's output validator intentionally: the Kernel must reject
/// the malformed decision produced by an actually invoked security module.
#[no_mangle]
pub unsafe extern "C" fn security_hook_entry(
    _input: *const u8,
    output: *mut u8,
    _helpers: *const u8,
) -> u32 {
    let words = [ProbeDecision::Invalid as u32, 0];
    for (index, word) in words.iter().enumerate() {
        for (byte_index, byte) in word.to_le_bytes().iter().enumerate() {
            unsafe {
                output.add(index * 4 + byte_index).write_volatile(*byte);
            }
        }
    }
    0
}
