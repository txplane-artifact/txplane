#![no_std]

/// Read the complete input before publishing the result. The USER boundary still rejects overlapping top-level
/// input and output.
#[no_mangle]
pub unsafe extern "C" fn security_hook_entry(
    input: u32,
    len: u32,
    output: u32,
    capacity: u32,
) -> u64 {
    if input == 0 || len == 0 || len > 16_384 || output == 0 || capacity < 4 {
        return txplane_function_sdk::error(78);
    }
    // If the deny case incorrectly reaches the handler, fault immediately to distinguish it from policy rejection.
    if core::ptr::read_volatile(input as *const u8) == 0xdd {
        core::arch::asm!(".word 0xc0001073", options(noreturn));
    }
    let mut sum = 0u32;
    for offset in 0..len {
        sum += core::ptr::read_volatile((input + offset) as *const u8) as u32;
    }
    for (index, byte) in sum.to_le_bytes().iter().enumerate() {
        core::ptr::write_volatile((output as *mut u8).add(index), *byte);
    }
    txplane_function_sdk::ok(4)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
