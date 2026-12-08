use core::panic::PanicInfo;

#[cfg_attr(not(test), panic_handler)]
fn panic(_info: &PanicInfo) -> ! {
    crate::call::panic(1, b"rust panic");
}

#[inline(never)]
pub fn exit(code: u32) -> ! {
    if code == 0 {
        crate::call::return_value(&[]);
    }
    crate::call::panic(code, b"runtime exit");
}
