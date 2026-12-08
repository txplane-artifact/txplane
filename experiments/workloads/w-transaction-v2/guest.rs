// W-SMOKE v2, E01 only. The guest never decides experimental PASS.
use txplane_runtime::call;

#[cfg(feature = "root")]
mod exp_root {
    #[txplane_runtime::entry(module = exp_root)]
    pub fn write(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module = exp_root)]
    pub fn write_owned(_: u32) -> u32 {
        0
    }
}
#[cfg(not(feature = "root"))]
mod exp_worker {
    #[txplane_runtime::entry(module = exp_worker)]
    pub fn write(_: u32) -> u32 {
        0
    }
}

fn stop(code: u32) -> ! {
    call::panic(code, b"experiment-v2")
}
fn event(tag: u32, value: u32) {
    call::emit_event(tag, b"experiment-v2", &value.to_le_bytes()).unwrap_or_else(|_| stop(900));
}
fn read(v: call::ObjectValueSlotV1) -> u32 {
    unsafe { core::ptr::read_volatile(v.word2 as *const u8) as u32 }
}
fn write(v: call::ObjectValueSlotV1, b: u8) {
    unsafe {
        core::ptr::write_volatile(v.word2 as *mut u8, b);
    }
}
fn child(v: call::ObjectValueSlotV1, import: u32, op: u32) -> u32 {
    let mut args = [0; 28];
    args[..24].copy_from_slice(
        &call::ObjectValueSlotV1::request(v.word0, call::GRANT_READ).to_le_bytes(),
    );
    args[24..].copy_from_slice(&op.to_le_bytes());
    let mut result = [0; 4];
    call::invoke(import, &args, &mut result).unwrap_or_else(|_| stop(901));
    u32::from_le_bytes(result)
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if ptr == 0 || len < 4 {
        stop(903)
    }
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(b"exp_root\0") {
        args = &args[9..];
        let end = args
            .iter()
            .position(|v| *v == 0)
            .unwrap_or_else(|| stop(904));
        args = &args[end + 1..];
    }
    if args.len() != 28 {
        stop(905)
    }
    let v = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    if !v.is_well_formed_view() || v.word3 == 0 {
        stop(906)
    }
    let op = u32::from_le_bytes(args[24..].try_into().unwrap());
    event(1, read(v));
    if !cfg!(feature = "root") {
        match op {
            0 => (),
            2 => stop(102),
            3 => core::hint::spin_loop(), // Decoder fault is injected after fetch permission checks.
            4 => unsafe {
                core::ptr::read_volatile(0xf0000000 as *const u8);
            },
            5 | 6 => {
                let n = unsafe { core::ptr::read_volatile(&op) };
                let target = if n == 5 {
                    (&op as *const u32) as u32
                } else {
                    0x1000 + n - 6
                };
                unsafe {
                    core::arch::asm!("jalr zero, 0({p})", p=in(reg) target, options(nostack));
                }
            }
            7 => unsafe {
                core::arch::asm!("ecall", in("a0") 0xf0000000u32, in("a1") 64u32,
                in("a2") 0u32, in("a3") 0u32, in("a7") call::KCALL_EVENT, options(nostack));
            },
            8 => loop {
                core::hint::spin_loop()
            },
            _ => (),
        }
        event(2, op);
        call::return_value(&(read(v) + 17).to_le_bytes())
    }
    if op > 8 {
        stop(914)
    }
    write(v, 17);
    if op == 1 {
        stop(101)
    }
    // Only the defining domain writes. The child reads this transaction's
    // tentative value, and the parent's continuation consumes its scalar.
    let result = child(v, 0, op);
    if result != 34 {
        stop(915)
    }
    write(v, result as u8);
    event(3, op);
    call::return_value(&op.to_le_bytes())
}
