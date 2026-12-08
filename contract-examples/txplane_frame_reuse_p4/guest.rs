// W-FRAME-REUSE: no objects/Grants are manufactured to inflate history.
use txplane_runtime::call;

const TEMPLATE: u32 = 0x1357_9bdf;
#[repr(C, align(4096))]
pub struct PrivateData([u32; 16 * 1024]);
// Exported ELF range lets the independent oracle locate the actual stores.
#[no_mangle]
pub static mut G5_PRIVATE_DATA: PrivateData = PrivateData([TEMPLATE; 16 * 1024]);

#[inline(never)]
fn touch_private_pages() -> u32 {
    use core::ptr::{addr_of_mut, read_volatile, write_volatile};
    let data = unsafe { addr_of_mut!((*addr_of_mut!(G5_PRIVATE_DATA)).0).cast::<u32>() };
    let mut sum = 0u32;
    for page in 0..16 {
        let at = page * 1024;
        let value = 0xa500_0000u32 ^ page as u32;
        unsafe {
            if read_volatile(data.add(at)) != TEMPLATE
                || read_volatile(data.add(at + 1023)) != TEMPLATE
            {
                call::panic(0xe751, b"G5 stale private page");
            }
            write_volatile(data.add(at), value);
            let actual = read_volatile(data.add(at));
            if actual != value {
                call::panic(0xe752, b"G5 private readback");
            }
            sum = sum.wrapping_add(actual);
        }
    }
    sum
}

fn invoke(import: u32, argument: u32) -> u32 {
    let mut output = [0u8; 16];
    let n = call::invoke(import, &argument.to_le_bytes(), &mut output)
        .unwrap_or_else(|_| call::panic(0xe753, b"G5 child failed"));
    match n {
        4 => u32::from_le_bytes(output[..4].try_into().unwrap()),
        6 if output[..2] == [1, 4] => u32::from_le_bytes(output[2..6].try_into().unwrap()),
        _ => call::panic(0xe754, b"G5 child encoding"),
    }
}

fn run_body(argument: u32) -> u32 {
    if ROLE != 0 {
        if argument > 2 {
            call::panic(0xe755, b"G5 nested argument");
        }
        let own = touch_private_pages();
        return if argument == 0 { own } else { own.wrapping_add(invoke(0, argument - 1)) };
    }
    // 1/8/64: D=2 sequential B; 3: B,C,B at D=2; 4: B,C,B at D=4.
    match argument {
        1 | 8 | 64 => {
            let mut sum = 0u32;
            for _ in 0..argument { sum = sum.wrapping_add(invoke(0, 0)); }
            sum
        }
        3 => invoke(0, 0).wrapping_add(invoke(1, 0)).wrapping_add(invoke(0, 0)),
        4 => invoke(0, 2),
        _ => call::panic(0xe756, b"G5 root argument"),
    }
}


// Separate P2 diagnostic artifact: guards exercise data/bss/heap/stack across CALL.
unsafe extern "C" {
    // The frozen linker script ends its final RW PT_LOAD at this symbol.
    static __BSS_END__: u8;
}
#[no_mangle]
pub static mut G5_P2_DATA_GUARD: [u32; 4] = [0x2468ace0; 4];
#[no_mangle]
pub static mut G5_P2_BSS_GUARD: [u32; 4] = [0; 4];

#[inline(never)]
fn run_frame(argument: u32) -> u32 {
    use core::ptr::{addr_of_mut, read_volatile, write_volatile};
    let tag = 0xda710000u32 ^ (ROLE << 12) ^ (argument << 4);
    let data = addr_of_mut!(G5_P2_DATA_GUARD).cast::<u32>();
    let bss = addr_of_mut!(G5_P2_BSS_GUARD).cast::<u32>();
    let mut stack = [0u32; 8];
    // SDK Vec uses an embedded data arena on this target. Exercise the actual
    // declared heap: round the final RW segment end up to the next page.
    // The first 260 heap bytes are the Stable V1 inbound envelope. Use the
    // second page, inside the same declared 64 KiB heap, to avoid that live ABI.
    let heap = (((unsafe { core::ptr::addr_of!(__BSS_END__) } as usize + 4095) & !4095) + 4096) as *mut u32;
    for i in 0..4 {
        unsafe {
            if read_volatile(data.add(i)) != 0x2468ace0 || read_volatile(bss.add(i)) != 0 {
                call::panic(0xe761, b"G5 P2 data/bss baseline");
            }
            write_volatile(data.add(i), tag ^ 0x01000000 ^ i as u32);
            write_volatile(bss.add(i), tag ^ 0x02000000 ^ i as u32);
        }
    }
    for i in 0..8 {
        unsafe {
            write_volatile(stack.as_mut_ptr().add(i), tag ^ 0x04000000 ^ i as u32);
            if read_volatile(heap.add(i)) != 0 {
                call::panic(0xe765, b"G5 P2 heap baseline");
            }
            write_volatile(heap.add(i), tag ^ 0x08000000 ^ i as u32);
        }
    }
    let result = run_body(argument);
    // Every frame checks after its descendants return. Tags distinguish outer B,
    // C and inner B even though their original 16-page payload markers match.
    for i in 0..4 {
        unsafe {
            if read_volatile(data.add(i)) != tag ^ 0x01000000 ^ i as u32
                || read_volatile(bss.add(i)) != tag ^ 0x02000000 ^ i as u32 {
                call::panic(0xe762, b"G5 P2 data/bss ancestor");
            }
        }
    }
    for i in 0..8 {
        unsafe {
            if read_volatile(stack.as_ptr().add(i)) != tag ^ 0x04000000 ^ i as u32
                || read_volatile(heap.add(i)) != tag ^ 0x08000000 ^ i as u32 {
                call::panic(0xe763, b"G5 P2 heap/stack ancestor");
            }
        }
    }
    if ROLE != 0 && argument != 0 {
        let data = unsafe { addr_of_mut!((*addr_of_mut!(G5_PRIVATE_DATA)).0).cast::<u32>() };
        for page in 0..16 {
            unsafe {
                if read_volatile(data.add(page * 1024)) != 0xa5000000 ^ page as u32
                    || read_volatile(data.add(page * 1024 + 1023)) != TEMPLATE {
                    call::panic(0xe764, b"G5 P2 business ancestor");
                }
            }
        }
    }
    result
}
