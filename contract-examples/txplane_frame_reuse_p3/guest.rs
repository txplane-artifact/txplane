// G5 P3 old UPDATE followed by Slot reuse and root CREATE.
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

fn root_effect(argument: u32, grant: u32, created_type: u32) -> ! {
    if argument != 3 { call::panic(0xe771, b"G5 P3 Depth2 only"); }
    let slot = call::ObjectValueSlotV1::request(grant, call::GRANT_READ | call::GRANT_WRITE);
    let mut payload = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
    let at = call::ObjectValueSlotV1::BYTE_LEN as usize;
    payload[..at].copy_from_slice(&slot.to_le_bytes());
    payload[at..].copy_from_slice(&0u32.to_le_bytes());
    let mut output = [0u8; 16];
    let length = call::invoke(2, &payload, &mut output)
        .unwrap_or_else(|_| call::panic(0xe772, b"G5 P3 old writer"));
    let first = match length {
        4 => u32::from_le_bytes(output[..4].try_into().unwrap()),
        6 if output[..2] == [1,4] => u32::from_le_bytes(output[2..6].try_into().unwrap()),
        _ => call::panic(0xe773, b"G5 P3 writer result"),
    };
    let checksum = first.wrapping_add(invoke(1,0)).wrapping_add(invoke(0,0));
    // Independent root business effect AFTER reuse proves whole-batch rollback.
    txplane_runtime::object::create_with_bytes(created_type, b"G5-root-after-reuse").transfer_to_account(42);
    call::emit_event(1, b"G5-P3", b"root-after-reuse")
        .unwrap_or_else(|_| call::panic(0xe774, b"G5 P3 root event"));
    call::return_entry(checksum)
}

fn old_effect(argument: u32, _grant: u32, address: u32, length: u32) -> ! {
    if argument != 0 || length != 4096 || address == 0 {
        call::panic(0xe775, b"G5 P3 writer view");
    }
    let checksum = touch_private_pages();
    // Only this old Frame writes the imported object; later B has no Grant.
    unsafe {
        let word = address as *mut u32;
        let old = word.read_volatile();
        word.write_volatile(old.wrapping_add(0x47550001));
        if word.read_volatile() != old.wrapping_add(0x47550001) {
            call::panic(0xe776, b"G5 P3 object readback");
        }
    }
    call::emit_event(1, b"G5-P3", b"old-frame-effect")
        .unwrap_or_else(|_| call::panic(0xe777, b"G5 P3 old event"));
    call::return_entry(checksum)
}

