use txplane_runtime::call;
#[cfg(feature = "static-rule")]
include!("rule.rs");
#[cfg(feature = "static-rule")]
fn guard() {
    let mut bytes = [0u8; 2320];
    let mut status = 0u32;
    let mut length = 0u32;
    unsafe {
        core::arch::asm!("ecall",inlateout("a0") status,inlateout("a1") length,
        in("a2") bytes.as_mut_ptr() as u32,in("a3") 2320u32,in("a7") 0x708u32,options(nostack));
    }
    if status != 0 || length > 2320 || !gs_packet(&bytes[..length as usize]) {
        call::panic(77, b"GS");
    }
}
fn fail() -> ! {
    call::panic(990, b"OPT009");
}
static mut DEPTH_MARKER: u32 = 0;
fn depth(remaining: u32) -> ! {
    if remaining == 0 || remaining > 32 {
        fail()
    }
    let marker = 0xD0100000 | (ROLE << 8) | remaining;
    let mut stack_marker = marker;
    let stack = core::ptr::addr_of_mut!(stack_marker);
    let data = core::ptr::addr_of_mut!(DEPTH_MARKER);
    unsafe {
        // A callback to the same immutable template gets distinct initialized
        // private storage while the previous activation remains suspended.
        if core::ptr::read_volatile(data) != 0 {
            fail()
        }
        core::ptr::write_volatile(data, marker);
        core::ptr::write_volatile(stack, marker);
    }
    let value = if remaining == 1 {
        1
    } else {
        let mut output = [0u8; 4];
        if call::invoke(
            if ROLE == 0 { 7 } else { 0 },
            &(remaining - 1).to_le_bytes(),
            &mut output,
        )
        .unwrap_or_else(|_| fail())
            != 4
        {
            fail()
        }
        u32::from_le_bytes(output) + 1
    };
    unsafe {
        if core::ptr::read_volatile(data) != marker || core::ptr::read_volatile(stack) != marker {
            fail()
        }
    }
    if value != remaining {
        fail()
    }
    call::return_value(&value.to_le_bytes())
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    #[cfg(feature = "static-rule")]
    if ROLE == 1 {
        guard();
    }
    if entry == 7 {
        if ptr == 0 || len < 8 {
            fail()
        }
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let module = if ROLE == 0 {
            b"e07_a" as &[u8]
        } else {
            b"e07_b1" as &[u8]
        };
        // This entry declares only U32: use the standard caller-aware root
        // selector decoder. A→B→A callbacks carry ordinary arguments directly.
        let arguments = txplane_runtime::entry_adapter::arguments(packet, module, b"depth");
        if arguments.len() != 4 {
            fail()
        }
        depth(u32::from_le_bytes(arguments.try_into().unwrap()))
    }
    let k = match entry {
        1 => 16usize,
        3 => 2usize,
        4 => 5usize,
        _ => 64usize,
    };
    if ptr == 0 || len < (k * 24 + 8) as u32 {
        fail()
    }
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let args = &packet[packet.len() - (k * 24 + 4)..];
    let op = u32::from_le_bytes(args[k * 24..].try_into().unwrap());
    let mut views = [call::ObjectValueSlotV1::default(); 64];
    for i in 0..k {
        views[i] =
            call::ObjectValueSlotV1::from_le_bytes(args[i * 24..(i + 1) * 24].try_into().unwrap());
        if !views[i].is_well_formed_view() || views[i].word3 != 4 {
            fail()
        }
    }
    if ROLE == 0 {
        let mut child = [0u8; 1540];
        for i in 0..k {
            child[i * 24..(i + 1) * 24].copy_from_slice(
                &call::ObjectValueSlotV1::request(
                    views[i].word0,
                    if i < k / 2 && !(op == 9 && i == 0) {
                        3
                    } else {
                        1
                    },
                )
                .to_le_bytes(),
            );
        }
        child[k * 24..k * 24 + 4].copy_from_slice(&op.to_le_bytes());
        if entry == 2 || entry >= 4 {
            let mut result = [0u8; 1792];
            let stride = if entry == 6 { 28 } else { 24 };
            let size = k * stride;
            let n = call::invoke(entry, &child[..k * 24 + 4], &mut result[..size])
                .unwrap_or_else(|_| fail());
            if n != size {
                fail()
            }
            for i in 0..k {
                let start = i * stride + if entry == 6 { 4 } else { 0 };
                if entry == 6 && result[i * stride..start] != (0xCAFE0000 + i as u32).to_le_bytes()
                {
                    fail()
                }
                let view = call::ObjectValueSlotV1::from_le_bytes(
                    result[start..start + 24].try_into().unwrap(),
                );
                if !view.is_well_formed_view() || view.word1 != views[i].word1 {
                    fail()
                }
                result[start..start + 24].copy_from_slice(
                    &call::ObjectValueSlotV1::return_ref(view.word0).to_le_bytes(),
                );
            }
            if entry >= 4 {
                if op == 2 {
                    // B has already made a real write in its defining domain;
                    // the malformed return must roll back that write too.
                    let last = (k - 1) * stride + if entry == 6 { 4 } else { 0 };
                    result[last + 8..last + 12].copy_from_slice(&1u32.to_le_bytes());
                }
                call::return_value(&result[..size])
            }
            call::return_value(&64u32.to_le_bytes())
        }
        let mut result = [0u8; 4];
        if op == 0 || (op > 9 && !(entry == 3 && (op == 64 || op == 65))) {
            fail()
        }
        for _ in 0..if op == 9 { 1 } else { op } {
            if call::invoke(entry, &child[..k * 24 + 4], &mut result).unwrap_or_else(|_| fail())
                != 4
            {
                fail()
            }
        }
        call::return_value(&result)
    } else {
        if entry == 2 || entry >= 4 {
            if entry >= 4 && op == 2 {
                unsafe { core::ptr::write_volatile(views[0].word2 as *mut u32, 123) }
            }
            let mut result = [0u8; 1792];
            let stride = if entry == 6 { 28 } else { 24 };
            for i in 0..k {
                let start = i * stride + if entry == 6 { 4 } else { 0 };
                if entry == 6 {
                    result[i * stride..start]
                        .copy_from_slice(&(0xCAFE0000 + i as u32).to_le_bytes());
                }
                result[start..start + 24].copy_from_slice(
                    &call::ObjectValueSlotV1::return_ref(views[i].word0).to_le_bytes(),
                );
            }
            call::return_value(&result[..k * stride])
        }
        let mut checksum = 0u32;
        for i in 0..k {
            let address = views[i].word2 as *mut u32;
            let mut value = unsafe { core::ptr::read_volatile(address) };
            if i < k / 2 {
                value += 1;
                unsafe { core::ptr::write_volatile(address, value) }
            }
            checksum += value;
        }
        call::return_value(&checksum.to_le_bytes())
    }
}
