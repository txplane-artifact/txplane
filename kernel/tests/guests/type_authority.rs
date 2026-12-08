// D01 real guests: the forwarding domain's M must not cap a child's L.
use txplane_runtime::{call, object};
txplane_runtime::declare_object_type!(object_type, 7);
fn fail() -> ! {
    call::panic(0xD001, b"type authority fixture")
}
fn word(b: &[u8], n: usize) -> u32 {
    u32::from_le_bytes(b[n..n + 4].try_into().unwrap())
}
fn view(b: &[u8]) -> object::ObjectHandle {
    object::ObjectHandle::from_returned_view(call::ObjectValueSlotV1::from_le_bytes(b[..24].try_into().unwrap()))
        .unwrap_or_else(|_| fail())
}
fn request(g: u32, rights: u32, mode: u32) -> [u8; 28] {
    let mut b = [0; 28];
    b[..24].copy_from_slice(&call::ObjectValueSlotV1::request(g, rights).to_le_bytes());
    b[24..].copy_from_slice(&mode.to_le_bytes());
    b
}
fn invoke(i: u32, b: &[u8], out: &mut [u8]) -> usize {
    call::invoke(i, b, out).unwrap_or_else(|_| fail()) as usize
}
fn read(o: &object::ObjectHandle) -> u32 {
    let mut b = [0; 4];
    o.read_at(0, &mut b);
    word(&b, 0)
}
fn return_owner(o: object::ObjectHandle, marker: u32) -> ! {
    let mut result = [0; 28];
    result[..24].copy_from_slice(&o.return_ref().to_le_bytes());
    result[24..].copy_from_slice(&marker.to_le_bytes());
    call::return_value(&result)
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let root = ROLE == 0 && entry == 0;
    let entry = if ROLE == 0 && !root { entry - 1 } else { entry };
    if root {
        let args = txplane_runtime::entry_adapter::arguments(packet, b"type_owner", b"run");
        let mode = word(args, 0);
        let mut out = [0; 28];
        if mode == 6 {
            if invoke(3, &mode.to_le_bytes(), &mut out) != 28 {
                fail()
            }
            let o = view(&out);
            if word(&out, 20) != 3 || read(&o) != 88 {
                fail()
            }
            o.write_at(0, &99u32.to_le_bytes());
            call::return_value(&word(&out, 24).to_le_bytes())
        }
        let o = object::create(object_type(), 4);
        o.write_at(0, &55u32.to_le_bytes());
        let import = if mode == 2 {
            1
        } else if mode == 5 {
            2
        } else {
            0
        };
        let n = invoke(
            import,
            &request(o.grant_id(), if mode == 2 { 1 } else { 3 }, mode),
            &mut out,
        );
        let marker = if mode == 5 {
            if n != 28 {
                fail()
            }
            let returned = view(&out);
            if word(&out, 20) != 3 || read(&returned) != 88 {
                fail()
            }
            returned.write_at(0, &99u32.to_le_bytes());
            word(&out, 24)
        } else {
            if n != 4 {
                fail()
            }
            if mode == 0 && read(&o) != 88 {
                fail()
            }
            word(&out, 0)
        };
        call::return_value(&marker.to_le_bytes())
    }
    if entry == 3 {
        // A's nested frame creates; ownership returns through non-defining B.
        if ROLE == 0 {
            let o = object::create(object_type(), 4);
            o.write_at(0, &88u32.to_le_bytes());
            return_owner(o, 3)
        }
        let mut out = [0; 28];
        if invoke(3, &6u32.to_le_bytes(), &mut out) != 28 {
            fail()
        }
        let o = view(&out);
        if read(&o) != 88 {
            fail()
        }
        return_owner(o, word(&out, 20))
    }
    let args = &packet[packet.len() - 28..];
    let o = view(args);
    let mode = word(args, 24);
    let mapping = word(args, 20);
    if ROLE == 0 {
        if mapping != 3 {
            fail()
        }
        o.write_at(0, &88u32.to_le_bytes());
        if entry == 2 {
            return_owner(o, 3)
        }
        call::return_value(&3u32.to_le_bytes())
    }
    if mode == 1 {
        // Deliberately bypass SDK checks: both MMUs must stop the actual store.
        unsafe { core::ptr::write_volatile(word(args, 12) as *mut u32, 77) };
        call::return_value(&mapping.to_le_bytes())
    }
    if mode == 4 {
        // The declaration arm creates B's distinct type, not A's type.
        let _ = object::create(object_type(), 4);
        call::return_value(&mapping.to_le_bytes())
    }
    let mut out = [0; 28];
    let n = invoke(
        if entry == 2 { 2 } else { 0 },
        &request(o.grant_id(), 3, mode),
        &mut out,
    );
    if entry == 2 {
        if n != 28 {
            fail()
        }
        let owned = view(&out);
        if read(&owned) != 88 {
            fail()
        }
        return_owner(owned, word(&out, 20))
    }
    if n != 4 || read(&o) != 88 {
        fail()
    }
    if mode == 3 {
        // A's nested RW must not survive in resumed B's view.
        unsafe { core::ptr::write_volatile(word(args, 12) as *mut u32, 77) };
    }
    call::return_value(&mapping.to_le_bytes())
}
