// W-LIFECYCLE/2: actions only. The host's independent model decides correctness.
use txplane_runtime::call::{self, ObjectValueSlotV1 as Slot};
#[cfg(feature = "root")]
txplane_runtime::declare_object_type!(created_type, 61448);
#[cfg(not(feature = "root"))]
fn created_type() -> u32 {
    abort(908)
}
#[cfg(feature = "root")]
mod life_root {
    #[txplane_runtime::entry(module=life_root)]
    pub fn write_owned(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn bound(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn owned(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn read(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn write(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn policy_allow(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn policy_deny(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn policy_escalate(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn read_loan(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_root)]
    pub fn callback(_: u32) -> u32 {
        0
    }
}
#[cfg(not(feature = "root"))]
mod life_child {
    #[txplane_runtime::entry(module=life_child)]
    pub fn read(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_child)]
    pub fn write(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_child)]
    pub fn owned(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module=life_child)]
    pub fn unsafe_write(_: u32) -> u32 {
        0
    }
}
fn abort(n: u32) -> ! {
    call::panic(n, b"w-lifecycle-2")
}
fn get<T>(r: call::KcallResult<T>) -> T {
    r.unwrap_or_else(|_| abort(901))
}
fn emit(tag: u32, v: u32) {
    get(call::emit_event(tag, b"w-lifecycle-2", &v.to_le_bytes()));
}
fn load(v: Slot) -> u8 {
    unsafe { core::ptr::read_volatile(v.word2 as *const u8) }
}
fn store(v: Slot, n: u8) {
    unsafe { core::ptr::write_volatile(v.word2 as *mut u8, n) }
}
fn invoke(v: Slot, import: u32, op: u32) -> u32 {
    let mut args = [0; 28];
    args[..24]
        .copy_from_slice(&Slot::request(v.word0, if import == 0 { 1 } else { 3 }).to_le_bytes());
    args[24..].copy_from_slice(&op.to_le_bytes());
    let mut output = [0; 4];
    get(call::invoke(import, &args, &mut output));
    u32::from_le_bytes(output)
}
fn forbidden<T>(r: call::KcallResult<T>) {
    if r.is_ok() {
        abort(999)
    } else {
        abort(998)
    }
}
fn address(v: Slot) {
    let mut a = [0; 32];
    a[..8].copy_from_slice(&77u64.to_le_bytes());
    get(call::object_transfer(v.word0, call::RECIPIENT_ADDRESS, &a));
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(p: u32, n: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if p == 0 || n < 4 {
        abort(902)
    }
    let packet = unsafe { core::slice::from_raw_parts(p as *const u8, n as usize) };
    let mut args = &packet[4..];
    if args.starts_with(b"life_root\0") {
        args = &args[10..];
        let end = args
            .iter()
            .position(|b| *b == 0)
            .unwrap_or_else(|| abort(903));
        args = &args[end + 1..];
    }
    if args.len() != 28 {
        abort(904)
    }
    let v = Slot::from_le_bytes(args[..24].try_into().unwrap());
    let encoded = u32::from_le_bytes(args[24..].try_into().unwrap());
    let settle = encoded & (1 << 16) != 0;
    let op = encoded & 0xffff;
    if !v.is_well_formed_view() || v.word3 == 0 {
        abort(905)
    }
    // A lends to B, then B calls back into A while its read loan is live.
    // Bootstrap uses the same two root entries as the original layout pairs.
    if (29..=31).contains(&op) {
        if cfg!(feature = "root") {
            invoke(v, 0, op);
        } else {
            let mut callback = [0; 28]; // the callback resolves A's domain-bound slot
            callback[24..].copy_from_slice(&(100 + op).to_le_bytes());
            get(call::invoke(0, &callback, &mut [0; 4]));
            let current = get(call::object_lookup_by_object_id(v.word1));
            if op == 30 {
                if !current.is_well_formed_view() || current.word0 == v.word0
                    || current.word1 != v.word1 || load(current) != 7 {
                    abort(909);
                }
                // The typed object begins with a naturally aligned word.
                unsafe { core::ptr::write_volatile(current.word2 as *mut u32, 42) };
                address(current);
            } else if current.to_le_bytes() != [0; 24] {
                abort(909);
            } else if op == 31 {
                // Present the former read loan at an ordinary read-only CALL.
                // An accepted CALL is distinguishable from Kernel rejection.
                let mut args = [0; 28];
                args[..24].copy_from_slice(&Slot::request(v.word0, 1).to_le_bytes());
                args[24..].copy_from_slice(&231u32.to_le_bytes());
                get(call::invoke(1, &args, &mut [0; 4]));
                abort(909);
            }
        }
        call::return_value(&op.to_le_bytes())
    }
    if cfg!(feature = "root") && (129..=131).contains(&op) {
        if op == 130 {
            invoke(v, 2, 230); // linear ownership CALL to B, the type definer
        } else {
            address(v);
        }
        call::return_value(&op.to_le_bytes())
    }
    if op == 230 || op == 231 {
        call::return_value(&(load(v) as u32).to_le_bytes())
    }
    emit(1, load(v) as u32);
    if !cfg!(feature = "root") {
        match op {
            1 | 9 => store(v, 42),
            22 => store(v, 55),
            10 => {
                store(v, 99);
                abort(999)
            }
            11 => unsafe {
                core::ptr::read_volatile((v.word2 + v.word3 + 4096) as *const u8);
                abort(999)
            },
            13 => forbidden(call::object_delete(v.word0)),
            23 => forbidden(call::object_transfer(
                v.word0,
                call::RECIPIENT_ADDRESS,
                &[77; 32],
            )),
            26 => {
                let mut a = [0; 28];
                a[24..].copy_from_slice(&200u32.to_le_bytes());
                let mut out = [0; 4];
                get(call::invoke(0, &a, &mut out));
                abort(999)
            }
            27 => unsafe {
                // The root passes the actual other object's page distance.
                // Its execution capacity can exceed its logical length.
                let pages = encoded >> 17;
                if pages == 0 {
                    abort(906)
                }
                core::ptr::read_volatile((v.word2 + pages * 4096) as *const u8);
                abort(999)
            },
            _ => (),
        }
        emit(2, op);
        call::return_value(&v.word2.to_le_bytes())
    }
    match op {
        0 | 10 | 11 | 23 => {
            invoke(v, 0, op);
        }
        1 | 9 | 13 => {
            invoke(v, 1, op);
            if op == 9 {
                emit(4, load(v) as u32)
            }
        }
        2 => {
            get(call::object_lookup_by_object_id(v.word1));
        }
        3 => {
            invoke(v, 2, op);
        }
        4 | 6 => {
            let c = get(call::object_create(created_type(), 16));
            store(c, 55);
            if op == 6 {
                get(call::object_delete(c.word0));
            }
        }
        5 => {
            get(call::object_delete(v.word0));
        }
        7 => address(v),
        8 => {
            let ptr = invoke(v, 2, 3);
            unsafe {
                core::ptr::read_volatile(ptr as *const u8);
            }
            abort(999)
        }
        12 => forbidden(call::object_lookup_by_bound_state_key(0)),
        14 => {
            invoke(v, 2, 3);
            invoke(v, 2, 3);
            abort(999)
        }
        15 => forbidden(call::object_transfer(
            v.word0,
            call::RECIPIENT_CONTRACT,
            &[77; 32],
        )),
        16 => forbidden(call::object_transfer(
            v.word0,
            call::RECIPIENT_OBJECT,
            &v.word1.to_le_bytes(),
        )),
        17 => forbidden(call::object_transfer(
            v.word0,
            call::RECIPIENT_ADDRESS,
            &[77; 31],
        )),
        18 => forbidden(call::object_create(u32::MAX, 16)),
        19 => {
            let none = get(call::object_lookup_by_object_id(u32::MAX - 1));
            if none.to_le_bytes() != [0; 24] {
                abort(999)
            }
        }
        20 => {
            get(call::object_delete(v.word0));
            let none = get(call::object_lookup_by_object_id(v.word1));
            if none.to_le_bytes() != [0; 24] {
                abort(999)
            }
        }
        21 => {
            // Removed CREATE key word: exact wire rejection, not a key collision.
            let mut legacy = [0; 12];
            legacy[..4].copy_from_slice(&created_type().to_le_bytes());
            legacy[4..8].copy_from_slice(&16u32.to_le_bytes());
            legacy[8..].copy_from_slice(&1u32.to_le_bytes());
            forbidden(call::invoke_function::<{ call::KCALL_OBJECT_CREATE }>(
                &legacy, &mut [0; 24],
            ));
        }
        22 => {
            // Only the defining child writes imported bytes. Root cancellation
            // still rolls back that write and every staged business effect.
            invoke(v, 1, 22);
            abort(122)
        }
        24 => {
            invoke(v, 1, 1);
            abort(999)
        }
        25 => {
            invoke(v, 3, 1);
            abort(999)
        }
        26 => {
            invoke(v, 0, 26);
            abort(999)
        }
        27 => {
            let other = get(call::object_create(created_type(), 16));
            let distance = other
                .word2
                .checked_sub(v.word2)
                .unwrap_or_else(|| abort(906));
            if distance == 0 || distance % 4096 != 0 || distance / 4096 > 0x7fff {
                abort(906)
            }
            store(other, 55);
            emit(8, other.word2);
            invoke(v, 0, 27 | ((distance / 4096) << 17));
            abort(999)
        }
        28 => {
            store(v, 99);
            abort(999)
        }
        200 => forbidden(call::object_delete(v.word0)),
        _ => abort(907),
    }
    // V2 paired success workloads include this real ownership transition on
    // BOTH layouts. It aligns the final owner/version without rewriting results.
    if settle {
        address(v);
    }
    emit(3, op);
    call::return_value(&op.to_le_bytes())
}
