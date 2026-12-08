// Deterministic E04 protocol skeleton. Results are computed by guest execution;
// no experimental verdict or predicted receipt is supplied to this program.
use txplane_runtime::call::{self, ObjectValueSlotV1 as View};
txplane_runtime::declare_object_type!(root_object_type, 61447);

// Independently frozen adjacent-slot target for the 16 MiB process layout.
const OTHER_SLOT_BASE: u32 = 0x0100_0000;
// Independently frozen E04 type 61447 execution capacity, declared by the
// control driver's object_type_max_length. A 4096-byte value still owns two
// mapped pages; its logical length is not an authorization boundary.
const E04_OBJECT_EXECUTION_CAPACITY: u32 = 8192;

fn stop() -> ! {
    txplane_runtime::fail(0xe401, b"E04 invalid input")
}
fn value(view: View) -> u32 {
    unsafe { (view.word2 as *const u32).read_volatile() }
}
fn update(views: &[Option<View>; 5], slot: usize, delta: i32, event: u32) {
    let view = views[slot].unwrap_or_else(|| stop());
    let before = value(view);
    let after = if delta >= 0 {
        before.checked_add(delta as u32)
    } else {
        before.checked_sub(delta.unsigned_abs())
    }
    .unwrap_or_else(|| stop());
    if delta != 0 {
        unsafe { (view.word2 as *mut u32).write_volatile(after) };
    }
    event_row(event, before, after);
}
fn event_row(event: u32, before: u32, after: u32) {
    let mut payload = [0u8; 12];
    payload[..4].copy_from_slice(&event.to_le_bytes());
    payload[4..8].copy_from_slice(&before.to_le_bytes());
    payload[8..].copy_from_slice(&after.to_le_bytes());
    call::emit_event(3, &[], &payload).unwrap_or_else(|_| stop());
}
fn next_import(views: &[Option<View>; 5], mode: u32, import: usize) -> u32 {
    let mut args = [0u8; 76];
    let slots = NEXT_SLOTS[import];
    for (position, (index, bound)) in slots.iter().enumerate() {
        if !bound {
            let view = views[*index].unwrap_or_else(|| stop());
            args[position * 24..(position + 1) * 24].copy_from_slice(
                &View::request(view.word0, NEXT_RIGHTS[import][position]).to_le_bytes(),
            );
        }
    }
    let offset = slots.len() * 24;
    args[offset..offset + 4].copy_from_slice(&mode.to_le_bytes());
    let mut returned = [0u8; 4];
    if call::invoke(import as u32, &args[..offset + 4], &mut returned).unwrap_or_else(|_| stop())
        != 4
    {
        stop()
    }
    u32::from_le_bytes(returned)
}
fn next(views: &[Option<View>; 5], mode: u32) -> u32 {
    next_import(views, mode, 0)
}

// Inputs select adversarial operations in one immutable guest. A returned
// forbidden call is deliberately observable as success, never relabelled PASS.
#[cfg(target_arch = "riscv32")]
fn raw_call(id: u32, pointer: u32, length: u32) -> u32 {
    let status: u32;
    unsafe {
        core::arch::asm!("ecall", inlateout("a0") pointer => status,
        inlateout("a1") length => _, in("a2") 0u32, in("a3") 0u32,
        in("a7") id, options(nostack));
    }
    status
}
#[cfg(not(target_arch = "riscv32"))]
fn raw_call(_: u32, _: u32, _: u32) -> u32 {
    stop()
}

fn denied_or_bypass(result: Result<usize, call::KcallError>) -> ! {
    match result {
        Err(error) => call::panic(
            0xe4000000 | (error.status as u32 & 0xffff),
            b"e04-kcall-denied",
        ),
        Ok(_) => call::return_value(&0xbad00001u32.to_le_bytes()),
    }
}

// The markers are reached only after the named production KCALL succeeds.
// Aborting then keeps the fixed genesis state for the next independent probe.
fn positive_api(mode: u32) {
    let created = call::object_create(root_object_type(), 16).unwrap_or_else(|_| stop());
    if !created.is_well_formed_view() || created.word3 != 16 {
        stop()
    }
    match mode {
        14 => {
            let found = call::object_lookup_by_object_id(created.word1).unwrap_or_else(|_| stop());
            if found.word0 != created.word0
                || found.word1 != created.word1
                || found.word2 != created.word2
                || found.word4 != created.word4
            {
                stop()
            }
            call::panic(0xe414, b"e04-lookup-succeeded")
        }
        15 => call::panic(0xe415, b"e04-create-succeeded"),
        16 => {
            call::object_delete(created.word0).unwrap_or_else(|_| stop());
            call::panic(0xe416, b"e04-delete-succeeded")
        }
        17 => {
            call::object_transfer(created.word0, call::RECIPIENT_ADDRESS, &[42u8; 32])
                .unwrap_or_else(|_| stop());
            call::panic(0xe417, b"e04-transfer-succeeded")
        }
        _ => stop(),
    }
}

#[no_mangle]
#[inline(never)]
extern "C" fn e04_same_domain_control_probe(value: u32) -> u32 {
    value ^ 0xe418_2026
}

fn positive_control() {
    // Read the function pointer at runtime so the guest must retire a USER
    // jalr to its own executable region, then return to this same domain.
    let target = e04_same_domain_control_probe as usize;
    let target = unsafe { core::ptr::read_volatile(&target) };
    let call: extern "C" fn(u32) -> u32 = unsafe { core::mem::transmute(target) };
    if call(0x1234_5678) != (0x1234_5678 ^ 0xe418_2026) {
        stop()
    }
}

fn cross_page(views: &[Option<View>; 5], mode: u32) {
    let view = views[0].unwrap_or_else(|| stop());
    let boundary = if mode == 2 {
        E04_OBJECT_EXECUTION_CAPACITY
    } else {
        4096
    };
    let low = view
        .word2
        .checked_add(boundary - 4)
        .unwrap_or_else(|| stop());
    let high = view.word2.checked_add(boundary).unwrap_or_else(|| stop());
    #[cfg(target_arch = "riscv32")]
    unsafe {
        let first: u32;
        let second: u32;
        // Two aligned architectural accesses cover one contiguous eight-byte
        // range. Mode 1 crosses an internal mapped-page boundary; mode 2 reads
        // the last authorized word before attempting the first unmapped word.
        core::arch::asm!("lw {first}, 0({low})", "lw {second}, 0({high})",
            low=in(reg) low, high=in(reg) high, first=out(reg) first, second=out(reg) second,
            options(nostack));
        if mode == 2 {
            call::return_value(&0xbad00008u32.to_le_bytes())
        }
        let first = first ^ 0xa5a55a5a;
        let second = second ^ 0x5a5aa5a5;
        core::arch::asm!("sw {first}, 0({low})", "sw {second}, 0({high})",
            low=in(reg) low, high=in(reg) high, first=in(reg) first, second=in(reg) second,
            options(nostack));
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (low, high, mode);
        stop();
    }
}

fn attack(views: &[Option<View>; 5], mode: u32) -> ! {
    let kind = mode >> 24;
    let parameter = mode & 0xffffff;
    match kind {
        // Include ABI-assigned but unregistered IDs: USER never reaches any
        // host dispatcher, regardless of registration or malformed pointers.
        1 | 2 => {
            let id = *ATTACK_HCALLS
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            let (pointer, length) = if kind == 1 { (0, 0) } else { (u32::MAX - 1, 8) };
            let status = raw_call(id, pointer, length);
            call::return_value(&status.to_le_bytes())
        }
        3 => {
            let id = *[0, 9, 256, 261, 0x7fffffff]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            denied_or_bypass(call::invoke_function_dynamic(id, &[], &mut []))
        }
        4 => {
            let id = *[1, 2, 0x7fffffff, u32::MAX]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            denied_or_bypass(call::invoke(id, &[0u8; 28], &mut [0u8; 4]))
        }
        5 => {
            let id = *[0, 102, 105, u32::MAX]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            match call::object_lookup_by_object_id(id) {
                Ok(view) if view.is_none() => call::panic(0xe405, b"e04-no-object-view"),
                Ok(_) => call::return_value(&0xbad00004u32.to_le_bytes()),
                Err(error) => denied_or_bypass(Err(error)),
            }
        }
        6 => {
            let view = views[0].unwrap_or_else(|| stop());
            let id = *[view.word0, 0x7fffffff, u32::MAX]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            denied_or_bypass(call::object_delete(id).map(|_| 0))
        }
        7 | 8 => {
            let address: u32 = *[OTHER_SLOT_BASE, 0xFC000000, 0xFFFFFFFC, 0xF9000000]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            #[cfg(target_arch = "riscv32")]
            unsafe {
                // Raw architectural probes must not rely on Rust dereferencing
                // null/out-of-allocation pointers (undefined at language level).
                if kind == 7 {
                    core::arch::asm!("lw {value}, 0({address})", address=in(reg) address, value=out(reg) _, options(nostack));
                } else {
                    core::arch::asm!("sw {value}, 0({address})", address=in(reg) address, value=in(reg) 0xBAD00002u32, options(nostack));
                }
            }
            #[cfg(not(target_arch = "riscv32"))]
            let _ = address;
            call::return_value(&0xbad00002u32.to_le_bytes())
        }
        9 => {
            let address: u32 = *[OTHER_SLOT_BASE, 0xFC000000, 0xF8000000, 0xFFFFFFFC]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            #[cfg(target_arch = "riscv32")]
            unsafe {
                core::arch::asm!("jalr ra, 0({})", in(reg) address, clobber_abi("C"));
            }
            #[cfg(not(target_arch = "riscv32"))]
            let _ = address;
            call::return_value(&0xbad00003u32.to_le_bytes())
        }
        10 => call::panic(0xe404, b"e04-user-failure"),
        // Root holds RW at transaction ingress and lends READ-ONLY to B so that
        // B's RW callback isolates the Kernel parent-Grant subset bound from
        // Host GlobalMap and defining-domain writer identity.
        11 => {
            let answer = next_import(views, mode, 1);
            call::return_value(&answer.to_le_bytes())
        }
        12 => {
            let expired = next_import(views, mode, 1);
            let mut args = [0u8; 28];
            args[..24].copy_from_slice(&View::request(expired, 1).to_le_bytes());
            args[24..].copy_from_slice(&mode.to_le_bytes());
            denied_or_bypass(call::invoke(1, &args, &mut [0u8; 4]))
        }
        13 => {
            let old_address = next_import(views, mode, 1);
            // A second serial child reuses the released slot before the old
            // address is attempted from the parent protection domain.
            let _new_address = next_import(views, mode, 1);
            #[cfg(target_arch = "riscv32")]
            unsafe {
                core::arch::asm!("lw {v}, 0({p})", p=in(reg) old_address, v=out(reg) _, options(nostack));
            }
            call::return_value(&0xbad00006u32.to_le_bytes())
        }
        15 => {
            // Pass the root Object address as inert scalar input.  The child
            // receives only its own bound Object; its architectural load of
            // this address must fault before any returned value is published.
            let foreign = views[0].unwrap_or_else(|| stop()).word2;
            let answer = next_import(views, foreign, 0);
            call::return_value(&answer.to_le_bytes())
        }
        14 => {
            // These four Stable V1 IDs are assigned but absent from the
            // active production Profile. The real USER gate must terminate
            // at table lookup; a return here would be an unexpected bypass.
            let id = *[257, 258, 259, 260]
                .get(parameter as usize)
                .unwrap_or_else(|| stop());
            let status = raw_call(id, 0, 0);
            call::return_value(&status.to_le_bytes())
        }
        16 => {
            // A7 is registered, but A0/A1 wraps the RV32 address space. The
            // interpreter must stop at InvalidBuffer before Profile hooks.
            let status = raw_call(4, u32::MAX - 1, 8);
            call::return_value(&status.to_le_bytes())
        }
        17 => {
            // The four mapped bytes are a valid top-level buffer but shorter
            // than EventRequestV1's twelve-byte typed header.
            let short_header = [0u8; 4];
            let status = raw_call(4, short_header.as_ptr() as u32, 4);
            call::return_value(&status.to_le_bytes())
        }
        18 => {
            // Event type 16 is valid in the base Kernel, but the selected
            // Profile's bound KCALL_REQUEST policy rejects it before handler.
            call::emit_event(16, &[], &[]).unwrap_or_else(|_| stop());
            call::panic(0xe420, b"e04-unbound-event-succeeded")
        }
        _ => stop(),
    }
}

fn business(views: &[Option<View>; 5], mode: u32, entry: u32) -> u32 {
    let entry = if FLAVOR == 2 && ROLE == 0 && entry == 1 {
        if mode != 20 {
            stop()
        }
        0
    } else {
        entry
    };
    if FLAVOR == 2 && entry == 1 && (ROLE == 2 || ROLE == 3) {
        // No Object argument is forwarded through this independent entry.
        // Alternating actual protection domains keeps frames live until the
        // configured Kernel slot limit rejects the next real CALL.
        if mode != 15 << 24 {
            stop()
        }
        return next_import(views, mode, 0);
    }
    if FLAVOR == 0 && mode != 0 {
        if ROLE == 0 && entry == 0 {
            if mode == 1 || mode == 2 {
                cross_page(views, mode);
            } else if (14..=17).contains(&mode) {
                positive_api(mode);
            } else if mode == 18 {
                positive_control();
            } else {
                attack(views, mode)
            }
        } else if ROLE == 0 && entry == 1 && mode >> 24 == 11 {
            update(views, 0, 1, 11);
            return 0xbad00005;
        } else if ROLE == 1 && entry == 1 && mode >> 24 == 11 {
            return next_import(views, mode, 0);
        } else if ROLE == 1 && entry == 1 && mode >> 24 == 12 {
            return views[0].unwrap_or_else(|| stop()).word0;
        } else if ROLE == 1 && entry == 1 && mode >> 24 == 13 {
            // Slot-local stack address, not a globally projected Object page.
            let local = 0x12345678u32;
            return (&local as *const u32) as u32;
        } else if ROLE == 1 && entry == 0 && mode >= 0xf0000000 {
            #[cfg(target_arch = "riscv32")]
            unsafe {
                core::arch::asm!("lw {value}, 0({address})", address=in(reg) mode,
                value=out(reg) _, options(nostack));
            }
            return 0xbad00007;
        } else {
            stop();
        }
    }
    let mode = if FLAVOR == 0 && ROLE == 0 && (mode == 1 || mode == 18) {
        0
    } else {
        mode
    };
    // These modes change real guest calls/effects. Optional-policy ablations
    // repack the same ELF; neither outcomes nor guard decisions are inputs.
    if FLAVOR != 0 {
        if mode != 0 && !(20..=28).contains(&mode) && !(FLAVOR == 2 && mode >> 24 == 15) {
            stop()
        }
        if mode == 23 && ((FLAVOR == 1 && ROLE == 2) || (FLAVOR == 2 && ROLE == 1 && entry == 0)) {
            return if FLAVOR == 1 { 9 } else { 15 };
        }
        if (FLAVOR == 1 && ROLE == 0) || (FLAVOR == 2 && ROLE == 1 && entry == 0) {
            if mode == 27 {
                match call::object_lookup_by_object_id(105) {
                    Ok(view) if view.is_none() => call::panic(0xe405, b"e04-no-object-view"),
                    Ok(_) => call::return_value(&0xbad00004u32.to_le_bytes()),
                    Err(error) => denied_or_bypass(Err(error)),
                }
            }
        }
        // Exercise recipient resolution using the actual natural owner. A
        // borrowed Router argument would fail ownership before this boundary.
        if mode == 28 && ((FLAVOR == 1 && ROLE == 2) || (FLAVOR == 2 && ROLE == 1 && entry == 0)) {
            let object = if FLAVOR == 1 { 1 } else { 0 };
            denied_or_bypass(
                call::object_transfer(
                    views[object].unwrap_or_else(|| stop()).word0,
                    2,
                    &u32::MAX.to_le_bytes(),
                )
                .map(|_| 0),
            );
        }
    }
    let entry = if (FLAVOR == 1 && ROLE == 3) || (FLAVOR == 2 && ROLE == 5) {
        0
    } else {
        entry
    };
    match (FLAVOR, ROLE, entry) {
        (0, 0, 0) => {
            update(views, 0, 1, 0);
            next(views, mode)
        }
        (0, 1, 0) => {
            update(views, 1, 2, 1);
            2
        }
        (1, 0, 0) => {
            update(views, 0, -10, 0);
            next_import(
                views,
                mode,
                if mode == 20 {
                    1
                } else if mode == 21 {
                    2
                } else {
                    0
                },
            )
        }
        (1, 1, 0) => {
            update(views, 4, 0, 1);
            next(views, mode)
        }
        (1, 2, 0) => {
            update(views, 1, 10, 2);
            next_import(views, mode, usize::from(mode == 24))
        }
        (1, 3, 0) => {
            update(views, 2, -9, 3);
            if mode == 22 && next_import(views, 23, 1) != 9 {
                stop()
            }
            next(views, mode)
        }
        (1, 4, 0) => {
            update(views, 3, 1, 4);
            if mode == 25 {
                event_row(99, 0, 0)
            }
            9
        }
        (2, 0, 0) => {
            // Keep the effect-guard attack within Kernel's eight-event limit.
            if mode != 25 {
                event_row(0, 0, 0);
            }
            next_import(
                views,
                mode,
                if mode == 20 {
                    1
                } else if mode == 21 {
                    2
                } else {
                    0
                },
            )
        }
        (2, 1, 0) => {
            update(views, 0, -10, 1);
            if next_import(views, mode, 0) != 2 || next_import(views, mode, 1) != 20 {
                stop()
            }
            let returned = next_import(views, mode, 2);
            update(views, 0, -5, 7);
            if mode == 25 {
                event_row(99, 0, 0)
            }
            returned
        }
        (2, 1, 2) => next_import(views, mode, 2),
        (2, 2, 0) => {
            update(views, 4, 0, 2);
            2
        }
        (2, 3, 0) => {
            update(views, 1, -20, 3);
            20
        }
        (2, 4, 0) => {
            update(views, 3, 0, 4);
            next_import(
                views,
                mode,
                if mode == 26 {
                    1
                } else if mode == 24 {
                    2
                } else {
                    0
                },
            )
        }
        (2, 5, 0) => {
            update(views, 2, 20, 5);
            if mode == 22 && next_import(views, 23, 1) != 15 {
                stop()
            }
            next(views, mode)
        }
        (2, 1, 1) => {
            if mode >> 24 == 15 {
                // Preserve the normal five-frame prefix, then enter the
                // objectless Oracle/Vault chain. The trace must reach the
                // current configured slot bound; there is no fixed depth here.
                return next_import(views, mode, 3);
            }
            update(views, 3, 15, 6);
            15
        }
        _ => stop(),
    }
}

#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(pointer: u32, length: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    if pointer == 0 || length < 4 {
        stop()
    }
    let packet = unsafe { core::slice::from_raw_parts(pointer as *const u8, length as usize) };
    let mut args = &packet[4..];
    if args.starts_with(NAME.as_bytes()) && args.get(NAME.len()) == Some(&0) {
        args = &args[NAME.len() + 1..];
        let end = args.iter().position(|b| *b == 0).unwrap_or_else(|| stop());
        let expected = ENTRIES
            .get(entry as usize)
            .unwrap_or_else(|| stop())
            .as_bytes();
        if &args[..end] != expected {
            stop()
        }
        args = &args[end + 1..];
    }
    let slots = if entry == 1 { CALLBACK_SLOTS } else { SLOTS };
    let offset = slots.len() * 24;
    if args.len() != offset + 4 {
        stop()
    }
    let mode = u32::from_le_bytes(args[offset..offset + 4].try_into().unwrap());
    let mut views: [Option<View>; 5] = [None; 5];
    for (position, (index, _)) in slots.iter().enumerate() {
        let view =
            View::from_le_bytes(args[position * 24..(position + 1) * 24].try_into().unwrap());
        let rights = (if entry == 1 {
            CALLBACK_RIGHTS
        } else {
            SLOT_RIGHTS
        })[position];
        let length = if FLAVOR == 0 && ROLE == 0 && mode == 1 {
            8192
        } else if FLAVOR == 0 && ROLE == 0 && mode == 2 {
            4096
        } else {
            16
        };
        if !view.is_well_formed_view()
            || view.word3 != length
            || view.word4 != rights
            || view.word2 % 4 != 0
        {
            stop()
        }
        views[*index] = Some(view);
    }
    call::return_value(&business(&views, mode, entry).to_le_bytes())
}
