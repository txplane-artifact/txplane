// Cross-domain Coin acceptance, separate from G7's timed object matrix.
use txplane_runtime::{call, coin::Coin, object::ID};
const SLOT: usize = call::ObjectValueSlotV1::BYTE_LEN as usize;
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}
#[track_caller]
fn check(ok: bool) {
    if !ok {
        call::panic(0xee000000 + core::panic::Location::caller().line(), b"G7 Coin lifecycle mismatch");
    }
}
fn view(bytes: &[u8]) -> call::ObjectValueSlotV1 {
    let value = call::ObjectValueSlotV1::from_le_bytes(bytes[..SLOT].try_into().unwrap());
    check(value.is_well_formed_view() && value.word3 == 40 && value.word4 == 1);
    value
}
fn read(value: &call::ObjectValueSlotV1, amount: u64) -> ([u8; 32], Coin) {
    let mut bytes = [0; 40];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        *byte = unsafe { core::ptr::read_volatile((value.word2 + offset as u32) as *const u8) };
    }
    check(u64::from_le_bytes(bytes[32..].try_into().unwrap()) == amount);
    let uid = bytes[..32].try_into().unwrap();
    let coin = Coin::load(ID::from_bytes(uid));
    check(coin.value() == amount && coin.object_view().object_id() == value.word1);
    (uid, coin)
}
fn return_ref(grant: u32, bytes: &mut [u8]) {
    bytes[..SLOT].copy_from_slice(&call::ObjectValueSlotV1::return_ref(grant).to_le_bytes());
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    // Entry 1 is a real target for the CALL_ENTER denial case. If the hook
    // fails to reject it, the distinct panic proves that C actually ran.
    if ROLE == 2 && entry == 1 {
        call::panic(0xe78c, b"CALL_ENTER denied target executed");
    }
    check(entry == 0 && ptr != 0 && len >= 4);
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(NAME) {
        args = &args[NAME.len()..];
        let end = args.iter().position(|b| *b == 0).unwrap();
        args = &args[end + 1..];
    }
    let slots = if ROLE == 2 { 2 } else { 1 };
    check(args.len() == slots * SLOT + 4);
    let scenario = word(&args[slots * SLOT..]);
    check(scenario <= 12);
    let first = view(args);
    if ROLE == 0 {
        let (original_uid, _) = read(&first, 1000);
        let private = [0x47ab12cdu32; 16];
        let mut input = [0; SLOT + 4];
        input[..SLOT]
            .copy_from_slice(&call::ObjectValueSlotV1::request(first.word0, 3).to_le_bytes());
        input[SLOT..].copy_from_slice(&scenario.to_le_bytes());
        let mut split = [0; 2 * SLOT];
        let length = call::invoke(0, &input, &mut split).unwrap_or_else(|error| call::panic(error.status as u32, b"G7 CALL split rejected"));
        check(length == split.len());
        let new = view(&split);
        let old = view(&split[SLOT..]);
        let (new_uid, _) = read(&new, 250);
        let (returned_uid, _) = read(&old, 750);
        check(original_uid == returned_uid && new_uid != original_uid && first.word1 == old.word1);
        let mut merge = [0; 2 * SLOT + 4];
        for (i, v) in [new, old].iter().enumerate() {
            merge[i * SLOT..(i + 1) * SLOT]
                .copy_from_slice(&call::ObjectValueSlotV1::request(v.word0, 3).to_le_bytes());
        }
        merge[2 * SLOT..].copy_from_slice(&scenario.to_le_bytes());
        let mut merged = [0; SLOT];
        let length = call::invoke(if scenario == 12 { 2 } else { 1 }, &merge, &mut merged)
            .unwrap_or_else(|error| call::panic(error.status as u32, b"G7 CALL merge rejected"));
        if scenario == 12 {
            call::panic(0xe78d, b"parent resumed after CALL_ENTER denial");
        }
        check(length == SLOT);
        let final_view = view(&merged);
        let (final_uid, _) = read(&final_view, 1000);
        check(
            final_uid == new_uid && final_view.word1 == new.word1 && final_view.word0 == new.word0,
        );
        for value in &private {
            check(unsafe { core::ptr::read_volatile(value) } == 0x47ab12cd);
        }
        if scenario == 7 {
            let _ = Coin::load(ID::from_bytes(original_uid));
            call::panic(0xe78f, b"consumed UID accepted");
        }
        if scenario == 8 {
            call::panic(0xe788, b"failure after CREATE and DELETE");
        }
        if scenario == 9 {
            unsafe {
                core::ptr::read_volatile(old.word2 as *const u32);
            };
            call::panic(0xe78f, b"consumed view accepted");
        }
        if scenario == 10 {
            // The existing cost_guard denies a nonempty event set at final
            // CHECK. CREATE, DELETE and all object checks have already run.
            // Cold and recovery use the same active hook with no event.
            call::emit_event(15, &[], b"G7 final CHECK after CREATE and DELETE")
                .unwrap_or_else(|e| call::panic(e.status as u32, b"G7 event rejected early"));
        }
        call::return_value(&1000u32.to_le_bytes());
    } else if ROLE == 1 {
        let (_, mut original) = read(&first, 1000);
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let new = original.split(250, &mut ctx);
        let new_view = new.object_view();
        check(new_view.rights() == 1 && new.value() == 250 && original.value() == 750);
        let mut actual = [0; 40];
        new_view.read_at(0, &mut actual);
        check(u64::from_le_bytes(actual[32..].try_into().unwrap()) == 250);
        match scenario {
            1 => call::panic(0xe781, b"failure after split CREATE"),
            2 => loop {
                unsafe {
                    core::ptr::read_volatile(new_view.address() as *const u32);
                }
            },
            3 => unsafe {
                core::ptr::write_volatile(0 as *mut u32, 1);
            },
            6 => unsafe {
                core::ptr::write_volatile(new_view.address() as *mut u32, 1);
            },
            11 => unsafe {
                // This is an admitted runtime address, deliberately outside
                // RX code. Exercise fetch permission after real CREATE/write.
                core::arch::asm!("jalr zero, 0({target})", target = in(reg) new_view.address(),
                    options(noreturn));
            },
            _ => {}
        }
        let mut result = [0; 2 * SLOT];
        return_ref(
            if scenario == 4 {
                u32::MAX
            } else {
                new_view.grant_id()
            },
            &mut result,
        );
        return_ref(first.word0, &mut result[SLOT..]);
        if scenario == 5 {
            result[8..12].copy_from_slice(&1u32.to_le_bytes());
        }
        call::return_value(&result);
    } else {
        let second = view(&args[SLOT..]);
        let (_, mut target) = read(&first, 250);
        let (_, source) = read(&second, 750);
        target.join(source);
        check(target.value() == 1000);
        read(&first, 1000);
        let mut result = [0; SLOT];
        return_ref(first.word0, &mut result);
        call::return_value(&result);
    }
}
