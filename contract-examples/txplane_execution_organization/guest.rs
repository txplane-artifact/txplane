// The v2 business input counts logical steps. Each RW step includes a call
// back to the defining member. All execution organizations use this same BPA.
use txplane_runtime::call;
const SLOT: usize = call::ObjectValueSlotV1::BYTE_LEN as usize;
const INPUT: usize = 12;
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}
#[track_caller]
fn check(ok: bool) {
    if !ok {
        call::panic(
            0xe770 + core::panic::Location::caller().line(),
            b"G7 oracle mismatch",
        );
    }
}
fn read(view: &call::ObjectValueSlotV1, offset: u32) -> u32 {
    check(offset.checked_add(4).is_some_and(|end| end <= view.word3));
    unsafe { core::ptr::read_volatile((view.word2 + offset) as *const u32) }
}
fn checksum(view: &call::ObjectValueSlotV1) -> u32 {
    let mut sum = 0u32;
    let mut offset = 0;
    while offset < view.word3 {
        sum = sum.rotate_left(3) ^ read(view, offset);
        offset += 4096;
    }
    sum ^ read(view, view.word3 - 4)
}
const VERSION: u32 = 0x4737_0002;

fn write_owned(args: &[u8]) -> ! {
    check(ROLE == 0 && args.len() == SLOT + INPUT);
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..SLOT].try_into().unwrap());
    check(view.is_well_formed_view() && view.word4 & call::GRANT_WRITE != 0);
    check(matches!(view.word3, 256 | 4096 | 65536));
    let pages = word(&args[SLOT..]);
    let step = word(&args[SLOT + 4..]);
    let rollback = word(&args[SLOT + 8..]);
    check(pages <= view.word3.div_ceil(4096) && (1..=32).contains(&step) && rollback <= 1);
    let base = if rollback == 1 { 0x4800_0000 } else { 0x4700_0000 };
    for page in 0..pages {
        let address = (view.word2 + page * 4096) as *mut u32;
        unsafe { core::ptr::write_volatile(address, base + step * 256 + page); }
    }
    call::return_value(&checksum(&view).to_le_bytes())
}

fn request_write(view: &call::ObjectValueSlotV1, pages: u32, step: u32, rollback: bool) {
    check(ROLE == 1 || ROLE == 2);
    let mut payload = [0u8; SLOT + INPUT];
    let request = call::ObjectValueSlotV1::request(view.word0, call::GRANT_READ | call::GRANT_WRITE);
    payload[..SLOT].copy_from_slice(&request.to_le_bytes());
    for (dest, value) in payload[SLOT..].chunks_exact_mut(4).zip([pages, step, u32::from(rollback)]) {
        dest.copy_from_slice(&value.to_le_bytes());
    }
    let mut result = [0u8; 4];
    check(call::invoke(4, &payload, &mut result).ok() == Some(4));
    check(word(&result) == checksum(view));
}
fn invoke(target: u32, entry: u32, view: &call::ObjectValueSlotV1, input: [u32; 8]) -> u32 {
    check(target != ROLE);
    let mut payload = [0u8; SLOT + INPUT];
    let rights = call::GRANT_READ | if entry == 1 { call::GRANT_WRITE } else { 0 };
    let grant = if input[4] == 4 { u32::MAX } else { view.word0 };
    payload[..SLOT].copy_from_slice(&call::ObjectValueSlotV1::request(grant, rights).to_le_bytes());
    let control = input[2]
        | (input[3] << 3)
        | (input[4] << 8)
        | (input[5] << 11)
        | (input[6] << 19)
        | (input[7] << 22);
    for (i, value) in [input[0], input[1], control].iter().enumerate() {
        payload[SLOT + i * 4..SLOT + i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    let private = [0xa7000000u32 | (ROLE << 16) | input[5]; 8];
    let mut out = [0u8; 4];
    let import = (target - u32::from(target > ROLE)) * 2 + entry;
    check(call::invoke(import, &payload, &mut out).ok() == Some(4));
    for value in &private {
        check(unsafe { core::ptr::read_volatile(value) } == 0xa7000000 | (ROLE << 16) | input[5]);
    }
    word(&out)
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    check(ptr != 0 && len >= 4);
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(NAME) {
        args = &args[NAME.len()..];
        let end = args
            .iter()
            .position(|b| *b == 0)
            .unwrap_or_else(|| call::panic(0xe771, b"entry name"));
        args = &args[end + 1..];
    }
    if entry == 6 {
        write_owned(args);
    }
    if entry >= 2 {
        grant_boundary(args, entry);
    }
    check(entry <= 1 && args.len() == SLOT + INPUT);
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..SLOT].try_into().unwrap());
    check(view.is_well_formed_view() && matches!(view.word3, 256 | 4096 | 65536));
    let control = word(&args[SLOT + 8..]);
    check(control >> 23 == 0);
    let mut input = [
        word(&args[SLOT..]),
        word(&args[SLOT + 4..]),
        control & 7,
        (control >> 3) & 31,
        (control >> 8) & 7,
        (control >> 11) & 255,
        (control >> 19) & 7,
        (control >> 22) & 1,
    ];
    let [version, calls, depth, writes, scenario, ordinal, level, topology] = input;
    check(version == VERSION && (1..=128).contains(&calls) && (entry == 0 || calls <= 32));
    check(matches!(depth, 2 | 3 | 4) && level < depth && topology <= 1);
    check(writes <= (view.word3 + 4095) / 4096 && (entry == 1 || writes == 0));
    let result = if level == 0 {
        check(ROLE == 0 && ordinal == 0);
        let mut total = 0u32;
        for step in 1..=if depth == 2 { calls } else { 1 } {
            input[5] = step;
            input[6] = 1;
            let target = if depth == 2 && calls == 3 && step == 2 {
                2
            } else {
                1
            };
            let result = invoke(target, entry, &view, input);
            if depth == 2 {
                check(result == checksum(&view));
            }
            if entry == 1 {
                for page in 0..writes {
                    check(read(&view, page * 4096) == 0x47000000 + step * 256 + page);
                }
            }
            total = total.wrapping_add(result);
        }
        total
    } else {
        if entry == 1 {
            request_write(&view, writes, ordinal, matches!(scenario, 1..=3));
        }
        match scenario {
            1 => call::panic(0xe775, b"failure after writes"),
            2 => loop {
                unsafe {
                    core::ptr::read_volatile(view.word2 as *const u32);
                }
            },
            3 => unsafe {
                core::ptr::write_volatile(0 as *mut u32, 1);
            },
            5 => unsafe {
                core::ptr::write_volatile(view.word2 as *mut u32, 1);
            },
            _ => (),
        }
        let local = checksum(&view);
        if level + 1 < depth {
            input[5] += 1;
            input[6] += 1;
            let target = if topology == 1 {
                0
            } else if ROLE == 1 {
                2
            } else {
                1
            };
            let child = invoke(target, entry, &view, input);
            check(local == checksum(&view));
            local.wrapping_add(child)
        } else {
            local
        }
    };
    call::return_value(&result.to_le_bytes());
}

// Eight root Grants, then actual child delegations up to the shared ABI limit.
// Overflow is tested while still inside the independent frame budget.
fn grant_boundary(args: &[u8], entry: u32) -> ! {
    const LIMIT: u32 = txplane_abi::suite::stable_v1::ledger::MAX_GRANTS as u32;
    check(LIMIT >= 16 && LIMIT % 8 == 0);
    let width = if ROLE == 1 && entry == 3 { 7 } else { 8 };
    check(ROLE <= 1 && (2..=5).contains(&entry) && args.len() == width * SLOT);
    let views: [call::ObjectValueSlotV1; 8] = core::array::from_fn(|i| {
        let index = i.min(width - 1);
        let view = call::ObjectValueSlotV1::from_le_bytes(
            args[index * SLOT..(index + 1) * SLOT].try_into().unwrap(),
        );
        check(view.is_well_formed_view() && view.word3 == 4096);
        view
    });
    let wanted = match entry {
        2 => LIMIT,
        3 => LIMIT - 1,
        4 => LIMIT + 1,
        _ => 16,
    };
    let result = if ROLE == 1 {
        views[..width]
            .iter()
            .fold(0u32, |sum, view| sum.wrapping_add(checksum(view)))
    } else {
        check(width == 8);
        let mut remaining = wanted - 8;
        let mut calls = 0;
        let mut sum = 0u32;
        while remaining != 0 {
            calls += 1;
            let n = remaining.min(8) as usize;
            let result = if n == 1 {
                invoke(1, 0, &views[0], [VERSION, calls, 2, 0, 0, calls, 1, 0])
            } else {
                check(n == 7 || n == 8);
                let mut payload = [0u8; 8 * SLOT];
                for i in 0..n {
                    payload[i * SLOT..(i + 1) * SLOT].copy_from_slice(
                        &call::ObjectValueSlotV1::request(views[i].word0, call::GRANT_READ)
                            .to_le_bytes(),
                    );
                }
                let mut out = [0u8; 4];
                check(
                    call::invoke(if n == 8 { 4 } else { 5 }, &payload[..n * SLOT], &mut out).ok()
                        == Some(4),
                );
                word(&out)
            };
            let expected = views[..n]
                .iter()
                .fold(0u32, |sum, view| sum.wrapping_add(checksum(view)));
            check(result == expected);
            sum = sum.wrapping_add(result);
            remaining -= n as u32;
        }
        check(calls == (wanted - 8 + 7) / 8);
        sum
    };
    call::return_value(&result.to_le_bytes());
}
