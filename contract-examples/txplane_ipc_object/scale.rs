// Object-scale-v2 guest entries. The two imports on A use the same IDs as B’s read and write entries.
// Preparation fills the real object, with no equally sized private heap buffer.
const SCALE_RO: u32 = 0;
const SCALE_RW: u32 = 1;
const PREPARE: u32 = 2;

fn scale_next(mut state: u32) -> u32 {
    state ^= state << 13;
    state ^= state >> 17;
    state ^ (state << 5)
}

fn scale_delta(seed: u32, transaction: u32, round: u32) -> u32 {
    1 + ((transaction.wrapping_mul(17).wrapping_add(round * 13) ^ seed) & 255)
}

#[cfg(all(feature = "g2-scale-light-v2", feature = "g2-locality-v2"))]
compile_error!("choose one G2 workload identity");

// Return the prior value of the last record as a receipt. A reads the updated
// record through its own restored view to obtain the applied delta for the next CALL.
#[cfg(feature = "g2-locality-v2")]
fn update_records(view: &call::ObjectValueSlotV1, mut offset: u32, end: u32, delta: u32) -> u32 {
    let mut last_before = 0;
    macro_rules! update {
        ($offset:expr) => {{
            let at = $offset;
            let old = read(view, at);
            unsafe { core::ptr::write_volatile((view.word2 + at) as *mut u32, old.wrapping_add(delta)) };
            old
        }};
    }
    let bulk_end = offset + ((end - offset) & !31);
    while offset < bulk_end {
        update!(offset); update!(offset + 4); update!(offset + 8); update!(offset + 12);
        update!(offset + 16); update!(offset + 20); update!(offset + 24);
        last_before = update!(offset + 28);
        offset += 32;
    }
    while offset < end {
        last_before = update!(offset);
        offset += 4;
    }
    last_before
}

#[cfg(feature = "g2-locality-v2")]
fn range_entry(args: &[u8], entry: u32) -> ! {
    check(entry == SCALE_RW && args.len() == SLOT + 24);
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..SLOT].try_into().unwrap());
    let controls = &args[SLOT..];
    let position = word(controls);
    let count_or_delta = word(&controls[4..]);
    let width = word(&controls[8..]);
    let scenario = word(&controls[20..]);
    check(view.is_well_formed_view() && width >= 4 && width % 4 == 0 && width <= view.word3);
    if !CALLER {
        let start = position;
        check(start % 4 == 0 && start <= view.word3 - width);
        let old_tail = update_records(&view, start, start + width, count_or_delta);
        scale_after_write(&view, scenario);
        call::return_value(&old_tail.to_le_bytes());
    }
    let calls = count_or_delta;
    let seed = word(&controls[12..]);
    let transaction = word(&controls[16..]);
    check((1..=16).contains(&calls) && seed != 0 && transaction != 0);
    let (base, cycle_end) = {
        let windows = position;
        let bank = view.word3.min(128 * 1024);
        check(windows > 0 && windows <= calls && calls % windows == 0 && width % 4096 == 0);
        check(windows <= bank / width);
        // Anchor the first byte identically for all locality and call-count controls.
        let base = ((seed - 1).wrapping_add(transaction - 1) % (view.word3 / bank)) * bank;
        (base, base + windows * width)
    };
    let mut start = base;
    let grant = if scenario == 4 { u32::MAX } else { view.word0 };
    let mut payload = [0u8; SLOT + 24];
    payload[..SLOT].copy_from_slice(&call::ObjectValueSlotV1::request(
        grant, call::GRANT_READ | call::GRANT_WRITE,
    ).to_le_bytes());
    payload[SLOT..].copy_from_slice(controls);
    let mut delta = scale_delta(seed, transaction, 0);
    let mut last_after = 0u32;
    for round in 1..=calls {
        payload[SLOT..SLOT + 4].copy_from_slice(&start.to_le_bytes());
        payload[SLOT + 4..SLOT + 8].copy_from_slice(&delta.to_le_bytes());
        // Inject a deliberate failure after the final segment has been written.
        let child_scenario = if scenario == 1 && round < calls { 0 } else { scenario };
        payload[SLOT + 20..].copy_from_slice(&child_scenario.to_le_bytes());
        let mut response = [0u8; 4];
        let n = call::invoke(SCALE_RW, &payload, &mut response)
            .unwrap_or_else(|_| call::panic(0xe724, b"range update call failed"));
        check(n == 4);
        last_after = read(&view, start + width - 4);
        delta = last_after.wrapping_sub(word(&response));
        if scenario == 6 {
            unsafe { core::ptr::write_volatile(view.word2 as *mut u32, 1) };
        }
        start += width;
        if start == cycle_end { start = base; }
    }
    call::return_value(&last_after.to_le_bytes());
}

// The publication workload reads every word, and updates a contiguous prefix.
// Separate loops avoid a per-word coverage test. Volatile reads remain real
// reads even when only the last loaded value is returned. Full-body validation
// and expected-return computation belong to the host oracle, outside service.
#[cfg(not(feature = "g2-locality-v2"))]
fn scale_light(view: &call::ObjectValueSlotV1, write_bytes: u32, delta: u32) -> u32 {
    let mut offset = 0;
    let mut last = 0;
    macro_rules! update {
        ($word:expr) => {{
            let value = read(view, offset + $word).wrapping_add(delta);
            unsafe { core::ptr::write_volatile((view.word2 + offset + $word) as *mut u32, value) };
            value
        }};
    }
    let write_end = write_bytes & !31;
    while offset < write_end {
        update!(0); update!(4); update!(8); update!(12);
        update!(16); update!(20); update!(24); last = update!(28);
        offset += 32;
    }
    while offset < write_bytes {
        last = update!(0);
        offset += 4;
    }
    // The read suffix may begin between 32-byte blocks (e.g. a 36-byte
    // write prefix). Round its remaining length, not the absolute endpoint.
    let read_end = offset + ((view.word3 - offset) & !31);
    while offset < read_end {
        read(view, offset); read(view, offset + 4);
        read(view, offset + 8); read(view, offset + 12);
        read(view, offset + 16); read(view, offset + 20);
        read(view, offset + 24); last = read(view, offset + 28);
        offset += 32;
    }
    while offset < view.word3 {
        last = read(view, offset);
        offset += 4;
    }
    last
}

fn scale_entry(args: &[u8], entry: u32) -> ! {
    if entry == PREPARE {
        check(!CALLER && args.len() == 8);
        let size = word(args);
        let mut state = word(&args[4..]);
        check(matches!(size, 4096 | 16384 | 65536 | 262144 | 1048576) && state != 0);
        let object = txplane_runtime::object::create(g2_object_type(), size);
        let mut checksum = 0u32;
        for offset in (0..size).step_by(4) {
            state = scale_next(state);
            unsafe { core::ptr::write_volatile((object.address() + offset) as *mut u32, state) };
            checksum = checksum.rotate_left(5) ^ state;
        }
        // The benchmark caller imports this committed account-owned object.
        object.transfer_to_account(42);
        call::return_value(&checksum.to_le_bytes());
    }
    #[cfg(feature = "g2-locality-v2")]
    range_entry(args, entry);
    #[cfg(not(feature = "g2-locality-v2"))]
    scale_standard(args, entry);
}

#[cfg(not(feature = "g2-locality-v2"))]
fn scale_standard(args: &[u8], entry: u32) -> ! {
    check(matches!(entry, SCALE_RO | SCALE_RW) && args.len() == SLOT + 24);
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..SLOT].try_into().unwrap());
    let controls = &args[SLOT..];
    let size = word(controls);
    let rounds = word(&controls[4..]);
    let write_bytes = word(&controls[8..]);
    let seed = word(&controls[12..]);
    let transaction = word(&controls[16..]);
    let scenario = word(&controls[20..]);
    check(view.is_well_formed_view() && view.word3 == size);
    check(matches!(size, 4096 | 16384 | 65536 | 262144 | 1048576));
    check((1..=16).contains(&rounds) && write_bytes <= size && write_bytes % 4 == 0);
    check(seed != 0 && transaction != 0 && (entry == SCALE_RW || write_bytes == 0));
    if CALLER {
        let mut aggregate = 0u32;
        for round in 1..=rounds {
            let last_offset = if write_bytes == 0 {
                size - 4
            } else {
                write_bytes - 4
            };
            let rights = if entry == SCALE_RO {
                call::GRANT_READ
            } else {
                call::GRANT_READ | call::GRANT_WRITE
            };
            let grant = if scenario == 4 { u32::MAX } else { view.word0 };
            let mut payload = [0u8; SLOT + 24];
            payload[..SLOT]
                .copy_from_slice(&call::ObjectValueSlotV1::request(grant, rights).to_le_bytes());
            payload[SLOT..].copy_from_slice(controls);
            payload[SLOT + 4..SLOT + 8].copy_from_slice(&round.to_le_bytes());
            let mut out = [0u8; 4];
            let n = call::invoke(entry, &payload, &mut out)
                .unwrap_or_else(|_| call::panic(0xe724, b"scale object call failed"));
            check(n == 4);
            // A must actually consume B's returned object data. The host
            // checks this observable result after the service clock stops.
            let first_after = read(&view, 0);
            let last_after = read(&view, last_offset);
            aggregate = (aggregate.rotate_left(5) ^ word(&out))
                .wrapping_add(first_after).rotate_left(1) ^ last_after;
            if scenario == 6 {
                // A can delegate logical RW to defining B, but remains physically read-only.
                unsafe {
                    core::ptr::write_volatile(view.word2 as *mut u32, 1);
                }
            }
        }
        call::return_value(&aggregate.to_le_bytes());
    }
    let delta = scale_delta(seed, transaction, rounds);
    let result = scale_light(&view, write_bytes, delta);
    scale_after_write(&view, scenario);
    call::return_value(&result.to_le_bytes());
}

fn scale_after_write(view: &call::ObjectValueSlotV1, scenario: u32) {
    match scenario {
        1 => call::panic(0xe725, b"failure after full-range writes"),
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
}
