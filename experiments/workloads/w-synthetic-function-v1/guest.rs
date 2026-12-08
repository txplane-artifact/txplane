// One identical USER artifact serves all three FUNCTION placements.
use txplane_runtime::call;
fn fail(code: u32) -> ! {
    call::panic(code, b"G4 SyntheticFunction");
}
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn read_result(view: call::ObjectValueSlotV1) -> [u32; 4] {
    if view.word3 != 16 {
        fail(991)
    }
    core::array::from_fn(|i| unsafe { core::ptr::read_volatile((view.word2 as *const u32).add(i)) })
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    let size = 120 + if ROLE == 0 { 280 } else { 28 };
    if ptr == 0 || (len as usize) < size {
        fail(990)
    }
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let args = &packet[packet.len() - size..];
    let views: [call::ObjectValueSlotV1; 5] = core::array::from_fn(|i| {
        let v =
            call::ObjectValueSlotV1::from_le_bytes(args[i * 24..i * 24 + 24].try_into().unwrap());
        if !v.is_well_formed_view() {
            fail(991)
        }
        v
    });
    if ROLE == 0 {
        let (s, rounds, n, nonce, mode, initial) = (
            word(args, 120),
            word(args, 124),
            word(args, 128),
            word(args, 132),
            word(args, 136),
            word(args, 140),
        );
        if !(64..=1048576).contains(&s)
            || s % 16 != 0
            || !(1..=64).contains(&n)
            || !(1..=4096).contains(&rounds)
            || mode > 11
        {
            fail(992)
        }
        let mut child = [0; 148];
        for (i, v) in views.iter().enumerate() {
            if v.word3 != if i == 4 { 16 } else { s / 4 } {
                fail(991)
            }
            child[i * 24..i * 24 + 24].copy_from_slice(
                &call::ObjectValueSlotV1::request(v.word0, if i == 4 { 3 } else { 1 })
                    .to_le_bytes(),
            );
        }
        let mut returned = [0; 16];
        for index in 0..n {
            let before = read_result(views[4]);
            if index > 0 && before[1] != index {
                fail(993)
            }
            for (i, value) in [
                s,
                rounds,
                index,
                nonce.wrapping_add(index),
                if index == 0 { initial } else { before[0] },
                if index + 1 == n { mode } else { 0 },
                word(args, 144 + index as usize * 4),
            ]
            .into_iter()
            .enumerate()
            {
                child[120 + i * 4..124 + i * 4].copy_from_slice(&value.to_le_bytes());
            }
            if call::invoke(0, &child, &mut returned).unwrap_or_else(|_| fail(994)) != 16 {
                fail(994)
            }
            let after = read_result(views[4]);
            if after != core::array::from_fn(|i| word(&returned, i * 4))
                || after[0] != word(args, 144 + index as usize * 4)
                || after[1] != index + 1
            {
                fail(995)
            }
        }
        call::return_value(&returned)
    } else {
        let mode = word(args, 140);
        // B defines the result type. Initialize the working value here, on
        // the first existing A-to-B call, before any FUNCTION route reads it.
        if word(args, 128) == 0 {
            if views[4].word3 != 16 || views[4].word4 & call::GRANT_WRITE == 0 { fail(991) }
            for (i, value) in [word(args, 136), 0, 0, 0].into_iter().enumerate() {
                unsafe { core::ptr::write_volatile((views[4].word2 as *mut u32).add(i), value); }
            }
        }
        let mut request = [0; 52];
        let mut words = [
            1,
            word(args, 120),
            word(args, 124),
            word(args, 128),
            word(args, 132),
            word(args, 136),
            u32::from(mode == 6),
            views[0].word0,
            views[1].word0,
            views[2].word0,
            views[3].word0,
            views[4].word0,
        ];
        match mode {
            1 => words[1] = 63,
            2 => words[2] = 0,
            3 => words[5] ^= 1,
            4 => words[8] = words[7],
            5 => words[11] = words[7],
            7 => words[0] = 2,
            8 => words[7] = u32::MAX,
            9 => words[7] = words[11],
            _ => {}
        }
        for (i, value) in words.into_iter().enumerate() {
            request[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        let length = if mode == 10 {
            47
        } else if mode == 11 {
            52
        } else {
            48
        };
        let mut empty = [];
        if call::invoke_function_dynamic(0x705, &request[..length], &mut empty)
            .unwrap_or_else(|_| fail(996))
            != 0
        {
            fail(996)
        }
        let result = read_result(views[4]);
        if result[0] != word(args, 144) || result[1] != word(args, 128) + 1 {
            fail(995)
        }
        let mut returned = [0; 16];
        for (chunk, value) in returned.chunks_exact_mut(4).zip(result) {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        call::return_value(&returned)
    }
}
