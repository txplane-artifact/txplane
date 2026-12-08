use txplane_runtime::call;
#[cfg(feature = "static-rule")]
txplane_runtime::declare_object_type!(data_type, 61450);
#[cfg(feature = "static-rule")]
txplane_runtime::declare_object_type!(counter_type, 61449);
#[cfg(feature = "static-rule")]
include!("rule.rs");
fn fail(code: u32) -> ! {
    call::panic(code, b"G3 mixed state");
}
#[cfg(feature = "static-rule")]
fn guard(views: &[call::ObjectValueSlotV1; 5], arguments: &[u8]) {
    let mut facts = [0u8; 224];
    let mut status = 0u32;
    let mut length = 0u32;
    unsafe {
        core::arch::asm!("ecall",inlateout("a0") status,inlateout("a1") length,
        in("a2") facts.as_mut_ptr() as u32,in("a3") facts.len() as u32,in("a7") 0x70au32,options(nostack));
    }
    if status != 0 || length != 224 {
        fail(77)
    }
    let mut identity = [0; 7];
    for (i, w) in identity.iter_mut().enumerate() {
        *w = word(&facts, i * 4);
    }
    let material = Material {
        identity,
        arguments,
        ancestors: &facts[28..44],
        grants: &facts[44..],
    };
    if !check_with_scan(
        material,
        views.iter().enumerate().map(|(i, v)| Object {
            id: v.word1,
            type_id: if i == 4 { counter_type() } else { data_type() },
            bytes: unsafe { core::slice::from_raw_parts(v.word2 as *const u8, v.word3 as usize) },
        }),
        |bytes| {
            // Object views above already name authorized immutable ranges.
            // SAFETY: u32 accepts every bit pattern; align_to preserves the
            // borrow and separates any incomplete/unaligned ends.
            let (prefix, words, suffix) = unsafe { bytes.align_to::<u32>() };
            (prefix.is_empty() && suffix.is_empty()).then(|| sum_words(words))
        },
    ) {
        fail(77)
    }
}
fn increment(view: &call::ObjectValueSlotV1) -> u32 {
    if ROLE != 1
        || !view.is_well_formed_view()
        || view.word3 != 4
        || view.word4 & call::GRANT_WRITE == 0
    {
        fail(991)
    }
    let counter = view.word2 as *mut u32;
    let updated = unsafe { counter.read_volatile() }
        .checked_add(1)
        .unwrap_or_else(|| fail(995));
    unsafe { counter.write_volatile(updated) };
    updated
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    if ROLE == 1 && entry == 1 {
        if ptr == 0 || len < 24 {
            fail(990)
        }
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let view =
            call::ObjectValueSlotV1::from_le_bytes(packet[packet.len() - 24..].try_into().unwrap());
        call::return_value(&increment(&view).to_le_bytes());
    }
    let size = 120 + if ROLE == 0 { 272 } else { 28 };
    if entry != 0 || ptr == 0 || (len as usize) < size {
        fail(990)
    }
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let args = &packet[packet.len() - size..];
    let mut views = [call::ObjectValueSlotV1::request(0, 1); 5];
    for (i, v) in views.iter_mut().enumerate() {
        *v = call::ObjectValueSlotV1::from_le_bytes(args[i * 24..(i + 1) * 24].try_into().unwrap());
        if !v.is_well_formed_view() {
            fail(991)
        }
    }
    let word = |p| u32::from_le_bytes(args[p..p + 4].try_into().unwrap());
    if ROLE == 0 {
        let s = word(120);
        let rounds = word(124);
        let n = word(128);
        let nonce = word(132);
        if !(64..=1048576).contains(&s)
            || s % 16 != 0
            || !(1..=64).contains(&n)
            || !(1..=4096).contains(&rounds)
        {
            fail(992)
        }
        let mut child = [0u8; 148];
        for (i, v) in views.iter().enumerate() {
            if v.word3 != if i == 4 { 4 } else { s / 4 } {
                fail(991)
            }
            child[i * 24..(i + 1) * 24].copy_from_slice(
                &call::ObjectValueSlotV1::request(v.word0, if i == 4 { 3 } else { 1 })
                    .to_le_bytes(),
            );
        }
        let mut result = [0u8; 4];
        for index in 0..n {
            let next = nonce.wrapping_add(index);
            // B owns the counter. A forwards just its logical RW grant for the
            // pre-update, then presents all five objects to the protected entry.
            if call::invoke(1, &child[96..120], &mut result).unwrap_or_else(|_| fail(993)) != 4 {
                fail(994)
            }
            let updated = u32::from_le_bytes(result);
            if unsafe { core::ptr::read_volatile(views[4].word2 as *const u32) } != updated {
                fail(995)
            }
            for (j, value) in [
                3,
                s,
                rounds,
                next,
                word(136 + index as usize * 4),
                index,
                updated,
            ]
            .into_iter()
            .enumerate()
            {
                child[120 + j * 4..124 + j * 4].copy_from_slice(&value.to_le_bytes());
            }
            if call::invoke(0, &child, &mut result).unwrap_or_else(|_| fail(993)) != 4 {
                fail(994)
            }
        }
        call::return_value(&result)
    } else {
        #[cfg(feature = "static-rule")]
        guard(&views, &args[120..]);
        call::return_value(&increment(&views[4]).to_le_bytes())
    }
}
