#![no_std]
#![no_main]
mod bytes_l03_caller {
    extern crate alloc;
    use alloc::vec;
    use txplane_runtime::call;

    #[txplane_runtime::entry(module = bytes_l03_caller)]
    fn run(mode: u32) -> u32 {
        let mut input = vec![0u8; 16_385];
        let mut output = vec![0u8; 16_384];
        let mut scratch = vec![0u8; 16_389];
        for (index, byte) in input.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(17).wrapping_add(3);
        }
        let (import, length, capacity) = match mode {
            0 => (0, 16_384, 16_384),
            1 | 2 | 101 | 102 | 103 | 104 | 106 => {
                input[..4].copy_from_slice(&8u32.to_le_bytes());
                input[4..8].copy_from_slice(&16_376u32.to_le_bytes());
                match mode {
                    101 => {
                        input[4..8].copy_from_slice(&16_377u32.to_le_bytes());
                        (2, 16_385, 16_384)
                    }
                    102 => {
                        input[..4].copy_from_slice(&4u32.to_le_bytes());
                        (1, 16_384, 16_384)
                    }
                    103 => {
                        input[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
                        (1, 16_384, 16_384)
                    }
                    104 => (1, 16_384, 7),
                    106 => (1, 16_384, 16_383),
                    1 => (1, 16_384, 16_384),
                    _ => (2, 16_384, 16_384),
                }
            }
            3 => (4, 16, 24),
            105 => {
                input[..4].copy_from_slice(&8u32.to_le_bytes());
                input[4..8].copy_from_slice(&16u32.to_le_bytes());
                (4, 24, 24)
            }
            111..=114 => {
                input[..4].copy_from_slice(&(mode - 110).to_le_bytes());
                (3, 4, 16_384)
            }
            _ => call::panic(0xB300, b"unknown L03 mode"),
        };
        call::emit_event(7, &[], b"l03-child-started").unwrap();
        for _ in 0..2 {
            let count = call::invoke_with_scratch(
                import,
                &input[..length],
                &mut scratch,
                &mut output[..capacity],
            )
            .unwrap();
            txplane_runtime::gr_assert!(mode < 100, "malformed child boundary accepted");
            if mode == 3 {
                txplane_runtime::gr_assert!(
                    count == 24
                        && output[..4] == 8u32.to_le_bytes()
                        && output[4..8] == 16u32.to_le_bytes()
                        && output[8..24] == input[..16],
                    "direction-specific return"
                );
            } else {
                txplane_runtime::gr_assert!(
                    count == length && output[..count] == input[..length],
                    "L03 exact byte return"
                );
            }
        }
        call::emit_event(7, &[], b"l03-child-complete").unwrap();
        mode
    }

    // A real mixed value: ordinary positions 0/2, object ValuePaths 1/3.
    // Both input and output have a 60-byte head, followed by the Bytes body.
    fn mixed_views(arguments: &[u8]) -> [call::ObjectValueSlotV1; 2] {
        txplane_runtime::gr_assert!(arguments.len() >= 60, "mixed return head");
        let offset = u32::from_le_bytes(arguments[28..32].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(arguments[32..36].try_into().unwrap()) as usize;
        txplane_runtime::gr_assert!(
            offset == 60 && length <= 32 && offset + length == arguments.len(),
            "mixed return Bytes layout"
        );
        let mut views = [call::ObjectValueSlotV1::default(); 2];
        for (index, start) in [4usize, 36].into_iter().enumerate() {
            let view = call::ObjectValueSlotV1::from_le_bytes(
                arguments[start..start + 24].try_into().unwrap(),
            );
            let expected = if index == 0 {
                b"borrowed root" as &[u8]
            } else {
                b"borrowed child" as &[u8]
            };
            txplane_runtime::gr_assert!(
                view.is_well_formed_view()
                    && view.word2 != 0
                    && view.word3 == expected.len() as u32
                    && view.word4 == call::GRANT_READ,
                "mixed return read-only authority"
            );
            let data = unsafe {
                core::slice::from_raw_parts(view.word2 as *const u8, view.word3 as usize)
            };
            txplane_runtime::gr_assert!(data == expected, "mixed return object identity");
            views[index] = view;
        }
        txplane_runtime::gr_assert!(
            views[0].word1 != views[1].word1 && views[0].word0 != views[1].word0,
            "mixed return distinct objects and grants"
        );
        views
    }

    #[txplane_runtime::entry(module = bytes_l03_caller)]
    fn mixed_roundtrip(mode: u32, _bytes: &[u8]) -> u32 {
        mode
    }

    unsafe fn decode_mixed_roundtrip(arguments: &[u8], handler: fn(u32, &[u8]) -> u32) -> u32 {
        let original = mixed_views(arguments);
        let mode = u32::from_le_bytes(arguments[..4].try_into().unwrap());
        let body = &arguments[60..];
        let value = handler(mode, body);
        let child_mode = if mode == 3 { 0 } else { mode };
        let mut input = arguments.to_vec();
        input[..4].copy_from_slice(&child_mode.to_le_bytes());
        for (index, start) in [4usize, 36].into_iter().enumerate() {
            input[start..start + 24].copy_from_slice(
                &call::ObjectValueSlotV1::request(original[index].word0, call::GRANT_READ)
                    .to_le_bytes(),
            );
        }
        let mut result = vec![0u8; arguments.len()];
        let count = call::invoke(5, &input, &mut result).unwrap();
        txplane_runtime::gr_assert!(
            count == input.len()
                && result[..4] == child_mode.to_le_bytes()
                && result[60..] == *body,
            "mixed child ordinary values"
        );
        // Read both real returned VIEWs after the child frame has retired.
        let returned = mixed_views(&result[..count]);
        for (index, start) in [4usize, 36].into_iter().enumerate() {
            txplane_runtime::gr_assert!(
                returned[index].word1 == original[index].word1,
                "mixed child changed object identity"
            );
            result[start..start + 24].copy_from_slice(
                &call::ObjectValueSlotV1::return_ref(returned[index].word0).to_le_bytes(),
            );
        }
        result[..4].copy_from_slice(&value.to_le_bytes());
        if mode == 3 {
            // Successful child work/event must still roll back on invalid root RETURN.
            result[44..48].copy_from_slice(&1u32.to_le_bytes());
        }
        call::return_value(&result[..count]);
    }

    // Explicit low-level dispatcher: Cargo.toml is the complete frozen external
    // signature, including mixed ordinary/object returns. The SDK's automatic
    // Rust tuple adapter currently supports scalar tuples only. Keep the real
    // metadata collector, symbol validation, BPA pack and verify path intact.
    #[no_mangle]
    #[inline(never)]
    extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
        txplane_runtime::arena_init();
        txplane_runtime::gr_assert!(ptr != 0 && len >= 8, "L03 entry envelope");
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        match entry {
            0 => {
                let arguments =
                    txplane_runtime::entry_adapter::arguments(packet, b"bytes_l03_caller", b"run");
                txplane_runtime::gr_assert!(arguments.len() == 4, "caller mode length");
                call::return_entry(run(u32::from_le_bytes(arguments.try_into().unwrap())));
            }
            1 => {
                let arguments = txplane_runtime::entry_adapter::projected_arguments(packet);
                call::return_entry(unsafe { decode_mixed_roundtrip(arguments, mixed_roundtrip) });
            }
            _ => call::panic(0xB308, b"unknown L03 caller entry"),
        }
    }
}
