#![no_std]
#![no_main]
mod bytes_l03 {
    extern crate alloc;
    use txplane_runtime::call;

    #[txplane_runtime::entry(module = bytes_l03)]
    fn fixed(input: &[u8; 16384]) -> &[u8; 16384] {
        input
    }

    #[txplane_runtime::entry(module = bytes_l03)]
    fn dynamic(input: &[u8]) -> &[u8] {
        input
    }

    // A larger declared body bound does not enlarge the total value budget.
    #[txplane_runtime::entry(module = bytes_l03)]
    fn dynamic_wide(input: &[u8]) -> &[u8] {
        input
    }

    #[txplane_runtime::entry(module = bytes_l03)]
    fn malformed_return(mode: u32) -> &'static [u8] {
        let mut value = alloc::vec![0x5a; 16_385];
        value[..4].copy_from_slice(&8u32.to_le_bytes());
        value[4..8].copy_from_slice(&16_376u32.to_le_bytes());
        let length = match mode {
            1 => {
                value[..4].copy_from_slice(&4u32.to_le_bytes());
                16_384
            }
            2 => {
                value[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
                16_384
            }
            3 => {
                value[4..8].copy_from_slice(&16_377u32.to_le_bytes());
                16_385
            }
            // A fixed 16-byte body is not the declared dynamic return direction.
            4 => 16,
            _ => 16_384,
        };
        call::return_value(&value[..length]);
    }

    #[txplane_runtime::entry(module = bytes_l03)]
    fn direction(input: &[u8; 16]) -> &[u8] {
        input
    }

    #[txplane_runtime::entry(module = bytes_l03)]
    fn mixed(value: u32, bytes: &[u8]) -> u32 {
        bytes.iter().fold(value, |sum, byte| sum + *byte as u32)
    }

    // The object is at ValuePath 1, between ordinary positions 0 and 2. The
    // root projection must rebase the dynamic descriptor after inserting VIEW.
    unsafe fn decode_mixed(arguments: &[u8], handler: fn(u32, &[u8]) -> u32) -> u32 {
        let width = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let body = 4 + width + 8;
        txplane_runtime::gr_assert!(arguments.len() >= body, "mixed head");
        let scalar = u32::from_le_bytes(arguments[..4].try_into().unwrap());
        let view =
            call::ObjectValueSlotV1::from_le_bytes(arguments[4..4 + width].try_into().unwrap());
        txplane_runtime::gr_assert!(
            view.is_well_formed_view()
                && view.word2 != 0
                && view.word3 == 13
                && view.word4 & call::GRANT_READ != 0,
            "mixed VIEW authority"
        );
        let offset =
            u32::from_le_bytes(arguments[4 + width..8 + width].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(arguments[8 + width..body].try_into().unwrap()) as usize;
        txplane_runtime::gr_assert!(
            offset == body && length <= 32 && offset + length == arguments.len(),
            "mixed Bytes offset"
        );
        let mapped =
            unsafe { core::slice::from_raw_parts(view.word2 as *const u8, view.word3 as usize) };
        txplane_runtime::gr_assert!(mapped == b"borrowed root", "mixed object identity");
        handler(scalar, &arguments[body..])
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

    #[txplane_runtime::entry(module = bytes_l03)]
    fn mixed_return(mode: u32, _bytes: &[u8]) -> u32 {
        mode
    }

    unsafe fn decode_mixed_return(arguments: &[u8], handler: fn(u32, &[u8]) -> u32) -> u32 {
        let views = mixed_views(arguments);
        let mode = u32::from_le_bytes(arguments[..4].try_into().unwrap());
        let body = &arguments[60..];
        let value = handler(mode, body);
        let mut result = arguments.to_vec();
        result[..4].copy_from_slice(&value.to_le_bytes());
        result[60..].copy_from_slice(body);
        for (index, start) in [4usize, 36].into_iter().enumerate() {
            result[start..start + 24].copy_from_slice(
                &call::ObjectValueSlotV1::return_ref(views[index].word0).to_le_bytes(),
            );
        }
        call::emit_event(7, &[], b"l03-mixed-return-started").unwrap();
        match mode {
            0 => {}
            1 => result[44..48].copy_from_slice(&1u32.to_le_bytes()), // forbidden RETURN_REF field
            2 => result[28..32].copy_from_slice(&56u32.to_le_bytes()), // overlaps the second object
            _ => call::panic(0xB306, b"mixed return mode"),
        }
        call::return_value(&result);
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
        let arguments = if entry == 3 {
            txplane_runtime::entry_adapter::arguments(packet, b"bytes_l03", b"malformed_return")
        } else {
            txplane_runtime::entry_adapter::projected_arguments(packet)
        };
        match entry {
            0 => {
                txplane_runtime::gr_assert!(arguments.len() == 16384, "fixed argument length");
                call::return_entry(fixed(arguments.try_into().unwrap()));
            }
            1 => call::return_entry(dynamic(
                txplane_runtime::entry_adapter::bounded_bytes_arguments(arguments, 16376),
            )),
            2 => call::return_entry(dynamic_wide(
                txplane_runtime::entry_adapter::bounded_bytes_arguments(arguments, 16384),
            )),
            3 => {
                txplane_runtime::gr_assert!(arguments.len() == 4, "malformed return mode length");
                call::return_entry(malformed_return(u32::from_le_bytes(
                    arguments.try_into().unwrap(),
                )));
            }
            4 => {
                txplane_runtime::gr_assert!(arguments.len() == 16, "direction argument length");
                call::return_entry(direction(arguments.try_into().unwrap()));
            }
            5 => call::return_entry(unsafe { decode_mixed(arguments, mixed) }),
            6 => call::return_entry(unsafe { decode_mixed_return(arguments, mixed_return) }),
            _ => call::panic(0xB307, b"unknown L03 entry"),
        }
    }
}
