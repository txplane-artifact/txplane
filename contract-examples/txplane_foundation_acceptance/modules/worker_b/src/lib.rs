//! Worker member for the real T1-T5 foundation acceptance BPA.

#![no_std]
#![no_main]

mod worker_b {
    #![allow(deprecated)]

    use txplane_runtime::call;

    const CREATED_OBJECT_ID: u32 = 1;
    const ARG_OBJECT_ID: u32 = 1;
    const BOUND_STATE_KEY: u32 = 1;
    const ARG_STATE: &[u8] = b"foundation-state-v0";
    const EVENT_TYPE: u32 = 1;
    const EVENT_TOPICS: &[u8] = b"foundation-v1";
    const CALL_ENVELOPE_BYTES: usize = 4;
    /// Retired state-read HCALL retained only as a USER-privilege negative probe.
    const RETIRED_HCALL_STATE_READ: u32 = 0x82FF_0001;

    #[inline]
    fn fail(code: u32, message: &[u8]) -> ! {
        call::panic(code, message)
    }

    #[inline]
    fn event(label: &[u8]) {
        if call::emit_event(EVENT_TYPE, EVENT_TOPICS, label).is_err() {
            fail(0xB001, b"worker event");
        }
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn borrow_ro(_scenario: u32) {
        fail(0xB00C, b"worker missing object view")
    }

    fn borrow_ro_view(_scenario: u32, _grant_id: u32, address: u32, length: u32) {
        event(b"B-enter");
        check_view(address, length, ARG_STATE);
        event(b"B-after-chain");
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn borrow_rw(scenario: u32) {
        let _ = scenario;
        fail(0xB00C, b"worker missing object view")
    }

    fn borrow_rw_view(scenario: u32, grant_id: u32, address: u32, length: u32) {
        match scenario {
            5 => {
                event(b"B1-before");
                write_owned(grant_id, 0);
                let request = call::ObjectValueSlotV1::request(
                    grant_id,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                let mut arguments = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
                let slot_len = call::ObjectValueSlotV1::BYTE_LEN as usize;
                arguments[..slot_len].copy_from_slice(&request.to_le_bytes());
                arguments[slot_len..].copy_from_slice(&500u32.to_le_bytes());
                if call::invoke(0, &arguments, &mut []).is_err() {
                    fail(0xB003, b"worker callback");
                }
                event(b"B1-after");
            }
            151 => {
                event(b"B1-enter");
                check_view(address, length, ARG_STATE);
            }
            152 => {
                event(b"B2-enter");
                check_view(address, length, ARG_STATE);
            }
            _ => {
                event(b"B-enter");
                check_view(address, length, ARG_STATE);
                if scenario == 4 {
                    write_owned(grant_id, 0);
                }
                event(b"B-after-chain");
            }
        }
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn receive_lookup_delete(_scenario: u32) {
        fail(0xB00C, b"worker missing object view")
    }

    fn receive_lookup_update_view(_scenario: u32, grant_id: u32, address: u32, length: u32) {
        event(b"B-enter");
        let by_key = match call::object_lookup_by_bound_state_key(BOUND_STATE_KEY) {
            Ok(found) if found.kind == call::OBJECT_VALUE_VIEW => found,
            _ => fail(0xB004, b"worker bound object lookup"),
        };
        let object_id = CREATED_OBJECT_ID;
        let by_id = match call::object_lookup_by_object_id(object_id) {
            Ok(found) if found.kind == call::OBJECT_VALUE_VIEW => found,
            _ => fail(0xB004, b"worker object lookup"),
        };
        if by_key.word0 != grant_id
            || by_id.word0 != grant_id
            || by_key.word1 != object_id
            || by_id.word1 != object_id
            || by_key.word2 != address
            || by_id.word2 != address
            || by_key.word3 != length
            || by_id.word3 != length
        {
            fail(0xB00E, b"worker lookup mismatch");
        }
        write_owned(grant_id, 1);
        event(b"B-after-chain");
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn receive_linear_delete(_scenario: u32) {
        fail(0xB00C, b"worker missing object view")
    }

    fn receive_linear_delete_view(scenario: u32, grant_id: u32, address: u32, length: u32) {
        event(b"B-enter");
        if scenario != 7 {
            fail(0xB00D, b"worker delete scenario");
        }
        check_view(address, length, ARG_STATE);
        let by_key = match call::object_lookup_by_bound_state_key(BOUND_STATE_KEY) {
            Ok(found) if found.kind == call::OBJECT_VALUE_VIEW => found,
            _ => fail(0xB004, b"worker bound object lookup"),
        };
        let by_id = match call::object_lookup_by_object_id(ARG_OBJECT_ID) {
            Ok(found) if found.kind == call::OBJECT_VALUE_VIEW => found,
            _ => fail(0xB004, b"worker object lookup"),
        };
        if by_key.word0 != grant_id
            || by_id.word0 != grant_id
            || by_key.word1 != ARG_OBJECT_ID
            || by_id.word1 != ARG_OBJECT_ID
            || by_key.word2 != address
            || by_id.word2 != address
            || by_key.word3 != length
            || by_id.word3 != length
        {
            fail(0xB00E, b"worker lookup mismatch");
        }
        if call::object_delete(grant_id).is_err() {
            fail(0xB005, b"worker object delete");
        }
        event(b"B-after-chain");
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn panic_after_round_trip(_scenario: u32) {
        call::panic(0xB006, b"foundation child panic");
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn cross_slot_jalr_after_round_trip(scenario: u32) {
        // Keep the deliberately invalid target runtime-derived. Deployment
        // correctly rejects statically recoverable absolute jumps, while this
        // scenario is intended to exercise the Kernel's runtime CFI fault.
        let observed = unsafe { core::ptr::read_volatile(&scenario) };
        let target = 0x0000_1000u32.wrapping_add(observed.wrapping_sub(9));
        // SAFETY: this is the dedicated negative scenario. The address names
        // another slot and must terminate as a USER control-flow fault.
        unsafe {
            core::arch::asm!(
                "jalr zero, 0({target})",
                target = in(reg) target,
                options(nostack, nomem),
            );
        }
        fail(0xB008, b"cross-slot jalr returned");
    }

    #[txplane_runtime::entry(module = worker_b)]
    pub fn privileged_hcall_after_round_trip(_scenario: u32) {
        // SAFETY: the acceptance outcome is USER_PRIVILEGED_ECALL; the host
        // handler for this retired HCALL number must not be reached from USER mode.
        unsafe { privileged_hcall_for_negative_test(RETIRED_HCALL_STATE_READ) }
    }

    #[inline(never)]
    unsafe fn privileged_hcall_for_negative_test(call_id: u32) -> ! {
        // Keep the deliberate bypass in the negative contract, never in the
        // production SDK helper surface.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a0") 0u32,
                in("a1") 0u32,
                in("a2") 0u32,
                in("a3") 0u32,
                in("a7") call_id,
                options(nostack, nomem),
            );
        }
        loop {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn scenario(bytes: &[u8]) -> u32 {
        if bytes.len() != 4 {
            fail(0xB009, b"worker scenario");
        }
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// Formal TxPlane domain entry for cross-domain frames.
    #[no_mangle]
    #[inline(never)]
    extern "C" fn __txplane_domain_entry(
        envelope_ptr: u32,
        envelope_len: u32,
        _member_index: u32,
        entry_id: u32,
    ) -> ! {
        txplane_runtime::arena_init();
        if envelope_ptr == 0 || envelope_len < CALL_ENVELOPE_BYTES as u32 {
            fail(0xB00A, b"worker envelope");
        }
        // SAFETY: TxPlane kernel owns the frame-private packet for the synchronous
        // invocation and validates its range before entering USER mode.
        let packet = unsafe {
            core::slice::from_raw_parts(envelope_ptr as *const u8, envelope_len as usize)
        };
        let arguments = &packet[CALL_ENVELOPE_BYTES..];
        let (view, value) = if matches!(entry_id, 0 | 1 | 2 | 6) {
            let slot_len = call::ObjectValueSlotV1::BYTE_LEN as usize;
            if arguments.len() != slot_len + 4 {
                fail(0xB009, b"worker object scenario");
            }
            let bytes = arguments[..slot_len]
                .try_into()
                .unwrap_or_else(|_| fail(0xB009, b"worker object value"));
            let raw_view = call::ObjectValueSlotV1::from_le_bytes(bytes);
            if !raw_view.is_well_formed_view() {
                fail(0xB009, b"worker object kind");
            }
            (
                Some((raw_view.word0, raw_view.word2, raw_view.word3)),
                scenario(&arguments[slot_len..]),
            )
        } else {
            (None, scenario(arguments))
        };
        match entry_id {
            0 => {
                let (grant, address, length) = view.unwrap();
                borrow_ro_view(value, grant, address, length)
            }
            1 => {
                let (grant, address, length) = view.unwrap();
                borrow_rw_view(value, grant, address, length)
            }
            2 => {
                let (grant, address, length) = view.unwrap();
                receive_lookup_update_view(value, grant, address, length)
            }
            3 => panic_after_round_trip(value),
            4 => cross_slot_jalr_after_round_trip(value),
            5 => privileged_hcall_after_round_trip(value),
            6 => {
                let (grant, address, length) = view.unwrap();
                receive_linear_delete_view(value, grant, address, length)
            }
            _ => fail(0xB00B, b"worker entry"),
        }
        call::return_value(&[])
    }

    fn write_owned(grant_id: u32, selector: u32) {
        let mut arguments = [0u8; 28];
        let slot = call::ObjectValueSlotV1::request(grant_id, call::GRANT_READ | call::GRANT_WRITE);
        arguments[..24].copy_from_slice(&slot.to_le_bytes());
        arguments[24..].copy_from_slice(&selector.to_le_bytes());
        if call::invoke(1, &arguments, &mut []).is_err() {
            fail(0xB007, b"defining-domain writer");
        }
    }

    fn check_view(address: u32, length: u32, expected: &[u8]) {
        if address == 0 || length < expected.len() as u32 {
            fail(0xB007, b"worker object view");
        }
        for (offset, expected_byte) in expected.iter().enumerate() {
            let actual = unsafe {
                core::ptr::read_volatile(address.wrapping_add(offset as u32) as *const u8)
            };
            if actual != *expected_byte {
                fail(0xB002, b"worker object checkpoint");
            }
        }
    }
}
