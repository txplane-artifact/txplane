//! Root member for the real T1-T5 foundation acceptance BPA.

#![no_std]
#![no_main]

mod root_a {
    #![allow(deprecated)]

    use txplane_runtime::call;

    const EVENT_TYPE: u32 = 1;
    const EVENT_TOPICS: &[u8] = b"foundation-v1";
    txplane_runtime::declare_object_type!(object_type, 61447);
    // The acceptance input is canonical: bound state is imported first and the
    // sender argument second, so with Suite4's `GRANT_ID_NONE = u32::MAX` the
    // sender-provided root Grant is deterministically row 1.
    // Product contracts must receive this value from the root Entry ABI once
    // that remaining bootstrap seam is closed.
    const ROOT_ARGUMENT_GRANT_ID: u32 = 1;

    const WORKER_BORROW_RO: u32 = 0;
    const WORKER_BORROW_RW: u32 = 1;
    const WORKER_RECEIVE_CREATED: u32 = 2;
    const WORKER_PANIC: u32 = 3;
    const WORKER_CROSS_SLOT_JALR: u32 = 4;
    const WORKER_PRIVILEGED_HCALL: u32 = 5;
    const WORKER_LINEAR_DELETE: u32 = 6;
    const CALL_ENVELOPE_BYTES: usize = 4;

    #[inline]
    fn fail(code: u32, message: &[u8]) -> ! {
        call::panic(code, message)
    }

    #[inline]
    fn event(label: &[u8]) {
        if call::emit_event(EVENT_TYPE, EVENT_TOPICS, label).is_err() {
            fail(0xA001, b"root event");
        }
    }

    #[inline]
    fn invoke_worker(entry_id: u32, arguments: &[u8]) {
        // This fixture's manifest keeps CallImportID equal to the worker EntryID.
        if call::invoke(entry_id, arguments, &mut []).is_err() {
            fail(0xA003, b"root invoke worker");
        }
    }

    fn invoke_worker_with_grant(entry_id: u32, scenario: u32, grant_id: u32, rights: u32) {
        let request = call::ObjectValueSlotV1::request(grant_id, rights);
        let mut arguments = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
        let slot_len = call::ObjectValueSlotV1::BYTE_LEN as usize;
        arguments[..slot_len].copy_from_slice(&request.to_le_bytes());
        arguments[slot_len..].copy_from_slice(&scenario.to_le_bytes());
        invoke_worker(entry_id, &arguments);
    }

    fn invoke_worker_with_object(entry_id: u32, scenario: u32, rights: u32) {
        invoke_worker_with_grant(entry_id, scenario, ROOT_ARGUMENT_GRANT_ID, rights)
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn root_service_round_trip(scenario: u32) {
        if scenario == 500 {
            callback_read(scenario);
            return;
        }
        event(b"before-chain");
        if scenario == 11 {
            loop {
                core::hint::spin_loop();
            }
        }
        event(b"after-chain");
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn call_worker_ro(scenario: u32) {
        event(b"A-before");
        invoke_worker_with_object(WORKER_BORROW_RO, scenario, call::GRANT_READ);
        event(b"A-after");
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn call_worker_rw(scenario: u32) {
        match scenario {
            5 => {
                event(b"A1-before");
                invoke_worker_with_object(
                    WORKER_BORROW_RW,
                    scenario,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                event(b"A1-after");
            }
            // Negative entries have no object parameter and use their own
            // published EntryID rather than borrowing the RW entry's ABI.
            8 => invoke_worker(WORKER_PANIC, &scenario.to_le_bytes()),
            9 => invoke_worker(WORKER_CROSS_SLOT_JALR, &scenario.to_le_bytes()),
            10 => invoke_worker(WORKER_PRIVILEGED_HCALL, &scenario.to_le_bytes()),
            // Candidate-publication fault rows prove that root A completed a
            // KCALL round-trip before it asks the kernel to enter worker B.
            12 | 13 => {
                event(b"A-before");
                invoke_worker_with_object(
                    WORKER_BORROW_RW,
                    scenario,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                event(b"A-after");
            }
            // Scenario 500 is private to the callback path and prevents
            // recursive worker dispatch when it returns through root entry 0.
            500 => callback_read(scenario),
            15 => {
                event(b"A-before");
                invoke_worker_with_object(
                    WORKER_BORROW_RW,
                    151,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                event(b"A-between");
                invoke_worker_with_object(
                    WORKER_BORROW_RW,
                    152,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                event(b"A-after");
            }
            _ => {
                event(b"A-before");
                invoke_worker_with_object(
                    WORKER_BORROW_RW,
                    scenario,
                    call::GRANT_READ | call::GRANT_WRITE,
                );
                event(b"A-after");
            }
        }
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn callback_read(_scenario: u32) {
        event(b"A2-before-chain");
        event(b"A2-after-chain");
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn object_lifecycle(scenario: u32) {
        event(b"A-before");
        if scenario == 6 {
            // The root's key 1 is occupied by its imported checkpoint. This
            // newly minted object is immediately transferred; create it
            // keyless and let the receiver's Entry ABI select its own key.
            let view = match call::object_create(object_type(), 21) {
                Ok(view) => view,
                Err(_) => fail(0xA004, b"object create"),
            };
            invoke_worker_with_grant(
                WORKER_RECEIVE_CREATED,
                scenario,
                view.word0,
                call::GRANT_READ | call::GRANT_WRITE,
            );
        } else {
            invoke_worker_with_object(
                WORKER_LINEAR_DELETE,
                scenario,
                call::GRANT_READ | call::GRANT_WRITE,
            );
        }
        event(b"A-after");
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn object_lifecycle_delete(scenario: u32) {
        object_lifecycle(scenario)
    }

    #[inline]
    fn scenario(bytes: &[u8]) -> u32 {
        if bytes.len() != 4 {
            fail(0xA006, b"root scenario");
        }
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    #[inline]
    fn scenario_after_object(arguments: &[u8]) -> u32 {
        let slot_len = call::ObjectValueSlotV1::BYTE_LEN as usize;
        if arguments.len() != slot_len + 4 {
            fail(0xA006, b"root object scenario");
        }
        let slot_bytes = match (&arguments[..slot_len]).try_into() {
            Ok(bytes) => bytes,
            Err(_) => fail(0xA006, b"root object slot"),
        };
        let slot = call::ObjectValueSlotV1::from_le_bytes(slot_bytes);
        if !slot.is_well_formed_view() {
            fail(0xA006, b"root object view");
        }
        scenario(&arguments[slot_len..])
    }

    #[txplane_runtime::entry(module = root_a)]
    pub fn write_owned(_selector: u32) {
        fail(0xA006, b"writer requires object view");
    }

    fn write_owned_view(arguments: &[u8]) {
        let selector = scenario_after_object(arguments);
        let slot = call::ObjectValueSlotV1::from_le_bytes(arguments[..24].try_into().unwrap());
        let value: &[u8] = match selector {
            0 => b"foundation-state-v1",
            1 => b"foundation-created-v1",
            _ => fail(0xA006, b"writer selector"),
        };
        if slot.word2 == 0 || slot.word3 < value.len() as u32 {
            fail(0xA006, b"writer extent");
        }
        for (offset, byte) in value.iter().enumerate() {
            // Only A defines this type. B delegates its logical RW grant to A.
            unsafe { core::ptr::write_volatile((slot.word2 as *mut u8).add(offset), *byte) };
        }
    }

    #[inline]
    fn dispatch_external(entry_id: u32, arguments: &[u8]) {
        match entry_id {
            0 => root_service_round_trip(scenario_after_object(arguments)),
            1 => call_worker_ro(scenario_after_object(arguments)),
            2 => call_worker_rw(scenario_after_object(arguments)),
            3 => callback_read(scenario_after_object(arguments)),
            4 => object_lifecycle(scenario(arguments)),
            5 => object_lifecycle_delete(scenario_after_object(arguments)),
            6 => write_owned_view(arguments),
            _ => fail(0xA007, b"root entry"),
        }
    }

    #[inline]
    fn dispatch_transaction(arguments: &[u8]) {
        let Some(module_end) = arguments.iter().position(|byte| *byte == 0) else {
            fail(0xA008, b"root module");
        };
        let function_start = module_end + 1;
        let Some(function_len) = arguments[function_start..]
            .iter()
            .position(|byte| *byte == 0)
        else {
            fail(0xA009, b"root function");
        };
        let function_end = function_start + function_len;
        let payload = &arguments[function_end + 1..];
        if &arguments[..module_end] != b"root_a" {
            fail(0xA00A, b"root module name");
        }
        let entry_id = match &arguments[function_start..function_end] {
            b"root_service_round_trip" => 0,
            b"call_worker_ro" => 1,
            b"call_worker_rw" => 2,
            b"callback_read" => 3,
            b"object_lifecycle" => 4,
            b"object_lifecycle_delete" => 5,
            b"write_owned" => 6,
            _ => fail(0xA00B, b"root function name"),
        };
        dispatch_external(entry_id, payload);
    }

    /// Formal TxPlane domain entry. TxPlane kernel passes a private
    /// `CallEnvelopeV1 | arguments` packet in `a0/a1` and the selected entry ID
    /// in `a3`.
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
            fail(0xA00C, b"root envelope");
        }
        // SAFETY: TxPlane kernel constructed this frame-private packet and keeps it
        // alive for the synchronous entry invocation.
        let packet = unsafe {
            core::slice::from_raw_parts(envelope_ptr as *const u8, envelope_len as usize)
        };
        let arguments = &packet[CALL_ENVELOPE_BYTES..];
        if arguments.starts_with(b"root_a\0") {
            dispatch_transaction(arguments);
        } else {
            dispatch_external(entry_id, arguments);
        }
        call::return_value(&[])
    }
}
