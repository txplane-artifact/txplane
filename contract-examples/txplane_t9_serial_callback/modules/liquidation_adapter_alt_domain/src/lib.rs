#![no_std]
#![no_main]

mod liquidation_adapter_alt_domain {
    use txplane_runtime::{call, fail};

    // Share case IDs and error enums. Convert to u32 only at existing wire/API boundaries.
    include!("../../../fixture_codes.rs");

    #[txplane_runtime::entry(module = liquidation_adapter_alt_domain)]
    pub fn execute_sale_alt(mode: u32) -> u32 {
        txplane_runtime::println!("t9 B_alt_domain mode={}", mode);
        let mut output = [0u8; 16];
        let slot_bytes = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let mut args = [0u8; 2 * call::ObjectValueSlotV1::BYTE_LEN as usize + MODE_BYTES];
        // alt uses its own valid domain object and cannot forge B's GrantID. The topology guard should still reject
        // the caller.
        // The C-owned writable amount has its own type; callback reads use B's type.
        let settlement = call::object_lookup_by_bound_state_key(6).unwrap_or_else(|_| {
            fail(
                FixtureError::AltDomainCallFailed as u32,
                b"alt settlement lookup",
            )
        });
        // A NONE result from LOOKUP cannot serve as a Grant for derivation.
        if !settlement.is_well_formed_view() || settlement.word3 != SETTLEMENT_BYTES {
            fail(
                FixtureError::AltDomainCallFailed as u32,
                b"missing settlement view",
            );
        }
        args[slot_bytes..2 * slot_bytes].copy_from_slice(
            &call::ObjectValueSlotV1::request(settlement.word0, call::GRANT_READ).to_le_bytes(),
        );
        args[2 * slot_bytes..].copy_from_slice(&mode.to_le_bytes());
        // The target is A's domain-level slot. Zero fill encodes NONE so the kernel resolves A's authorization
        // without a fabricated VIEW.
        let length = match call::invoke(AltImport::Settled as u32, &args, &mut output) {
            Ok(length) => length,
            Err(_) => fail(
                FixtureError::AltDomainCallFailed as u32,
                b"alt domain calls market",
            ),
        };
        if length != MODE_BYTES {
            fail(
                FixtureError::AltDomainBadReturn as u32,
                b"alt domain return",
            )
        }
        u32::from_le_bytes([output[0], output[1], output[2], output[3]])
    }

    fn write_effect_only_view(view: &call::ObjectValueSlotV1, mode: u32) -> u32 {
        if mode != TestMode::EffectCommitmentProbe as u32 {
            fail(
                FixtureError::AltDomainCallFailed as u32,
                b"effect-only mode",
            );
        }
        // SAFETY: `view` is the current C-frame RW mapping published by the
        // Kernel. The value is a frozen fixture marker; rollback is asserted.
        unsafe {
            (view.word2 as *mut u32).write_volatile(8);
        }
        mode
    }

    // The production entry takes a domain-level object VIEW. The business mode remains the final little-endian u32.
    #[no_mangle]
    extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
        txplane_runtime::arena_init();
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        if ptr == 0 || entry != 0 || (len as usize) < ENVELOPE_BYTES + 2 * size + MODE_BYTES {
            fail(FixtureError::AltDomainCallFailed as u32, b"alt envelope");
        }
        // SAFETY: kernel validates the frame-private packet before USER entry.
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let args = &packet[packet.len() - 2 * size - MODE_BYTES..];
        let settlement = call::ObjectValueSlotV1::from_le_bytes(args[..size].try_into().unwrap());
        if !settlement.is_well_formed_view()
            || settlement.word3 != SETTLEMENT_BYTES
            || settlement.word4 != (call::GRANT_READ | call::GRANT_WRITE)
        {
            fail(FixtureError::AltDomainCallFailed as u32, b"alt domain view");
        }
        let callback =
            call::ObjectValueSlotV1::from_le_bytes(args[size..2 * size].try_into().unwrap());
        if !callback.is_well_formed_view()
            || callback.word3 != SETTLEMENT_BYTES
            || callback.word4 != call::GRANT_READ
        {
            fail(
                FixtureError::AltDomainCallFailed as u32,
                b"alt callback read view",
            );
        }
        let mode = u32::from_le_bytes(args[2 * size..].try_into().unwrap());
        let result = if mode == TestMode::EffectCommitmentProbe as u32 {
            // N08 reuses AltDomain solely to write C's domain object and return to A1. A1 then initiates the normal
            // A -> B -> A callback.
            write_effect_only_view(&settlement, mode)
        } else if mode == TestMode::DifferentDomain as u32 {
            // NR-D02 terminates in C. No callback to A is made, so the only
            // NoReentry decision is C's own DOMAIN-scoped entry binding.
            ReturnMarker::ScopeProbe as u32 | (mode & MODE_MARKER_MASK)
        } else {
            execute_sale_alt(mode)
        };
        call::return_value(&result.to_le_bytes())
    }
}
