#![no_std]
#![no_main]

mod liquidation_adapter_alt_contract {
    use txplane_runtime::{call, fail};

    // Share case IDs and error enums. Convert to u32 only at existing wire/API boundaries.
    include!("../../../fixture_codes.rs");

    #[txplane_runtime::entry(module = liquidation_adapter_alt_contract)]
    pub fn execute_sale_alt(mode: u32) -> u32 {
        txplane_runtime::println!("t9 B_alt_contract mode={}", mode);
        let mut output = [0u8; 16];
        let slot_bytes = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let mut args = [0u8; 2 * call::ObjectValueSlotV1::BYTE_LEN as usize + MODE_BYTES];
        // alt uses its own valid domain object and cannot forge B's GrantID. The topology guard should still reject
        // the caller.
        let settlement = call::object_lookup_by_bound_state_key(ALT_CONTRACT_SETTLEMENT_BOUND_KEY)
            .unwrap_or_else(|_| {
                fail(
                    FixtureError::AltContractCallFailed as u32,
                    b"alt settlement lookup",
                )
            });
        // A NONE result from LOOKUP cannot serve as a Grant for derivation.
        if !settlement.is_well_formed_view() || settlement.word3 != SETTLEMENT_BYTES {
            fail(
                FixtureError::AltContractCallFailed as u32,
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
                FixtureError::AltContractCallFailed as u32,
                b"alt contract calls market",
            ),
        };
        if length != MODE_BYTES {
            fail(
                FixtureError::AltContractBadReturn as u32,
                b"alt contract return",
            )
        }
        u32::from_le_bytes([output[0], output[1], output[2], output[3]])
    }

    // The production entry takes a domain-level object VIEW. The business mode remains the final little-endian u32.
    #[no_mangle]
    extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
        txplane_runtime::arena_init();
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        if ptr == 0 || entry != 0 || (len as usize) < ENVELOPE_BYTES + size + MODE_BYTES {
            fail(FixtureError::AltContractCallFailed as u32, b"alt envelope");
        }
        // SAFETY: kernel validates the frame-private packet before USER entry.
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let args = &packet[packet.len() - size - MODE_BYTES..];
        let settlement = call::ObjectValueSlotV1::from_le_bytes(args[..size].try_into().unwrap());
        if !settlement.is_well_formed_view()
            || settlement.word3 != SETTLEMENT_BYTES
            || settlement.word4 != (call::GRANT_READ | call::GRANT_WRITE)
        {
            fail(
                FixtureError::AltContractCallFailed as u32,
                b"alt domain view",
            );
        }
        let mode = u32::from_le_bytes(args[size..].try_into().unwrap());
        call::return_value(&execute_sale_alt(mode).to_le_bytes())
    }
}
