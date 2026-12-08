#![no_std]
#![no_main]

mod liquidation_adapter {
    use txplane_runtime::{call, fail};
    const SLOT_BYTES: usize = call::ObjectValueSlotV1::BYTE_LEN as usize;

    // Share case IDs and error enums. Convert to u32 only at existing wire/API boundaries.
    include!("../../../fixture_codes.rs");

    fn invoke_a(import_id: u32, mode: u32, grant: u32) -> u32 {
        // The target entry ABI fixes the object slot count. Trailing bytes cannot create a candidate Grant.
        let mut args = [0u8; 3 * SLOT_BYTES + MODE_BYTES];
        let mut offset = 0usize;
        if import_id == AdapterImport::Settled as u32
            || import_id == AdapterImport::SettledExtra as u32
            || import_id == AdapterImport::SettledWrongType as u32
            || import_id == AdapterImport::SettledNoSource as u32
        {
            if import_id == AdapterImport::SettledNoSource as u32 {
                // N14 targets a single sender-provided RW slot. B1 lacks A1's root argument Grant and submits NONE
                // as parent in slot 0. Keep the argument shape valid so kernel authorization rejects its source.
                let request =
                    call::ObjectValueSlotV1::request(grant, call::GRANT_READ | call::GRANT_WRITE);
                args[..SLOT_BYTES].copy_from_slice(&request.to_le_bytes());
                offset = SLOT_BYTES;
            } else {
                // Ordinary settled entry: slot 0 is A's domain-level position (NONE). Slot 1 explicitly derives
                // READ from B's settlement.
                let source_key = if import_id == AdapterImport::SettledWrongType as u32 {
                    WRONG_TYPE_BOUND_KEY
                } else {
                    SETTLEMENT_BOUND_KEY
                };
                let settlement =
                    call::object_lookup_by_bound_state_key(source_key).unwrap_or_else(|_| {
                        fail(FixtureError::AdapterCallFailed as u32, b"settlement lookup")
                    });
                // LOOKUP may return NONE. Its zero fields cannot serve as a GrantID.
                if !settlement.is_well_formed_view() || settlement.word3 != SETTLEMENT_BYTES {
                    fail(
                        FixtureError::AdapterCallFailed as u32,
                        b"missing settlement view",
                    );
                }
                let rights = if mode == TestMode::GrantShapeRightsProbe as u32 {
                    call::GRANT_READ | call::GRANT_WRITE
                } else {
                    call::GRANT_READ
                };
                let request = call::ObjectValueSlotV1::request(settlement.word0, rights);
                // slot1 = settlement derivation request
                args[SLOT_BYTES..2 * SLOT_BYTES].copy_from_slice(&request.to_le_bytes());
                if import_id == AdapterImport::SettledExtra as u32 {
                    let unrelated = call::object_lookup_by_bound_state_key(UNRELATED_BOUND_KEY)
                        .unwrap_or_else(|_| {
                            fail(FixtureError::AdapterCallFailed as u32, b"unrelated lookup")
                        });
                    if !unrelated.is_well_formed_view() || unrelated.word3 != SETTLEMENT_BYTES {
                        fail(
                            FixtureError::AdapterCallFailed as u32,
                            b"missing unrelated view",
                        );
                    }
                    // Explicitly derive the third row from B's current domain-level Grant. Appended argument bytes
                    // cannot supply it.
                    let extra = call::ObjectValueSlotV1::request(unrelated.word0, call::GRANT_READ);
                    args[2 * SLOT_BYTES..3 * SLOT_BYTES].copy_from_slice(&extra.to_le_bytes());
                    offset = 3 * SLOT_BYTES;
                } else {
                    offset = 2 * SLOT_BYTES;
                }
            }
        } else if import_id == AdapterImport::ReadPosition as u32 {
            offset = SLOT_BYTES;
            // Read through B's current frame's position subgrant, independently of its domain settlement Grant.
            if grant == NO_PARENT_GRANT {
                fail(
                    FixtureError::AdapterCallFailed as u32,
                    b"missing read grant",
                );
            }
            let request = call::ObjectValueSlotV1::request(grant, call::GRANT_READ);
            args[..offset].copy_from_slice(&request.to_le_bytes());
        } else if import_id == AdapterImport::AltDomain as u32 {
            // C declares its writable amount and a B-defined read-only callback value.
            offset = 2 * SLOT_BYTES;
        } else if import_id == AdapterImport::Liquidate as u32 {
            // NONE lets Kernel resolve A's single domain-bound position.
            offset = SLOT_BYTES;
        }
        // Append the u32 mode argument immediately after the offset.
        args[offset..offset + MODE_BYTES].copy_from_slice(&mode.to_le_bytes());
        let payload_len = offset + MODE_BYTES;
        let mut output = [0u8; 16];
        let length = match call::invoke(import_id, &args[..payload_len], &mut output) {
            Ok(length) => length,
            Err(_) => fail(
                FixtureError::AdapterCallFailed as u32,
                b"adapter calls market",
            ),
        };
        if length != MODE_BYTES {
            fail(
                FixtureError::AdapterBadReturn as u32,
                b"adapter market return",
            )
        }
        u32::from_le_bytes([output[0], output[1], output[2], output[3]])
    }

    #[txplane_runtime::entry(module = liquidation_adapter)]
    pub fn execute_sale(_mode: u32) -> u32 {
        txplane_runtime::fail(
            FixtureError::AdapterCallFailed as u32,
            b"execute_sale requires a kernel object view",
        )
    }
    fn execute_sale_view(position: &call::ObjectValueSlotV1, mode: u32) -> u32 {
        if position.word4 != call::GRANT_READ {
            fail(
                FixtureError::AdapterCallFailed as u32,
                b"adapter position rights",
            );
        }
        txplane_runtime::println!("t9 B.execute_sale mode={}", mode);
        let probe_tag = mode & PRIVATE_ADDRESS_TAG_MASK;
        if mode > u16::MAX as u32 && mode != TestMode::ForgedAuthorityFacts as u32 {
            if probe_tag == PRIVATE_ADDRESS_A2_READS_A1 {
                return invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT);
            }
            if probe_tag == PRIVATE_ADDRESS_A2_READS_B1 {
                let marker = 0xB106_0000u32;
                let address = core::ptr::addr_of!(marker) as u32;
                if address & PRIVATE_ADDRESS_TAG_MASK != 0 {
                    fail(
                        FixtureError::AdapterCallFailed as u32,
                        b"unaligned private address",
                    );
                }
                return invoke_a(
                    AdapterImport::Settled as u32,
                    address | PRIVATE_ADDRESS_A2_READS_B1,
                    NO_PARENT_GRANT,
                );
            }
            if probe_tag == PRIVATE_ADDRESS_B1_READS_A1 {
                let address = mode & !PRIVATE_ADDRESS_TAG_MASK;
                // SAFETY: deliberate N06c adversarial load. Reaching the
                // following failure means isolation did not hold.
                let _ = unsafe { (address as *const u32).read_volatile() };
                fail(
                    FixtureError::B1ReadA1AddressSucceeded as u32,
                    b"B1 read A1 stack",
                );
            }
        }
        match mode {
            mode if mode == TestMode::NoCallbackBaseline as u32 => {
                // P01 measures exactly one ordinary A1 -> B1 transfer. Return
                // directly so no A2 candidate, CALL_ENTER or View is created.
                ReturnMarker::Settled as u32 | (mode & MODE_MARKER_MASK)
            }
            mode if mode == TestMode::SlotReuseProbe as u32 => {
                // R01 is deliberately one transaction: the synchronous first
                // callback has fully returned before B1 creates the second one.
                // Ignoring the first business return does not hide execution;
                // both frames emit independently attributed event material.
                let _first = invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT);
                invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::Settled as u32
                || mode == TestMode::GrantShapeRightsProbe as u32
                || mode == TestMode::CallbackPanic as u32
                || mode == TestMode::ReadOnlyStoreProbe as u32
                || mode == TestMode::CallbackResourceExhaustion as u32
                || mode == TestMode::ForgedAuthorityFacts as u32
                || mode == TestMode::DeepCallback as u32 =>
            {
                invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::GrantShapeCountProbe as u32 => {
                invoke_a(AdapterImport::SettledExtra as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::EffectCommitmentProbe as u32 => {
                // A1 already produced the extra effect via AltDomain before entering B. B1 retains the normal
                // two-slot callback shape.
                invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::GrantShapeTypeProbe as u32 => invoke_a(
                AdapterImport::SettledWrongType as u32,
                mode,
                NO_PARENT_GRANT,
            ),
            mode if mode == TestMode::GrantWithoutSourceProbe as u32 => {
                invoke_a(AdapterImport::SettledNoSource as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::ReadPosition as u32 => {
                invoke_a(AdapterImport::ReadPosition as u32, mode, position.word0)
            }
            mode if mode == TestMode::WithdrawCollateral as u32 => invoke_a(
                AdapterImport::WithdrawCollateral as u32,
                mode,
                NO_PARENT_GRANT,
            ),
            mode if mode == TestMode::Borrow as u32 => {
                invoke_a(AdapterImport::Borrow as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::ReenterLiquidate as u32 => {
                // The nested payload is a valid terminal mode. ENTRY scope must
                // reject the second A.liquidate before this target executes.
                invoke_a(
                    AdapterImport::Liquidate as u32,
                    TestMode::SameDomainDirect as u32,
                    NO_PARENT_GRANT,
                )
            }
            mode if mode == TestMode::DifferentContractSameDomain as u32 => {
                invoke_a(AdapterImport::MarketPeer as u32, mode, NO_PARENT_GRANT)
            }
            mode if mode == TestMode::DifferentDomain as u32 => {
                invoke_a(AdapterImport::AltDomain as u32, mode, NO_PARENT_GRANT)
            }
            _ => fail(
                FixtureError::AdapterUnsupportedMode as u32,
                b"unsupported t9 adapter mode",
            ),
        }
    }

    /// Same B contract/domain as execute_sale, deliberately different EntryID.
    #[txplane_runtime::entry(module = liquidation_adapter)]
    pub fn probe_callback(mode: u32) -> u32 {
        txplane_runtime::println!("t9 B.probe_callback mode={}", mode);
        invoke_a(AdapterImport::Settled as u32, mode, NO_PARENT_GRANT)
    }

    #[txplane_runtime::entry(module = liquidation_adapter)]
    pub fn execute_sale_wrong_type(_mode: u32) -> u32 {
        txplane_runtime::fail(
            FixtureError::AdapterCallFailed as u32,
            b"execute_sale_wrong_type requires kernel object views",
        )
    }

    #[txplane_runtime::entry(module = liquidation_adapter)]
    pub fn execute_sale_no_source(_mode: u32) -> u32 {
        txplane_runtime::fail(
            FixtureError::AdapterCallFailed as u32,
            b"execute_sale_no_source requires kernel object views",
        )
    }

    #[no_mangle]
    extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
        txplane_runtime::arena_init();
        if ptr == 0 || len < 8 {
            fail(FixtureError::AdapterCallFailed as u32, b"adapter envelope");
        }
        // SAFETY: kernel validates this synchronous frame-private envelope.
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        // Object slots and business arguments follow the CallEnvelopeV1 prefix.
        let mut args = &packet[ENVELOPE_BYTES..];
        if args.starts_with(b"liquidation_adapter\0") {
            let rest = &args[b"liquidation_adapter\0".len()..];
            let end = rest.iter().position(|b| *b == 0).unwrap_or_else(|| {
                fail(FixtureError::AdapterCallFailed as u32, b"adapter function")
            });
            let expected = match entry {
                id if id == AdapterEntry::ExecuteSale as u32 => b"execute_sale".as_slice(),
                id if id == AdapterEntry::ProbeCallback as u32 => b"probe_callback",
                id if id == AdapterEntry::ExecuteSaleWrongType as u32 => b"execute_sale_wrong_type",
                id if id == AdapterEntry::ExecuteSaleNoSource as u32 => b"execute_sale_no_source",
                _ => fail(FixtureError::AdapterCallFailed as u32, b"adapter entry"),
            };
            if &rest[..end] != expected {
                fail(
                    FixtureError::AdapterCallFailed as u32,
                    b"adapter entry mismatch",
                );
            }
            args = &rest[end + 1..];
        }
        let mut position = None;
        if entry == AdapterEntry::ExecuteSale as u32
            || entry == AdapterEntry::ProbeCallback as u32
            || entry == AdapterEntry::ExecuteSaleWrongType as u32
        {
            let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
            let object_slots = if entry == AdapterEntry::ProbeCallback as u32 {
                3
            } else {
                2
            };
            if args.len() != object_slots * size + MODE_BYTES {
                fail(
                    FixtureError::AdapterCallFailed as u32,
                    b"adapter object envelope",
                );
            }
            // VIEW fields: word0=GrantID, word1=ObjectID, word2=address, word3=byte length, word4=rights.
            let view = call::ObjectValueSlotV1::from_le_bytes(args[..size].try_into().unwrap());
            if !view.is_well_formed_view() || view.word3 != POSITION_BYTES {
                fail(
                    FixtureError::AdapterCallFailed as u32,
                    b"adapter position view",
                );
            }
            position = Some(view);
            args = &args[size..];
        }
        // Every B entry has domain-level settlement. Probe entries also have an unrelated domain-level slot.
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        if args.len() < size + MODE_BYTES {
            fail(
                FixtureError::AdapterCallFailed as u32,
                b"settlement+mode envelope",
            );
        }
        let settlement = call::ObjectValueSlotV1::from_le_bytes(args[..size].try_into().unwrap());
        if !settlement.is_well_formed_view()
            || settlement.word3 != SETTLEMENT_BYTES
            || settlement.word4 != (call::GRANT_READ | call::GRANT_WRITE)
        {
            fail(
                FixtureError::AdapterCallFailed as u32,
                b"settlement domain view",
            );
        }
        let _unrelated = if entry == AdapterEntry::ProbeCallback as u32 {
            let view =
                call::ObjectValueSlotV1::from_le_bytes(args[size..2 * size].try_into().unwrap());
            if !view.is_well_formed_view()
                || view.word3 != SETTLEMENT_BYTES
                || view.word4 != (call::GRANT_READ | call::GRANT_WRITE)
            {
                fail(
                    FixtureError::AdapterCallFailed as u32,
                    b"unrelated domain view",
                );
            }
            Some(view)
        } else {
            None
        };
        let mode_offset = args.len() - MODE_BYTES;
        if mode_offset < size {
            fail(FixtureError::AdapterCallFailed as u32, b"adapter arguments");
        }
        let mode = u32::from_le_bytes(args[mode_offset..].try_into().unwrap());
        let result = match entry {
            id if id == AdapterEntry::ExecuteSale as u32 => {
                execute_sale_view(&position.unwrap(), mode)
            }
            id if id == AdapterEntry::ExecuteSaleWrongType as u32 => {
                execute_sale_view(&position.unwrap(), mode)
            }
            id if id == AdapterEntry::ExecuteSaleNoSource as u32 => {
                // For this dedicated entry `mode` carries the A1 GrantID leaked
                // as ordinary data. B1 never received its authority or VIEW.
                invoke_a(
                    AdapterImport::SettledNoSource as u32,
                    TestMode::GrantWithoutSourceProbe as u32,
                    mode,
                )
            }
            id if id == AdapterEntry::ProbeCallback as u32 => {
                if mode == TestMode::GrantShapeCountProbe as u32 {
                    execute_sale_view(&position.unwrap(), mode)
                } else {
                    probe_callback(mode)
                }
            }
            _ => fail(FixtureError::AdapterCallFailed as u32, b"adapter entry"),
        };
        call::return_value(&result.to_le_bytes())
    }
}
