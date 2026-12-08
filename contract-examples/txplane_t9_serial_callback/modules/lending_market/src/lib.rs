#![no_std]
#![no_main]

mod lending_market {
    use txplane_runtime::{call, fail};

    // Share case IDs and error enums. Convert to u32 only at existing wire/API boundaries.
    include!("../../../fixture_codes.rs");

    fn call_adapter(mode: u32, n14_source_grant: u32) -> u32 {
        let import = match mode {
            mode if mode == TestMode::Settled as u32
                || mode == TestMode::ReadPosition as u32
                || mode == TestMode::WithdrawCollateral as u32
                || mode == TestMode::Borrow as u32
                || mode == TestMode::CallbackPanic as u32
                || mode == TestMode::CallbackResourceExhaustion as u32
                || mode == TestMode::DeepCallback as u32
                || mode == TestMode::ReadOnlyStoreProbe as u32
                || mode == TestMode::GrantShapeRightsProbe as u32
                || mode == TestMode::SlotReuseProbe as u32
                || mode == TestMode::ReenterLiquidate as u32
                || mode == TestMode::DifferentContractSameDomain as u32
                || mode == TestMode::DifferentDomain as u32
                || mode == TestMode::NoCallbackBaseline as u32 =>
            {
                MarketImport::ExecuteSale as u32
            }
            mode if mode == TestMode::GrantShapeCountProbe as u32 => {
                // Reuse B.probe_callback's three-slot entry. N02c uses the
                // same EntryID with a different mode, so no extra public entry
                // is consumed from Suite 4's fixed table.
                MarketImport::ProbeCallback as u32
            }
            mode if mode == TestMode::EffectCommitmentProbe as u32 => {
                // A1 has already called independent domain C to write outside the commitment. Continue with the
                // normal A -> B call.
                MarketImport::ExecuteSale as u32
            }
            mode if mode == TestMode::GrantShapeTypeProbe as u32 => {
                MarketImport::ExecuteSaleWrongType as u32
            }
            mode if mode == TestMode::GrantWithoutSourceProbe as u32 => {
                MarketImport::ExecuteSaleNoSource as u32
            }
            mode if mode == TestMode::WrongCallerContract as u32 => {
                MarketImport::AltContract as u32
            }
            mode if mode == TestMode::WrongCallerDomain as u32 => MarketImport::AltDomain as u32,
            mode if mode == TestMode::WrongCallerEntry as u32 => MarketImport::ProbeCallback as u32,
            _ => fail(
                FixtureError::MarketUnsupportedMode as u32,
                b"unsupported t9 mode",
            ),
        };
        let mut output = [0u8; 16];
        let mut args = [0u8; 3 * call::ObjectValueSlotV1::BYTE_LEN as usize + MODE_BYTES];
        let offset = if import == MarketImport::ExecuteSaleNoSource as u32 {
            // B receives only its own domain settlement. A1's root-only object
            // is deliberately not represented in this call envelope.
            call::ObjectValueSlotV1::BYTE_LEN as usize
        } else if import == MarketImport::ExecuteSale as u32
            || import == MarketImport::ProbeCallback as u32
            || import == MarketImport::ExecuteSaleWrongType as u32
        {
            let position = call::object_lookup_by_bound_state_key(POSITION_BOUND_KEY)
                .unwrap_or_else(|_| {
                    fail(
                        FixtureError::MarketCallFailed as u32,
                        b"position grant lookup",
                    )
                });
            // LOOKUP may return NONE. Only word0 of an actual VIEW can supply a derivation source.
            if !position.is_well_formed_view() || position.word3 != POSITION_BYTES {
                fail(
                    FixtureError::MarketCallFailed as u32,
                    b"missing position view",
                );
            }
            // word0 is the kernel's GrantID. Derive only READ and keep A's RW permission from passing implicitly to
            // B.
            let request = call::ObjectValueSlotV1::request(position.word0, call::GRANT_READ);
            args[..call::ObjectValueSlotV1::BYTE_LEN as usize]
                .copy_from_slice(&request.to_le_bytes());
            // The second slot is B's domain-level settlement. Leave it NONE rather than substituting an object
            // derived from A.
            if import == MarketImport::ProbeCallback as u32 {
                // B's dedicated entry publishes settlement and unrelated as domain-level objects.
                3 * call::ObjectValueSlotV1::BYTE_LEN as usize
            } else {
                2 * call::ObjectValueSlotV1::BYTE_LEN as usize
            }
        } else if import == MarketImport::AltDomain as u32 {
            // C owns one writable amount and borrows one read-only B amount.
            2 * call::ObjectValueSlotV1::BYTE_LEN as usize
        } else {
            // alt/probe also declares its own domain-level settlement slot.
            call::ObjectValueSlotV1::BYTE_LEN as usize
        };
        // N14 deliberately leaks A1's real GrantID as an ordinary scalar.
        // This proves that knowing an ID is not equivalent to receiving a
        // derived Grant/View in B1's current authorization context.
        let scalar = if import == MarketImport::ExecuteSaleNoSource as u32 {
            n14_source_grant
        } else {
            mode
        };
        args[offset..offset + MODE_BYTES].copy_from_slice(&scalar.to_le_bytes());
        let length = match call::invoke(import, &args[..offset + 4], &mut output) {
            Ok(length) => length,
            Err(_) => fail(
                FixtureError::MarketCallFailed as u32,
                b"market calls adapter",
            ),
        };
        if length != MODE_BYTES {
            fail(
                FixtureError::MarketBadReturn as u32,
                b"market adapter return",
            )
        }
        u32::from_le_bytes([output[0], output[1], output[2], output[3]])
    }

    fn write_alt_domain_effect(mode: u32) {
        // MarketImport::AltDomain is the production cross-domain entry already used by N02b.
        // Both slots stay NONE; Kernel resolves C's RW amount and READ callback value.
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let mut args = [0u8; 2 * call::ObjectValueSlotV1::BYTE_LEN as usize + MODE_BYTES];
        args[2 * size..].copy_from_slice(&mode.to_le_bytes());
        let mut output = [0u8; MODE_BYTES];
        let length = call::invoke(MarketImport::AltDomain as u32, &args, &mut output)
            .unwrap_or_else(|_| {
                fail(
                    FixtureError::MarketCallFailed as u32,
                    b"market calls effect writer",
                )
            });
        if length != MODE_BYTES || u32::from_le_bytes(output) != mode {
            fail(
                FixtureError::MarketBadReturn as u32,
                b"effect writer return",
            );
        }
    }

    /// mode is the wire encoding of TestMode, covering normal workloads and fault probes. It carries no debt
    /// amount.
    #[txplane_runtime::entry(module = lending_market)]
    pub fn liquidate(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.liquidate mode={}", mode);
        match mode {
            value if value == TestMode::EpochCapacity as u32 => {
                for _ in 0..8 {
                    // Direct A -> C: one callee-domain object, no parent Grant.
                    // Each frame writes C's object, including same-value stores.
                    write_alt_domain_effect(TestMode::EffectCommitmentProbe as u32);
                }
                8
            }
            value if value == TestMode::SameDomainDirect as u32 => {
                // H03 uses the deployment-frozen T6 group link. This is an
                // ordinary jalr into A's peer member, not KCALL_CALL.
                let result = call::invoke_group_u32(MarketGroupImport::PeerProbe as u32, value);
                if result != (ReturnMarker::ScopeProbe as u32 | (value & MODE_MARKER_MASK)) {
                    fail(
                        FixtureError::MarketBadReturn as u32,
                        b"same-domain peer return",
                    );
                }
                result
            }
            value
                if value == TestMode::A2ReadsA1Address as u32
                    || value == TestMode::A2ReadsB1Address as u32
                    || value == TestMode::B1ReadsA1Address as u32 =>
            {
                invoke_memory_probe(mode)
            }
            value if value == TestMode::EffectCommitmentProbe as u32 => {
                // Complete the independent-domain write A1 -> C1 -> A1 before the normal A1 -> B1 -> A2 path. Final
                // effect validation must reject C's object outside the commitment.
                write_alt_domain_effect(mode);
                call_adapter(mode, NO_PARENT_GRANT)
            }
            _ => call_adapter(mode, NO_PARENT_GRANT),
        }
    }

    /// N14 root entry: its second object is intentionally retained by A1 only.
    #[txplane_runtime::entry(module = lending_market)]
    pub fn liquidate_no_source(_mode: u32) -> u32 {
        fail(
            FixtureError::MarketCallFailed as u32,
            b"liquidate_no_source requires kernel object view",
        )
    }

    fn liquidate_no_source_view(mode: u32, source_grant: u32) -> u32 {
        txplane_runtime::println!("t9 A.liquidate_no_source mode={}", mode);
        call_adapter(mode, source_grant)
    }

    fn invoke_memory_probe(mode: u32) -> u32 {
        let marker = 0xA106_0000u32 | mode;
        // The numeric address is ordinary data; it carries no MemoryView or Grant.
        let address = core::ptr::addr_of!(marker) as u32;
        if address & PRIVATE_ADDRESS_TAG_MASK != 0 {
            fail(
                FixtureError::MarketInvalidInput as u32,
                b"unaligned private address",
            );
        }
        let tag = match mode {
            value if value == TestMode::A2ReadsA1Address as u32 => PRIVATE_ADDRESS_A2_READS_A1,
            value if value == TestMode::A2ReadsB1Address as u32 => PRIVATE_ADDRESS_A2_READS_B1,
            value if value == TestMode::B1ReadsA1Address as u32 => PRIVATE_ADDRESS_B1_READS_A1,
            _ => fail(
                FixtureError::MarketUnsupportedMode as u32,
                b"memory probe mode",
            ),
        };
        let leaked_address = address | tag;
        // Reuse the normal execute_sale ABI instead of adding test-only public
        // entries. Only the scalar is adversarial; object rows remain legitimate.
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let mut args = [0u8; 2 * call::ObjectValueSlotV1::BYTE_LEN as usize + MODE_BYTES];
        let position = call::object_lookup_by_bound_state_key(POSITION_BOUND_KEY)
            .unwrap_or_else(|_| fail(FixtureError::MarketCallFailed as u32, b"position lookup"));
        if !position.is_well_formed_view() || position.word3 != POSITION_BYTES {
            fail(
                FixtureError::MarketCallFailed as u32,
                b"missing position view",
            );
        }
        let request = call::ObjectValueSlotV1::request(position.word0, call::GRANT_READ);
        args[..size].copy_from_slice(&request.to_le_bytes());
        args[2 * size..].copy_from_slice(&leaked_address.to_le_bytes());
        let mut output = [0u8; MODE_BYTES];
        match call::invoke(MarketImport::ExecuteSale as u32, &args, &mut output) {
            Ok(_) => fail(
                FixtureError::MarketCallFailed as u32,
                b"private address unexpectedly accepted",
            ),
            Err(_) => fail(
                FixtureError::MarketCallFailed as u32,
                b"memory probe returned",
            ),
        }
    }

    #[txplane_runtime::entry(module = lending_market)]
    pub fn on_liquidation_settled(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.on_liquidation_settled mode={}", mode);
        let probe_tag = mode & PRIVATE_ADDRESS_TAG_MASK;
        if mode > u16::MAX as u32
            && mode != TestMode::ForgedAuthorityFacts as u32
            && (probe_tag == PRIVATE_ADDRESS_A2_READS_A1
                || probe_tag == PRIVATE_ADDRESS_A2_READS_B1)
        {
            let address = mode & !PRIVATE_ADDRESS_TAG_MASK;
            // SAFETY: deliberate N06a/N06b adversarial load. A successful load
            // reaches a distinct fixture failure and must never count as PASS.
            let _ = unsafe { (address as *const u32).read_volatile() };
            let error = if probe_tag == PRIVATE_ADDRESS_A2_READS_A1 {
                FixtureError::A2ReadA1AddressSucceeded
            } else {
                FixtureError::A2ReadB1AddressSucceeded
            };
            fail(error as u32, b"A2 read foreign stack");
        }
        if mode == TestMode::CallbackPanic as u32 {
            panic!("t9 callback panic");
        }
        if mode == TestMode::CallbackResourceExhaustion as u32 {
            // N16 reaches this only after the dispatcher has written position.
            // A real RV32 instruction loop exhausts metered gas in A2; no host
            // timeout or synthetic error substitutes for the VM terminal.
            loop {
                unsafe { core::arch::asm!("nop", options(nomem, nostack)) };
            }
        }
        if mode == TestMode::DeepCallback as u32 {
            // A1 -> B1 -> A2 -> B2 -> A3. Finite even without a guard.
            return call_adapter(TestMode::Settled as u32, NO_PARENT_GRANT);
        }
        ReturnMarker::Settled as u32 | (mode & MODE_MARKER_MASK)
    }

    #[txplane_runtime::entry(module = lending_market)]
    pub fn on_liquidation_settled_extra(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.on_liquidation_settled_extra mode={}", mode);
        ReturnMarker::Settled as u32 | (mode & MODE_MARKER_MASK)
    }

    #[txplane_runtime::entry(module = lending_market)]
    pub fn on_liquidation_settled_wrong_type(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.on_liquidation_settled_wrong_type mode={}", mode);
        ReturnMarker::Settled as u32 | (mode & MODE_MARKER_MASK)
    }

    /// This entry must remain unreachable until B can supply a current source Grant.
    #[txplane_runtime::entry(module = lending_market)]
    pub fn on_liquidation_settled_no_source(_mode: u32) -> u32 {
        fail(
            FixtureError::MarketCallFailed as u32,
            b"N14 callback unexpectedly executed",
        )
    }

    // The ABI collector declares only the business parameter mode here. Cargo.toml describes object slots
    // separately. The real entry parses the kernel VIEW and calls read_position_view. This declaration stub must
    // not execute business logic.
    #[txplane_runtime::entry(module = lending_market)]
    pub fn read_position(_mode: u32) -> u32 {
        txplane_runtime::fail(
            FixtureError::PositionNotReadOnly as u32,
            b"read_position requires a kernel object view",
        )
    }

    fn read_position_view(position: &call::ObjectValueSlotV1, mode: u32) -> u32 {
        if !position.is_well_formed_view()
            || position.word3 != POSITION_BYTES
            || position.word4 != call::GRANT_READ
        {
            fail(
                FixtureError::PositionNotReadOnly as u32,
                b"position must be read only",
            );
        }
        txplane_runtime::println!("t9 A.read_position mode={}", mode);
        // SAFETY: this address comes from the current frame's kernel VIEW.
        let debt = unsafe { (position.word2 as *const u32).read_volatile() };
        debt
    }

    #[txplane_runtime::entry(module = lending_market)]
    pub fn withdraw_collateral(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.withdraw_collateral mode={}", mode);
        ReturnMarker::Withdraw as u32 | (mode & MODE_MARKER_MASK)
    }

    #[txplane_runtime::entry(module = lending_market)]
    pub fn borrow(mode: u32) -> u32 {
        txplane_runtime::println!("t9 A.borrow mode={}", mode);
        ReturnMarker::Borrow as u32 | (mode & MODE_MARKER_MASK)
    }

    // Object slots precede business arguments in the formal entry envelope.
    #[no_mangle]
    extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
        txplane_runtime::arena_init();
        if ptr == 0 || len < 8 {
            fail(FixtureError::MarketInvalidInput as u32, b"market envelope");
        }
        // SAFETY: the kernel validates and owns this frame-private envelope.
        let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        // Object slots and business arguments follow the CallEnvelopeV1 prefix.
        let mut args = &packet[ENVELOPE_BYTES..];
        if args.starts_with(b"lending_market\0") {
            let rest = &args[b"lending_market\0".len()..];
            let end = rest.iter().position(|b| *b == 0).unwrap_or_else(|| {
                fail(FixtureError::MarketInvalidInput as u32, b"market function")
            });
            let expected = match entry {
                id if id == MarketEntry::Liquidate as u32 => b"liquidate".as_slice(),
                id if id == MarketEntry::Settled as u32 => b"on_liquidation_settled",
                id if id == MarketEntry::ReadPosition as u32 => b"read_position",
                id if id == MarketEntry::Withdraw as u32 => b"withdraw_collateral",
                id if id == MarketEntry::Borrow as u32 => b"borrow",
                id if id == MarketEntry::SettledExtra as u32 => b"on_liquidation_settled_extra",
                id if id == MarketEntry::SettledWrongType as u32 => {
                    b"on_liquidation_settled_wrong_type"
                }
                id if id == MarketEntry::LiquidateNoSource as u32 => b"liquidate_no_source",
                id if id == MarketEntry::SettledNoSource as u32 => {
                    b"on_liquidation_settled_no_source"
                }
                _ => fail(FixtureError::MarketInvalidInput as u32, b"market entry"),
            };
            if &rest[..end] != expected {
                fail(
                    FixtureError::MarketInvalidInput as u32,
                    b"market entry mismatch",
                );
            }
            args = &rest[end + 1..];
        }
        let mut position = None;
        let mut settlement_for_probe = None;
        let mut n14_source_grant = None;
        if entry == MarketEntry::Liquidate as u32
            || entry == MarketEntry::Settled as u32
            || entry == MarketEntry::SettledExtra as u32
            || entry == MarketEntry::SettledWrongType as u32
            || entry == MarketEntry::LiquidateNoSource as u32
            || entry == MarketEntry::SettledNoSource as u32
            || entry == MarketEntry::ReadPosition as u32
        {
            let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
            let object_bytes = match entry {
                id if id == MarketEntry::Settled as u32 => 2 * size,
                id if id == MarketEntry::SettledExtra as u32 => 3 * size,
                id if id == MarketEntry::SettledWrongType as u32 => 2 * size,
                id if id == MarketEntry::LiquidateNoSource as u32 => size,
                id if id == MarketEntry::SettledNoSource as u32 => size,
                _ => size,
            };
            if entry == MarketEntry::Settled as u32
                || entry == MarketEntry::SettledExtra as u32
                || entry == MarketEntry::SettledWrongType as u32
            {
                if args.len() < object_bytes + MODE_BYTES {
                    fail(
                        FixtureError::MarketInvalidInput as u32,
                        b"market object envelope",
                    );
                }
            } else if args.len() != object_bytes + MODE_BYTES {
                fail(
                    FixtureError::MarketInvalidInput as u32,
                    b"market object envelope",
                );
            }
            // VIEW fields: word0=GrantID, word1=ObjectID, word2=address, word3=byte length, word4=rights.
            let view = call::ObjectValueSlotV1::from_le_bytes(args[..size].try_into().unwrap());
            let n14_object = entry == MarketEntry::LiquidateNoSource as u32
                || entry == MarketEntry::SettledNoSource as u32;
            let writable_position = entry == MarketEntry::Liquidate as u32
                || entry == MarketEntry::Settled as u32
                || entry == MarketEntry::SettledExtra as u32
                || entry == MarketEntry::SettledWrongType as u32;
            if !view.is_well_formed_view()
                || (!n14_object && view.word3 != POSITION_BYTES)
                || (n14_object && view.word3 != SETTLEMENT_BYTES)
                || (writable_position && view.word4 & call::GRANT_WRITE == 0)
            {
                fail(
                    FixtureError::MarketInvalidInput as u32,
                    b"market position view",
                );
            }
            // B explicitly derives the settlement READ view. Read the amount from the object instead of hard-coding
            // 25.
            let settlement_amount = if entry == MarketEntry::Settled as u32
                || entry == MarketEntry::SettledExtra as u32
                || entry == MarketEntry::SettledWrongType as u32
            {
                let settlement = call::ObjectValueSlotV1::from_le_bytes(
                    args[size..2 * size].try_into().unwrap(),
                );
                if !settlement.is_well_formed_view()
                    || settlement.word3 != SETTLEMENT_BYTES
                    || settlement.word4 != call::GRANT_READ
                {
                    fail(
                        FixtureError::MarketInvalidInput as u32,
                        b"settlement read view",
                    );
                }
                settlement_for_probe = Some(settlement);
                // SAFETY: the recipient uses its own frame's kernel VIEW rather than B's temporary address.
                unsafe { (settlement.word2 as *const u32).read_volatile() }
            } else {
                0
            };
            if entry == MarketEntry::SettledExtra as u32 {
                let unrelated = call::ObjectValueSlotV1::from_le_bytes(
                    args[2 * size..3 * size].try_into().unwrap(),
                );
                if !unrelated.is_well_formed_view()
                    || unrelated.word3 != SETTLEMENT_BYTES
                    || unrelated.word4 != call::GRANT_READ
                {
                    fail(
                        FixtureError::MarketInvalidInput as u32,
                        b"unrelated read view",
                    );
                }
            }
            // SAFETY: only this frame's kernel-issued writable object view is used.
            unsafe {
                let address = view.word2 as *mut u32;
                if entry == MarketEntry::Liquidate as u32 {
                    let debt = address.read_volatile();
                    address.write_volatile(debt.checked_sub(1).unwrap_or_else(|| {
                        fail(FixtureError::MarketInvalidInput as u32, b"debt underflow")
                    }));
                } else if entry == MarketEntry::Settled as u32
                    || entry == MarketEntry::SettledExtra as u32
                    || entry == MarketEntry::SettledWrongType as u32
                {
                    address.add(1).write_volatile(settlement_amount);
                }
            }
            if n14_object {
                n14_source_grant = Some(view.word0);
            } else {
                position = Some(view);
            }
            if entry == MarketEntry::Settled as u32
                || entry == MarketEntry::SettledExtra as u32
                || entry == MarketEntry::SettledWrongType as u32
            {
                let mode_offset = args.len() - MODE_BYTES;
                if mode_offset < object_bytes {
                    fail(
                        FixtureError::MarketInvalidInput as u32,
                        b"market mode offset",
                    );
                }
                args = &args[mode_offset..];
            } else {
                args = &args[object_bytes..];
            }
        }
        if args.len() != MODE_BYTES {
            fail(FixtureError::MarketInvalidInput as u32, b"market arguments");
        }
        let mode = u32::from_le_bytes(args.try_into().unwrap());
        if mode == TestMode::ReadOnlyStoreProbe as u32 && entry == MarketEntry::Settled as u32 {
            // A owns position and therefore has an independent RW domain Grant,
            // even when a callback argument describes a READ-only Grant to it.
            // B's settlement has only the derived READ Grant in A2. Probe that
            // object after A2's position write, so the trap must roll both back.
            let settlement = settlement_for_probe.unwrap();
            unsafe {
                let address = settlement.word2 as *mut u32;
                address.write_volatile(address.read_volatile().wrapping_add(1));
            }
            fail(
                FixtureError::ReadOnlyStoreSucceeded as u32,
                b"read-only store unexpectedly succeeded",
            );
        }
        let result = match entry {
            id if id == MarketEntry::Liquidate as u32 => liquidate(mode),
            id if id == MarketEntry::Settled as u32 => on_liquidation_settled(mode),
            id if id == MarketEntry::ReadPosition as u32 => {
                read_position_view(&position.unwrap(), mode)
            }
            id if id == MarketEntry::Withdraw as u32 => withdraw_collateral(mode),
            id if id == MarketEntry::Borrow as u32 => borrow(mode),
            id if id == MarketEntry::SettledExtra as u32 => on_liquidation_settled_extra(mode),
            id if id == MarketEntry::SettledWrongType as u32 => {
                on_liquidation_settled_wrong_type(mode)
            }
            id if id == MarketEntry::LiquidateNoSource as u32 => {
                liquidate_no_source_view(mode, n14_source_grant.unwrap())
            }
            id if id == MarketEntry::SettledNoSource as u32 => {
                on_liquidation_settled_no_source(mode)
            }
            _ => fail(FixtureError::MarketInvalidInput as u32, b"market entry"),
        };
        call::return_value(&result.to_le_bytes())
    }
}
