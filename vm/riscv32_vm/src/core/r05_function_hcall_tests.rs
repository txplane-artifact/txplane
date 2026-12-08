// Frozen SFN1 packet assembled independently of the production encoder.
fn r05_packet() -> Vec<u8> {
    let mut bytes = vec![0; 220];
    let mut put = |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    put(0, u32::from_le_bytes(*b"SFN1"));
    put(4, 220);
    for (i, value) in [1, 64, 1, 0, 17, 9, 0, 1, 2, 3, 4, 5]
        .into_iter()
        .enumerate()
    {
        put(8 + i * 4, value);
    }
    put(56, 1);
    put(60, 1);
    for i in 0..5 {
        put(80 + i * 12, i as u32);
        put(84 + i * 12, if i == 4 { 0x8000_0001 } else { 0x8000_0000 });
        put(88 + i * 12, 16);
    }
    put(204, 9);
    bytes
}
fn r05_prepare(state: &mut VMState, packet: &[u8]) {
    state
        .store_bytes(packet, 0x2200, packet.len() as u32)
        .unwrap();
    for (register, value) in [
        (10, 0x2200),
        (11, packet.len() as u32),
        (12, 0),
        (13, 0),
        (17, 0x85000705),
    ] {
        state.set_register(register, value);
    }
}
#[test]
fn r05_user_cannot_invoke_kernel_marshaled_function_host() {
    let (mut gate, mut state) = gate_and_state();
    enter_user(&mut gate, &mut state);
    // Input contents are immaterial: reject the high-bit privilege boundary
    // before reading a buffer, charging service gas or dispatching native code.
    for (register, value) in [(10, 0x2200), (11, 220), (12, 0), (13, 0), (17, 0x85000705)] {
        state.set_register(register, value);
    }
    let gas = state.gas_left();
    assert_eq!(
        gate.handle_ecall(&mut state).unwrap(),
        EcallOutcome::Redirect
    );
    assert_eq!(
        state.load_word(CONTROL_PAGE).unwrap(),
        TrapCause::UserPrivilegedEcall as u32
    );
    assert_eq!(state.gas_left(), gas);
}
#[test]
fn r05_native_result_and_fee_use_current_full_packet_without_writing_objects() {
    let (mut gate, mut state) = gate_and_state();
    let packet = r05_packet();
    r05_prepare(&mut state, &packet);
    let gas = state.gas_left();
    assert_eq!(
        gate.handle_ecall(&mut state).unwrap(),
        EcallOutcome::Continue
    );
    let expected = (17u32 ^ 9 ^ 1).wrapping_add(0x7f4a7c15).rotate_left(7) ^ 0x85ebca6b;
    assert_eq!(
        (state.get_register(10), state.get_register(11)),
        (0, expected)
    );
    assert_eq!(gas - state.gas_left(), 1 + 220 + 8);
    assert_eq!(state.memory.read_bytes(0x2200, 220).unwrap(), packet);
}
#[test]
fn r05_oog_and_invalid_schema_do_not_publish_results() {
    for malformed in [false, true] {
        let mut state = bootstrapped_state();
        let mut settings = config();
        if !malformed {
            settings.initial_gas = 228;
        }
        let mut gate = CallGate::new(settings, &mut state).unwrap();
        let mut packet = r05_packet();
        if malformed {
            packet[64] = 1;
        }
        r05_prepare(&mut state, &packet);
        let before = (state.get_register(10), state.get_register(11));
        assert!(gate.handle_ecall(&mut state).is_err());
        assert_eq!((state.get_register(10), state.get_register(11)), before);
        assert_eq!(state.memory.read_bytes(0x2200, 220).unwrap(), packet);
        if !malformed {
            assert_eq!(state.guest_termination, Some(VmExitClass::OutOfGas));
        }
    }
}
