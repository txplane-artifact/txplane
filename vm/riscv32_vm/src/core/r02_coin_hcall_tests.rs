// R02 current-protocol obligations for the Kernel-only native Coin bridge.
// Included inside call_gate::tests so these fixtures exercise the real gate.

fn r02_coin_request() -> Vec<u8> {
    use txplane_abi::suite::stable_v1::coin::{
        TX_COIN_TYPE,
        basic::Request,
        bridge::{self, Context, Material},
    };
    let uid = [7; 32];
    let mut material = Material::EMPTY;
    material.uid = uid;
    material.object_type = TX_COIN_TYPE;
    material.logical_length = 40;
    material.record[..32].copy_from_slice(&uid);
    material.record[32..].copy_from_slice(&123u64.to_le_bytes());
    let context = Context {
        sender: [42; 32],
        sender_error: 0,
        registration_error: 0,
        registered: false,
        treasury: [0; 32],
        metadata: [0; 32],
        identity: 2,
        ids_created: 0,
    };
    let mut packet = [0; bridge::MAX_PACKET];
    let length = bridge::encode_input(
        &mut packet,
        context,
        Request::Amount { uid, object_type: TX_COIN_TYPE },
        8,
        &[material],
    ).unwrap();
    packet[..length].to_vec()
}

fn r02_prepare_coin_call(state: &mut VMState, packet: &[u8]) {
    use txplane_abi::suite::stable_v1::coin::bridge::{HCALL_COIN_NATIVE, MAX_PACKET};
    state.store_bytes(packet, 0x2200, packet.len() as u32).unwrap();
    state.store_bytes(&[0xa5; MAX_PACKET], 0x3000, MAX_PACKET as u32).unwrap();
    for (register, value) in [(10, 0x2200), (11, packet.len() as u32),
        (12, 0x3000), (13, MAX_PACKET as u32), (17, HCALL_COIN_NATIVE)] {
        state.set_register(register, value);
    }
}

#[test]
fn e04_coin_native_user_rejects_before_handler_and_service_fee() {
    use txplane_abi::suite::stable_v1::coin::bridge::{HCALL_COIN_NATIVE, MAX_PACKET};
    for exhausted in [false, true] {
        let (mut gate, mut state) = gate_and_state_with(|gate| {
            gate.register_ecall(HCALL_COIN_NATIVE, |_| {
                panic!("USER native Coin invocation reached the real host-dispatch boundary")
            }).unwrap();
        });
        // The user gate must reject this privileged operation even if its
        // top-level kernel buffers are valid and service Gas is exhausted.
        r02_prepare_coin_call(&mut state, &r02_coin_request());
        let arguments = state.registers;
        // CONTEXT has no output buffer. Clear Coin's A2/A3 before installing
        // USER mode, then restore the intended adversarial Coin arguments.
        state.set_register(12, 0);
        state.set_register(13, 0);
        enter_user(&mut gate, &mut state);
        for register in 10..=13 {
            state.set_register(register, arguments[register]);
        }
        state.set_register(17, HCALL_COIN_NATIVE);
        if exhausted {
            let remaining = state.gas_left();
            state.private_state_mut().unwrap().charge(GasCost::Exact(remaining)).unwrap();
        }
        let gas = state.gas_left();
        let output = state.memory.read_bytes(0x3000, MAX_PACKET).unwrap();
        assert_eq!(gate.handle_ecall(&mut state).unwrap(), EcallOutcome::Redirect);
        assert_eq!(state.load_word(CONTROL_PAGE).unwrap(), TrapCause::UserPrivilegedEcall as u32);
        assert_eq!(state.gas_left(), gas);
        assert_eq!(state.memory.read_bytes(0x3000, MAX_PACKET).unwrap(), output);
        assert_eq!(state.guest_termination, None);
    }
}

#[test]
fn e04_coin_native_default_kernel_handler_and_independent_fee() {
    use txplane_abi::suite::stable_v1::coin::bridge::{MAX_PACKET, Plan};
    let (mut gate, mut state) = gate_and_state();
    assert!(gate.dispatcher_mut().is_canonical_defaults());
    let packet = r02_coin_request();
    r02_prepare_coin_call(&mut state, &packet);
    let before = state.registers;
    let gas = state.gas_left();
    assert_eq!(gate.handle_ecall(&mut state).unwrap(), EcallOutcome::Continue);
    assert_eq!((state.get_register(10), state.get_register(11)), (0, 40));
    let output = state.memory.read_bytes(0x3000, MAX_PACKET).unwrap();
    let plan = Plan::decode(&output[..40]).unwrap();
    assert_eq!(plan.error, 0);
    assert_eq!(plan.output, &123u64.to_le_bytes());
    assert_eq!(plan.actions().count(), 0);
    assert!(output[40..].iter().all(|byte| *byte == 0xa5));
    assert_eq!(state.memory.read_bytes(0x2200, packet.len()).unwrap(), packet);
    // Frozen schedule V1: semantic service 512 + one per rounded buffer word.
    // Do not call the production hcall_cost implementation to predict itself.
    let expected = 512 + ((packet.len() as u64 + 3) / 4) + (MAX_PACKET as u64 / 4);
    assert_eq!(gas - state.gas_left(), expected);
    for register in 0..32 {
        if ![10, 11].contains(&register) {
            assert_eq!(state.get_register(register), before[register]);
        }
    }
}

#[test]
fn e04_coin_native_oog_does_not_publish_native_output() {
    use txplane_abi::suite::stable_v1::coin::bridge::MAX_PACKET;
    let packet = r02_coin_request();
    let expected = 512 + ((packet.len() as u64 + 3) / 4) + (MAX_PACKET as u64 / 4);
    let mut state = bootstrapped_state();
    let mut settings = config();
    settings.initial_gas = expected - 1;
    let mut gate = CallGate::new(settings, &mut state).unwrap();
    r02_prepare_coin_call(&mut state, &packet);
    let input = state.memory.read_bytes(0x2200, packet.len()).unwrap();
    assert!(gate.handle_ecall(&mut state).is_err());
    assert_eq!(state.guest_termination, Some(VmExitClass::OutOfGas));
    assert_eq!(state.gas_left(), 0);
    assert_eq!(state.memory.read_bytes(0x2200, packet.len()).unwrap(), input);
    assert_eq!(state.memory.read_bytes(0x3000, MAX_PACKET).unwrap(), [0xa5; MAX_PACKET]);
}
