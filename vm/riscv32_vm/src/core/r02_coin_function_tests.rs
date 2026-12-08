// R02 proves that artifact declaration alone cannot authorize native Coin in
// a Function. The current audited Function host model deliberately excludes it.

#[test]
fn e04_coin_native_function_declaration_cannot_bypass_static_admission() {
    use txplane_abi::suite::stable_v1::{
        artifact::HCallRequirementV1,
        hcall::HCALL_COIN_NATIVE,
    };
    // A reachable, literal 0x85000001 ECALL, followed by a normal return.
    let code = [0x850008b7, 0x00188893, 0x00000073, 0x00008067];
    for declaration in [
        None,
        Some(txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi + 1),
        Some(txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi),
    ] {
        let mut raw = fixed_module_fixture(&code, 16, KERNEL_MODULE_KIND_FUNCTION);
        Arc::make_mut(&mut raw.modules)[0].required_hcalls = declaration
            .map(|abi| vec![HCallRequirementV1::new(HCALL_COIN_NATIVE, abi)])
            .unwrap_or_default().into();
        let error = raw.validate().unwrap_err();
        assert!(error.contains("UnsupportedEcall"), "{declaration:?}: {error}");
        assert!(ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap_err().contains("UnsupportedEcall"));
        let mut state = state_fixture();
        let gas = state.gas_left();
        assert!(publish_runtime(&mut state, RuntimeImageRef::Raw(&raw)).unwrap_err().contains("UnsupportedEcall"));
        assert_eq!(state.gas_left(), gas);
        assert!(state.execution_profile.is_none());
        assert!(state.memory_views.translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute).is_err());
    }
    // A Function with an ordinary return remains admissible; rejection is the
    // actual reachable native-transport operation, not a blanket test failure.
    fixed_module_fixture(&[0x00008067], 16, KERNEL_MODULE_KIND_FUNCTION).validate().unwrap();
}
