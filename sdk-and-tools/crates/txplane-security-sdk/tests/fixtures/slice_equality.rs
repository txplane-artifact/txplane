#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

// Ordinary user code must link without user-supplied libc shims. Neither
// slice length nor content is compile-time constant, so this exercises bcmp.
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(config) = context.config_bytes() else {
        return typed::deny(77);
    };
    let Some(arguments) = context.call_enter_arguments() else {
        return typed::deny(77);
    };

    // Retain an input-dependent panic path to verify the final RV32 termination instruction.
    if config.first() == Some(&0xfe) {
        panic!("security module termination path link negative control");
    }

    // Keep every frozen Helper ABI V2 wrapper in this real RV32 link fixture.
    // The condition is invocation data, so the compiler cannot discard these
    // calls even though ordinary test inputs do not request helper probing.
    if config.first() == Some(&0xff) {
        let reference = typed::SecurityOpaqueRefV1::new(
            typed::SecurityOpaqueRefV1::KIND_ANCESTORS,
            1,
            1,
            1,
            1,
        );
        let mut output = [0u8; 32];
        let _ = context.ref_len(&reference, reference.kind);
        let _ = context.ref_read(&reference, 0, reference.kind, &mut output);
        let _ = context.authority_lookup(&reference, 0, &mut output);
        let _ = context.observe_effect_writes(&mut output);
    }
    if config == arguments {
        typed::allow()
    } else {
        typed::deny(77)
    }
}

txplane_security_sdk::typed_security_module!(check);
