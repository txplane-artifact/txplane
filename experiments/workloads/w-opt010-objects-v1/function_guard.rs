#![no_std]
use txplane_security_sdk::{
    borrowed::{Context, Facts},
    typed,
};

fn check(context: &Context<'_>) -> typed::SecurityHookOutputV1 {
    let Facts::KCall(call) = &context.facts else {
        return typed::deny(77);
    };
    let (Some(abi), Some(input)) = (call.abi, call.input) else {
        return typed::deny(77);
    };
    if call.kcall_id != 0x710 || abi.len() != 24 || input.is_empty() || input.len() > 16_384 {
        return typed::deny(77);
    }
    if u32::from_le_bytes(abi[8..12].try_into().unwrap()) != 16_384
        || call.output_capacity != 4
        || input.iter().any(|byte| *byte != 3)
    {
        return typed::deny(77);
    }
    typed::allow()
}
txplane_security_sdk::borrowed_security_module!(check, 2, 48);
