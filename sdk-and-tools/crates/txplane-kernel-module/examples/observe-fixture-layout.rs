//! Emit assembly constants from the authoritative stable-v1 Rust ABI. This
//! fixture generator does not define a second layout or runtime contract.
use core::mem::offset_of;
use txplane_abi::suite::stable_v1::{
    effect::EffectStageRequestHeaderV1,
    hook::{SecurityHookInputHeaderV1, SecurityModuleHelperTableV2, TxEffectCheckPayloadV1},
    layout::KERNEL_BASE,
    ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1,
};

fn main() {
    // The assembly allocates and checks every bitmap byte plus an untouched
    // tail byte. It does not encode the entire candidate set in one RV32 word.
    for (name, value) in [
        (
            "INPUT_PAYLOAD_OFFSET",
            offset_of!(SecurityHookInputHeaderV1, payload_offset) as u32,
        ),
        (
            "EFFECT_MATERIAL_OFFSET",
            offset_of!(TxEffectCheckPayloadV1, effect_material_offset) as u32,
        ),
        (
            "EFFECT_OBJECT_COUNT_OFFSET",
            offset_of!(EffectStageRequestHeaderV1, object_material_count) as u32,
        ),
        (
            "SECURITY_HELPER_OBSERVE_SLOT",
            offset_of!(SecurityModuleHelperTableV2, observe_effect_writes_offset) as u32,
        ),
        ("SELECTED_KERNEL_BASE", KERNEL_BASE),
        ("OBSERVE_MAX_CANDIDATES", EFFECT_OBSERVE_MAX_CANDIDATES_V1),
        (
            "OBSERVE_MAX_BYTES",
            EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8),
        ),
    ] {
        println!(".equ {name}, {value}");
    }
}
