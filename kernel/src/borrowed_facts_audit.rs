//! Compile-time differential producer audit, not a provider or performance mode.
//! V4 digests are taken before V3 overwrites shared derived-row scratch.
use kernel_abi::wire::hook::{borrowed::*, *};

struct Digest(u64);
impl Digest {
    fn new() -> Self {
        Self(0xcbf29ce484222325)
    }
    fn byte(&mut self, b: u8) {
        self.0 = (self.0 ^ b as u64).wrapping_mul(0x100000001b3);
    }
    fn word(&mut self, v: u32) {
        for b in v.to_le_bytes() {
            self.byte(b);
        }
    }
    fn range(&mut self, s: ByteSpanV4) {
        if !s.is_valid() {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "OPT011 audit range geometry\n",
            );
        }
        self.word(s.byte_len);
        for i in 0..s.byte_len {
            self.byte(gkostd::mm::guest::read_u8(s.guest_va + i));
        }
    }
    fn rows(&mut self, s: RecordSpanV4) {
        self.range(ByteSpanV4 {
            guest_va: s.guest_va,
            byte_len: s.count.checked_mul(s.stride).expect("audit rows"),
        });
    }
}
fn relative(base: u32, offset: u32, length: u32) -> ByteSpanV4 {
    ByteSpanV4 {
        guest_va: if length == 0 {
            0
        } else {
            base.checked_add(offset).expect("audit range")
        },
        byte_len: length,
    }
}
fn table(base: u32, offset: u32, count: u32, stride: u32, version: u32) -> RecordSpanV4 {
    RecordSpanV4 {
        guest_va: relative(base, offset, count * stride).guest_va,
        count,
        stride,
        record_version: version,
    }
}
fn header(base: u32) -> SecurityHookInputHeaderV1 {
    let mut b = [0; SecurityHookInputHeaderV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(base, &mut b).expect("audit header mapping");
    SecurityHookInputHeaderV1::from_le_bytes(&b).expect("audit header")
}
pub fn call(f: CallFactsV4) -> [u64; 4] {
    let mut d = Digest::new();
    for v in [
        f.source_domain_id,
        f.destination_domain_id,
        f.caller_contract_handle,
        f.callee_contract_handle,
        f.entry_id,
        f.entry_visibility,
    ] {
        d.word(v);
    }
    d.range(f.entry_abi);
    let identity = d.0;
    d = Digest::new();
    let raw = f.arguments.raw;
    d.word(raw.byte_len);
    let mut cursor = 0u32;
    for i in 0..f.arguments.object_ranges.count {
        let p = f.arguments.object_ranges.guest_va + i * 8;
        let offset = gkostd::mm::guest::read_u32(p);
        let len = gkostd::mm::guest::read_u32(p + 4);
        assert!(offset >= cursor && offset.checked_add(len).is_some_and(|end| end <= raw.byte_len));
        while cursor < offset {
            d.byte(gkostd::mm::guest::read_u8(raw.guest_va + cursor));
            cursor += 1;
        }
        for _ in 0..len {
            d.byte(0);
            cursor += 1;
        }
    }
    while cursor < raw.byte_len {
        d.byte(gkostd::mm::guest::read_u8(raw.guest_va + cursor));
        cursor += 1;
    }
    let args = d.0;
    d = Digest::new();
    d.rows(f.ancestors);
    let ancestors = d.0;
    d = Digest::new();
    d.rows(f.proposed_grants);
    [identity, args, ancestors, d.0]
}
pub fn legacy_call(base: u32) -> [u64; 4] {
    let base = crate::call_enter_facts::project_typed_call(base).expect("audit V3 projection");
    let h = header(base);
    let mut b = [0; CallEnterPayloadV2::BYTE_LEN];
    gkostd::mm::guest::copy_in(base + h.payload_offset, &mut b).expect("audit payload mapping");
    let f = CallEnterPayloadV2::from_le_bytes(&b).expect("audit CALL payload").call;
    // Historical root V3 preserves descriptor bytes; V4 defines canonical
    // arguments with those slots zeroed. Compare ordinary bytes under that
    // explicit contract, deriving reference ranges from the admitted ABI plan.
    // Cross-domain V3 already zeros these slots; applying the mask again is inert.
    let plan = crate::entry_abi::plan_for(f.callee_contract_handle, f.entry_id).expect("audit entry plan");
    let mut masks = gkostd::cell::InitializedPrefix::<
        ArgumentMaskRangeV4,
        { kernel_abi::shared::support::opt009_budget::OBJECT_POSITIONS_PER_DIRECTION as usize },
    >::new();
    for i in 0..plan.object_slot_count as usize {
        if let Some(offset) = kernel_abi::entry_abi::call_normalization_offset(&plan.slot(i), f.argument_length)
            .expect("audit reference slot")
        {
            masks.push(ArgumentMaskRangeV4 {
                offset,
                length: kernel_abi::entry_abi::OBJECT_VALUE_SLOT_BYTES,
            });
        }
    }
    let masks = masks.as_slice();
    call(CallFactsV4 {
        source_domain_id: f.source_domain_id,
        destination_domain_id: f.destination_domain_id,
        caller_contract_handle: f.caller_contract_handle,
        callee_contract_handle: f.callee_contract_handle,
        entry_id: f.entry_id,
        entry_visibility: f.entry_visibility,
        entry_abi: relative(h.metadata_base, f.entry_abi_ref, f.entry_abi_length),
        arguments: ArgumentViewV4 {
            raw: relative(base, f.argument_offset, f.argument_length),
            object_ranges: RecordSpanV4 {
                guest_va: if masks.is_empty() { 0 } else { masks.as_ptr() as u32 },
                count: masks.len() as u32,
                stride: 8,
                record_version: 1,
            },
        },
        ancestors: table(base, f.ancestors_offset, f.ancestor_count, ANCESTOR_STRIDE_V4, 1),
        proposed_grants: table(
            base,
            f.proposed_grants_offset,
            f.proposed_grant_count,
            PROPOSED_GRANT_STRIDE_V4,
            2,
        ),
    })
}
pub fn kcall(f: KCallFactsV4) -> u64 {
    let mut d = Digest::new();
    for v in [
        f.caller_domain_id,
        f.caller_contract_handle,
        f.kcall_id,
        f.output_capacity,
    ] {
        d.word(v);
    }
    d.range(f.kcall_abi);
    d.range(f.input);
    d.range(f.candidate);
    d.0
}
pub fn legacy_kcall(base: u32) -> u64 {
    let h = header(base);
    let mut b = [0; KCallRequestPayloadV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(base + h.payload_offset, &mut b).expect("audit KCALL mapping");
    let f = KCallRequestPayloadV1::from_le_bytes(&b).expect("audit KCALL payload");
    kcall(KCallFactsV4 {
        caller_domain_id: f.caller_domain_id,
        caller_contract_handle: f.caller_contract_handle,
        kcall_id: f.kcall_id,
        output_capacity: f.output_capacity,
        kcall_abi: relative(h.metadata_base, f.kcall_abi_ref, f.kcall_abi_length),
        input: relative(base, f.input_offset, f.input_length),
        candidate: relative(base, f.candidate_offset, f.candidate_length),
    })
}
pub fn effect(f: EffectFactsV4) -> u64 {
    let mut d = Digest::new();
    d.range(f.material);
    d.rows(f.frame_history);
    d.rows(f.grant_history);
    d.0
}
pub fn legacy_effect(base: u32) -> u64 {
    let h = header(base);
    let mut b = [0; TxEffectCheckPayloadV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(base + h.payload_offset, &mut b).expect("audit effect mapping");
    let f = TxEffectCheckPayloadV1::from_le_bytes(&b).expect("audit effect payload");
    effect(EffectFactsV4 {
        material: relative(base, f.effect_material_offset, f.effect_material_length),
        frame_history: table(
            base,
            f.frame_history_offset,
            f.frame_history_count,
            FRAME_HISTORY_STRIDE_V4,
            1,
        ),
        grant_history: table(
            base,
            f.grant_history_offset,
            f.grant_history_count,
            GRANT_HISTORY_STRIDE_V4,
            1,
        ),
        flags: 0,
        reserved: 0,
    })
}

pub fn check_call(expected: [u64; 4], actual: [u64; 4]) {
    for i in 0..4 {
        if expected[i] != actual[i] {
            let reason = match i {
                0 => "OPT011 CALL identity/ABI mismatch\n",
                1 => "OPT011 CALL arguments mismatch\n",
                2 => "OPT011 CALL ancestors mismatch\n",
                _ => "OPT011 CALL grants mismatch\n",
            };
            crate::gate_error::terminate_internal(crate::gate_error::exit::MODULE_BAD_REFERENCE, reason);
        }
    }
}
