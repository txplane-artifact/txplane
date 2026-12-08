//! Experiment-only canonical-request Host service. Kernel has already selected
//! and encoded current facts/body bytes before HCALL. This boundary reads only
//! the contiguous request; the decoder/rule cannot gather guest state.
use super::{AccessKind, vm_state::VMState};
pub(crate) mod rule {
    include!("../../../../experiments/workloads/w-mixed-state-guard-v2/rule.rs");
}
mod wire {
    include!("../../../../experiments/workloads/w-mixed-state-guard-v2/wire.rs");
}
fn bad() -> String {
    "G3 mixed Host material geometry".into()
}
pub(crate) fn read_packet(state: &mut VMState, ptr: u32, len: u32) -> Result<Vec<u8>, String> {
    if len as usize > wire::MAX_PACKET || (len != 0 && (ptr == 0 || ptr.checked_add(len).is_none()))
    {
        return Err(bad());
    }
    if len != 0
        && state
            .memory_views
            .validate_kernel_only_range(ptr, len, AccessKind::Read)
            .is_err()
    {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(len as usize);
    state.load_bytes(&mut out, ptr, len)?;
    Ok(out)
}
pub(crate) struct Prepared<'a> {
    packet: wire::Packet<'a>,
    pub rounds: u32,
}
pub(crate) fn prepare(packet: &[u8]) -> Option<Prepared<'_>> {
    let p = wire::decode(packet)?;
    if p.rule_id != 95 || p.material.arguments.len() != rule::CONTROL_BYTES {
        return None;
    }
    let rounds = rule::word(p.material.arguments, 8);
    (1..=4096)
        .contains(&rounds)
        .then_some(Prepared { packet: p, rounds })
}
pub(crate) fn decide(prepared: Prepared<'_>) -> bool {
    let p = prepared.packet;
    match p.rule_id {
        95 => rule::check(p.material, p.objects),
        _ => false,
    }
}
