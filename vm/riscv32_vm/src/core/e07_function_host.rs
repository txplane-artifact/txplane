//! R05 native reference consumes only Kernel-marshalled bytes; no object or
//! ledger lookup is available to the decoder/computation.
#[allow(dead_code)] // Shared model also exports the RV32 borrowed adapter.
mod model {
    include!("../../../../experiments/workloads/w-synthetic-function-v1/core.rs");
}
#[allow(dead_code)] // Kernel encodes; this Host adapter only decodes.
mod wire {
    include!("../../../../experiments/workloads/w-synthetic-function-v1/wire.rs");
}
pub(crate) const MAX_PACKET: usize = wire::MAX_PACKET;
pub(crate) fn cost(packet: &[u8]) -> Option<u64> {
    let (request, _, _) = wire::decode(packet)?;
    Some(1 + packet.len() as u64 + 8 * u64::from(request.rounds))
}
pub(crate) fn execute(packet: &[u8]) -> Option<u32> {
    let (request, identity, objects) = wire::decode(packet)?;
    let result = model::evaluate(request, identity, &objects).ok()?;
    Some(model::word(&result, 0))
}
