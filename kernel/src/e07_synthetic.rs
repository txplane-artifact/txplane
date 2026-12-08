//! Experiment-only frozen CALL_ENTER arguments. No production query or selector.
use gkostd::cell::PinnedBuffer;
use kernel_abi::gate::{CallEnterPayloadV1, SecurityHookInputHeaderV1};
const CAP: usize = 24 + 8192;
static SNAPSHOT: PinnedBuffer<[u8; CAP]> = PinnedBuffer::new([0; CAP]);
// Frame IDs are never reused within a transaction. New Kernel instances reset BSS.
static OWNER: gkostd::cell::SingleHartCell<(u32, u32)> = gkostd::cell::SingleHartCell::new((u32::MAX, 0));
#[cfg(any(
    feature = "e07-context-missing",
    feature = "e07-context-corrupt",
    feature = "e07-context-stale"
))]
static PREVIOUS: PinnedBuffer<[u8; CAP]> = PinnedBuffer::new([0; CAP]);
#[cfg(any(
    feature = "e07-context-missing",
    feature = "e07-context-corrupt",
    feature = "e07-context-stale"
))]
static PRIOR_OWNER: gkostd::cell::SingleHartCell<(u32, u32)> = gkostd::cell::SingleHartCell::new((u32::MAX, 0));
#[cfg(any(
    feature = "e07-context-missing",
    feature = "e07-context-corrupt",
    feature = "e07-context-stale"
))]
static QUERIES: gkostd::cell::SingleHartCell<u32> = gkostd::cell::SingleHartCell::new(0);
fn capture(facts: u32) -> Result<u32, ()> {
    let _snapshot_stage = gkostd::measurement::StageGuard::<9>::enter();
    OWNER.with_mut(|s| *s = (u32::MAX, 0));
    if gkostd::mm::guest::read_u32(facts) != kernel_abi::gate::SECURITY_EVENT_CALL_ENTER {
        return Err(());
    }
    let mut bytes = [0; CallEnterPayloadV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(facts + SecurityHookInputHeaderV1::BYTE_LEN as u32, &mut bytes).map_err(|_| ())?;
    let call = CallEnterPayloadV1::from_le_bytes(&bytes).ok_or(())?;
    let frame = gkostd::mm::guest::read_u32(facts + 8);
    let record = crate::frame_table::record(frame).ok_or(())?;
    if record.contract_handle != call.callee_contract_handle || record.entry_id != call.entry_id {
        return Err(());
    }
    let n = call.argument_length.checked_sub(24).ok_or(())?;
    if n < 88 || n as usize > CAP {
        return Err(());
    }
    let start = facts
        .checked_add(call.argument_offset)
        .and_then(|p| p.checked_add(24))
        .ok_or(())?;
    SNAPSHOT
        .with_mut(|b| gkostd::mm::guest::copy_in(start, &mut b[..n as usize]))
        .map_err(|_| ())?;
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<5>(n);
    OWNER.with_mut(|s| *s = (frame, n));
    Ok(n)
}
#[cfg(feature = "e07-synth-static")]
pub fn freeze(facts: u32) -> Result<(), ()> {
    capture(facts).map(|_| ())
}
#[cfg(feature = "e07-synth-static")]
pub fn query(view: &crate::softtrap::SoftTrapView) -> i32 {
    let _query_stage = gkostd::measurement::StageGuard::<10>::enter();
    use kernel_abi::gate::STATUS_EINVAL;
    if view.a0 != 0 || view.a1 != 0 {
        return STATUS_EINVAL;
    }
    let frame = crate::frame_table::slot_frame(crate::pmp::current_active_pid());
    #[cfg(any(
        feature = "e07-context-missing",
        feature = "e07-context-corrupt",
        feature = "e07-context-stale"
    ))]
    {
        let previous = QUERIES.with_mut(|n| {
            let old = *n;
            *n += 1;
            old
        });
        if previous == 0 {
            SNAPSHOT.with(|b| PREVIOUS.with_mut(|p| p.copy_from_slice(b)));
            PRIOR_OWNER.with_mut(|p| *p = OWNER.with(|s| *s));
        }
        if previous == 1 {
            #[cfg(feature = "e07-context-missing")]
            OWNER.with_mut(|s| *s = (u32::MAX, 0));
            #[cfg(feature = "e07-context-corrupt")]
            SNAPSHOT.with_mut(|b| b[..4].copy_from_slice(&u32::MAX.to_le_bytes()));
            #[cfg(feature = "e07-context-stale")]
            {
                PREVIOUS.with(|p| SNAPSHOT.with_mut(|b| b.copy_from_slice(p)));
                OWNER.with_mut(|s| *s = PRIOR_OWNER.with(|p| *p));
            }
        }
    }
    let (owner, n) = OWNER.with(|s| *s);
    if n == 0 || n as usize > CAP || owner != frame || crate::frame_table::record(frame).is_none() || view.a3 < n {
        return STATUS_EINVAL;
    }
    let result = SNAPSHOT.with(|b| crate::kcall::wire::write_out_slice(view.a2, view.a3, &b[..n as usize]));
    #[cfg(feature = "e07-stage-trace")]
    if result == 0 {
        gkostd::measurement::count::<6>(n);
    }
    // Query is one-shot: later frames and repeated queries cannot reuse the snapshot.
    OWNER.with_mut(|s| *s = (u32::MAX, 0));
    result
}
