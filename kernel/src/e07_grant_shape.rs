//! Experimental GS adapters: a prepublication snapshot, tied to a unique FrameID.
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
use gkostd::cell::PinnedBuffer;
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
const CAP: usize = 16 + 64 * 36;
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
static SNAPSHOT: PinnedBuffer<[u8; CAP]> = PinnedBuffer::new([0; CAP]);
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
static QUERIES: gkostd::cell::SingleHartCell<u32> = gkostd::cell::SingleHartCell::new(0);
// The snapshot is produced before publication and cannot be replaced by USER input.
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
pub fn freeze(entry: u32, frame: u32) -> Result<u32, ()> {
    let _snapshot_stage = gkostd::measurement::StageGuard::<9>::enter();
    // Invalidate before any fallible preparation, never expose an older snapshot.
    SNAPSHOT.with_mut(|bytes| bytes[..16].fill(0));
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<7>(16);
    let count = crate::grant::candidate_grant_count();
    if count > 64 {
        return Err(());
    }
    SNAPSHOT.with_mut(|bytes| {
        for (i, v) in [0, entry, count, frame].into_iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<5>(16);
        crate::grant::with_candidate_grants(|grants| {
            for (i, grant) in grants.enumerate() {
                let grant = grant?;
                let object = crate::object_table::get(grant.object_id).ok_or(())?;
                let row = kernel_abi::wire::hook::ProposedGrantViewV2 {
                    grant,
                    object_type_id: object.object_type_id,
                };
                let start = 16 + i as usize * 36;
                bytes[start..start + 36].copy_from_slice(&row.to_le_bytes());
                #[cfg(feature = "e07-stage-trace")]
                gkostd::measurement::count::<5>(36);
            }
            Ok::<(), ()>(())
        })?;
        bytes[..4].copy_from_slice(&2u32.to_le_bytes());
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<5>(4);
        Ok(16 + count * 36)
    })
}
#[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
pub fn query(view: &crate::softtrap::SoftTrapView) -> i32 {
    let _query_stage = gkostd::measurement::StageGuard::<10>::enter();
    use kernel_abi::gate::STATUS_EINVAL;
    if view.a0 != 0 || view.a1 != 0 {
        return STATUS_EINVAL;
    }
    let frame = crate::frame_table::slot_frame(crate::pmp::current_active_pid());
    let Some(record) = crate::frame_table::record(frame) else {
        return STATUS_EINVAL;
    };
    // Frame IDs never repeat in a transaction. A new execution has fresh Kernel
    // BSS; the snapshot can be consumed only once in this live Frame generation.
    if record.final_state != crate::frame_table::FrameFinalState::Unfinished {
        return STATUS_EINVAL;
    }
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
        }
        if previous == 1 {
            #[cfg(feature = "e07-context-missing")]
            SNAPSHOT.with_mut(|b| b[..16].fill(0));
            #[cfg(feature = "e07-context-corrupt")]
            SNAPSHOT.with_mut(|b| b[..4].copy_from_slice(&u32::MAX.to_le_bytes()));
            // Replay the actual first B snapshot, including its old Frame ID.
            #[cfg(feature = "e07-context-stale")]
            PREVIOUS.with(|p| SNAPSHOT.with_mut(|b| b.copy_from_slice(p)));
        }
    }
    SNAPSHOT.with_mut(|b| {
        let word = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        if word(0) != 2 || word(12) != frame || word(4) != record.entry_id || word(8) > 64 {
            return STATUS_EINVAL;
        }
        let length = 16 + word(8) as usize * 36;
        if view.a3 < length as u32 {
            return STATUS_EINVAL;
        }
        let status = crate::kcall::wire::write_out_slice(view.a2, view.a3, &b[..length]);
        if status == 0 {
            b[..4].fill(0);
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<6>(length as u32);
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<7>(4);
        }
        status
    })
}
