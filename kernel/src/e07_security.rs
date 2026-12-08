//! Experimental G3 adapters, absent from clean builds. No USER-selected identity.
#[cfg(all(feature = "e07-static-context-missing", feature = "e07-static-context-corrupt"))]
compile_error!("mutually exclusive E07 context faults");
use kernel_abi::gate::{FRAME_ID_NONE, is_assigned_frame_id};

#[cfg(any(feature = "e07-static", feature = "e07-nr-static"))]
fn identities(target: u32, parent: u32, bytes: &mut [u8; 268]) -> Result<u32, ()> {
    let _snapshot_stage = gkostd::measurement::StageGuard::<9>::enter();
    bytes.fill(0);
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<7>(bytes.len() as u32);
    bytes[..4].copy_from_slice(&1u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&target.to_le_bytes());
    let mut fid = parent;
    let mut count = 0usize;
    while is_assigned_frame_id(fid) {
        if count == 64 {
            return Err(());
        }
        let record = crate::frame_table::record(fid).ok_or(())?;
        bytes[12 + count * 4..16 + count * 4].copy_from_slice(&record.contract_handle.to_le_bytes());
        count += 1;
        if record.parent_frame_id == fid {
            return Err(());
        }
        fid = record.parent_frame_id;
    }
    if fid != FRAME_ID_NONE {
        return Err(());
    }
    bytes[8..12].copy_from_slice(&(count as u32).to_le_bytes());
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<5>(12 + count as u32 * 4);
    Ok(12 + count as u32 * 4)
}

#[cfg(any(feature = "e07-static", feature = "e07-nr-static"))]
pub fn query(view: &crate::softtrap::SoftTrapView) -> i32 {
    let _query_stage = gkostd::measurement::StageGuard::<10>::enter();
    use kernel_abi::gate::STATUS_EINVAL;
    if view.a0 != 0 || view.a1 != 0 || view.a3 < 268 {
        return STATUS_EINVAL;
    }
    let fid = crate::frame_table::slot_frame(crate::pmp::current_active_pid());
    let Some(record) = crate::frame_table::record(fid) else {
        return STATUS_EINVAL;
    };
    let mut bytes = [0u8; 268];
    let Ok(length) = identities(record.contract_handle, record.parent_frame_id, &mut bytes) else {
        return STATUS_EINVAL;
    };
    #[cfg(feature = "e07-static-context-missing")]
    let length = if is_assigned_frame_id(record.parent_frame_id) {
        0
    } else {
        length
    };
    #[cfg(feature = "e07-static-context-corrupt")]
    if is_assigned_frame_id(record.parent_frame_id) {
        bytes[..4].copy_from_slice(&99u32.to_le_bytes());
    }
    let status = crate::kcall::wire::write_out_slice(view.a2, view.a3, &bytes[..length as usize]);
    #[cfg(feature = "e07-stage-trace")]
    if status == 0 {
        gkostd::measurement::count::<6>(length);
    }
    status
}
