// SPDX-License-Identifier: MPL-2.0

//! Append-only `WriteEpochLog` (T4-K4 / paper TP5 §6.1).
//!
//! A writable USER execution interval references conservative provenance. Suspend
//! closes the interval; a same-source resume may reference the last closed row
//! without reopening or rewriting history. A different source appends a row.
//! P3 uses the paper's conservative attribution rule: every opened epoch
//! enters STAGE, even when the backend did not observe a dirty page. Compact
//! packing is `ObjectID` order, original `EpochID` order, contiguous
//! `write_epoch_first/count` with no holes or orphans.

use kernel_abi::wire::ledger::{LEDGER_CREATE, LEDGER_UPDATE, ObjectMaterialV1, WriteEpochMaterialV1};

pub const MAX_WRITE_EPOCHS: usize = kernel_abi::wire::ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY;
const _: () = assert!(MAX_WRITE_EPOCHS as u32 == kernel_abi::selected_suite::capacity_observation::WRITE_EPOCH_LIMIT);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteEpochError {
    TooMany,
    BadId,
    InvalidEvidence,
    #[cfg(test)]
    AlreadyClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EpochRow {
    grant_id: u32,
    object_id: u32,
    source_frame_id: u32,
    dirty_set_handle: u32,
    dirty: bool,
    closed: bool,
    resumable: bool,
}

// The resume bit uses existing padding; log capacity and allocation are unchanged.
const _: () = assert!(size_of::<EpochRow>() == 20);

impl EpochRow {
    const EMPTY: Self = Self {
        grant_id: 0,
        object_id: 0,
        source_frame_id: 0,
        dirty_set_handle: 0,
        dirty: false,
        closed: true,
        resumable: false,
    };
}

#[derive(Clone, Copy)]
struct Log {
    rows: [EpochRow; MAX_WRITE_EPOCHS],
    count: u32,
    sealed: bool,
    generation: u32,
}

impl Log {
    const fn empty() -> Self {
        Self {
            rows: [EpochRow::EMPTY; MAX_WRITE_EPOCHS],
            count: 0,
            sealed: false,
            generation: 1,
        }
    }
}

static LOG: gkostd::cell::SingleHartCell<Log> = gkostd::cell::SingleHartCell::new(Log::empty());

// Only actual identities touch these zero-backed lookup tables.
#[gkostd::link_section(".capacity_state")]
static LAST_OBJECT: gkostd::cell::LocalArray<u32, { crate::object_table::MAX_LIVE_OBJECTS }> =
    gkostd::cell::LocalArray::new([0; crate::object_table::MAX_LIVE_OBJECTS]);
#[gkostd::link_section(".capacity_state")]
static LAST_GRANT: gkostd::cell::LocalArray<u32, { kernel_abi::gate::MAX_GRANTS }> =
    gkostd::cell::LocalArray::new([0; kernel_abi::gate::MAX_GRANTS]);

/// Publish only actual dirty-set identities. Unused reservation bytes are never
/// authority; transaction reclaim removes their old backing before reuse.
#[inline(never)]
pub fn stamp_authority_to_metadata_page() {
    use kernel_abi::wire::ledger::{
        DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC, DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, DirtySetAuthoritySnapshotV5,
    };
    let base = DirtySetAuthoritySnapshotV5::metadata_page_address();
    let mut written = 0u32;
    LOG.with(|log| {
        for row in &log.rows[..log.count as usize] {
            if row.dirty_set_handle != 0 {
                gkostd::mm::guest::write_words(
                    base + 16 + written * 16,
                    &[row.dirty_set_handle, row.object_id, row.grant_id, row.source_frame_id],
                )
                .expect("DirtySetAuthority metadata row");
                written += 1;
            }
        }
    });
    gkostd::mm::guest::write_words(
        base,
        &[
            DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC,
            DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION,
            written,
            DirtySetAuthoritySnapshotV5::encoded_len(written).expect("bounded dirty authority"),
        ],
    )
    .expect("DirtySetAuthority header");
}

#[cfg(test)]
fn load() -> Log {
    LOG.with(|log| *log)
}

// Whole-log replacement is only needed to seed unit-test state; production
// updates and discard operate in place to avoid a large stack temporary.
#[cfg(test)]
fn store(l: Log) {
    LOG.set(l);
}

pub(crate) fn count() -> usize {
    LOG.with(|log| log.count as usize)
}

fn row(index: usize) -> EpochRow {
    LOG.with(|log| log.rows[index])
}

/// Open an execution interval on writable publish/resume (`EpochID` = log index).
pub fn open(grant_id: u32, object_id: u32, source_frame_id: u32) -> Result<u32, WriteEpochError> {
    LOG.with_mut(|log| {
        if log.sealed || log.count as usize >= MAX_WRITE_EPOCHS {
            return Err(WriteEpochError::TooMany);
        }
        let epoch_id = log.count;
        log.rows[epoch_id as usize] = EpochRow {
            grant_id,
            object_id,
            source_frame_id,
            dirty_set_handle: 0,
            dirty: false,
            closed: false,
            resumable: true,
        };
        log.count += 1;
        LAST_OBJECT.set(object_id as usize, epoch_id + 1);
        LAST_GRANT.set(grant_id as usize, epoch_id + 1);
        Ok(epoch_id)
    })
}

/// Single-hart capacity preflight used before an atomic MEMORY projection
/// handoff. No writer can consume the checked slot before the subsequent open.
pub fn can_open() -> bool {
    can_open_many(1)
}

pub(crate) fn can_open_many(count: usize) -> bool {
    LOG.with(|log| !log.sealed && count <= MAX_WRITE_EPOCHS - log.count as usize)
}

/// A private, single-hart append reservation. Preparation does not mutate the
/// log; the stopped-USER transition must not open another epoch before publish.
/// Capturing/closing existing rows between prepare and publish is allowed.
pub(crate) struct PreparedEpochs {
    first: u32,
    #[cfg(debug_assertions)]
    end: u32,
}

pub(crate) fn prepare_open_many(count: usize) -> Result<PreparedEpochs, WriteEpochError> {
    LOG.with(|log| {
        if log.sealed || count > MAX_WRITE_EPOCHS - log.count as usize {
            return Err(WriteEpochError::TooMany);
        }
        Ok(PreparedEpochs {
            first: log.count,
            #[cfg(debug_assertions)]
            end: log.count + count as u32,
        })
    })
}

pub(crate) struct EpochAppender<'a> {
    log: &'a mut Log,
    next: u32,
}

impl PreparedEpochs {
    pub(crate) fn publish<R>(self, append: impl FnOnce(&mut EpochAppender<'_>) -> R) -> R {
        LOG.with_mut(|log| {
            debug_assert_eq!(log.count, self.first);
            let mut writer = EpochAppender { log, next: self.first };
            let result = append(&mut writer);
            #[cfg(debug_assertions)]
            debug_assert_eq!(writer.next, self.end);
            writer.log.count = writer.next;
            result
        })
    }
}

impl EpochAppender<'_> {
    /// This row is inside the already-admitted range. No repeated capacity or
    /// seal check and no per-row re-entry into the log's borrow guard.
    pub(crate) fn append(&mut self, grant_id: u32, object_id: u32, frame: u32) -> u32 {
        let id = self.next;
        self.log.rows[id as usize] = EpochRow {
            grant_id,
            object_id,
            source_frame_id: frame,
            dirty_set_handle: 0,
            dirty: false,
            closed: false,
            resumable: true,
        };
        self.next += 1;
        LAST_OBJECT.set(object_id as usize, id + 1);
        LAST_GRANT.set(grant_id as usize, id + 1);
        id
    }
}

/// A resumed execution interval may reference the last conservative provenance
/// row for this object. The wire records Grant/SourceFrame, not scheduling
/// intervals. Never reopen a closed row or merge across another writer/source,
/// an observed dirty-set handle, or transaction sealing. Projection activation
/// and current Grant checks remain the caller's responsibility.
pub fn provenance_for_resume(grant_id: u32, object_id: u32, source_frame_id: u32) -> Result<u32, WriteEpochError> {
    let existing = LOG.with(|log| {
        if log.sealed {
            return Err(WriteEpochError::TooMany);
        }
        let last = LAST_OBJECT.get(object_id as usize);
        Ok(last
            .checked_sub(1)
            .map(|i| i as usize)
            .filter(|&i| {
                let row = log.rows[i];
                row.grant_id == grant_id
                    && row.source_frame_id == source_frame_id
                    && row.closed
                    && row.resumable
                    && !row.dirty
                    && row.dirty_set_handle == 0
            })
            .map(|i| i as u32))
    })?;
    match existing {
        Some(id) => Ok(id),
        None => open(grant_id, object_id, source_frame_id),
    }
}

/// Even a logical RW borrower with read-only MappingRights may perform native
/// operations. An authority transition therefore ends reuse independently of
/// whether the borrower opened a USER-write provenance row.
pub(crate) fn invalidate_resume(grant_id: u32) {
    let last = LAST_GRANT.get(grant_id as usize);
    if let Some(index) = last.checked_sub(1) {
        LOG.with_mut(|log| log.rows[index as usize].resumable = false);
    }
}

#[cfg(test)]
pub(crate) fn interval_for_test(epoch_id: u32) -> (u32, u32, bool) {
    let entry = row(epoch_id as usize);
    (entry.grant_id, entry.source_frame_id, entry.closed)
}

/// Private single-hart proof of the immutable row source. A transaction reset
/// invalidates every outstanding proof even if the same EpochID is allocated.
#[derive(Clone, Copy)]
pub(crate) struct CaptureProof {
    epoch: u32,
    generation: u32,
}
impl CaptureProof {
    pub(crate) const fn empty() -> Self {
        Self {
            epoch: 0,
            generation: 0,
        }
    }
}

pub(crate) fn capture_source(epoch: u32, grant: u32, object: u32) -> Result<(CaptureProof, u32), WriteEpochError> {
    LOG.with(|log| {
        let row = log
            .rows
            .get(epoch as usize)
            .filter(|_| epoch < log.count)
            .ok_or(WriteEpochError::BadId)?;
        if log.sealed || row.grant_id != grant || row.object_id != object {
            return Err(WriteEpochError::InvalidEvidence);
        }
        Ok((
            CaptureProof {
                epoch,
                generation: log.generation,
            },
            row.source_frame_id,
        ))
    })
}

/// Only a live projection can obtain the private source proof. Source fields
/// never change within a log generation, including clean closed-row reuse.
pub(crate) fn record_capture(proof: CaptureProof, handle: u32, close: bool) -> Result<(), WriteEpochError> {
    LOG.with_mut(|log| {
        if log.sealed || proof.generation != log.generation || proof.epoch >= log.count {
            return Err(WriteEpochError::BadId);
        }
        if handle != 0
            && (log.rows[proof.epoch as usize].dirty_set_handle != 0
                || log.rows[..log.count as usize]
                    .iter()
                    .any(|r| r.dirty_set_handle == handle))
        {
            return Err(WriteEpochError::InvalidEvidence);
        }
        let row = &mut log.rows[proof.epoch as usize];
        if handle != 0 {
            row.dirty = true;
            row.resumable = false;
            row.dirty_set_handle = handle;
        }
        if close {
            row.closed = true;
        }
        Ok(())
    })
}

#[cfg(test)]
fn note_captured_dirty(epoch: u32, grant: u32, object: u32, frame: u32, handle: u32) -> Result<(), WriteEpochError> {
    let (proof, source) = capture_source(epoch, grant, object)?;
    if source != frame {
        return Err(WriteEpochError::InvalidEvidence);
    }
    record_capture(proof, handle, false)
}

/// Record that the VM backend observed a user write on this epoch.
/// Production currently uses object write watches, not per-epoch dirty handles.
#[cfg(test)]
pub fn note_dirty(epoch_id: u32, dirty_set_handle: u32) -> Result<(), WriteEpochError> {
    LOG.with_mut(|log| {
        if epoch_id >= log.count {
            return Err(WriteEpochError::BadId);
        }
        let row = &mut log.rows[epoch_id as usize];
        if row.closed {
            return Err(WriteEpochError::AlreadyClosed);
        }
        row.dirty = true;
        row.dirty_set_handle = dirty_set_handle;
        Ok(())
    })
}

/// Close the active interval when its frame suspends or its mapping is revoked.
pub fn close(epoch_id: u32) -> Result<(), WriteEpochError> {
    LOG.with_mut(|log| {
        if epoch_id >= log.count {
            return Err(WriteEpochError::BadId);
        }
        log.rows[epoch_id as usize].closed = true;
        Ok(())
    })
}

/// STAGE prep: close remaining open epochs. Does not drop dirty bits.
pub fn close_all() {
    LOG.with_mut(|log| {
        for row in &mut log.rows[..log.count as usize] {
            row.closed = true;
        }
        log.sealed = true;
    });
}

#[inline]
#[cfg(test)]
pub fn is_closed() -> bool {
    LOG.with(|log| log.sealed)
}

#[inline]
#[cfg(test)]
pub fn object_has_dirty(object_id: u32) -> bool {
    for i in 0..count() {
        let e = row(i);
        if e.object_id == object_id && e.dirty {
            return true;
        }
    }
    false
}

/// P3 conservative ledger classification: a writable Grant was live for this
/// object, so it may have modified the object even when a backend cannot expose
/// a physical dirty bit. `dirty_set_handle=0` is therefore valid provenance.
#[inline]
pub fn object_has_epoch(object_id: u32) -> bool {
    LAST_OBJECT.get(object_id as usize) != 0
}

/// Pack all opened epochs into a global array and patch `write_epoch_first/count`.
///
/// `DELETE` materials get an empty range. `CREATE`/`UPDATE` take opened epochs
/// for that `object_id` in original `EpochID` order.
#[cfg(test)]
pub fn attach_compact(objects: &mut [ObjectMaterialV1], out: &mut [WriteEpochMaterialV1]) -> usize {
    let l = load();
    let mut n = 0usize;
    for obj in objects.iter_mut() {
        if obj.operation != LEDGER_CREATE && obj.operation != LEDGER_UPDATE {
            obj.write_epoch_first = 0;
            obj.write_epoch_count = 0;
            continue;
        }
        let first = n as u32;
        let mut count = 0u32;
        for i in 0..l.count as usize {
            let e = l.rows[i];
            if e.object_id != obj.object_id {
                continue;
            }
            if n >= out.len() {
                break;
            }
            out[n] = WriteEpochMaterialV1 {
                grant_id: e.grant_id,
                source_frame_id: e.source_frame_id,
            };
            n += 1;
            count += 1;
        }
        if count == 0 {
            obj.write_epoch_first = 0;
            obj.write_epoch_count = 0;
        } else {
            obj.write_epoch_first = first;
            obj.write_epoch_count = count;
        }
    }
    n
}

/// Attach the current-design 8-byte provenance rows to candidate object rows.
///
/// The VM-owned dirty state is intentionally not serialized: `dirty_set_handle`
/// and the dirty bit remain in [`Log`] for OBSERVE/STAGE decisions.
pub fn attach_current_effect_compact(
    objects: &mut [ObjectMaterialV1],
    out: &mut [WriteEpochMaterialV1],
) -> Result<usize, crate::object_table::CurrentEffectBuildError> {
    let mut written = 0usize;
    for object in objects.iter_mut() {
        if object.operation != LEDGER_CREATE && object.operation != LEDGER_UPDATE {
            object.write_epoch_first = 0;
            object.write_epoch_count = 0;
            continue;
        }
        let first = written as u32;
        let mut count = 0u32;
        for index in 0..self::count() {
            let epoch = row(index);
            if epoch.object_id != object.object_id {
                continue;
            }
            let Some(slot) = out.get_mut(written) else {
                return Err(crate::object_table::CurrentEffectBuildError::Capacity);
            };
            let material = WriteEpochMaterialV1 {
                grant_id: epoch.grant_id,
                source_frame_id: epoch.source_frame_id,
            };
            material
                .validate_fixed()
                .map_err(crate::object_table::CurrentEffectBuildError::InvalidRecord)?;
            *slot = material;
            written += 1;
            count = count
                .checked_add(1)
                .ok_or(crate::object_table::CurrentEffectBuildError::IntegerOverflow)?;
        }
        if count == 0 {
            object.write_epoch_first = 0;
            object.write_epoch_count = 0;
        } else {
            object.write_epoch_first = first;
            object.write_epoch_count = count;
        }
        object
            .validate_fixed()
            .map_err(crate::object_table::CurrentEffectBuildError::InvalidRecord)?;
    }
    Ok(written)
}

/// ABORT: drop the log so a failed tx cannot STAGE leftover epochs.
pub fn discard() {
    // A denial can arrive near the bounded orchestration stack's limit.
    // Do not materialize the entire log on that stack before stamping failure
    // history. Clear every row in place, preserving Log::empty() semantics.
    LOG.with_mut(|log| {
        log.generation = log.generation.checked_add(1).expect("write epoch generation exhausted");
        for row in &mut log.rows[..log.count as usize] {
            LAST_OBJECT.set(row.object_id as usize, 0);
            LAST_GRANT.set(row.grant_id as usize, 0);
            *row = EpochRow::EMPTY;
        }
        log.count = 0;
        log.sealed = false;
    });
}

#[cfg(test)]
pub fn reset_for_test() {
    discard();
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::{FRAME_ID_ROOT, LEDGER_UPDATE};

    use super::*;

    #[test]
    fn prepared_append_is_nonmutating_and_publishes_only_its_actual_rows() {
        reset_for_test();
        let first = open(1, 3, 2).unwrap();
        let prepared = prepare_open_many(2).unwrap();
        assert_eq!(count(), 1);
        assert_eq!(
            prepare_open_many(MAX_WRITE_EPOCHS).err(),
            Some(WriteEpochError::TooMany)
        );
        // MEMORY evidence may close an old interval without consuming capacity.
        close(first).unwrap();
        prepared.publish(|writer| {
            assert_eq!(writer.append(2, 3, 4), 1);
            assert_eq!(writer.append(3, 5, 4), 2);
        });
        assert_eq!(count(), 3);
        assert_eq!(row(1).grant_id, 2);
        assert_eq!(row(2).object_id, 5);
        assert_eq!(LAST_OBJECT.get(3), 2);
        assert_eq!(LAST_GRANT.get(3), 3);
        let abandoned = prepare_open_many(1).unwrap();
        drop(abandoned);
        assert_eq!(count(), 3);
    }

    #[test]
    fn resumed_closed_source_accepts_only_matching_unique_host_receipt() {
        reset_for_test();
        let epoch = open(1, 3, 2).unwrap();
        close(epoch).unwrap();
        assert_eq!(provenance_for_resume(1, 3, 2), Ok(epoch));
        for (grant, object, frame) in [(2, 3, 2), (1, 4, 2), (1, 3, 4)] {
            assert!(note_captured_dirty(epoch, grant, object, frame, 11).is_err());
            assert_eq!(row(epoch as usize).dirty_set_handle, 0);
        }
        note_captured_dirty(epoch, 1, 3, 2, 11).unwrap();
        assert!(row(epoch as usize).closed);
        assert!(note_captured_dirty(epoch, 1, 3, 2, 12).is_err());
        let next = provenance_for_resume(1, 3, 2).unwrap();
        assert_ne!(next, epoch);
        assert!(note_captured_dirty(next, 1, 3, 2, 11).is_err());
        note_captured_dirty(next, 1, 3, 2, 12).unwrap();
        close_all();
        assert!(note_captured_dirty(next, 1, 3, 2, 0).is_err());
    }

    #[test]
    fn real_dirty_intervals_cross_33_and_255_256_without_clean_resume_regression() {
        reset_for_test();
        for index in 0..256 {
            let epoch = provenance_for_resume(1, 3, 2).unwrap();
            assert_eq!(epoch, index);
            close(epoch).unwrap();
            assert_eq!(provenance_for_resume(1, 3, 2), Ok(epoch));
            note_captured_dirty(epoch, 1, 3, 2, 1000 + index).unwrap();
            assert_eq!(count(), index as usize + 1);
        }
        assert_eq!(provenance_for_resume(1, 3, 2), Err(WriteEpochError::TooMany));
        assert_eq!(count(), 256);
        assert_eq!(load().rows.iter().filter(|r| r.dirty_set_handle != 0).count(), 256);
        let (old_proof, _) = capture_source(0, 1, 3).unwrap();
        discard();
        assert_eq!(count(), 0);
        assert!(note_captured_dirty(0, 1, 3, 2, 1000).is_err());
        assert_eq!(open(1, 3, 2), Ok(0));
        assert!(record_capture(old_proof, 1000, true).is_err());
        assert_eq!(row(0).dirty_set_handle, 0);
    }

    #[test]
    fn resumed_provenance_never_reopens_or_merges_another_source() {
        reset_for_test();
        let first = open(1, 5, 0).unwrap();
        close(first).unwrap();
        for _ in 0..40 {
            assert_eq!(provenance_for_resume(1, 5, 0), Ok(first));
            assert!(row(first as usize).closed);
        }
        assert_eq!(count(), 1);
        let child = open(2, 5, 1).unwrap();
        close(child).unwrap();
        let parent = provenance_for_resume(1, 5, 0).unwrap();
        assert_ne!(parent, first);
        assert_eq!(count(), 3);
        close_all();
        assert_eq!(provenance_for_resume(1, 5, 0), Err(WriteEpochError::TooMany));
    }

    #[test]
    fn real_dirty_provenance_is_never_coalesced() {
        reset_for_test();
        let first = open(1, 5, 0).unwrap();
        note_dirty(first, 99).unwrap();
        close(first).unwrap();
        assert_ne!(provenance_for_resume(1, 5, 0).unwrap(), first);
        assert_eq!(row(first as usize).dirty_set_handle, 99);
    }

    #[test]
    fn authority_change_prevents_reuse_without_another_user_write() {
        reset_for_test();
        let first = open(1, 5, 0).unwrap();
        close(first).unwrap();
        invalidate_resume(1);
        assert_ne!(provenance_for_resume(1, 5, 0).unwrap(), first);
        assert!(row(first as usize).closed);
    }

    #[test]
    fn discard_clears_every_row_and_resets_seal_in_place() {
        let mut dirty = Log::empty();
        for row in &mut dirty.rows {
            *row = EpochRow {
                grant_id: 7,
                object_id: 8,
                source_frame_id: 2,
                dirty_set_handle: 9,
                dirty: true,
                closed: false,
                resumable: false,
            };
        }
        dirty.count = MAX_WRITE_EPOCHS as u32;
        dirty.sealed = true;
        store(dirty);
        discard();
        let cleared = load();
        assert_eq!(cleared.count, 0);
        assert!(!cleared.sealed);
        assert!(cleared.rows.iter().all(|row| *row == EpochRow::EMPTY));
    }

    const FRAME_B: u32 = 2;
    const GRANT_F1: u32 = 10;
    const GRANT_F2: u32 = 11;

    #[test]
    fn two_frames_one_imported_update_two_epoch_sources() {
        reset_for_test();
        crate::object_table::reset_for_test();
        let oid = crate::object_table::seed_imported_for_test(16);
        assert!(!object_has_dirty(oid));
        assert_eq!(crate::object_table::get(oid).unwrap().ledger_operation(), None);

        let e0 = open(GRANT_F1, oid, FRAME_ID_ROOT).unwrap();
        note_dirty(e0, 0x51).unwrap();
        close(e0).unwrap();
        let e1 = open(GRANT_F2, oid, FRAME_B).unwrap();
        note_dirty(e1, 0x52).unwrap();
        close(e1).unwrap();
        assert_eq!(e0, 0);
        assert_eq!(e1, 1);

        let mut objects = [ObjectMaterialV1::default(); 4];
        let n_obj = crate::object_table::collect_object_materials(&mut objects);
        assert_eq!(n_obj, 1);
        assert_eq!(objects[0].object_id, oid);
        assert_eq!(objects[0].operation, LEDGER_UPDATE);
        assert_eq!(objects[0].object_type_id, crate::object_table::DEMO_OBJECT_TYPE_BYTES);

        let mut epochs = [WriteEpochMaterialV1::default(); MAX_WRITE_EPOCHS];
        let n_we = attach_compact(&mut objects[..n_obj], &mut epochs);
        assert_eq!(n_we, 2);
        assert_eq!(objects[0].write_epoch_first, 0);
        assert_eq!(objects[0].write_epoch_count, 2);
        assert_eq!(epochs[0].grant_id, GRANT_F1);
        assert_eq!(epochs[0].source_frame_id, FRAME_ID_ROOT);
        assert_eq!(epochs[1].grant_id, GRANT_F2);
        assert_eq!(epochs[1].source_frame_id, FRAME_B);

        {
            let mut current_objects = [ObjectMaterialV1::default(); 4];
            let current_count =
                crate::object_table::collect_current_effect_object_materials(&mut current_objects).unwrap();
            let mut current_epochs = [WriteEpochMaterialV1::default(); MAX_WRITE_EPOCHS];
            let current_epoch_count =
                attach_current_effect_compact(&mut current_objects[..current_count], &mut current_epochs).unwrap();
            assert_eq!(current_epoch_count, 2);
            assert_eq!(current_objects[0].write_epoch_first, 0);
            assert_eq!(current_objects[0].write_epoch_count, 2);
            assert_eq!(current_epochs[0].grant_id, GRANT_F1);
            assert_eq!(current_epochs[0].source_frame_id, FRAME_ID_ROOT);
            assert_eq!(current_epochs[1].grant_id, GRANT_F2);
            assert_eq!(current_epochs[1].source_frame_id, FRAME_B);
        }
    }

    #[test]
    fn writable_map_without_dirty_is_conservative_update() {
        reset_for_test();
        crate::object_table::reset_for_test();
        let oid = crate::object_table::seed_imported_for_test(16);
        let e = open(GRANT_F1, oid, FRAME_ID_ROOT).unwrap();
        close(e).unwrap();
        assert!(!object_has_dirty(oid));
        let mut objects = [ObjectMaterialV1::default(); 4];
        assert_eq!(crate::object_table::collect_object_materials(&mut objects), 1);
        assert_eq!(objects[0].operation, LEDGER_UPDATE);
        let mut epochs = [WriteEpochMaterialV1::default(); MAX_WRITE_EPOCHS];
        assert_eq!(attach_compact(&mut objects[..1], &mut epochs), 1);
        assert_eq!(epochs[0].grant_id, GRANT_F1);
    }
}
