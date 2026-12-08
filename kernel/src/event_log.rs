// SPDX-License-Identifier: MPL-2.0

//! `EventLog` + `EventArena` (T4-K3 / paper §5.3).
//!
//! `KCALL_EVENT` copies topics+payload into a kernel-only arena and appends a
//! log row whose frame comes from the current slot and whose member identity
//! comes from trusted `trap_pc` plus the sealed member projection.
//! The request must not carry a source. Over-budget / wrap / illegal type ends
//! the whole transaction (`STATUS_EPERM`). `discard` clears the log on ABORT
//! (OOG never reaches STAGE, so the VM drop is the discard).

use kernel_abi::{
    gate::{EventRequestV1, is_assigned_frame_id},
    wire::ledger::EventMaterialV1,
};

use crate::kcall::wire;

/// Demo V1 caps (frozen ExecutionProfile hang-point until a real catalog).
pub const MAX_EVENTS: usize = kernel_abi::selected_suite::capacity_observation::EVENT_COUNT_LIMIT as usize;
pub const MAX_EVENT_ARENA_BYTES: usize = kernel_abi::selected_suite::capacity_observation::EVENT_BYTES_LIMIT as usize;
pub const MAX_EVENT_TOPICS_BYTES: u32 = kernel_abi::selected_suite::resource_budget::EVENT_TOPICS_BYTES;
pub const MAX_EVENT_PAYLOAD_BYTES: u32 = kernel_abi::selected_suite::resource_budget::EVENT_PAYLOAD_BYTES;
#[cfg(test)]
const MEMBER_COUNT: usize = kernel_abi::contract_table::CONTRACT_TABLE_MAX_ENTRIES;

struct EventCatalog<'a> {
    // Transaction import validates declaration ordering, member ranges and per-member counts. Borrow the directory
    // from the read-only transaction input without copying the maximum-sized array.
    rows: &'a [[u8; 8]],
}
#[gkostd::link_section(".capacity_state")]
static CATALOG: gkostd::cell::SingleHartCell<EventCatalog<'static>> =
    gkostd::cell::SingleHartCell::new(EventCatalog { rows: &[] });

impl<'a> EventCatalog<'a> {
    fn stage(&mut self, rows: &'a [[u8; 8]]) {
        // Each new transaction replaces the entire borrowed range. An empty table and the unused tail of a smaller
        // table are inaccessible.
        self.rows = rows;
    }

    fn contains(&self, member: u32, event_type: u32) -> bool {
        if event_type == 0 {
            return false;
        }
        self.rows
            .binary_search_by_key(&(member, event_type), |row| {
                (
                    u32::from_le_bytes(row[..4].try_into().unwrap()),
                    u32::from_le_bytes(row[4..].try_into().unwrap()),
                )
            })
            .is_ok()
    }
}

/// Accept only validated input that lives for the whole transaction. Never store a borrow of a stack view or
/// mutable request.
pub(crate) fn stage_catalog(input: &kernel_abi::wire::ledger::TxExecutionInputV1<'static>) {
    let header = input.header();
    let start = header.event_declarations_offset as usize;
    let end = start + header.event_declaration_count as usize * 8;
    let (rows, tail) = input.bytes()[start..end].as_chunks::<8>();
    assert!(tail.is_empty());
    CATALOG.with_mut(|catalog| catalog.stage(rows));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventLogEntry {
    pub source_frame_id: u32,
    pub emitter_contract_handle: u32,
    pub event_type: u32,
    pub topics_off: u32,
    pub topics_len: u32,
    pub payload_off: u32,
    pub payload_len: u32,
}

impl EventLogEntry {
    const EMPTY: Self = Self {
        source_frame_id: 0,
        emitter_contract_handle: 0,
        event_type: 0,
        topics_off: 0,
        topics_len: 0,
        payload_off: 0,
        payload_len: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    BadRequest,
    IllegalType,
    ItemTooLarge,
    TooMany,
    ArenaExhausted,
    NoFrame,
}

struct EventState {
    log: [EventLogEntry; MAX_EVENTS],
    count: u32,
    used: u32,
}

impl EventState {
    const fn empty() -> Self {
        Self {
            log: [EventLogEntry::EMPTY; MAX_EVENTS],
            count: 0,
            used: 0,
        }
    }
}

#[gkostd::link_section(".capacity_state")]
static STATE: gkostd::cell::SingleHartCell<EventState> = gkostd::cell::SingleHartCell::new(EventState::empty());
#[gkostd::link_section(".capacity_state")]
static ARENA: gkostd::cell::PinnedBuffer<[u8; MAX_EVENT_ARENA_BYTES]> =
    gkostd::cell::PinnedBuffer::new([0u8; MAX_EVENT_ARENA_BYTES]);

/// Successful appends and their topics + payload bytes, before any ABORT discard.
#[cfg(any(test, feature = "capacity-observation"))]
pub fn usage() -> (u32, u32) {
    STATE.with(|state| (state.count, state.used))
}

#[inline]
#[cfg(test)]
pub fn count() -> u32 {
    STATE.with(|state| state.count)
}

#[inline]
#[cfg(test)]
pub fn get(seq: u32) -> Option<EventLogEntry> {
    STATE.with(|state| (seq < state.count).then(|| state.log[seq as usize]))
}

fn arena_base_va() -> u32 {
    ARENA.address() as u32
}

fn arena_addr_len(off: u32, len: u32) -> (u32, u32) {
    if len == 0 {
        (0, 0)
    } else {
        (arena_base_va().wrapping_add(off), len)
    }
}

/// `EventLog` projection in `EventSeq` order (no reorder / omit / duplicate).
pub fn collect_event_materials(out: &mut [EventMaterialV1]) -> usize {
    STATE.with(|state| {
        let n = core::cmp::min(state.count as usize, out.len());
        for i in 0..n {
            let e = state.log[i];
            let (topics_address, topics_length) = arena_addr_len(e.topics_off, e.topics_len);
            let (payload_address, payload_length) = arena_addr_len(e.payload_off, e.payload_len);
            out[i] = EventMaterialV1 {
                source_frame_id: e.source_frame_id,
                emitter_contract_handle: e.emitter_contract_handle,
                event_type: e.event_type,
                topics_address,
                topics_length,
                payload_address,
                payload_length,
            };
        }
        n
    })
}

/// Kernel-visible topics/payload slice (EventSeq projection for later STAGE/H1).
#[cfg(test)]
pub fn with_arena_bytes<R>(off: u32, len: u32, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if len == 0 {
        return Some(f(&[]));
    }
    let start = off as usize;
    let end = start.checked_add(len as usize)?;
    if end > MAX_EVENT_ARENA_BYTES {
        return None;
    }
    Some(ARENA.with(|arena| f(&arena[start..end])))
}

/// ABORT / tx fail: drop EventLog and EventArena (paper: any failure discards).
pub fn discard() {
    STATE.with_mut(|state| {
        ARENA.with_mut(|arena| arena[..state.used as usize].fill(0));
        state.log[..state.count as usize].fill(EventLogEntry::EMPTY);
        state.count = 0;
        state.used = 0;
    });
}

fn type_ok(member: u32, event_type: u32) -> bool {
    CATALOG.with(|catalog| catalog.contains(member, event_type))
}

fn budget_ok(topics_len: u32, payload_len: u32, used: u32, count: u32) -> Result<u32, EventError> {
    if topics_len > MAX_EVENT_TOPICS_BYTES || payload_len > MAX_EVENT_PAYLOAD_BYTES {
        return Err(EventError::ItemTooLarge);
    }
    if count as usize >= MAX_EVENTS {
        return Err(EventError::TooMany);
    }
    let body = topics_len.checked_add(payload_len).ok_or(EventError::BadRequest)?;
    let next = used.checked_add(body).ok_or(EventError::ArenaExhausted)?;
    if next as usize > MAX_EVENT_ARENA_BYTES {
        return Err(EventError::ArenaExhausted);
    }
    Ok(next)
}

fn copy_user_into_arena(arena_off: u32, src: u32, len: u32) -> Result<(), EventError> {
    if len == 0 {
        return Ok(());
    }
    ARENA.with_mut(|arena| {
        let dest = arena[arena_off as usize..].as_mut_ptr() as u32;
        wire::copy_bytes(dest, src, len)
            .map(|_| ())
            .map_err(|_| EventError::BadRequest)
    })
}

/// Reserve only logically: a failed copy scrubs the entire candidate range,
/// including a partially copied payload, without publishing a row or a cursor.
fn append_copied(
    source_frame_id: u32,
    emitter_contract_handle: u32,
    event_type: u32,
    topics_len: u32,
    payload_len: u32,
    copy: impl FnOnce(u32, u32) -> Result<(), EventError>,
) -> Result<u32, EventError> {
    STATE.with_mut(|state| {
        let next_used = budget_ok(topics_len, payload_len, state.used, state.count)?;
        let topics_off = state.used;
        let payload_off = topics_off + topics_len;
        if let Err(error) = copy(topics_off, payload_off) {
            ARENA.with_mut(|arena| arena[topics_off as usize..next_used as usize].fill(0));
            return Err(error);
        }
        let seq = state.count;
        state.log[seq as usize] = EventLogEntry {
            source_frame_id,
            emitter_contract_handle,
            event_type,
            topics_off,
            topics_len,
            payload_off,
            payload_len,
        };
        state.count = seq + 1;
        state.used = next_used;
        Ok(seq)
    })
}

/// Append with caller-supplied source (kernel tests; KCALL uses current frame).
#[cfg(test)]
pub fn append(
    source_frame_id: u32,
    emitter_contract_handle: u32,
    event_type: u32,
    topics: &[u8],
    payload: &[u8],
) -> Result<u32, EventError> {
    if !type_ok(emitter_contract_handle, event_type) {
        return Err(EventError::IllegalType);
    }
    if !is_assigned_frame_id(source_frame_id) {
        return Err(EventError::NoFrame);
    }
    let topics_len = u32::try_from(topics.len()).map_err(|_| EventError::ItemTooLarge)?;
    let payload_len = u32::try_from(payload.len()).map_err(|_| EventError::ItemTooLarge)?;
    append_copied(
        source_frame_id,
        emitter_contract_handle,
        event_type,
        topics_len,
        payload_len,
        |topics_off, payload_off| {
            ARENA.with_mut(|arena| {
                arena[topics_off as usize..payload_off as usize].copy_from_slice(topics);
                arena[payload_off as usize..payload_off as usize + payload.len()].copy_from_slice(payload);
            });
            Ok(())
        },
    )
}

/// KCALL_EVENT: copy from user buffer and derive the actual emitting member.
pub fn append_from_user(
    trap_pc: u32,
    event_type: u32,
    topics_ptr: u32,
    topics_len: u32,
    payload_ptr: u32,
    payload_len: u32,
    current: Option<&crate::grant::CurrentKcall>,
) -> Result<u32, EventError> {
    let pid = current.map_or_else(crate::pmp::current_active_pid, crate::grant::CurrentKcall::pid);
    let fid = current.map_or_else(
        || crate::frame_table::slot_frame(pid),
        crate::grant::CurrentKcall::frame,
    );
    if !is_assigned_frame_id(fid) {
        return Err(EventError::NoFrame);
    }
    let handle = crate::contract_table::caller_contract_handle_for_trap(pid, trap_pc);
    if handle == kernel_abi::contract_table::CONTRACT_HANDLE_INVALID {
        return Err(EventError::NoFrame);
    }
    if !type_ok(handle, event_type) {
        return Err(EventError::IllegalType);
    }
    append_copied(
        fid,
        handle,
        event_type,
        topics_len,
        payload_len,
        |topics_off, payload_off| {
            copy_user_into_arena(topics_off, topics_ptr, topics_len)?;
            copy_user_into_arena(payload_off, payload_ptr, payload_len)
        },
    )
}

/// Checked `a1` vs header + lengths (no wrap).
pub fn input_len_ok(a1: u32, topics_len: u32, payload_len: u32) -> bool {
    let Some(body) = topics_len.checked_add(payload_len) else {
        return false;
    };
    let Some(total) = EventRequestV1::BYTE_LEN.checked_add(body) else {
        return false;
    };
    a1 == total
}

#[cfg(test)]
pub fn reset_for_test() {
    discard();
    static ROWS: [[u8; 8]; 4] = [
        [0, 0, 0, 0, 1, 0, 0, 0],
        [0, 0, 0, 0, 2, 0, 0, 0],
        [1, 0, 0, 0, 1, 0, 0, 0],
        [1, 0, 0, 0, 2, 0, 0, 0],
    ];
    CATALOG.with_mut(|catalog| catalog.stage(&ROWS));
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::FRAME_ID_ROOT;

    use super::*;

    const USER_A: u32 = 0;
    const USER_B: u32 = 1;
    const FRAME_B: u32 = 2;

    #[test]
    fn catalog_shrink_empty_and_regrow_never_restore_old_declarations() {
        use kernel_abi::wire::ledger::EventDeclarationV1 as Row;
        let full: [[u8; 8]; MEMBER_COUNT] = core::array::from_fn(|member| {
            Row {
                contract_handle: member as u32,
                event_type: 65,
            }
            .to_le_bytes()
        });
        let small = [Row {
            contract_handle: 0,
            event_type: 3,
        }
        .to_le_bytes()];
        let last = [Row {
            contract_handle: 63,
            event_type: u32::MAX,
        }
        .to_le_bytes()];
        let mut catalog = EventCatalog { rows: &[] };
        catalog.stage(&full);
        assert!(catalog.contains(63, 65));
        catalog.stage(&small);
        assert!(catalog.contains(0, 3));
        assert!(!catalog.contains(0, 65));
        assert!(!catalog.contains(63, 65));
        catalog.stage(&[]);
        assert!(!catalog.contains(0, 3));
        catalog.stage(&last);
        assert!(catalog.contains(63, u32::MAX));
        for member in 0..MEMBER_COUNT as u32 {
            assert!(!catalog.contains(member, 65));
        }
        assert!(!catalog.contains(0, 3));
        assert!(!catalog.contains(MEMBER_COUNT as u32, u32::MAX));
        assert!(!catalog.contains(63, 0));
        // Even at maximum capacity, distinguish entries by member and the full u32 local ID.
        let maximum: std::vec::Vec<_> = (0..MEMBER_COUNT as u32)
            .flat_map(|member| {
                (1..=64).map(move |id| {
                    Row {
                        contract_handle: member,
                        event_type: id * 65,
                    }
                    .to_le_bytes()
                })
            })
            .collect();
        let catalog = EventCatalog { rows: &maximum };
        for member in 0..MEMBER_COUNT as u32 {
            for id in 1..=64 {
                assert!(catalog.contains(member, id * 65));
            }
            assert!(!catalog.contains(member, 64));
            assert!(!catalog.contains(member, 65 * 65));
        }
    }

    #[test]
    fn declared_65_is_member_local_and_unknown_type_does_not_append() {
        reset_for_test();
        static ROWS: [[u8; 8]; 3] = [
            [0, 0, 0, 0, 1, 0, 0, 0],
            [0, 0, 0, 0, 65, 0, 0, 0],
            [1, 0, 0, 0, 65, 0, 0, 0],
        ];
        CATALOG.with_mut(|catalog| catalog.stage(&ROWS));
        assert_eq!(append(FRAME_ID_ROOT, USER_A, 65, &[], b"a"), Ok(0));
        assert_eq!(append(FRAME_B, USER_B, 65, &[], b"b"), Ok(1));
        assert_eq!(append(FRAME_B, USER_B, 1, &[], &[]), Err(EventError::IllegalType));
        assert_eq!(
            append(FRAME_ID_ROOT, USER_A, 66, &[], &[]),
            Err(EventError::IllegalType)
        );
        assert_eq!(count(), 2);
        assert_ne!(
            get(0).unwrap().emitter_contract_handle,
            get(1).unwrap().emitter_contract_handle
        );
        discard();
        assert_eq!(count(), 0);
    }

    #[test]
    fn a_then_b_order_matches_frames() {
        reset_for_test();
        let a = append(FRAME_ID_ROOT, USER_A, 1, b"ta", b"pa").unwrap();
        let b = append(FRAME_B, USER_B, 2, b"tb", b"pb").unwrap();
        assert_eq!(a, 0);
        assert_eq!(b, 1);
        assert_eq!(count(), 2);
        let e0 = get(0).unwrap();
        let e1 = get(1).unwrap();
        assert_eq!(e0.source_frame_id, FRAME_ID_ROOT);
        assert_eq!(e0.emitter_contract_handle, USER_A);
        assert_eq!(e0.event_type, 1);
        assert_eq!(
            with_arena_bytes(e0.topics_off, e0.topics_len, |bytes| bytes == b"ta"),
            Some(true)
        );
        assert_eq!(e1.source_frame_id, FRAME_B);
        assert_eq!(e1.emitter_contract_handle, USER_B);
        assert_eq!(
            with_arena_bytes(e1.payload_off, e1.payload_len, |bytes| bytes == b"pb"),
            Some(true)
        );
        let mut mats = [EventMaterialV1::default(); MAX_EVENTS];
        let n = collect_event_materials(&mut mats);
        assert_eq!(n, 2);
        assert_eq!(mats[0].source_frame_id, FRAME_ID_ROOT);
        assert_eq!(mats[1].source_frame_id, FRAME_B);
        assert_eq!(mats[0].event_type, 1);
        assert_eq!(mats[1].emitter_contract_handle, USER_B);
        assert_ne!(mats[0].topics_address, 0);
        assert_ne!(mats[1].payload_address, 0);
    }

    #[test]
    fn rewrite_user_buffer_does_not_change_log() {
        reset_for_test();
        let mut topics = *b"xx";
        append(FRAME_ID_ROOT, USER_A, 1, &topics, &[]).unwrap();
        topics[0] = b'z';
        let off = get(0).unwrap().topics_off;
        assert_eq!(with_arena_bytes(off, 2, |bytes| bytes == b"xx"), Some(true));
        assert_eq!(with_arena_bytes(off, 2, |bytes| bytes != &topics[..]), Some(true));
    }

    #[test]
    fn illegal_type_and_wrap_do_not_append() {
        reset_for_test();
        assert_eq!(append(FRAME_ID_ROOT, USER_A, 0, &[], &[]), Err(EventError::IllegalType));
        assert!(!input_len_ok(12, u32::MAX, 1));
        assert!(input_len_ok(12, 0, 0));
        assert!(input_len_ok(16, 4, 0));
        assert_eq!(count(), 0);
    }

    #[test]
    fn over_budget_then_discard() {
        reset_for_test();
        for _ in 0..MAX_EVENTS {
            append(FRAME_ID_ROOT, USER_A, 1, &[], &[]).unwrap();
        }
        assert_eq!(append(FRAME_ID_ROOT, USER_A, 1, &[], &[]), Err(EventError::TooMany));
        assert_eq!(count(), MAX_EVENTS as u32);
        discard();
        assert_eq!(count(), 0);
        assert!(get(0).is_none());
        assert_eq!(with_arena_bytes(0, 1, |bytes| bytes == [0]), Some(true));
    }

    #[test]
    fn independent_item_and_transaction_byte_boundaries() {
        reset_for_test();
        let payload = [0x5a; MAX_EVENT_PAYLOAD_BYTES as usize];
        let topics = [0x33; MAX_EVENT_TOPICS_BYTES as usize];
        assert!(append(FRAME_ID_ROOT, USER_A, 1, &topics, &payload).is_ok());
        assert!(input_len_ok(16_524, 128, 16_384));
        let before = usage();
        assert_eq!(
            append(FRAME_ID_ROOT, USER_A, 1, &[0; 129], &[]),
            Err(EventError::ItemTooLarge)
        );
        assert_eq!(
            append(FRAME_ID_ROOT, USER_A, 1, &[], &[0; 16_385]),
            Err(EventError::ItemTooLarge)
        );
        assert_eq!(usage(), before);
        discard();
        for _ in 0..4 {
            append(FRAME_ID_ROOT, USER_A, 1, &[], &payload).unwrap();
        }
        assert_eq!(usage(), (4, 65_536));
        assert_eq!(
            append(FRAME_ID_ROOT, USER_A, 1, &[1], &[]),
            Err(EventError::ArenaExhausted)
        );
        assert_eq!(usage(), (4, 65_536));
        discard();
        assert_eq!(
            with_arena_bytes(0, 65_536, |bytes| bytes.iter().all(|b| *b == 0)),
            Some(true)
        );
        append(FRAME_ID_ROOT, USER_A, 1, b"a", b"b").unwrap();
        assert_eq!(usage(), (1, 2));
    }

    #[test]
    fn partial_second_copy_scrub_keeps_prior_rows_and_short_recovery() {
        reset_for_test();
        append(FRAME_ID_ROOT, USER_A, 1, b"old", b"body").unwrap();
        let before = usage();
        let old = get(0);
        let failure = append_copied(FRAME_B, USER_B, 2, 3, 10, |topics, payload| {
            ARENA.with_mut(|arena| {
                arena[topics as usize..payload as usize].copy_from_slice(b"new");
                arena[payload as usize..payload as usize + 5].fill(0xff);
            });
            Err(EventError::BadRequest)
        });
        assert_eq!(failure, Err(EventError::BadRequest));
        assert_eq!(usage(), before);
        assert_eq!(get(0), old);
        assert_eq!(with_arena_bytes(0, 7, |b| b == b"oldbody"), Some(true));
        assert_eq!(with_arena_bytes(7, 13, |b| b.iter().all(|v| *v == 0)), Some(true));
        assert_eq!(append(FRAME_B, USER_B, 2, &[], b"ok"), Ok(1));
        discard();
        assert_eq!(usage(), (0, 0));
        assert_eq!(with_arena_bytes(0, 20, |b| b.iter().all(|v| *v == 0)), Some(true));
    }
}
