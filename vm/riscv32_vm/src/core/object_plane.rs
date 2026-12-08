//! Turning the ledger's pre-existing objects into canonical guest page spans.
//!
//! T4 §4.2 divides object materialization between the host and the kernel, and
//! this module is only the host's half:
//!
//! - the **host** produces the canonical page span — page granularity, any format
//!   conversion, and a tail zeroed beyond `LogicalLength` (§3.3);
//! - the **kernel** then chooses the materialization: an object whose every initial
//!   grant is read-only may reference this span directly, while one with any write
//!   right is cloned with `HCALL_MEMORY_CLONE_SPAN` into transaction-private pages
//!   before user code runs, and bound into the object's `ArenaRange` with no user-view
//!   permission yet (§4.2 steps 1, 2 and 4).
//!
//! So nothing here decides sharing or privacy. What it must guarantee is the property
//! both kernel choices rest on: these pages are the pristine pre-execution content,
//! they outlive any one slot, and no memory operation can drop them — otherwise a
//! writable object's clone source could disappear, or a read-only object could be
//! mutated through the span every slot shares.
//!
//! The objects are read *through the port* rather than from whatever assembled the
//! transaction, because in production the chain holds them and the interpreter only
//! ever sees `(handle, layout, bytes)`.

use ledger_interface::LedgerPort;
use txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1;

use super::guest_memory::GuestMemory;
use super::memory_view::{MEMORY_PAGE_SIZE, MemoryViewTable};

/// One object's canonical pages, for the host's own report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalObject {
    /// The ledger's node-local identity for the object. Opaque to the interpreter.
    pub host_object_handle: u32,
    /// Span handle the kernel will find in `ObjectImportV1.page_span_handle`.
    pub span: u32,
    pub page_count: u32,
    pub logical_length: u32,
}

/// Build canonical pages for every object the ledger imports, in `ObjectImportRef`
/// order, and report each span back to the ledger.
///
/// Reporting is not bookkeeping: the span handle has to reach the kernel inside the
/// transaction execution input, which the ledger owns, so the ledger is the only place
/// it can be recorded. Until every object is reported the ledger keeps the import
/// closed, which is what stops a kernel from ever seeing a span of `0`.
pub fn materialize_objects(
    state: &mut super::vm_state::VMState,
) -> Result<Vec<CanonicalObject>, String> {
    materialize_objects_with_types(state, None)
}

pub(crate) fn materialize_objects_with_types(
    state: &mut super::vm_state::VMState,
    types: Option<&[ObjectTypeRuntimeEntryV1]>,
) -> Result<Vec<CanonicalObject>, String> {
    state.ensure_bootstrap_memory("materialize_objects")?;
    let ledger = state
        .ledger
        .as_deref_mut()
        .ok_or("object materialization requires a ledger")?;
    materialize_objects_with_types_into(ledger, &mut state.memory_views, &mut state.memory, types)
}

// Unchecked byte work is private to this module. In particular, do not expose
// an API taking only GuestMemory: it cannot identify a faulted Host owner.
#[cfg(all(test, feature = "mock-ledger"))]
fn materialize_objects_into(
    ledger: &mut dyn LedgerPort,
    views: &mut MemoryViewTable,
    memory: &mut GuestMemory,
) -> Result<Vec<CanonicalObject>, String> {
    materialize_objects_with_types_into(ledger, views, memory, None)
}

fn materialize_objects_with_types_into(
    ledger: &mut dyn LedgerPort,
    views: &mut MemoryViewTable,
    memory: &mut GuestMemory,
    types: Option<&[ObjectTypeRuntimeEntryV1]>,
) -> Result<Vec<CanonicalObject>, String> {
    let count = ledger.object_count();
    if count > txplane_abi::suite::stable_v1::resource_budget::DISTINCT_OBJECTS_PER_TX {
        return Err("imported object identity budget exceeded".into());
    }
    // Reject the complete frozen-capacity plan before allocating or publishing
    // any span. Unused bytes still occupy distinct object-arena addresses.
    let mut page_counts = Vec::with_capacity(count as usize);
    let mut total_capacity = 0u32;
    for index in 0..count {
        let material = ledger.materialize_object(index)
            .map_err(|fault| format!("object {index}: {fault}"))?;
        let logical_length = u32::try_from(material.bytes.len())
            .map_err(|_| format!("object {index} is larger than the address space"))?;
        let pages = if let Some(types) = types {
            let type_index = types.binary_search_by_key(&material.object_type_id, |row| row.object_type_id)
                .map_err(|_| format!("object {index}: unknown frozen type"))?;
            let rule = types[type_index];
            if rule.object_layout_ref != material.layout_ref {
                return Err(format!("object {index}: layout differs from frozen type"));
            }
            rule.execution_capacity_for(logical_length)
                .ok_or_else(|| format!("object {index}: length exceeds frozen type"))? / MEMORY_PAGE_SIZE
        } else {
            logical_length.div_ceil(MEMORY_PAGE_SIZE).max(1)
        };
        total_capacity = pages.checked_mul(MEMORY_PAGE_SIZE)
            .and_then(|bytes| total_capacity.checked_add(bytes))
            .filter(|&bytes| bytes <= txplane_abi::suite::stable_v1::layout::TXPLANE_OBJECT_ARENA_RESERVE)
            .ok_or("imported objects exceed the execution arena")?;
        if let Some(pages) = ledger.canonical_object_pages(index) {
            if pages.len() != logical_length.div_ceil(MEMORY_PAGE_SIZE).max(1) as usize {
                return Err(format!("object {index}: canonical page count differs"));
            }
        }
        page_counts.push(pages);
    }
    let mut canonical = Vec::with_capacity(count as usize);
    for index in 0..count {
        let (host_object_handle, logical_length, span, page_count) = {
            let material = ledger
                .materialize_object(index)
                .map_err(|fault| format!("object {index}: {fault}"))?;
            let logical_length = u32::try_from(material.bytes.len())
                .map_err(|_| format!("object {index} is larger than the address space"))?;
            let page_count = page_counts[index as usize];

            let (span, _zeroing) = views
                .alloc_zero_span(page_count)
                .map_err(|error| format!("object {index} pages: {error:?}"))?;
            let (backend_page, _) = views
                .span_backend_page(span)
                .ok_or_else(|| format!("object {index}: a fresh span must resolve"))?;
            // One full-page write covers the content and the zero tail together, which
            // is what §3.3 requires of the bytes past `LogicalLength`.
            if let Some(pages) = ledger.canonical_object_pages(index) {
                if pages.len() != logical_length.div_ceil(MEMORY_PAGE_SIZE).max(1) as usize
                    || pages.len() > page_count as usize {
                    return Err(format!("object {index}: canonical page count differs"));
                }
                place_shared_capacity(memory, backend_page, page_count, &pages)?;
            } else {
                let mut image = vec![0u8; (page_count * MEMORY_PAGE_SIZE) as usize];
                image[..material.bytes.len()].copy_from_slice(material.bytes);
                memory
                    .write_bytes(backend_page * MEMORY_PAGE_SIZE, &image)
                    .map_err(|error| format!("object {index} placement: {error}"))?;
            }
            (
                material.host_object_handle,
                logical_length,
                span,
                page_count,
            )
        };
        // The host keeps these pages: a read-only object shares them across slots, and
        // a writable one clones from them, so a releasing slot must not take them down.
        views
            .retain_span(span)
            .map_err(|error| format!("object {index} retention: {error:?}"))?;
        let (backend_page, _) = views
            .span_backend_page(span)
            .ok_or_else(|| format!("object {index}: retained span must resolve"))?;
        views
            .register_object_watch_pages(
                host_object_handle,
                backend_page..backend_page + page_count,
            )
            .map_err(|error| format!("object {index} write-watch registration: {error:?}"))?;
        ledger
            .bind_object_span(index, span)
            .map_err(|fault| format!("object {index} span {span}: {fault}"))?;

        canonical.push(CanonicalObject {
            host_object_handle,
            span,
            page_count,
            logical_length,
        });
    }
    Ok(canonical)
}

fn place_shared_capacity(
    memory: &mut GuestMemory,
    backend_page: u32,
    page_count: u32,
    pages: &[std::sync::Arc<[u8; MEMORY_PAGE_SIZE as usize]>],
) -> Result<(), String> {
    // The caller has just allocated this unpublished span. Consume its zero
    // initialization before adopting immutable pages, including reused private
    // backing; live shared pages still fail closed in reset_zero_page.
    for offset in 0..page_count {
        memory.reset_zero_page(backend_page + offset)?;
    }
    for (offset, page) in pages.iter().enumerate() {
        memory.adopt_shared_page(backend_page + offset as u32, page.clone())?;
    }
    // Spare capacity must not expose reused backend bytes. Canonical pages
    // are immutable; writable imports clone the entire reserved span.
    if pages.len() < page_count as usize {
        let zero = std::sync::Arc::new([0; MEMORY_PAGE_SIZE as usize]);
        for offset in pages.len() as u32..page_count {
            memory.adopt_shared_page(backend_page + offset, zero.clone())?;
        }
    }
    Ok(())
}

// The mock is the ledger these tests read from, so they only exist in a build that has it.
#[cfg(all(test, feature = "mock-ledger"))]
mod tests {
    use super::*;
    use crate::core::memory_view::{MemoryBackendConfig, MemoryViewError};
    use ledger_mock::LedgerMock;
    use ledger_interface::ObjectPlane;

    const PAGE: u32 = MEMORY_PAGE_SIZE;

    fn table() -> MemoryViewTable {
        let mut views = MemoryViewTable::new();
        views.configure(MemoryBackendConfig {
            backend_page_count: 0x200,
            alloc_base_page: 0x10,
            alloc_limit_page: 0x200,
            user_arena_base: 0x10 * PAGE,
            slot_span: 0x40 * PAGE,
            max_slots: 4,
        });
        views
    }

    fn memory() -> GuestMemory {
        GuestMemory::new(0x200 * PAGE as usize)
    }

    fn ledger(objects: Vec<(u32, u32, Vec<u8>)>) -> LedgerMock {
        LedgerMock::with_objects(b"tx".to_vec(), 1_000_000, objects)
    }

    fn read(memory: &GuestMemory, views: &MemoryViewTable, span: u32, len: u32) -> Vec<u8> {
        let (page, _) = views.span_backend_page(span).expect("span resolves");
        (0..len)
            .map(|offset| {
                memory
                    .load_byte(page * PAGE + offset)
                    .expect("backend byte is readable")
            })
            .collect()
    }

    #[test]
    fn frozen_capacity_import_preserves_multipage_content_and_zero_spare_pages() {
        for logical in [4096u32, 4097, 65536, 65552, 1_048_576] {
            for actual in [1, logical] {
                let capacity = logical.div_ceil(PAGE) * PAGE;
                let rule = ObjectTypeRuntimeEntryV1 { object_type_id: 1, object_layout_ref: 7,
                    max_logical_length: logical, capacity_length: capacity, ..Default::default() };
                let mut views = table();
                let mut memory = memory();
                memory.write_bytes(0x10 * PAGE, &vec![0xCC; capacity as usize]).unwrap();
                let bytes: Vec<u8> = (0..actual).map(|i| (i.wrapping_mul(31) >> 8) as u8).collect();
                let mut ledger = ledger(vec![(42, 7, bytes.clone())]);
                let canonical = materialize_objects_with_types_into(&mut ledger, &mut views, &mut memory, Some(&[rule])).unwrap();
                assert_eq!(canonical[0].page_count, capacity / PAGE);
                let placed = read(&memory, &views, canonical[0].span, capacity);
                assert_eq!(&placed[..actual as usize], &bytes);
                assert!(placed[actual as usize..].iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn invalid_import_capacity_plan_publishes_no_partial_spans() {
        let mut views = table();
        let mut memory = memory();
        let mut ledger = ledger(vec![(1, 7, vec![1]), (2, 7, vec![2])]);
        let rule = ObjectTypeRuntimeEntryV1 { object_type_id: 1, object_layout_ref: 7,
            max_logical_length: 1, capacity_length: 64 * 1024 * 1024, ..Default::default() };
        assert!(materialize_objects_with_types_into(&mut ledger, &mut views, &mut memory, Some(&[rule]))
            .unwrap_err().contains("execution arena"));
        assert_eq!(ledger.bound_object_span(0), None);
        assert_eq!(ledger.bound_object_span(1), None);
        let good = ObjectTypeRuntimeEntryV1 { capacity_length: PAGE, ..rule };
        let recovered = materialize_objects_with_types_into(&mut ledger, &mut views, &mut memory, Some(&[good])).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(read(&memory, &views, recovered[1].span, 1), [2]);
    }

    #[test]
    fn shared_canonical_capacity_replaces_stale_tail_with_immutable_zero_pages() {
        let mut memory = GuestMemory::new_sparse(0x200 * PAGE as usize);
        memory.write_bytes(0x10 * PAGE, &vec![0xE7; (16 * PAGE) as usize]).unwrap();
        let mut first = [0; PAGE as usize];
        first[0] = 0x42;
        place_shared_capacity(&mut memory, 0x10, 16, &[std::sync::Arc::new(first)]).unwrap();
        assert_eq!(memory.load_byte(0x10 * PAGE).unwrap(), 0x42);
        for offset in 1..16 * PAGE {
            assert_eq!(memory.load_byte(0x10 * PAGE + offset).unwrap(), 0);
        }
        assert!(memory.write_bytes(0x11 * PAGE, &[0xAA]).is_err());
    }

    /// The content lands at the start of the span and the rest of the tail page is
    /// zero, which is what §3.3 requires past `LogicalLength`.
    #[test]
    fn an_object_becomes_pages_whose_tail_is_zero() {
        let mut views = table();
        let mut memory = memory();
        let body: Vec<u8> = (0..=200u8).collect();
        let mut ledger = ledger(vec![(0xA1, 0x77, body.clone())]);

        let canonical =
            materialize_objects_into(&mut ledger, &mut views, &mut memory).expect("materializes");

        assert_eq!(canonical.len(), 1);
        let object = canonical[0];
        assert_eq!(object.host_object_handle, 0xA1);
        assert_eq!(object.logical_length, body.len() as u32);
        assert_eq!(object.page_count, 1, "201 bytes fit in one page");

        let placed = read(&memory, &views, object.span, PAGE);
        assert_eq!(&placed[..body.len()], &body[..], "the object's own bytes");
        assert!(
            placed[body.len()..].iter().all(|byte| *byte == 0),
            "the tail past LogicalLength must be zero"
        );
    }

    /// An object longer than a page gets every page it needs, tail included.
    #[test]
    fn a_multi_page_object_gets_every_page() {
        let mut views = table();
        let mut memory = memory();
        let body = vec![0xC7u8; (PAGE + 17) as usize];
        let mut ledger = ledger(vec![(1, 0, body.clone())]);

        let canonical =
            materialize_objects_into(&mut ledger, &mut views, &mut memory).expect("materializes");
        let object = canonical[0];
        assert_eq!(object.page_count, 2);

        let placed = read(&memory, &views, object.span, 2 * PAGE);
        assert_eq!(&placed[..body.len()], &body[..]);
        assert!(placed[body.len()..].iter().all(|byte| *byte == 0));
    }

    /// The span reaches the ledger, because that is the only path by which it can reach
    /// the kernel, and until it does the import stays closed (§4.3).
    #[test]
    fn the_span_is_reported_and_opens_the_import() {
        use ledger_interface::{ObjectPlane, TransactionImport};

        let mut views = table();
        let mut memory = memory();
        let mut ledger = ledger(vec![(1, 0, b"a".to_vec()), (2, 0, b"b".to_vec())]);
        assert!(!ledger.can_import(), "unbound objects hold it closed");

        let canonical =
            materialize_objects_into(&mut ledger, &mut views, &mut memory).expect("materializes");

        for (index, object) in canonical.iter().enumerate() {
            let index = u32::try_from(index).expect("two objects");
            assert_eq!(ledger.bound_object_span(index), Some(object.span));
        }
        assert_ne!(
            canonical[0].span, canonical[1].span,
            "two objects are two spans"
        );
        assert!(ledger.can_import(), "every object is bound now");
    }

    /// Canonical pages are the host's, so a guest `DROP_SPAN` cannot take them: a
    /// writable object clones from them and a read-only one shares them.
    #[test]
    fn canonical_pages_survive_a_guest_drop() {
        let mut views = table();
        let mut memory = memory();
        let mut ledger = ledger(vec![(1, 0, b"pristine".to_vec())]);
        let canonical =
            materialize_objects_into(&mut ledger, &mut views, &mut memory).expect("materializes");

        assert_eq!(
            views.drop_span(canonical[0].span),
            Err(MemoryViewError::SpanRetained),
            "the host retains the pre-execution content"
        );
    }

    /// A ledger with no objects is the ordinary case and must cost nothing.
    #[test]
    fn a_transaction_without_objects_materializes_nothing() {
        let mut views = table();
        let mut memory = memory();
        let mut ledger = LedgerMock::new(b"tx".to_vec(), 1_000);

        assert!(
            materialize_objects_into(&mut ledger, &mut views, &mut memory)
                .expect("nothing to do")
                .is_empty()
        );
    }
}
