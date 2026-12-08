//! Generic `HCALL_MEMORY_*` execution.
//!
//! This module owns the ABI-level work: decoding, field and flag validation,
//! transaction-local reference resolution and operation ordering. It knows
//! nothing about the interpreter's tables — the caller supplies a transaction
//! object that applies primitives to a private working copy and publishes it
//! only if every operation succeeded.

use txplane_abi::suite::stable_v1::core::{
    HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCallStatusV1, PagePermV1, SLOT_ID_NONE,
};
use txplane_abi::suite::stable_v1::memory::{
    MEMORY_FAILURE_BEFORE_OPS, MEMORY_LOCAL_VIEW_REF, MEMORY_OP_V1_SIZE, MemoryOpV1,
    MemorySingleRequestV1, MemoryTxnRequestV1, opcode,
};

fn request_domain_load_handle(request: &MemoryTxnRequestV1) -> u32 {
    request.domain_load_handle
}

/// Primitives a memory transaction must provide.
///
/// Every method works on staged state; nothing may become visible to the guest
/// before the caller commits.
pub trait MemoryTransactionOps {
    /// Create the transaction-local view and resolve the image identity carried
    /// by the CREATE wire record. This does not publish the view.
    fn create_view(
        &mut self,
        owner_slot: u32,
        domain_load_handle: u32,
    ) -> Result<u32, HCallStatusV1>;

    /// Finish a batch CREATE after all explicit operations have established its
    /// staged bindings. A cold activation installs the image baseline through
    /// those bindings; a restore reconstructs the host backing when necessary.
    /// Implicit baseline work is host-owned and therefore adds neither response
    /// span handles nor `MEM_MAP_IMAGE` geometry.
    fn activate_created_view(
        &mut self,
        view_id: u32,
        owner_slot: u32,
        domain_load_handle: u32,
        restore_backing: bool,
    ) -> Result<(), HCallStatusV1>;
    /// Revoke a view and freeze its private dirty set, retaining the physical
    /// backing for a future same-domain restore.
    fn retire_backing(&mut self, view_id: u32) -> Result<(), HCallStatusV1>;
    /// Reclaim a RETIRED slot backing before a cold replacement. The retired
    /// view is already dead, so slot identity is the only valid selector.
    fn replace_backing(&mut self, owner_slot: u32) -> Result<(), HCallStatusV1>;
    fn destroy_view(&mut self, view_id: u32) -> Result<(), HCallStatusV1>;
    fn alloc_zero_span(&mut self, page_count: u32) -> Result<u32, HCallStatusV1>;
    fn clone_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<u32, HCallStatusV1>;
    fn zero_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<(), HCallStatusV1>;
    fn drop_span(&mut self, span: u32) -> Result<(), HCallStatusV1>;
    fn bind_global(
        &mut self,
        virtual_address: u32,
        page_count: u32,
        span: u32,
        page_perm: PagePermV1,
    ) -> Result<(), HCallStatusV1>;
    fn unbind_global(&mut self, virtual_address: u32, page_count: u32)
    -> Result<(), HCallStatusV1>;
    fn set_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
        page_perm: PagePermV1,
    ) -> Result<(), HCallStatusV1>;
    /// Capture actual interval writes without changing the projection. Results
    /// remain private until the enclosing memory transaction commits.
    fn capture_object_dirty(&mut self, _view: u32, _va: u32, _pages: u32,
        _object: u32, _grant: u32, _frame: u32) -> Result<u32, HCallStatusV1> {
        Err(HCALL_INVALID_ARGUMENT)
    }
    fn clear_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<u32, HCallStatusV1>;
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemoryTxnOutcome {
    pub created_view_id: u32,
    /// Handles in the order the producing operations appeared.
    pub created_spans: Vec<u32>,
    pub dirty_handles: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryTxnFailure {
    pub status: HCallStatusV1,
    /// `MEMORY_FAILURE_BEFORE_OPS` when the failure precedes operation parsing.
    pub failed_op_index: u32,
}

/// Execute an ordered operation array as one transaction.
///
/// The caller must have validated the request header and buffer bounds with
/// [`MemoryTxnRequestV1::validate`] first.
pub fn execute_memory_transaction<T: MemoryTransactionOps>(
    transaction: &mut T,
    request: &MemoryTxnRequestV1,
    ops_bytes: &[u8],
) -> Result<MemoryTxnOutcome, MemoryTxnFailure> {
    let mut outcome = MemoryTxnOutcome::default();

    // Replacement tears down the old domain in the transaction's shadow table
    // before allocating the new baseline. This both prevents mixed-domain state
    // and lets the new image reuse the reclaimed physical extent.
    if request.replaces_backing() {
        transaction
            .replace_backing(request.owner_slot)
            .map_err(before_ops)?;
    }

    if request.creates_view() {
        let domain_load_handle = request_domain_load_handle(request);
        outcome.created_view_id = transaction
            .create_view(request.owner_slot, domain_load_handle)
            .map_err(before_ops)?;
    }

    for index in 0..request.op_count {
        let offset = index as usize * MEMORY_OP_V1_SIZE;
        let op = MemoryOpV1::from_le_bytes(&ops_bytes[offset..]).ok_or(MemoryTxnFailure {
            status: HCALL_INVALID_ARGUMENT,
            failed_op_index: index,
        })?;
        apply_operation(transaction, &op, &mut outcome, true).map_err(|status| {
            MemoryTxnFailure {
                status,
                failed_op_index: index,
            }
        })?;
    }

    if request.creates_view() {
        let domain_load_handle = request_domain_load_handle(request);
        transaction
            .activate_created_view(
                outcome.created_view_id,
                request.owner_slot,
                domain_load_handle,
                request.restores_backing(),
            )
            .map_err(before_ops)?;
    }

    if request.retires_backing() {
        transaction
            .retire_backing(request.destroy_view_id)
            .map_err(before_ops)?;
    } else if request.destroys_view() && !request.replaces_backing() {
        // Runs last so the operation array can clear the view's projections first.
        transaction
            .destroy_view(request.destroy_view_id)
            .map_err(before_ops)?;
    }

    Ok(outcome)
}

/// Execute one operation submitted through its own A7.
pub fn execute_memory_single<T: MemoryTransactionOps>(
    transaction: &mut T,
    request: &MemorySingleRequestV1,
) -> Result<MemoryTxnOutcome, HCallStatusV1> {
    if !request.validate(request.op.opcode) {
        return Err(HCALL_INVALID_ARGUMENT);
    }
    let mut outcome = MemoryTxnOutcome::default();
    apply_operation(transaction, &request.op, &mut outcome, false)?;
    Ok(outcome)
}

fn before_ops(status: HCallStatusV1) -> MemoryTxnFailure {
    MemoryTxnFailure {
        status,
        failed_op_index: MEMORY_FAILURE_BEFORE_OPS,
    }
}

fn apply_operation<T: MemoryTransactionOps>(
    transaction: &mut T,
    op: &MemoryOpV1,
    outcome: &mut MemoryTxnOutcome,
    allow_local_refs: bool,
) -> Result<(), HCallStatusV1> {
    if op.flags != 0 && op.opcode != opcode::MEM_CAPTURE_OBJECT_DIRTY {
        return Err(HCALL_INVALID_ARGUMENT);
    }

    match op.opcode {
        opcode::MEM_CAPTURE_OBJECT_DIRTY => {
            if !allow_local_refs || op.view_ref == MEMORY_LOCAL_VIEW_REF
                || outcome.dirty_handles.len() >= txplane_abi::suite::stable_v1::resource_budget::ACTIVE_PROJECTIONS as usize {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            require_unused_perm(op.perm)?;
            let view = resolve_view(op.view_ref, outcome, false)?;
            let handle = transaction.capture_object_dirty(view, op.va, op.page_count,
                op.span_ref, op.span_page_offset, op.flags)?;
            outcome.dirty_handles.push(handle);
        }
        opcode::MEM_ALLOC_ZERO => {
            require_unused(&[op.va, op.span_ref, op.span_page_offset, op.view_ref])?;
            require_unused_perm(op.perm)?;
            let handle = transaction.alloc_zero_span(op.page_count)?;
            outcome.created_spans.push(handle);
        }
        opcode::MEM_CLONE_SPAN => {
            require_unused(&[op.va, op.view_ref])?;
            require_unused_perm(op.perm)?;
            let span = resolve_span(op.span_ref, outcome, allow_local_refs)?;
            let handle = transaction.clone_span(span, op.span_page_offset, op.page_count)?;
            outcome.created_spans.push(handle);
        }
        opcode::MEM_BIND_GLOBAL => {
            require_unused(&[op.view_ref, op.span_page_offset])?;
            let span = resolve_span(op.span_ref, outcome, allow_local_refs)?;
            transaction.bind_global(op.va, op.page_count, span, op.perm)?;
        }
        opcode::MEM_SET_VIEW_PERM => {
            require_unused(&[op.span_ref, op.span_page_offset])?;
            let view = resolve_view(op.view_ref, outcome, allow_local_refs)?;
            transaction.set_view_perm(view, op.va, op.page_count, op.perm)?;
        }
        opcode::MEM_CLEAR_VIEW_PERM => {
            require_unused(&[op.span_ref, op.span_page_offset])?;
            require_unused_perm(op.perm)?;
            let view = resolve_view(op.view_ref, outcome, allow_local_refs)?;
            // The frozen response has no cleanup-token field; keep the token host-internal.
            transaction.clear_view_perm(view, op.va, op.page_count)?;
        }
        opcode::MEM_UNBIND_GLOBAL => {
            require_unused(&[op.view_ref, op.span_ref, op.span_page_offset])?;
            require_unused_perm(op.perm)?;
            transaction.unbind_global(op.va, op.page_count)?;
        }
        opcode::MEM_ZERO_SPAN => {
            require_unused(&[op.va, op.view_ref])?;
            require_unused_perm(op.perm)?;
            let span = resolve_span(op.span_ref, outcome, allow_local_refs)?;
            transaction.zero_span(span, op.span_page_offset, op.page_count)?;
        }
        opcode::MEM_DROP_SPAN => {
            require_unused(&[op.va, op.view_ref, op.span_page_offset, op.page_count])?;
            require_unused_perm(op.perm)?;
            let span = resolve_span(op.span_ref, outcome, allow_local_refs)?;
            transaction.drop_span(span)?;
        }
        _ => return Err(HCALL_INVALID_ARGUMENT),
    }
    Ok(())
}

/// Fields the operation does not use must be zero, so no component can invent a
/// private meaning for them later.
fn require_unused(fields: &[u32]) -> Result<(), HCallStatusV1> {
    if fields.iter().any(|field| *field != 0) {
        return Err(HCALL_INVALID_ARGUMENT);
    }
    Ok(())
}

fn require_unused_perm(page_perm: PagePermV1) -> Result<(), HCallStatusV1> {
    if page_perm != 0 {
        return Err(HCALL_INVALID_ARGUMENT);
    }
    Ok(())
}

fn resolve_span(
    span_ref: u32,
    outcome: &MemoryTxnOutcome,
    allow_local_refs: bool,
) -> Result<u32, HCallStatusV1> {
    match MemoryOpV1::local_span_ordinal(span_ref) {
        Some(ordinal) => {
            if !allow_local_refs {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            outcome
                .created_spans
                .get(ordinal as usize)
                .copied()
                .ok_or(HCALL_INVALID_HANDLE)
        }
        None if span_ref == 0 => Err(HCALL_INVALID_HANDLE),
        None => Ok(span_ref),
    }
}

fn resolve_view(
    view_ref: u32,
    outcome: &MemoryTxnOutcome,
    allow_local_refs: bool,
) -> Result<u32, HCallStatusV1> {
    if view_ref == MEMORY_LOCAL_VIEW_REF {
        if !allow_local_refs || outcome.created_view_id == 0 {
            return Err(HCALL_INVALID_HANDLE);
        }
        return Ok(outcome.created_view_id);
    }
    if view_ref == 0 || view_ref == SLOT_ID_NONE {
        return Err(HCALL_INVALID_HANDLE);
    }
    Ok(view_ref)
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_abi::suite::stable_v1::core::{HCALL_CONFLICT, PAGE_R, PAGE_U, PAGE_W};
    use txplane_abi::suite::stable_v1::memory::{
        MEM_TXN_CREATE_VIEW, MEM_TXN_DESTROY_VIEW, MEM_TXN_REPLACE_BACKING, MEM_TXN_RETIRE_BACKING,
        MEMORY_LOCAL_SPAN_FLAG,
    };

    /// Records the primitive calls a transaction receives, so the tests can
    /// assert ordering and reference resolution without a real page table.
    #[derive(Default)]
    struct RecordingTransaction {
        log: Vec<String>,
        next_view: u32,
        next_span: u32,
        fail_on_call: Option<usize>,
    }

    impl RecordingTransaction {
        fn new() -> Self {
            Self {
                next_view: 10,
                next_span: 100,
                ..Self::default()
            }
        }

        fn record(&mut self, entry: String) -> Result<(), HCallStatusV1> {
            if self.fail_on_call == Some(self.log.len()) {
                return Err(HCALL_CONFLICT);
            }
            self.log.push(entry);
            Ok(())
        }
    }

    impl MemoryTransactionOps for RecordingTransaction {
        fn create_view(
            &mut self,
            owner_slot: u32,
            domain_image_handle: u32,
        ) -> Result<u32, HCallStatusV1> {
            self.record(format!("create_view({owner_slot},{domain_image_handle})"))?;
            self.next_view += 1;
            Ok(self.next_view)
        }

        fn activate_created_view(
            &mut self,
            view_id: u32,
            owner_slot: u32,
            domain_image_handle: u32,
            restore_backing: bool,
        ) -> Result<(), HCallStatusV1> {
            self.record(format!(
                "activate_view({view_id},{owner_slot},{domain_image_handle},{restore_backing})"
            ))
        }

        fn retire_backing(&mut self, view_id: u32) -> Result<(), HCallStatusV1> {
            self.record(format!("retire_backing({view_id})"))
        }

        fn replace_backing(&mut self, owner_slot: u32) -> Result<(), HCallStatusV1> {
            self.record(format!("replace_backing({owner_slot})"))
        }

        fn destroy_view(&mut self, view_id: u32) -> Result<(), HCallStatusV1> {
            self.record(format!("destroy_view({view_id})"))
        }

        fn alloc_zero_span(&mut self, page_count: u32) -> Result<u32, HCallStatusV1> {
            self.record(format!("alloc_zero({page_count})"))?;
            self.next_span += 1;
            Ok(self.next_span)
        }

        fn clone_span(
            &mut self,
            span: u32,
            span_page_offset: u32,
            page_count: u32,
        ) -> Result<u32, HCallStatusV1> {
            self.record(format!("clone({span},{span_page_offset},{page_count})"))?;
            self.next_span += 1;
            Ok(self.next_span)
        }

        fn zero_span(
            &mut self,
            span: u32,
            span_page_offset: u32,
            page_count: u32,
        ) -> Result<(), HCallStatusV1> {
            self.record(format!("zero({span},{span_page_offset},{page_count})"))
        }

        fn drop_span(&mut self, span: u32) -> Result<(), HCallStatusV1> {
            self.record(format!("drop({span})"))
        }

        fn bind_global(
            &mut self,
            virtual_address: u32,
            page_count: u32,
            span: u32,
            page_perm: PagePermV1,
        ) -> Result<(), HCallStatusV1> {
            self.record(format!(
                "bind(0x{virtual_address:X},{page_count},{span},{page_perm})"
            ))
        }

        fn unbind_global(
            &mut self,
            virtual_address: u32,
            page_count: u32,
        ) -> Result<(), HCallStatusV1> {
            self.record(format!("unbind(0x{virtual_address:X},{page_count})"))
        }

        fn set_view_perm(
            &mut self,
            view_id: u32,
            virtual_address: u32,
            page_count: u32,
            page_perm: PagePermV1,
        ) -> Result<(), HCallStatusV1> {
            self.record(format!(
                "set_perm({view_id},0x{virtual_address:X},{page_count},{page_perm})"
            ))
        }

        fn clear_view_perm(
            &mut self,
            view_id: u32,
            virtual_address: u32,
            page_count: u32,
        ) -> Result<u32, HCallStatusV1> {
            self.record(format!(
                "clear_perm({view_id},0x{virtual_address:X},{page_count})"
            ))?;
            Ok(77)
        }
    }

    fn request(flags: u32, owner_slot: u32, op_count: u32) -> MemoryTxnRequestV1 {
        let mut request = if flags & MEM_TXN_CREATE_VIEW != 0 {
            MemoryTxnRequestV1::create_view(owner_slot, 7, op_count, 32)
        } else {
            MemoryTxnRequestV1::ops_only(op_count, 32)
        };
        // Tests vary individual flag combinations. Build through the selected
        // Suite constructor so the image/load-handle field name remains an L1
        // implementation detail instead of being duplicated here.
        request.flags = flags;
        request.owner_slot = owner_slot;
        request
    }

    fn ops_to_bytes(ops: &[MemoryOpV1]) -> Vec<u8> {
        ops.iter().flat_map(|op| op.to_le_bytes()).collect()
    }

    #[test]
    fn transaction_resolves_local_view_and_span_references() {
        let ops = [
            MemoryOpV1 {
                opcode: opcode::MEM_ALLOC_ZERO,
                page_count: 2,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_BIND_GLOBAL,
                perm: PAGE_R | PAGE_W,
                va: 0x4000,
                page_count: 2,
                span_ref: MEMORY_LOCAL_SPAN_FLAG,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_SET_VIEW_PERM,
                perm: PAGE_U | PAGE_R | PAGE_W,
                view_ref: MEMORY_LOCAL_VIEW_REF,
                va: 0x4000,
                page_count: 2,
                ..MemoryOpV1::default()
            },
        ];
        let mut transaction = RecordingTransaction::new();
        let outcome = execute_memory_transaction(
            &mut transaction,
            &request(MEM_TXN_CREATE_VIEW, 3, ops.len() as u32),
            &ops_to_bytes(&ops),
        )
        .unwrap();

        assert_eq!(outcome.created_view_id, 11);
        assert_eq!(outcome.created_spans, vec![101]);
        assert_eq!(
            transaction.log,
            vec![
                "create_view(3,7)".to_string(),
                "alloc_zero(2)".to_string(),
                "bind(0x4000,2,101,3)".to_string(),
                "set_perm(11,0x4000,2,11)".to_string(),
                "activate_view(11,3,7,false)".to_string(),
            ]
        );
    }

    #[test]
    fn a_failing_operation_reports_its_index_and_stops() {
        let ops = [
            MemoryOpV1 {
                opcode: opcode::MEM_ALLOC_ZERO,
                page_count: 1,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_BIND_GLOBAL,
                perm: PAGE_R,
                va: 0x4000,
                page_count: 1,
                span_ref: MEMORY_LOCAL_SPAN_FLAG,
                ..MemoryOpV1::default()
            },
            MemoryOpV1 {
                opcode: opcode::MEM_UNBIND_GLOBAL,
                va: 0x9000,
                page_count: 1,
                ..MemoryOpV1::default()
            },
        ];
        let mut transaction = RecordingTransaction::new();
        transaction.fail_on_call = Some(1);
        let failure = execute_memory_transaction(
            &mut transaction,
            &request(0, SLOT_ID_NONE, ops.len() as u32),
            &ops_to_bytes(&ops),
        )
        .unwrap_err();

        assert_eq!(failure.status, HCALL_CONFLICT);
        assert_eq!(failure.failed_op_index, 1);
        assert_eq!(transaction.log.len(), 1, "later operations must not run");
    }

    #[test]
    fn unused_fields_must_be_zero() {
        let mut transaction = RecordingTransaction::new();
        let stray_va = MemoryOpV1 {
            opcode: opcode::MEM_ALLOC_ZERO,
            page_count: 1,
            va: 0x1000,
            ..MemoryOpV1::default()
        };
        let failure = execute_memory_transaction(
            &mut transaction,
            &request(0, SLOT_ID_NONE, 1),
            &ops_to_bytes(&[stray_va]),
        )
        .unwrap_err();
        assert_eq!(failure.status, HCALL_INVALID_ARGUMENT);
        assert_eq!(failure.failed_op_index, 0);

        let stray_perm = MemoryOpV1 {
            opcode: opcode::MEM_UNBIND_GLOBAL,
            va: 0x1000,
            page_count: 1,
            perm: PAGE_R,
            ..MemoryOpV1::default()
        };
        assert_eq!(
            execute_memory_transaction(
                &mut transaction,
                &request(0, SLOT_ID_NONE, 1),
                &ops_to_bytes(&[stray_perm]),
            )
            .unwrap_err()
            .status,
            HCALL_INVALID_ARGUMENT
        );
    }

    #[test]
    fn unknown_opcodes_and_dangling_local_refs_are_rejected() {
        let mut transaction = RecordingTransaction::new();
        let unknown = MemoryOpV1 {
            opcode: 0x4242,
            ..MemoryOpV1::default()
        };
        assert_eq!(
            execute_memory_transaction(
                &mut transaction,
                &request(0, SLOT_ID_NONE, 1),
                &ops_to_bytes(&[unknown]),
            )
            .unwrap_err()
            .status,
            HCALL_INVALID_ARGUMENT
        );

        let dangling = MemoryOpV1 {
            opcode: opcode::MEM_DROP_SPAN,
            span_ref: MEMORY_LOCAL_SPAN_FLAG | 7,
            ..MemoryOpV1::default()
        };
        assert_eq!(
            execute_memory_transaction(
                &mut transaction,
                &request(0, SLOT_ID_NONE, 1),
                &ops_to_bytes(&[dangling]),
            )
            .unwrap_err()
            .status,
            HCALL_INVALID_HANDLE
        );

        let local_view_without_create = MemoryOpV1 {
            opcode: opcode::MEM_CLEAR_VIEW_PERM,
            view_ref: MEMORY_LOCAL_VIEW_REF,
            va: 0x4000,
            page_count: 1,
            ..MemoryOpV1::default()
        };
        assert_eq!(
            execute_memory_transaction(
                &mut transaction,
                &request(0, SLOT_ID_NONE, 1),
                &ops_to_bytes(&[local_view_without_create]),
            )
            .unwrap_err()
            .status,
            HCALL_INVALID_HANDLE
        );
    }

    #[test]
    fn single_operations_use_explicit_span_handles_and_byte_addresses() {
        let mut transaction = RecordingTransaction::new();
        execute_memory_single(
            &mut transaction,
            &MemorySingleRequestV1::new(MemoryOpV1::drop_span(55)),
        )
        .unwrap();
        assert_eq!(transaction.log, vec!["drop(55)".to_string()]);

        execute_memory_single(
            &mut transaction,
            &MemorySingleRequestV1::new(MemoryOpV1::clear_view_perm(4, 0x8000, 2)),
        )
        .unwrap();
        assert_eq!(transaction.log.last().unwrap(), "clear_perm(4,0x8000,2)");
    }

    #[test]
    fn single_operations_reject_local_references_before_backend_calls() {
        for op in [
            MemoryOpV1::drop_span(MEMORY_LOCAL_SPAN_FLAG),
            MemoryOpV1::clear_view_perm(MEMORY_LOCAL_VIEW_REF, 0x8000, 1),
            MemoryOpV1 {
                opcode: 9, // retired MAP_IMAGE
                ..MemoryOpV1::default()
            },
        ] {
            let mut transaction = RecordingTransaction::new();
            assert_eq!(
                execute_memory_single(&mut transaction, &MemorySingleRequestV1::new(op)),
                Err(HCALL_INVALID_ARGUMENT)
            );
            assert!(transaction.log.is_empty());
        }
    }

    /// `DESTROY_VIEW` runs after the operation array, so a batch can clear the
    /// view's projections and then destroy it atomically.
    #[test]
    fn destroy_view_runs_last() {
        let ops = [MemoryOpV1 {
            opcode: opcode::MEM_CLEAR_VIEW_PERM,
            view_ref: 9,
            va: 0x4000,
            page_count: 1,
            ..MemoryOpV1::default()
        }];
        let mut destroy = request(MEM_TXN_DESTROY_VIEW, SLOT_ID_NONE, 1);
        destroy.destroy_view_id = 9;
        let mut transaction = RecordingTransaction::new();
        execute_memory_transaction(&mut transaction, &destroy, &ops_to_bytes(&ops)).unwrap();
        assert_eq!(
            transaction.log,
            vec![
                "clear_perm(9,0x4000,1)".to_string(),
                "destroy_view(9)".to_string()
            ]
        );
    }

    #[test]
    fn retire_freezes_backing_after_the_operation_array() {
        let mut retire = request(
            MEM_TXN_DESTROY_VIEW | MEM_TXN_RETIRE_BACKING,
            SLOT_ID_NONE,
            0,
        );
        retire.destroy_view_id = 9;
        let mut transaction = RecordingTransaction::new();
        execute_memory_transaction(&mut transaction, &retire, &[]).unwrap();
        assert_eq!(transaction.log, vec!["retire_backing(9)".to_string()]);
    }

    #[test]
    fn replacement_reclaims_old_backing_before_cold_creation() {
        let replace = request(MEM_TXN_CREATE_VIEW | MEM_TXN_REPLACE_BACKING, 3, 0);
        let mut transaction = RecordingTransaction::new();
        execute_memory_transaction(&mut transaction, &replace, &[]).unwrap();
        assert_eq!(
            transaction.log,
            vec![
                "replace_backing(3)".to_string(),
                "create_view(3,7)".to_string(),
                "activate_view(11,3,7,false)".to_string(),
            ]
        );
    }
}
