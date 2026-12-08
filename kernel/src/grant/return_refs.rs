//! Typed return preparation. The complete result is validated before authority
//! changes; commit runs after the result copy and before the parent can resume.
use kernel_abi::entry_abi::ObjectSlotPlanV1;

use super::*;
use crate::entry_abi::RuntimeEntryPlan;

#[derive(Clone, Copy)]
struct ReturnGrant {
    source: u32,
    receiver: u32,
    base: u32,
    object: u32,
    rights: u32,
    mapping: u32,
    policy: u32,
    action: ParentAction,
    loan_parent: u32,
    loan_action: ParentAction,
    relay: bool,
    derive: bool,
    owned: bool,
    frame_source: bool,
    family: u32,
}
impl ReturnGrant {
    const EMPTY: Self = Self {
        source: GRANT_ID_NONE,
        receiver: GRANT_ID_NONE,
        base: GRANT_ID_NONE,
        object: 0,
        rights: 0,
        mapping: 0,
        policy: POLICY_ID_NONE,
        action: ParentAction::Keep,
        loan_parent: GRANT_ID_NONE,
        loan_action: ParentAction::Keep,
        relay: false,
        derive: false,
        owned: false,
        frame_source: false,
        family: 0,
    };
}
struct Prepared {
    child: u32,
    parent: u32,
    initial_count: u32,
    count: usize,
    derived: u32,
    borrowed: u32,
    receiver_contract: Option<u32>,
    receiver_domain: u32,
    rows: [ReturnGrant; MAX_PENDING],
}
impl Prepared {
    const EMPTY: Self = Self {
        child: u32::MAX,
        parent: u32::MAX,
        initial_count: 0,
        count: 0,
        derived: 0,
        borrowed: 0,
        receiver_contract: None,
        receiver_domain: 0,
        rows: [ReturnGrant::EMPTY; MAX_PENDING],
    };
}
static PREPARED: SingleHartCell<Prepared> = SingleHartCell::new(Prepared::EMPTY);

pub(super) fn reset() {
    PREPARED.with_mut(|p| {
        p.child = u32::MAX;
        p.count = 0;
        p.derived = 0;
        p.borrowed = 0;
    });
}

fn subject_matches(grant: &GrantRow, frame: u32) -> bool {
    match grant.rec.subject_kind {
        GRANT_SUBJECT_FRAME => grant.rec.subject_id == frame,
        GRANT_SUBJECT_DOMAIN => domain_subject_for_frame(frame) == Some(grant.rec.subject_id),
        _ => false,
    }
}
fn source_loan(frame: u32, source: u32) -> Result<Option<Borrow>, GrantError> {
    let mut found = None;
    for index in 0..borrow_count() as usize {
        let row = read_borrow(index);
        if row.child_frame == frame && row.child_grant == source {
            if found.is_some() {
                return Err(GrantError::Conflict);
            }
            found = Some(row);
        }
    }
    Ok(found)
}

fn resolve_source(source: u32, child: u32) -> Result<(GrantRow, object_table::LiveObject), GrantError> {
    let grant = read_grant(source).ok_or(GrantError::NotFound)?;
    if !grant_usable_for_frame(&grant, child) {
        return Err(GrantError::NotActive);
    }
    let object = object_table::get(grant.rec.object_id).ok_or(GrantError::UnknownObject)?;
    if object.is_deleted() {
        return Err(GrantError::UnknownObject);
    }
    Ok((grant, object))
}

#[cfg(test)]
fn stage(
    prepared: &mut Prepared,
    source: u32,
    policy: u32,
    decision: GrantDecision,
) -> Result<ObjectValueSlotV1, GrantError> {
    let (grant, object) = resolve_source(source, prepared.child)?;
    stage_resolved(prepared, source, policy, decision, &grant, &object)
}

fn stage_resolved(
    prepared: &mut Prepared,
    source: u32,
    policy: u32,
    decision: GrantDecision,
    grant: &GrantRow,
    object: &object_table::LiveObject,
) -> Result<ObjectValueSlotV1, GrantError> {
    let object_id = object.object_id;
    if decision.object_id != object_id
        || !grant_rights_ok(decision.child_rights)
        || decision.child_rights == 0
        || decision.child_rights & !grant.rec.rights != 0
    {
        return Err(GrantError::Subset);
    }
    let owned = decision.receiver == ReceiverScope::Domain;
    if owned != (decision.parent_action == ParentAction::Consume)
        || (decision.child_rights & GRANT_WRITE != 0 && decision.parent_action == ParentAction::Keep)
    {
        return Err(GrantError::PolicyDeny);
    }
    let family = authority::family(source);
    if owned {
        if prepared.receiver_contract.is_none() {
            return Err(GrantError::BadSlot);
        }
        transition::check_source(source, grant, Some(prepared.receiver_domain), prepared.parent)?;
        if decision.child_rights != grant.rec.rights {
            return Err(GrantError::BadRights);
        }
    }
    // Ownership has no Borrow relation to find or retain.
    let loan = if owned {
        None
    } else {
        source_loan(prepared.child, source)?
    };
    let recovery = if let Some(loan) = loan {
        let base = read_grant(loan.parent_grant).ok_or(GrantError::NotFound)?;
        if base.rec.object_id != object_id {
            return Err(GrantError::Conflict);
        }
        if subject_matches(&base, prepared.parent) {
            let wanted = match loan.action {
                ParentAction::Keep => GRANT_STATUS_ACTIVE,
                ParentAction::Suspend => GRANT_STATUS_SUSPENDED,
                ParentAction::Consume => return Err(GrantError::PolicyDeny),
            };
            if base.rec.status != wanted || decision.child_rights & !base.rec.rights != 0 {
                return Err(GrantError::NotActive);
            }
            Some((loan.parent_grant, base))
        } else {
            None
        }
    } else {
        None
    };
    // Recovering an old grant is not a fresh policy decision. A narrowed
    // built-in result intersects its saved M with the approved logical rights.
    let mapping = if let Some((_, base)) = recovery {
        base.mapping_rights & decision.child_rights
    } else {
        crate::policy::type_authority::user_mapping(
            prepared.receiver_domain,
            object.object_type_id,
            decision.child_rights,
        )
    };
    let mut row = ReturnGrant {
        source,
        object: object_id,
        rights: decision.child_rights,
        mapping,
        policy,
        action: decision.parent_action,
        owned,
        frame_source: grant.rec.subject_kind == GRANT_SUBJECT_FRAME,
        family,
        ..ReturnGrant::EMPTY
    };
    if let Some((parent, base)) = recovery {
        row.base = parent;
        row.derive = row.rights != base.rec.rights || row.mapping != base.mapping_rights;
        row.receiver = parent;
        // A narrower result handle never suspends the caller's pre-existing
        // authority; that authority is restored independently of the result.
        row.action = ParentAction::Keep;
        row.loan_parent = parent;
    } else {
        row.base = source;
        row.derive = true;
        if let Some(loan) = loan {
            // Forward an existing return loan to an older caller. Its original
            // source stays suspended; returning this frame must not restore it.
            row.relay = true;
            row.loan_parent = loan.parent_grant;
            row.loan_action = loan.action;
        } else {
            row.loan_parent = source;
            row.loan_action = if grant.rec.subject_kind == GRANT_SUBJECT_DOMAIN {
                row.action
            } else {
                ParentAction::Keep
            };
        }
    }
    for prior in &prepared.rows[..prepared.count] {
        if prior.source == source {
            // One ObjectRef yields one receiver. Incompatible output bindings
            // cannot manufacture two grants or widen the narrower position.
            if prior.rights != row.rights
                || prior.mapping != row.mapping
                || prior.policy != row.policy
                || prior.action != row.action
                || prior.owned != row.owned
            {
                return Err(GrantError::Conflict);
            }
            return Ok(ObjectValueSlotV1::view(
                prior.receiver,
                object_id,
                object.arena.base,
                object.logical_length,
                prior.mapping,
            ));
        }
        // A returned loan may not depend on a family this same batch closes.
        if prior.family == family && (prior.owned || owned) {
            return Err(GrantError::Conflict);
        }
        if prior.object == object_id && (prior.rights | row.rights) & GRANT_WRITE != 0 {
            return Err(GrantError::RwConflict);
        }
    }
    if prepared.count == MAX_PENDING {
        return Err(GrantError::TooMany);
    }
    if row.derive {
        row.receiver = prepared
            .initial_count
            .checked_add(prepared.derived)
            .ok_or(GrantError::TooMany)?;
        if row.receiver as usize >= MAX_GRANTS {
            return Err(GrantError::TooMany);
        }
        prepared.derived += 1;
        prepared.borrowed += u32::from(!owned);
    }
    prepared.rows[prepared.count] = row;
    prepared.count += 1;
    Ok(ObjectValueSlotV1::view(
        row.receiver,
        object_id,
        object.arena.base,
        object.logical_length,
        row.mapping,
    ))
}

fn validate_layout(object: &object_table::LiveObject, slot: &ObjectSlotPlanV1) -> Result<(), GrantError> {
    if slot.layout_constraint_ref != 0 {
        if crate::execution_profile::object_layout_ref(object.object_type_id) != Some(slot.layout_constraint_ref) {
            return Err(GrantError::BadSlot);
        }
    }
    Ok(())
}

pub(super) fn prepare(
    child: u32,
    plan: &RuntimeEntryPlan,
    bytes: &mut [u8],
    receiver_contract: Option<u32>,
) -> Result<(), GrantError> {
    let result = prepare_inner(child, plan, bytes, receiver_contract);
    if result.is_err() {
        reset();
    }
    result
}

fn prepare_inner(
    child: u32,
    plan: &RuntimeEntryPlan,
    bytes: &mut [u8],
    receiver_contract: Option<u32>,
) -> Result<(), GrantError> {
    // The caller validated the complete frozen result exactly once.
    let frame = crate::frame_table::record(child).ok_or(GrantError::BadSlot)?;
    let parent = frame.parent_frame_id;
    let parent_frame = crate::frame_table::record(parent).ok_or(GrantError::BadSlot)?;
    let caller_domain = domain_subject_for_frame(child).ok_or(GrantError::BadSlot)?;
    let receiver_domain = domain_subject_for_frame(parent).ok_or(GrantError::BadSlot)?;
    PREPARED.with_mut(|p| {
        p.child = child;
        p.parent = parent;
        p.initial_count = grant_count();
        p.count = 0;
        p.derived = 0;
        p.borrowed = 0;
        p.receiver_contract = receiver_contract;
        p.receiver_domain = receiver_domain;
    });
    for index in 0..plan.object_slot_count as usize {
        // Copy only this admitted descriptor. Do not retain the metadata
        // arena borrow across policy/configuration access or module calls.
        let slot = plan.slot(index);
        if slot.direction != OBJECT_DIR_RETURN {
            continue;
        }
        let start = slot.offset as usize;
        let end = start + OBJECT_VALUE_SLOT_BYTES as usize;
        let raw = bytes[start..end].try_into().map_err(|_| GrantError::BadSlot)?;
        let source = ObjectValueSlotV1::from_le_bytes(raw).word0;
        let (grant, object) = resolve_source(source, child)?;
        validate_layout(&object, &slot)?;
        let (config, length) =
            crate::entry_abi::resolved_plan_policy_config(slot.policy_config_ref).ok_or(GrantError::PolicyDeny)?;
        let decision = if is_builtin_object_policy(slot.policy_id) {
            if config != 0 || length != 0 {
                return Err(GrantError::PolicyDeny);
            }
            builtin_decision(slot.policy_id, object.object_id, grant.rec.rights)?
        } else {
            invoke_policy_decision(
                slot.policy_id,
                GrantPolicyInputV1 {
                    source_kind: POLICY_SOURCE_EXISTING_GRANT,
                    source_grant_id: source,
                    source_rights: grant.rec.rights,
                    source_flags: if carries_ownership(source) {
                        POLICY_SOURCE_CARRIES_OWNERSHIP
                    } else {
                        0
                    },
                    object_type_id: object.object_type_id,
                    object_logical_length: object.logical_length,
                    requested_rights: grant.rec.rights,
                    caller_domain_id: caller_domain,
                    callee_domain_id: receiver_domain,
                    callee_entry_id: parent_frame.entry_id,
                    candidate_frame_id: parent,
                    config_ptr: config,
                    config_len: length,
                },
                object.object_id,
            )?
        };
        let view = PREPARED.with_mut(|p| stage_resolved(p, source, slot.policy_id, decision, &grant, &object))?;
        bytes[start..end].copy_from_slice(&view.to_le_bytes());
    }
    let borrowed = PREPARED.with(|p| p.borrowed as usize);
    // Ownership/recovered handles allocate no Borrow rows. Do not scan the
    // transaction's existing loans merely to reserve zero new rows.
    if borrowed != 0 {
        let retained = (0..borrow_count() as usize)
            .filter(|&i| read_borrow(i).child_frame != child)
            .count();
        if retained + borrowed > MAX_BORROWS {
            return Err(GrantError::TooMany);
        }
    }
    Ok(())
}

/// The ordinary child cleanup still retires its grant, but a forwarded return
/// must retain the original loan instead of prematurely resuming its writer.
pub(super) fn relays(loan: &Borrow) -> bool {
    PREPARED.with(|p| {
        p.child == loan.child_frame
            && p.rows[..p.count].iter().any(|row| {
                (row.relay && row.source == loan.child_grant)
                    || (row.owned && row.family == authority::family(loan.parent_grant))
            })
    })
}

pub(super) fn commit(child: u32) -> Result<(), GrantError> {
    PREPARED.with_mut(|prepared| {
        if prepared.child == u32::MAX {
            return Ok(());
        }
        if prepared.child != child || grant_count() != prepared.initial_count {
            return Err(GrantError::Conflict);
        }
        for row in &prepared.rows[..prepared.count] {
            if !row.derive {
                continue;
            }
            if row.owned {
                let grant = transition::prepared_row(
                    row.source,
                    row.object,
                    GRANT_SUBJECT_DOMAIN,
                    prepared.receiver_domain,
                    row.rights,
                    row.mapping,
                    row.policy,
                    ParentAction::Consume,
                    child,
                );
                let receiver = transition::publish_code_owner(
                    grant,
                    prepared.receiver_contract.expect("admitted return recipient"),
                );
                debug_assert_eq!(receiver, row.receiver);
                continue;
            }
            if row.base == row.source && row.frame_source {
                // Its subject is ending. A returned loan outlives this frame,
                // but the old ObjectRef itself must never become usable again.
                mark_status(row.base, GRANT_STATUS_CONSUMED)?;
            } else {
                // The exiting child's write intervals and projections are
                // already closed. Other suspended views converge on activation.
                if row.action == ParentAction::Suspend {
                    mark_status(row.base, GRANT_STATUS_SUSPENDED)?;
                }
            }
            let receiver = insert_prepared_grant(
                transition::prepared_row(
                    row.base,
                    row.object,
                    GRANT_SUBJECT_FRAME,
                    prepared.parent,
                    row.rights,
                    row.mapping,
                    row.policy,
                    row.action,
                    child,
                ),
                false,
                Some(row.family),
            );
            debug_assert_eq!(receiver, row.receiver);
            let next = borrow_count();
            write_borrow(
                next as usize,
                Borrow {
                    child_grant: receiver,
                    parent_grant: row.loan_parent,
                    action: row.loan_action,
                    child_frame: prepared.parent,
                },
            );
            set_borrow_count(next + 1);
        }
        prepared.child = u32::MAX;
        prepared.count = 0;
        prepared.derived = 0;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::GRANT_STATUS_REVOKED;

    use super::*;

    fn set_test_view(view: u32) {
        TEST_VIEW.set(view);
    }

    fn setup(depth: u32) -> u32 {
        object_table::reset_for_test();
        crate::contract_table::set_test_contracts(&[1, 2, 3].map(|id| crate::contract_table::ContractTableEntryV1 {
            contract_handle: id,
            target_id: id,
            domain_id: id - 1,
            ..Default::default()
        }));
        for slot in 2..=depth {
            assert_ne!(
                crate::frame_table::publish_cross_domain(slot - 1, slot, slot, 0),
                u32::MAX
            );
        }
        set_test_view(depth);
        crate::kernel_state::set_current_slot(depth);
        crate::frame_table::slot_frame(depth)
    }
    fn create(frame: u32) -> (u32, u32) {
        let oid = object_table::create_object(object_table::DEMO_OBJECT_TYPE_BYTES, 16, frame, false).unwrap();
        let gid = first_active_grant(oid).unwrap();
        publish_grant_projection(gid).unwrap();
        (oid, gid)
    }
    fn prepared(child: u32) -> Prepared {
        let parent = crate::frame_table::record(child).unwrap().parent_frame_id;
        Prepared {
            child,
            parent,
            initial_count: count(),
            receiver_contract: Some(crate::frame_table::record(parent).unwrap().contract_handle),
            receiver_domain: domain_subject_for_frame(parent).unwrap(),
            ..Prepared::EMPTY
        }
    }
    fn stage_builtin(p: &mut Prepared, gid: u32, policy: u32) -> Result<ObjectValueSlotV1, GrantError> {
        let r = record(gid).ok_or(GrantError::NotFound)?;
        stage(p, gid, policy, builtin_decision(policy, r.object_id, r.rights)?)
    }
    fn finish(p: Prepared, slot: u32) {
        PREPARED.with_mut(|destination| *destination = p);
        on_child_frame_return(slot).unwrap();
        crate::frame_table::complete_returned_on_slot(slot);
        set_test_view(slot - 1);
        crate::kernel_state::set_current_slot(slot - 1);
        converge_parent_resume().unwrap();
    }

    #[test]
    fn new_domain_object_returns_frame_authority_without_copy_or_ownership() {
        let child = setup(2);
        let (oid, source) = create(child);
        let before = object_table::get(oid).unwrap();
        let mut p = prepared(child);
        let view = stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE).unwrap();
        assert_eq!(
            record(source).unwrap().status,
            GRANT_STATUS_ACTIVE,
            "prepare is read-only"
        );
        assert_eq!(count(), 1);
        finish(p, 2);
        let receiver = record(view.word0).unwrap();
        assert_eq!(
            (receiver.subject_kind, receiver.subject_id),
            (GRANT_SUBJECT_FRAME, FRAME_ID_ROOT)
        );
        assert_eq!(receiver.parent_grant_id, source);
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_SUSPENDED);
        assert!(!carries_ownership(view.word0));
        assert_eq!(return_object_for_frame(view.word0, FRAME_ID_ROOT), Ok(oid));
        let after = object_table::get(oid).unwrap();
        assert_eq!(
            (before.arena.base, before.arena.len, before.logical_length),
            (after.arena.base, after.arena.len, after.logical_length)
        );
        assert_eq!(
            delete_object_by_grant_for_test(view.word0, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER),
            Err(GrantError::NoDelete)
        );
        on_root_frame_return().unwrap();
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(record(view.word0).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(borrow_count(), 0);
        assert_eq!(count(), 2, "history survives root retirement");
    }

    #[test]
    fn forwarding_a_return_loan_does_not_restore_the_original_writer() {
        let child = setup(3);
        let (oid, source) = create(child);
        let mut p = prepared(child);
        let middle = stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE).unwrap();
        finish(p, 3);
        let middle_frame = crate::frame_table::slot_frame(2);
        let mut p = prepared(middle_frame);
        let outer = stage_builtin(&mut p, middle.word0, OBJECT_POLICY_READ_WRITE).unwrap();
        assert!(p.rows[0].relay);
        finish(p, 2);
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_SUSPENDED);
        assert_eq!(record(middle.word0).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(return_object_for_frame(outer.word0, FRAME_ID_ROOT), Ok(oid));
        assert_eq!(record(outer.word0).unwrap().parent_grant_id, middle.word0);
        assert!(!carries_ownership(outer.word0));
        assert_eq!(borrow_count(), 1);
        assert_eq!(read_borrow(0).parent_grant, source);
        on_root_frame_return().unwrap();
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(record(middle.word0).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(record(outer.word0).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(borrow_count(), 0);
    }

    #[test]
    fn duplicate_ref_reuses_one_receiver_and_conflicting_bindings_fail_closed() {
        let child = setup(2);
        let (_, source) = create(child);
        let mut p = prepared(child);
        let one = stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE).unwrap();
        let two = stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE).unwrap();
        assert_eq!(one, two);
        assert_eq!((p.count, p.derived), (1, 1));
        assert_eq!(
            stage_builtin(&mut p, source, OBJECT_POLICY_READ_ONLY),
            Err(GrantError::Conflict)
        );
        assert_eq!(count(), 1);
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
    }

    #[test]
    fn invalid_source_policy_or_capacity_does_not_mutate_authority() {
        let child = setup(2);
        let (oid, source) = create(child);
        let mut p = prepared(child);
        assert_eq!(
            stage(
                &mut p,
                source,
                OBJECT_POLICY_LINEAR_TRANSFER,
                GrantDecision {
                    object_id: oid,
                    child_rights: 3,
                    receiver: ReceiverScope::Frame,
                    parent_action: ParentAction::Consume,
                }
            ),
            Err(GrantError::PolicyDeny)
        );
        let decision = builtin_decision(OBJECT_POLICY_READ_WRITE, oid, 3).unwrap();
        p.child = FRAME_ID_ROOT;
        assert_eq!(
            stage(&mut p, source, OBJECT_POLICY_READ_WRITE, decision),
            Err(GrantError::NotActive)
        );
        p.child = child;
        stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE).unwrap();
        assert_eq!(
            stage(&mut p, u32::MAX, OBJECT_POLICY_READ_WRITE, decision),
            Err(GrantError::NotFound)
        );
        assert_eq!(count(), 1);
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
        while count() < MAX_GRANTS as u32 {
            mint_root(oid, 1, GRANT_SUBJECT_FRAME, child, 2, false).unwrap();
        }
        let mut p = prepared(child);
        assert_eq!(
            stage_builtin(&mut p, source, OBJECT_POLICY_READ_WRITE),
            Err(GrantError::TooMany)
        );
        assert_eq!(count(), MAX_GRANTS as u32);
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
    }

    fn borrowed_fixture() -> (u32, u32, u32) {
        setup(1);
        let (oid, parent) = create(FRAME_ID_ROOT);
        let child = crate::frame_table::publish_cross_domain(1, 2, 2, 0);
        suspend_view(1).unwrap();
        set_test_view(2);
        crate::kernel_state::set_current_slot(2);
        apply_parent_action(parent, ParentAction::Suspend).unwrap();
        let derived = mint_child(
            parent,
            oid,
            child,
            3,
            3,
            OBJECT_POLICY_READ_WRITE,
            ParentAction::Suspend,
        )
        .unwrap();
        push_borrow(Borrow {
            child_grant: derived,
            parent_grant: parent,
            action: ParentAction::Suspend,
            child_frame: child,
        })
        .unwrap();
        publish_grant_projection(derived).unwrap();
        (child, parent, derived)
    }

    #[test]
    fn owner_return_is_unkeyed_and_deduplicated_with_no_borrow_and_is_immediately_usable() {
        let child = setup(2);
        let (oid, source) = create(child);
        let before = object_table::get(oid).unwrap();
        let mut p = prepared(child);
        let view = stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER).unwrap();
        assert_eq!(
            stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER).unwrap(),
            view
        );
        assert_eq!((p.count, p.derived, p.borrowed), (1, 1, 0));
        assert_eq!(count(), 1, "no logical publication during prepare");
        finish(p, 2);
        assert_eq!(grant_status(source), Some(GRANT_STATUS_CONSUMED));
        assert!(carries_ownership(view.word0));
        let r = record(view.word0).unwrap();
        assert_eq!((r.subject_kind, r.subject_id), (GRANT_SUBJECT_DOMAIN, 0));
        assert_eq!(grant_key(view.word0), BOUND_STATE_KEY_NONE);
        assert_eq!(borrow_count(), 0);
        assert_eq!(return_object_for_frame(view.word0, FRAME_ID_ROOT), Ok(oid));
        let after = object_table::get(oid).unwrap();
        assert_eq!(before.arena.base, after.arena.base);
        // Ownership, not merely a writable loan: the receiver can transfer on.
        transfer_object(view.word0, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
        assert_eq!(grant_status(view.word0), Some(GRANT_STATUS_CONSUMED));
    }

    #[test]
    fn frame_loan_cannot_be_returned_as_ownership() {
        let (child, owner, loan) = borrowed_fixture();
        let mut p = prepared(child);
        assert_eq!(
            stage_builtin(&mut p, loan, OBJECT_POLICY_LINEAR_TRANSFER),
            Err(GrantError::NotFullObject)
        );
        assert_eq!(grant_status(owner), Some(GRANT_STATUS_SUSPENDED));
        assert_eq!(grant_status(loan), Some(GRANT_STATUS_ACTIVE));
        assert_eq!(p.count, 0);
    }

    #[test]
    fn ownership_material_names_actual_calling_member_not_parent_entry() {
        let child = setup(2);
        crate::contract_table::set_test_contracts(&[(1, 0), (2, 1), (3, 0)].map(|(id, domain)| {
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: id,
                target_id: id,
                domain_id: domain,
                ..Default::default()
            }
        }));
        let (_, source) = create(child);
        let mut p = prepared(child);
        assert_eq!(p.receiver_contract, Some(1));
        p.receiver_contract = Some(3); // same domain, different PC-owning member
        stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER).unwrap();
        finish(p, 2);
        let mut rows = [kernel_abi::wire::ledger::OwnershipMaterialV1::default(); 1];
        let mut recipients = [[0; object_table::MAX_RECIPIENT_BYTES]; 1];
        assert_eq!(object_table::collect_ownership_materials(&mut rows, &mut recipients), 1);
        assert_eq!(rows[0].recipient_form, RECIPIENT_CONTRACT);
        assert_eq!(rows[0].bound_state_key, 0);
        assert_eq!(recipients[0][..4], 3u32.to_le_bytes());
    }

    #[test]
    fn owner_return_requires_trusted_recipient_and_cannot_mix_its_old_family_loan() {
        let child = setup(2);
        let (oid, source) = create(child);
        let mut p = prepared(child);
        p.receiver_contract = None;
        assert_eq!(
            stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER),
            Err(GrantError::BadSlot)
        );
        let alias = mint_child(
            source,
            oid,
            child,
            GRANT_READ,
            GRANT_READ,
            OBJECT_POLICY_READ_ONLY,
            ParentAction::Keep,
        )
        .unwrap();
        let mut p = prepared(child);
        stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER).unwrap();
        assert_eq!(
            stage_builtin(&mut p, alias, OBJECT_POLICY_READ_ONLY),
            Err(GrantError::Conflict)
        );
        assert_eq!(grant_status(source), Some(GRANT_STATUS_ACTIVE));
        assert_eq!(grant_status(alias), Some(GRANT_STATUS_ACTIVE));
        assert_eq!(count(), 2);
    }

    #[test]
    fn owner_return_closes_old_family_and_new_owner_return_back_never_revives_it() {
        let child = setup(3);
        let (oid, source) = create(child);
        let alias = mint_child(
            source,
            oid,
            child,
            GRANT_READ,
            GRANT_READ,
            OBJECT_POLICY_READ_ONLY,
            ParentAction::Keep,
        )
        .unwrap();
        let mut p = prepared(child);
        let middle = stage_builtin(&mut p, source, OBJECT_POLICY_LINEAR_TRANSFER).unwrap();
        finish(p, 3);
        assert_eq!(grant_status(alias), Some(GRANT_STATUS_REVOKED));
        let mut p = prepared(crate::frame_table::slot_frame(2));
        let outer = stage_builtin(&mut p, middle.word0, OBJECT_POLICY_LINEAR_TRANSFER).unwrap();
        finish(p, 2);
        assert_eq!(grant_status(source), Some(GRANT_STATUS_CONSUMED));
        assert_eq!(grant_status(alias), Some(GRANT_STATUS_REVOKED));
        assert_eq!(grant_status(middle.word0), Some(GRANT_STATUS_CONSUMED));
        assert!(carries_ownership(outer.word0));
        assert_eq!(borrow_count(), 0);
    }

    #[test]
    fn root_retirement_rejects_a_live_child_loan_without_mutating_authority() {
        let (_, parent, child) = borrowed_fixture();
        assert_eq!(on_root_frame_return(), Err(GrantError::Conflict));
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_SUSPENDED);
        assert_eq!(record(child).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(borrow_count(), 1);
    }

    #[test]
    fn borrowed_return_restores_parent_but_narrow_output_has_narrow_handle() {
        for (policy, narrow) in [(OBJECT_POLICY_READ_WRITE, false), (OBJECT_POLICY_READ_ONLY, true)] {
            let (child, parent, derived) = borrowed_fixture();
            let mut p = prepared(child);
            let view = stage_builtin(&mut p, derived, policy).unwrap();
            assert_eq!(view.word0 != parent, narrow);
            assert_eq!(record(parent).unwrap().status, GRANT_STATUS_SUSPENDED);
            finish(p, 2);
            assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
            assert_eq!(record(derived).unwrap().status, GRANT_STATUS_CONSUMED);
            assert_eq!(view.word4, if narrow { 1 } else { 3 });
            if narrow {
                assert!(!carries_ownership(view.word0));
            }
        }
    }
}
