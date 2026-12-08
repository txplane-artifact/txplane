// SPDX-License-Identifier: MPL-2.0
//! Shared ownership transition. Policy/admission precede MEMORY; publication
//! uses reserved rows and never calls a policy or a fallible allocator.
use super::*;

fn transfer_conflict(source: u32, object: u32, recipient: Option<u32>, next_frame: u32, rights: u32) -> bool {
    recipient.is_some_and(|domain| authority::transfer_conflict(source, object, domain, next_frame, rights))
}
pub(super) fn check_source(
    source: u32,
    g: &GrantRow,
    recipient: Option<u32>,
    next_frame: u32,
) -> Result<(), GrantError> {
    if !carries_ownership(source) || g.rec.subject_kind != GRANT_SUBJECT_DOMAIN {
        return Err(GrantError::NotFullObject);
    }
    if g.rec.rights != owner_access_rights_for_object(g.rec.object_id)? {
        return Err(GrantError::BadRights);
    }
    if transfer_conflict(source, g.rec.object_id, recipient, next_frame, g.rec.rights) {
        return Err(GrantError::Conflict);
    }
    Ok(())
}

/// The source was admitted while USER was stopped. Notification is exact to
/// affected subjects; status readers observe the closed family immediately.
pub(super) fn consume_owner(source: u32) {
    authority::publish(|index| TABLE.with_mut(|table| consume_owner_in(index, table, source)));
}

fn consume_owner_in(index: &mut authority::Index, table: &mut GrantTable, source: u32) {
    index.close(source, |kind, subject, object| {
        bump_subject(kind, subject).expect("bounded family transition");
        views::changed(kind, subject, object);
    });
    // Family closure has already removed every contribution, including source.
    // Do not unlink it a second time or notify the same subject twice.
    let row = &mut table.rows[source as usize];
    row.rec.status = GRANT_STATUS_CONSUMED;
    maybe_strip_effect_parent(row);
    crate::write_epoch::invalidate_resume(source);
    set_bound_state_key(source, BOUND_STATE_KEY_NONE);
}

#[derive(Clone, Copy)]
struct Capture {
    projection: usize,
    proof: crate::write_epoch::CaptureProof,
}
const EMPTY_CAPTURE: Capture = Capture {
    projection: 0,
    proof: crate::write_epoch::CaptureProof::empty(),
};
#[gkostd::link_section(".capacity_state")]
static CAPTURES: SingleHartCell<[Capture; MAX_PROJECTIONS]> = SingleHartCell::new([EMPTY_CAPTURE; MAX_PROJECTIONS]);

/// Returns before publishing any logical transfer on failure. A malformed
/// successful MEMORY receipt is terminal at the KCALL boundary, never resumable.
pub(super) fn transfer(
    source: u32,
    recipient_form: u32,
    recipient: &[u8],
    current: Option<&CurrentKcall>,
) -> Result<(), GrantError> {
    let g = read_grant(source).ok_or(GrantError::NotFound)?;
    if !grant_usable_in_kcall(&g, current) {
        return Err(GrantError::NotActive);
    }
    let recipient_domain = match recipient_form {
        RECIPIENT_CONTRACT if recipient.len() == RECIPIENT_CONTRACT_LEN as usize => {
            let handle = u32::from_le_bytes(recipient.try_into().expect("recipient width"));
            Some(crate::contract_table::domain_id_for_contract(handle).ok_or(GrantError::BadSlot)?)
        }
        RECIPIENT_ADDRESS if recipient.len() == kernel_abi::wire::ledger::RECIPIENT_ADDRESS_LEN as usize => None,
        _ => return Err(GrantError::BadSlot),
    };
    let frame = current.map_or_else(current_frame_id, CurrentKcall::frame);
    let domain = current
        .map(CurrentKcall::domain)
        .or_else(current_domain_subject)
        .ok_or(GrantError::BadSlot)?;
    check_source(source, &g, recipient_domain, frame)?;
    let object = object_table::get(g.rec.object_id).ok_or(GrantError::UnknownObject)?;
    if object.is_deleted() {
        return Err(GrantError::UnknownObject);
    }
    let successor = if let Some(target) = recipient_domain {
        if grant_count() as usize >= MAX_GRANTS {
            return Err(GrantError::TooMany);
        }
        let mapping = crate::policy::type_authority::user_mapping(target, object.object_type_id, g.rec.rights);
        Some((target, mapping))
    } else {
        None
    };
    let family = authority::family(source);
    let view = match current {
        Some(c) => c.view,
        None => current_user_view()?,
    };
    let pid = current.map_or_else(stamp_pid, CurrentKcall::pid);
    let mut desired = authority::rights(GRANT_SUBJECT_DOMAIN, domain, object.object_id, Some(family))
        | authority::rights(GRANT_SUBJECT_FRAME, frame, object.object_id, Some(family));
    let publish_new = successor.filter(|&(target, _)| target == domain);
    if let Some((_, mapping)) = publish_new {
        desired |= mapping;
    }
    let (va, pages) =
        covering_pages(object.arena.base, object.arena.len, object.logical_length).ok_or(GrantError::View)?;
    let epoch_reservation = if publish_new.is_some_and(|(_, m)| m & GRANT_WRITE != 0) {
        Some(crate::write_epoch::prepare_open_many(1).map_err(|_| GrantError::Epoch)?)
    } else {
        None
    };
    let convergence = if current.is_none() {
        begin_local_projection_update()
    } else {
        None
    };
    let mut installed = 0;
    let mut captures = 0;
    let mut read_only = MAX_PROJECTIONS;
    let mut retained_read = false;
    let mut read_replacement = None;
    CAPTURES.with_mut(|selected| -> Result<(), GrantError> {
        for i in projections::object(object.object_id) {
            let row = read_proj_row(i);
            if row.view_id != view {
                continue;
            }
            installed |= row.mapping_rights;
            if authority::family(row.grant_id) != family {
                retained_read |= row.mapping_rights == GRANT_READ;
                continue;
            }
            if row.mapping_rights == GRANT_READ {
                if let Some(next) =
                    authority::first_read_source(domain, frame, object.object_id, GRANT_ID_NONE, Some(family))
                {
                    read_replacement = Some((i, next));
                    retained_read = true;
                    continue;
                }
            }
            // Writable captures occupy the prefix in receipt order; closed/R-only
            // rows occupy the suffix. Reuse the existing scratch, not another pool.
            if row.epoch_id == EPOCH_NONE {
                read_only -= 1;
                selected[read_only].projection = i;
                continue;
            }
            let (proof, writer) = crate::write_epoch::capture_source(row.epoch_id, row.grant_id, row.object_id)
                .map_err(|_| GrantError::Epoch)?;
            selected[captures] = Capture { projection: i, proof };
            #[cfg(not(test))]
            crate::hcall::stage_object_dirty_capture(captures, view, va, pages, object.object_id, row.grant_id, writer);
            #[cfg(test)]
            let _ = writer;
            captures += 1;
        }
        Ok(())
    })?;
    // Count reusable rows during the required capture pass, not in a separate
    // traversal. Address/cross-domain recipients need no current-view row.
    let needs_new_projection = publish_new.is_some_and(|(_, m)| m != GRANT_READ || !retained_read);
    if needs_new_projection && captures + MAX_PROJECTIONS - read_only + projections::available() == 0 {
        return Err(GrantError::TooMany);
    }
    #[cfg(not(test))]
    {
        let ops = if installed != desired {
            crate::hcall::stage_object_permission(captures, view, va, pages, desired);
            captures + 1
        } else {
            captures
        };
        crate::hcall::commit_object_permissions(ops, captures).map_err(|_| GrantError::View)?;
    }
    #[cfg(test)]
    if installed != desired {
        if desired == 0 {
            apply_user_clear(view, va, pages)?;
        } else {
            apply_user_transfer(&[], view, va, pages, desired & GRANT_WRITE != 0)?;
        }
    }
    for i in 0..captures {
        let capture = CAPTURES.with(|rows| rows[i]);
        #[cfg(not(test))]
        let handle = crate::hcall::captured_object_dirty_handle(i);
        #[cfg(test)]
        let handle = 0;
        crate::write_epoch::record_capture(capture.proof, handle, true).map_err(|_| GrantError::Epoch)?;
    }
    // No USER runs between MEMORY and these infallible publications.
    let new_projection = if let Some((target, mapping)) = successor {
        let row = prepared_row(
            source,
            object.object_id,
            GRANT_SUBJECT_DOMAIN,
            target,
            g.rec.rights,
            mapping,
            POLICY_ID_NONE,
            ParentAction::Consume,
            frame,
        );
        let contract = u32::from_le_bytes(recipient.try_into().expect("admitted code recipient"));
        let id = publish_code_owner(row, contract);
        if needs_new_projection {
            let epoch_id = epoch_reservation.map_or(EPOCH_NONE, |epochs| {
                epochs.publish(|writer| writer.append(id, object.object_id, frame))
            });
            Some(Projection {
                grant_id: id,
                object_id: object.object_id,
                view_id: view,
                va,
                page_count: pages,
                mapping_rights: mapping,
                epoch_id,
            })
        } else {
            None
        }
    } else {
        consume_owner(source);
        object_table::publish_owned(
            object.object_id,
            recipient_form,
            recipient,
            BOUND_STATE_KEY_NONE,
            source,
            frame,
        );
        None
    };
    CAPTURES.with(|selected| {
        projections::publish(pid, |rows| {
            if let Some((index, grant)) = read_replacement {
                rows.reanchor_read(index, grant);
            }
            for capture in selected[..captures].iter().chain(&selected[read_only..]) {
                rows.remove(capture.projection);
            }
            if let Some(row) = new_projection {
                rows.append(row);
            }
        })
    });
    views::clean_object(pid, object.object_id);
    if let Some(proof) = convergence {
        proof.complete();
    }
    Ok(())
}

pub(super) fn prepared_row(
    parent: u32,
    object: u32,
    kind: u32,
    subject: u32,
    rights: u32,
    mapping: u32,
    policy: u32,
    action: ParentAction,
    frame: u32,
) -> GrantRow {
    GrantRow {
        rec: GrantRecordV1 {
            parent_grant_id: parent,
            object_id: object,
            subject_kind: kind,
            subject_id: subject,
            rights,
            status: GRANT_STATUS_ACTIVE,
            issued_by_frame_id: frame,
            policy_id: policy,
            parent_action: action as u32,
            reserved0: 0,
            reserved1: 0,
            reserved: 0,
        },
        mapping_rights: mapping,
    }
}

/// Publish an admitted unkeyed code recipient, shared by RETURN and TRANSFER.
/// Grant capacity, source and recipient are settled before this stopped-USER step.
pub(super) fn publish_code_owner(row: GrantRow, contract: u32) -> u32 {
    consume_owner(row.rec.parent_grant_id);
    object_table::publish_owned(
        row.rec.object_id,
        RECIPIENT_CONTRACT,
        &contract.to_le_bytes(),
        BOUND_STATE_KEY_NONE,
        row.rec.parent_grant_id,
        row.rec.issued_by_frame_id,
    );
    insert_prepared_grant(row, true, None)
}

#[derive(Clone, Copy)]
struct Publication {
    id: u32,
    row: GrantRow,
    va: u32,
    pages: u32,
}
impl Publication {
    const EMPTY: Self = Self {
        id: 0,
        row: GrantRow::EMPTY,
        va: 0,
        pages: 0,
    };
}
#[gkostd::link_section(".capacity_state")]
static CALL_PUBLICATIONS: SingleHartCell<[Publication; MAX_PROJECTIONS]> =
    SingleHartCell::new([Publication::EMPTY; MAX_PROJECTIONS]);
#[gkostd::link_section(".capacity_state")]
static CALL_OBJECT_RIGHTS: SingleHartCell<[u32; object_table::MAX_LIVE_OBJECTS]> =
    SingleHartCell::new([0; object_table::MAX_LIVE_OBJECTS]);

/// New child view: all existing domain authority and all staged arguments are
/// prepared together. Caller intervals have already closed at suspend_view.
pub(super) fn call(child_pid: u32) -> Result<(), GrantError> {
    let n = pending_count() as usize;
    if n == 0 {
        return Ok(());
    }
    let frame = resolve_child_frame(child_pid);
    if !is_assigned_frame_id(frame) || frame == FRAME_ID_ROOT {
        return Err(GrantError::View);
    }
    let domain = domain_subject_for_frame(frame).ok_or(GrantError::BadSlot)?;
    let view = current_user_view()?;
    let contract = crate::frame_table::record(frame)
        .ok_or(GrantError::BadSlot)?
        .contract_handle;
    let mut derived = 0;
    let mut borrowed = 0;
    let mut read_only = true;
    let mut changing = [0u32; MAX_GRANTS.div_ceil(32)];
    // Validate the entire candidate before any source is consumed.
    PENDING.with(|pending| -> Result<(), GrantError> {
        for (i, slot) in pending.slots[..n].iter().enumerate() {
            if slot.parent_grant == GRANT_ID_NONE {
                continue;
            }
            if slot.parent_action == ParentAction::Consume {
                let parent = read_grant(slot.parent_grant).ok_or(GrantError::NotFound)?;
                if parent.rec.status != GRANT_STATUS_ACTIVE {
                    return Err(GrantError::NotActive);
                }
                if slot.receiver != ReceiverScope::Domain {
                    return Err(GrantError::NotFullObject);
                }
                check_source(slot.parent_grant, &parent, Some(domain), frame)?;
                for j in 0..i {
                    let earlier = &pending.slots[j];
                    if earlier.parent_action == ParentAction::Consume && earlier.bound_state_key == slot.bound_state_key
                    {
                        return Err(GrantError::Conflict);
                    }
                }
            } else if grant_status(slot.parent_grant).ok_or(GrantError::NotFound)? != GRANT_STATUS_ACTIVE {
                return Err(GrantError::NotActive);
            }
            derived += 1;
            borrowed += usize::from(slot.receiver == ReceiverScope::Frame);
            read_only &= slot.parent_action == ParentAction::Keep
                && slot.receiver == ReceiverScope::Frame
                && slot.child_rights == GRANT_READ
                && slot.mapping_rights == GRANT_READ;
            if slot.parent_action != ParentAction::Keep {
                changing[slot.parent_grant as usize / 32] |= 1 << (slot.parent_grant % 32);
            }
        }
        Ok(())
    })?;
    if grant_count() as usize + derived > MAX_GRANTS || borrow_count() as usize + borrowed > MAX_BORROWS {
        return Err(GrantError::TooMany);
    }
    // A fresh frame has no authority of its own. With no natural domain
    // grants, an all-Keep/R call needs only the already-admitted arguments.
    // Custom policies are not bypassed: classification uses their final result.
    if read_only && !authority::has_subject(GRANT_SUBJECT_DOMAIN, domain) {
        return call_read_only(child_pid, frame, domain, view, n, derived);
    }
    #[cfg(test)]
    TEST_GENERAL_CALLS.with_mut(|count| *count += 1);
    // The general path additionally handles ownership, suspension, natural
    // authority and writable intervals. Its scratch is not touched by R calls.
    CALL_PUBLICATIONS.with_mut(|publications| {
        CALL_OBJECT_RIGHTS.with_mut(|object_rights| {
            let mut count = 0;
            let mut error = None;
            authority::for_subject(GRANT_SUBJECT_DOMAIN, domain, |id| {
                let row = TABLE.with(|t| t.rows[id as usize]);
                if row.rec.status != GRANT_STATUS_ACTIVE {
                    return;
                }
                // A source in a same-domain internal test can be consumed by this batch.
                if changing[id as usize / 32] & (1 << (id % 32)) != 0 {
                    return;
                }
                if count == MAX_PROJECTIONS {
                    error = Some(GrantError::TooMany);
                    return;
                }
                let obj = object_table::get(row.rec.object_id).expect("admitted object");
                publications[count] = Publication {
                    id,
                    row,
                    va: obj.arena.base,
                    pages: obj.arena.len / PAGE_SIZE,
                };
                count += 1;
            });
            if let Some(e) = error {
                return Err(e);
            }
            let first_child = count;
            let mut next = grant_count();
            for i in 0..n {
                let slot = read_pending(i);
                if slot.parent_grant == GRANT_ID_NONE {
                    continue;
                }
                if count == MAX_PROJECTIONS {
                    return Err(GrantError::TooMany);
                }
                let row = prepared_row(
                    slot.parent_grant,
                    slot.object_id,
                    slot.receiver as u32,
                    if slot.receiver == ReceiverScope::Domain {
                        domain
                    } else {
                        frame
                    },
                    slot.child_rights,
                    slot.mapping_rights,
                    slot.policy_id,
                    slot.parent_action,
                    slot.source_frame_id,
                );
                let obj = object_table::get(slot.object_id).ok_or(GrantError::UnknownObject)?;
                publications[count] = Publication {
                    id: next,
                    row,
                    va: obj.arena.base,
                    pages: obj.arena.len / PAGE_SIZE,
                };
                count += 1;
                next += 1;
            }
            let mut epochs = 0;
            let mut touched = [0u32; object_table::MAX_LIVE_OBJECTS.div_ceil(32)];
            let mut read_objects = [0u32; object_table::MAX_LIVE_OBJECTS.div_ceil(32)];
            let mut physical = 0;
            for p in &publications[..count] {
                epochs += usize::from(p.row.mapping_rights & GRANT_WRITE != 0);
                let object = p.row.rec.object_id as usize;
                let mask = 1 << (object % 32);
                if p.row.mapping_rights != GRANT_READ {
                    physical += 1;
                } else if read_objects[object / 32] & mask == 0 {
                    read_objects[object / 32] |= mask;
                    physical += 1;
                }
                if touched[object / 32] & mask == 0 {
                    // Also overwrites scratch left by an earlier rejected prepare.
                    object_rights[object] = p.row.mapping_rights;
                    touched[object / 32] |= mask;
                } else {
                    object_rights[object] |= p.row.mapping_rights;
                }
            }
            let evictions =
                projections::prepare_reclaim(physical, view, |id| changing[id as usize / 32] & (1 << (id % 32)) != 0)?;
            let epoch_reservation = crate::write_epoch::prepare_open_many(epochs).map_err(|_| GrantError::Epoch)?;
            let mut ops = 0;
            for p in &publications[..count] {
                let rights = core::mem::replace(&mut object_rights[p.row.rec.object_id as usize], 0);
                if rights == 0 {
                    continue;
                }
                #[cfg(not(test))]
                crate::hcall::stage_object_permission(ops, view, p.va, p.pages, rights);
                #[cfg(test)]
                apply_user_transfer(&[], view, p.va, p.pages, rights & GRANT_WRITE != 0)?;
                ops += 1;
            }
            #[cfg(not(test))]
            crate::hcall::commit_object_permissions(ops, 0).map_err(|_| GrantError::View)?;
            #[cfg(test)]
            let _ = ops;
            // All fallible work is finished. The batch remains unobservable until CONTEXT.
            projections::commit_reclaim(evictions);
            views::bind(child_pid, view, domain, frame);
            let mut prepared_child = first_child;
            let mut domain_objects = [0u32; object_table::MAX_LIVE_OBJECTS.div_ceil(32)];
            authority::publish(|index| {
                TABLE.with_mut(|table| {
                    PENDING.with_mut(|pending| {
                        BORROWS.with_mut(|borrows| {
                            let mut borrow_end = borrows.count as usize;
                            for slot in &mut pending.slots[..n] {
                                if slot.parent_grant == GRANT_ID_NONE {
                                    continue;
                                }
                                let publication = &publications[prepared_child];
                                let row = publication.row;
                                let child = publication.id;
                                prepared_child += 1;
                                let parent_family = if slot.parent_action == ParentAction::Consume {
                                    consume_owner_in(index, table, slot.parent_grant);
                                    object_table::publish_owned(
                                        slot.object_id,
                                        RECIPIENT_CONTRACT,
                                        &contract.to_le_bytes(),
                                        slot.bound_state_key,
                                        slot.parent_grant,
                                        slot.source_frame_id,
                                    );
                                    None
                                } else {
                                    if slot.parent_action == ParentAction::Suspend {
                                        // Read-only aliases may each request Suspend.
                                        // Remove this source's contribution only once.
                                        let parent = &mut table.rows[slot.parent_grant as usize];
                                        if parent.rec.status == GRANT_STATUS_ACTIVE {
                                            index.change(
                                                slot.parent_grant,
                                                GRANT_STATUS_ACTIVE,
                                                GRANT_STATUS_SUSPENDED,
                                                parent.mapping_rights,
                                                parent.rec.rights,
                                            );
                                            parent.rec.status = GRANT_STATUS_SUSPENDED;
                                            crate::write_epoch::invalidate_resume(slot.parent_grant);
                                            views::changed(
                                                parent.rec.subject_kind,
                                                parent.rec.subject_id,
                                                parent.rec.object_id,
                                            );
                                            bump_subject(parent.rec.subject_kind, parent.rec.subject_id)
                                                .expect("prepared suspension");
                                        }
                                    }
                                    Some(index.family(slot.parent_grant))
                                };
                                table.rows[child as usize] = row;
                                index.insert(child, &row.rec, row.mapping_rights, parent_family);
                                GRANT_CARRIES_OWNERSHIP
                                    .set(child as usize, u8::from(slot.receiver == ReceiverScope::Domain));
                                if slot.receiver == ReceiverScope::Domain {
                                    set_bound_state_key(child, slot.bound_state_key);
                                    domain_objects[slot.object_id as usize / 32] |= 1 << (slot.object_id % 32);
                                } else {
                                    borrows.rows[borrow_end] = Borrow {
                                        child_grant: child,
                                        parent_grant: slot.parent_grant,
                                        action: slot.parent_action,
                                        child_frame: frame,
                                    };
                                    borrow_end += 1;
                                }
                                slot.child_grant = child;
                            }
                            borrows.count = borrow_end as u32;
                            table.count = next;
                        })
                    })
                })
            });
            if borrowed != 0 {
                // This frame is fresh and its complete mapping was just
                // installed. No other view can carry this new FrameID.
                bump_subject(GRANT_SUBJECT_FRAME, frame).expect("admitted child frame");
            }
            if derived != borrowed {
                bump_subject(GRANT_SUBJECT_DOMAIN, domain).expect("admitted child domain");
                for (word, &bits) in domain_objects.iter().enumerate() {
                    let mut remaining = bits;
                    while remaining != 0 {
                        let bit = remaining.trailing_zeros();
                        views::changed(GRANT_SUBJECT_DOMAIN, domain, word as u32 * 32 + bit);
                        remaining &= remaining - 1;
                    }
                }
            }
            epoch_reservation.publish(|writer| {
                projections::publish(child_pid, |rows| {
                    for p in &publications[..count] {
                        if p.row.mapping_rights == GRANT_READ {
                            let object = p.row.rec.object_id as usize;
                            let mask = 1 << (object % 32);
                            if read_objects[object / 32] & mask == 0 {
                                continue;
                            }
                            read_objects[object / 32] &= !mask;
                        }
                        let epoch_id = if p.row.mapping_rights & GRANT_WRITE != 0 {
                            writer.append(p.id, p.row.rec.object_id, frame)
                        } else {
                            EPOCH_NONE
                        };
                        rows.append(Projection {
                            grant_id: p.id,
                            object_id: p.row.rec.object_id,
                            view_id: view,
                            va: p.va,
                            page_count: p.pages,
                            mapping_rights: p.row.mapping_rights,
                            epoch_id,
                        });
                    }
                })
            });
            views::clean(child_pid);
            write_view_stamp(child_pid, current_wanted_stamp());
            Ok(())
        })
    })
}

#[cfg(test)]
pub(super) static TEST_READ_ONLY_CALLS: SingleHartCell<u32> = SingleHartCell::new(0);
#[cfg(test)]
pub(super) static TEST_GENERAL_CALLS: SingleHartCell<u32> = SingleHartCell::new(0);

/// Common read-only commit: no full Grant publication copies, rights union,
/// ownership processing, epoch reservation or parent mutation. It still keeps
/// every alias as a separate Grant/Borrow with its original family, but only
/// one R-only projection per object on the fresh view.
fn call_read_only(pid: u32, frame: u32, domain: u32, view: u32, n: usize, derived: usize) -> Result<(), GrantError> {
    PENDING.with_mut(|pending| {
        let mut seen = [0u32; object_table::MAX_LIVE_OBJECTS.div_ceil(32)];
        let mut ops = 0;
        for slot in &pending.slots[..n] {
            if slot.parent_grant == GRANT_ID_NONE {
                continue;
            }
            let object = slot.object_id as usize;
            let mask = 1 << (object % 32);
            if seen[object / 32] & mask != 0 {
                continue;
            }
            seen[object / 32] |= mask;
            let arena = object_table::live_arena(slot.object_id).ok_or(GrantError::UnknownObject)?;
            #[cfg(not(test))]
            crate::hcall::stage_object_permission(ops, view, arena.base, arena.len / PAGE_SIZE, GRANT_READ);
            #[cfg(test)]
            let _ = arena;
            ops += 1;
        }
        let evictions = projections::prepare_reclaim(ops, view, |_| false)?;
        #[cfg(test)]
        for (word, &bits) in seen.iter().enumerate() {
            let mut remaining = bits;
            while remaining != 0 {
                let object = word as u32 * 32 + remaining.trailing_zeros();
                let arena = object_table::live_arena(object).expect("admitted object");
                apply_user_transfer(&[], view, arena.base, arena.len / PAGE_SIZE, false)?;
                remaining &= remaining - 1;
            }
        }
        #[cfg(not(test))]
        crate::hcall::commit_object_permissions(ops, 0).map_err(|_| GrantError::View)?;
        #[cfg(test)]
        let _ = ops;
        projections::commit_reclaim(evictions);
        views::bind(pid, view, domain, frame);
        authority::publish(|index| {
            TABLE.with_mut(|table| {
                BORROWS.with_mut(|borrows| {
                    projections::publish(pid, |rows| {
                        let mut next = table.count;
                        let mut borrow_end = borrows.count as usize;
                        for slot in &mut pending.slots[..n] {
                            if slot.parent_grant == GRANT_ID_NONE {
                                continue;
                            }
                            let row = prepared_row(
                                slot.parent_grant,
                                slot.object_id,
                                GRANT_SUBJECT_FRAME,
                                frame,
                                GRANT_READ,
                                GRANT_READ,
                                slot.policy_id,
                                ParentAction::Keep,
                                slot.source_frame_id,
                            );
                            table.rows[next as usize] = row;
                            index.insert(next, &row.rec, GRANT_READ, Some(index.family(slot.parent_grant)));
                            GRANT_CARRIES_OWNERSHIP.set(next as usize, 0);
                            borrows.rows[borrow_end] = Borrow {
                                child_grant: next,
                                parent_grant: slot.parent_grant,
                                action: ParentAction::Keep,
                                child_frame: frame,
                            };
                            let object = slot.object_id as usize;
                            let mask = 1 << (object % 32);
                            if seen[object / 32] & mask != 0 {
                                seen[object / 32] &= !mask;
                                let arena = object_table::live_arena(slot.object_id).expect("admitted object");
                                rows.append(Projection {
                                    grant_id: next,
                                    object_id: slot.object_id,
                                    view_id: view,
                                    va: arena.base,
                                    page_count: arena.len / PAGE_SIZE,
                                    mapping_rights: GRANT_READ,
                                    epoch_id: EPOCH_NONE,
                                });
                            }
                            slot.child_grant = next;
                            next += 1;
                            borrow_end += 1;
                        }
                        table.count = next;
                        borrows.count = borrow_end as u32;
                    });
                })
            })
        });
        if derived != 0 {
            bump_subject(GRANT_SUBJECT_FRAME, frame).expect("admitted child frame");
        }
        views::clean(pid);
        write_view_stamp(pid, current_wanted_stamp());
        #[cfg(test)]
        TEST_READ_ONLY_CALLS.with_mut(|count| *count += 1);
        Ok(())
    })
}

pub(super) fn install_prepared_projection(
    id: u32,
    object_id: u32,
    mapping_rights: u32,
    view: u32,
    va: u32,
    pages: u32,
    frame: u32,
    pid: u32,
    writer: &mut crate::write_epoch::EpochAppender<'_>,
) {
    let index = alloc_proj().expect("reserved projection");
    let epoch_id = if mapping_rights & GRANT_WRITE != 0 {
        writer.append(id, object_id, frame)
    } else {
        EPOCH_NONE
    };
    insert_proj_row(
        index,
        Projection {
            grant_id: id,
            object_id,
            view_id: view,
            va,
            page_count: pages,
            mapping_rights,
            epoch_id,
        },
        pid,
    );
}
