//! Checked object adapter for the statically registered basic Coin services.
//! No serialized UID is accepted as authority without a live current-frame Grant.
#[cfg(feature = "coin-host")]
mod host;
pub(crate) mod services;

use kernel_abi::{
    gate::STATUS_EPERM,
    selected_suite::coin::{CoinEnvironmentV1, transaction_uid},
    wire::ledger::TxExecutionInputV1,
};

static ENVIRONMENT: gkostd::cell::SingleHartCell<Option<CoinEnvironmentV1>> = gkostd::cell::SingleHartCell::new(None);
static OWNER_FACTS: gkostd::cell::SingleHartCell<[Option<kernel_abi::selected_suite::coin::ObjectOwnerFactV1>; 20]> =
    gkostd::cell::SingleHartCell::new([None; 20]);

static CONTEXT: gkostd::cell::SingleHartCell<Option<kernel_abi::selected_suite::coin::TransactionContextV1>> =
    gkostd::cell::SingleHartCell::new(None);

/// Copy only authenticated transaction input; never consult a USER-built context.
#[inline(never)]
pub(crate) fn begin_transaction(input: TxExecutionInputV1<'_>) {
    services::reset();
    let environment = input.environment();
    let identity_bytes = input.tx_identity();
    let context = identity_bytes
        .get(..kernel_abi::selected_suite::coin::TransactionContextV1::BYTE_LEN)
        .and_then(kernel_abi::selected_suite::coin::TransactionContextV1::decode);
    OWNER_FACTS.with_mut(|facts| {
        *facts = [None; 20];
        if let Some(tail) = identity_bytes.get(96..) {
            if tail.len() < 4 {
                return;
            }
            let count = u32::from_le_bytes(tail[..4].try_into().unwrap()) as usize;
            if count > 20 || tail.len() != 4 + 20 * count {
                return;
            }
            for bytes in tail[4..].chunks_exact(20) {
                if let Some(fact) = kernel_abi::selected_suite::coin::ObjectOwnerFactV1::decode(bytes) {
                    if (fact.object_import_ref as usize) < 20 {
                        facts[fact.object_import_ref as usize] = Some(fact);
                    }
                }
            }
        }
    });
    CONTEXT.with_mut(|slot| *slot = context);
    let identity = context
        .map(|context| context.transaction_id.to_le_bytes())
        .or_else(|| input.tx_identity().try_into().ok());
    let frozen = match (input.sender().try_into(), identity) {
        (Ok(sender), Some(identity)) => Some(CoinEnvironmentV1 {
            sender,
            epoch: environment.epoch(),
            timestamp: environment.timestamp(),
            transaction_identity: u64::from_le_bytes(identity),
            ids_created: 0,
        }),
        _ => None,
    };
    ENVIRONMENT.with_mut(|slot| *slot = frozen);
}

#[derive(Clone, Copy)]
pub(crate) struct BoundCoinObject {
    grant: u32,
    object: crate::object_table::LiveObject,
}

/// Resolve an already-authorized current-frame Grant, without Coin UID lookup
/// or creating an owner loan. No caller pointer or caller identity is trusted.
pub(crate) fn borrow_grant(
    grant: u32,
    writable: bool,
    creator: u32,
) -> txplane_coin::Result<(
    BoundCoinObject,
    kernel_abi::selected_suite::context::object_services::BorrowedObjectV1,
)> {
    let frame = crate::object_table::current_source_frame();
    let id = crate::grant::return_object_for_frame(grant, frame).map_err(authority)?;
    let row = crate::grant::record(grant).ok_or(txplane_coin::AUTHORITY)?;
    let object = crate::object_table::get(id).ok_or(txplane_coin::AUTHORITY)?;
    if object.is_deleted()
        || row.rights & kernel_abi::gate::GRANT_READ == 0
        || (writable
            && (row.rights & kernel_abi::gate::GRANT_WRITE == 0
                || !crate::grant::mapping_rights(grant).is_some_and(|m| m & kernel_abi::gate::GRANT_WRITE != 0)))
    {
        return Err(txplane_coin::AUTHORITY);
    }
    Ok((
        BoundCoinObject { grant, object },
        kernel_abi::selected_suite::context::object_services::BorrowedObjectV1 {
            handle: grant,
            object_id: id,
            object_type: object.object_type_id,
            address: object.arena.base,
            byte_len: object.logical_length,
            frame,
            contract: creator,
        },
    ))
}

/// Common controlled writeback for FUNCTION placements. Authorization was
/// resolved by borrow_grant; the normal WriteEpoch and Effect exit remain live.
#[cfg(any(feature = "e07-function-builtin", feature = "e07-function-host"))]
pub(crate) fn function_write(object: BoundCoinObject, offset: u32, bytes: &[u8]) -> txplane_coin::Result<()> {
    write(object, offset, bytes).map_err(authority)
}

#[cfg(test)]
mod function_borrow_tests {
    use super::*;
    #[test]
    fn borrowed_ranges_require_live_current_frame_read_and_write_authority() {
        crate::object_table::reset_for_test();
        let id = crate::object_table::seed_imported_for_test(64);
        let grant = crate::grant::mint_imported_root(id, kernel_abi::gate::GRANT_READ).unwrap();
        let (_, range) = borrow_grant(grant, false, 1).unwrap();
        assert_eq!(range.object_id, id);
        assert_eq!(range.byte_len, 64);
        assert_eq!(range.address, 0xf8000000);
        assert!(matches!(borrow_grant(grant, true, 1), Err(txplane_coin::AUTHORITY)));
        assert!(matches!(borrow_grant(u32::MAX, false, 1), Err(txplane_coin::AUTHORITY)));
        crate::grant::revoke_for_test(grant);
        assert!(matches!(borrow_grant(grant, false, 1), Err(txplane_coin::AUTHORITY)));
        let id = crate::object_table::seed_imported_rw_for_test(16);
        let grant =
            crate::grant::mint_imported_root(id, kernel_abi::gate::GRANT_READ | kernel_abi::gate::GRANT_WRITE).unwrap();
        assert_eq!(borrow_grant(grant, true, 1).unwrap().1.byte_len, 16);
        crate::object_table::reset_for_test();
    }
}

#[inline(never)]
pub(crate) fn owner_fact(object: u32) -> Option<kernel_abi::selected_suite::coin::ObjectOwnerFactV1> {
    OWNER_FACTS.with(|facts| facts.get(object as usize).copied().flatten())
}
/// Only the UID is supplied by the caller. The common unique match carries the
/// selected Grant out of loan establishment. Aliases retain Grant-table order.
enum UidMatches {
    None,
    One { object: u32, grant: Option<u32> },
    Multiple,
}

#[inline(never)]
fn establish_owner_loan(uid: &[u8; 32], kind: u32, frame: u32) -> Result<UidMatches, i32> {
    establish_owner_loan_depth(uid, kind, frame, 0)
}

#[inline(never)]
fn establish_owner_loan_depth(uid: &[u8; 32], kind: u32, frame: u32, depth: u32) -> Result<UidMatches, i32> {
    if depth >= 8 {
        return Err(STATUS_EPERM);
    }
    let mut matches = UidMatches::None;
    for id in 0..crate::object_table::count() {
        let object = crate::object_table::get(id).ok_or(STATUS_EPERM)?;
        if object.is_deleted() || object.logical_length < 32 || (kind != 0 && object.object_type_id != kind) {
            continue;
        }
        let mut candidate_uid = [0; 32];
        gkostd::mm::guest::copy_in(object.arena.base, &mut candidate_uid).map_err(|_| STATUS_EPERM)?;
        if &candidate_uid == uid {
            let grant = establish_object_loan(id, &object, frame, depth)?;
            matches = match matches {
                UidMatches::None => UidMatches::One { object: id, grant },
                _ => UidMatches::Multiple,
            };
        }
    }
    Ok(matches)
}

fn establish_object_loan(
    id: u32,
    object: &crate::object_table::LiveObject,
    frame: u32,
    depth: u32,
) -> Result<Option<u32>, i32> {
    let fact = owner_fact(id);
    let parent = crate::object_table::parent_object(id)
        .or_else(|| fact.filter(|f| f.kind == 9).map(|f| f.initial_version as u32));
    if let Some(parent_id) = parent {
        let parent = crate::object_table::get(parent_id).ok_or(STATUS_EPERM)?;
        if parent.is_deleted() || parent.logical_length < 32 || parent_id == id {
            return Err(STATUS_EPERM);
        }
        let mut parent_uid = [0; 32];
        gkostd::mm::guest::copy_in(parent.arena.base, &mut parent_uid).map_err(|_| STATUS_EPERM)?;
        let parent_grant = match establish_owner_loan_depth(&parent_uid, parent.object_type_id, frame, depth + 1)? {
            UidMatches::One { object, grant } if object == parent_id => grant,
            _ => crate::grant::first_service_grant(parent_id, frame),
        }
        .ok_or(STATUS_EPERM)?;
        let rights = crate::grant::record(parent_grant).ok_or(STATUS_EPERM)?.rights & fact.map_or(3, |f| f.rights) & 3;
        if let Some(grant) = crate::grant::first_service_grant(id, frame) {
            let clipped = rights & crate::grant::record(grant).ok_or(STATUS_EPERM)?.rights;
            crate::grant::attenuate_service_frame_grant(grant, clipped, clipped & 2 != 0).map_err(|_| STATUS_EPERM)?;
            return Ok(Some(grant));
        }
        return crate::grant::mint_service_frame_grant(id, rights, rights & 2 != 0)
            .map(Some)
            .map_err(|_| STATUS_EPERM);
    }

    let existing = crate::grant::first_service_grant(id, frame);
    let (rights, owned) = match object.disposition {
        crate::object_table::ObjectDisposition::Owned { recipient_form: 4, .. } => (3, false),
        crate::object_table::ObjectDisposition::Owned { recipient_form: 5, .. } => (1, false),
        crate::object_table::ObjectDisposition::Unchanged => {
            let Some(fact) = fact else {
                return Ok(existing);
            };
            if matches!(fact.kind, 7 | 8) && frame != kernel_abi::gate::FRAME_ID_ROOT {
                return Ok(existing);
            }
            if fact.kind == 6 {
                let current = crate::frame_table::record(frame).ok_or(STATUS_EPERM)?.contract_handle;
                if crate::contract_table::domain_id_for_contract(current)
                    != crate::contract_table::domain_id_for_contract(fact.initial_version as u32)
                {
                    return Ok(existing);
                }
            }
            (fact.rights, matches!(fact.kind, 6 | 7))
        }
        _ => return Ok(existing),
    };
    if existing.is_some() {
        return Ok(existing);
    }
    if crate::grant::service_loan_conflicts(id, rights) {
        return Err(STATUS_EPERM);
    }
    crate::grant::mint_service_frame_grant(id, rights, owned)
        .map(Some)
        .map_err(|_| STATUS_EPERM)
}

// Multiple objects sharing a UID must all finish loan establishment before
// choosing the first usable Grant. A later, stronger alias must not win.
fn first_uid_alias(uid: &[u8; 32], kind: u32, frame: u32) -> Result<BoundCoinObject, i32> {
    for gid in 0..crate::grant::count() {
        let Ok(oid) = crate::grant::return_object_for_frame(gid, frame) else {
            continue;
        };
        let Some(object) = crate::object_table::get(oid) else {
            continue;
        };
        if (kind != 0 && object.object_type_id != kind) || object.logical_length < 32 {
            continue;
        }
        let mut identity = [0; 32];
        if gkostd::mm::guest::copy_in(object.arena.base, &mut identity).is_err() {
            return Err(STATUS_EPERM);
        }
        if &identity != uid {
            continue;
        }
        return Ok(BoundCoinObject { grant: gid, object });
    }
    Err(STATUS_EPERM)
}

#[inline(never)]
fn resolve_access(uid: &[u8; 32], kind: u32, consume: bool, writable: bool) -> Result<BoundCoinObject, i32> {
    let frame = crate::object_table::current_source_frame();
    let bound = match establish_owner_loan(uid, kind, frame)? {
        UidMatches::One {
            object,
            grant: Some(grant),
        } => BoundCoinObject {
            grant,
            object: crate::object_table::get(object).ok_or(STATUS_EPERM)?,
        },
        UidMatches::Multiple => first_uid_alias(uid, kind, frame)?,
        _ => return Err(STATUS_EPERM),
    };
    let grant = crate::grant::record(bound.grant).ok_or(STATUS_EPERM)?;
    if (writable && grant.rights & kernel_abi::gate::GRANT_WRITE == 0)
        || (consume && !crate::grant::carries_ownership(bound.grant))
    {
        return Err(STATUS_EPERM);
    }
    // Qualify Kernel direct writes once, when binding this object handle.
    // Concrete-object L/ownership above remains mandatory. All admitted
    // semantic providers share this domain, builtin or independent.
    if writable && !crate::policy::type_authority::kernel_type(bound.object.object_type_id) {
        return Err(STATUS_EPERM);
    }
    Ok(bound)
}

#[inline(never)]
fn write(object: BoundCoinObject, offset: u32, bytes: &[u8]) -> Result<(), i32> {
    if offset
        .checked_add(bytes.len() as u32)
        .is_none_or(|end| end > object.object.logical_length)
    {
        return Err(kernel_abi::gate::STATUS_EINVAL);
    }
    let epoch = crate::write_epoch::open(
        object.grant,
        object.object.object_id,
        crate::object_table::current_source_frame(),
    )
    .map_err(|_| STATUS_EPERM)?;
    gkostd::mm::guest::copy_out(object.object.arena.base + offset, bytes).map_err(|_| STATUS_EPERM)?;
    crate::write_epoch::close(epoch).map_err(|_| STATUS_EPERM)
}
#[inline(never)]
fn fresh() -> Result<[u8; 32], i32> {
    ENVIRONMENT.with_mut(|slot| {
        let env = slot.as_mut().ok_or(STATUS_EPERM)?;
        env.ids_created = env
            .ids_created
            .checked_add(1)
            .filter(|n| *n <= 64)
            .ok_or(STATUS_EPERM)?;
        Ok(transaction_uid(env.transaction_identity, env.ids_created))
    })
}

use kernel_abi::selected_suite::coin::{CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE, basic};
use txplane_coin::{Access, Error, Object, Objects, Registration};

const REQUEST_CAPACITY: usize = 4 + kernel_abi::selected_suite::coin::MAX_METADATA_BYTES;
static REQUEST: gkostd::cell::PinnedBuffer<[u8; REQUEST_CAPACITY]> =
    gkostd::cell::PinnedBuffer::new([0; REQUEST_CAPACITY]);

pub(crate) fn dispatch(view: &crate::softtrap::SoftTrapView, id: u32) -> i32 {
    use kernel_abi::gate::STATUS_EINVAL;

    use crate::kcall::wire::InputBuf;
    if (basic::Service::from_kcall(id).is_none() && !kernel_abi::selected_suite::context::services::is_service(id))
        || basic::Service::from_kcall(id).is_some_and(|service| view.a1 as usize > service.max_request_bytes())
        || view.a1 as usize > REQUEST_CAPACITY
        || (view.a0 == 0) != (view.a1 == 0)
        || (view.a2 == 0) != (view.a3 == 0)
        || (view.a1 != 0 && InputBuf::open(view.a0, view.a1).is_err())
        || (view.a3 != 0 && InputBuf::open(view.a2, view.a3).is_err())
    {
        return STATUS_EINVAL;
    }
    if kernel_abi::selected_suite::context::services::is_service(id) {
        return dispatch_context(view, id);
    }
    let result: txplane_coin::Result<i32> = REQUEST.with_mut(|buffer| {
        let n = view.a1 as usize;
        gkostd::mm::guest::copy_in(view.a0, &mut buffer[..n]).map_err(|_| txplane_coin::INVALID)?;
        let request = basic::Request::decode(id, &buffer[..n]).ok_or(txplane_coin::INVALID)?;
        #[cfg(any(feature = "coin-host", feature = "coin-builtin"))]
        let mut objects = KernelObjects::CallerTrap {
            pid: crate::pmp::current_active_pid(),
            pc: view.trap_pc,
        };
        #[cfg(feature = "coin-host")]
        {
            host::execute(&mut objects, request, view.a3)
                .map(|(output, length)| crate::kcall::wire::write_out_slice(view.a2, view.a3, &output[..length]))
        }
        #[cfg(feature = "coin-module")]
        {
            let _ = request;
            Err(txplane_coin::INVALID)
        }
        #[cfg(feature = "coin-builtin")]
        {
            txplane_coin::execute(&mut objects, request, view.a3 as usize).map(|result| {
                // The request has been consumed before writing the result;
                // overlapping caller input/output retains its old semantics.
                crate::kcall::wire::write_out_slice(view.a2, view.a3, result.as_bytes())
            })
        }
    });
    match result {
        Ok(status) => status,
        Err(error) => crate::gate_error::terminate_function_semantic_error(error.0, view.trap_pc),
    }
}

fn authority<T>(_: T) -> Error {
    txplane_coin::AUTHORITY
}
enum KernelObjects {
    #[cfg(any(feature = "coin-host", feature = "coin-builtin"))]
    CallerTrap {
        pid: u32,
        pc: u32,
    },
    ResolvedCreator(u32),
}
impl KernelObjects {
    /// Resolve the original trap once, even when Register creates three objects.
    fn creator(&mut self) -> u32 {
        match *self {
            Self::ResolvedCreator(handle) => handle,
            #[cfg(any(feature = "coin-host", feature = "coin-builtin"))]
            Self::CallerTrap { pid, pc } => {
                let handle = crate::contract_table::caller_contract_handle_for_trap(pid, pc);
                *self = Self::ResolvedCreator(handle);
                handle
            }
        }
    }
}
impl Objects for KernelObjects {
    type Handle = BoundCoinObject;
    fn sender(&self) -> txplane_coin::Result<[u8; 32]> {
        ENVIRONMENT.with(|slot| slot.map(|env| env.sender).ok_or(txplane_coin::AUTHORITY))
    }
    fn registration(&mut self) -> txplane_coin::Result<Option<Registration>> {
        let mut found = None;
        for index in 0..crate::object_table::count() {
            let object = crate::object_table::get(index).ok_or(txplane_coin::AUTHORITY)?;
            if object.object_type_id != CURRENCY_REGISTRY_TYPE || object.is_deleted() {
                continue;
            }
            if found.is_some() || object.logical_length != 162 {
                return Err(txplane_coin::INVALID);
            }
            // Only these registry fields participate in Coin authority.
            // The object plane has already established its type and length.
            if gkostd::mm::guest::read_u8(object.arena.base + 160) != 0
                || gkostd::mm::guest::read_u8(object.arena.base + 161) != 0
            {
                return Err(txplane_coin::INVALID);
            }
            let mut treasury = [0; 32];
            let mut metadata = [0; 32];
            gkostd::mm::guest::copy_in(object.arena.base + 32, &mut treasury).map_err(authority)?;
            gkostd::mm::guest::copy_in(object.arena.base + 64, &mut metadata).map_err(authority)?;
            found = Some(Registration { treasury, metadata });
        }
        Ok(found)
    }
    fn resolve(&mut self, uid: basic::Uid, access: Access) -> txplane_coin::Result<Object<BoundCoinObject>> {
        let object = resolve_access(&uid, 0, access == Access::Consume, access != Access::Read).map_err(authority)?;
        let mut record = [0; 40];
        let n = (object.object.logical_length as usize).min(40);
        gkostd::mm::guest::copy_in(object.object.arena.base, &mut record[..n]).map_err(authority)?;
        Ok(Object {
            object_type: object.object.object_type_id,
            logical_length: object.object.logical_length,
            record,
            handle: object,
        })
    }
    fn bind(&mut self, uid: basic::Uid, kind: u32) -> txplane_coin::Result<[u8; 24]> {
        let object = resolve_access(&uid, kind, false, false).map_err(authority)?;
        crate::grant::publish_grant_projection(object.grant).map_err(|_| txplane_coin::AUTHORITY)?;
        Ok(crate::grant::encode_view(object.grant)
            .map_err(|_| txplane_coin::AUTHORITY)?
            .to_le_bytes())
    }
    fn fresh_uid(&mut self) -> txplane_coin::Result<basic::Uid> {
        fresh().map_err(authority)
    }
    fn create(&mut self, kind: u32, uid: basic::Uid, body: &[u8]) -> txplane_coin::Result<()> {
        if !matches!(
            kind,
            TX_COIN_TYPE | TREASURY_TYPE | METADATA_TYPE | CURRENCY_REGISTRY_TYPE
        ) {
            return Err(txplane_coin::INVALID);
        }
        let length = 32u32.checked_add(body.len() as u32).ok_or(txplane_coin::INVALID)?;
        let frame = crate::object_table::current_source_frame();
        let id = crate::object_table::create_coin_object(kind, length, frame, self.creator())
            .map_err(|_| Error(kernel_abi::selected_suite::coin::COIN_ERROR_CAPACITY))?;
        let object = crate::object_table::get(id).ok_or(txplane_coin::AUTHORITY)?;
        // The existing object create path tracks the entire initialized object
        // as CREATE. Updates below retain their normal WriteEpoch evidence.
        gkostd::mm::guest::copy_out(object.arena.base, &uid).map_err(authority)?;
        gkostd::mm::guest::copy_out(object.arena.base + 32, body).map_err(authority)
    }
    fn write(&mut self, object: BoundCoinObject, offset: u32, bytes: &[u8]) -> txplane_coin::Result<()> {
        write(object, offset, bytes).map_err(authority)
    }
    fn delete(&mut self, object: BoundCoinObject) -> txplane_coin::Result<()> {
        crate::grant::delete_object_by_grant(object.grant).map_err(|_| txplane_coin::AUTHORITY)
    }
    fn transfer(&mut self, object: BoundCoinObject, recipient: [u8; 32]) -> txplane_coin::Result<()> {
        crate::grant::transfer_object(object.grant, kernel_abi::gate::RECIPIENT_ADDRESS, &recipient)
            .map_err(|_| txplane_coin::AUTHORITY)
    }
}

fn dispatch_context(view: &crate::softtrap::SoftTrapView, id: u32) -> i32 {
    use kernel_abi::selected_suite::context::services;
    let invalid = kernel_abi::gate::STATUS_EINVAL;
    if id != services::FRAMEWORK_OBJECT && view.a1 != 0 {
        return invalid;
    }
    match id {
        services::ENVIRONMENT => ENVIRONMENT.with(|slot| match *slot {
            Some(env) => crate::kcall::wire::write_out_slice(view.a2, view.a3, &env.to_le_bytes()),
            None => STATUS_EPERM,
        }),
        services::TRANSACTION => CONTEXT.with(|slot| match *slot {
            Some(context) => crate::kcall::wire::write_out_slice(view.a2, view.a3, &context.encode()),
            None => STATUS_EPERM,
        }),
        services::FRESH_UID => {
            if view.a3 < 32 {
                return invalid;
            }
            match fresh() {
                Ok(uid) => crate::kcall::wire::write_out_slice(view.a2, view.a3, &uid),
                Err(code) => code,
            }
        }
        services::FRAMEWORK_OBJECT => {
            if view.a1 != 4 {
                return invalid;
            }
            let mut bytes = [0; 4];
            if gkostd::mm::guest::copy_in(view.a0, &mut bytes).is_err() {
                return invalid;
            }
            let kind = u32::from_le_bytes(bytes);
            if !matches!(kind, METADATA_TYPE | CURRENCY_REGISTRY_TYPE) {
                return STATUS_EPERM;
            }
            for id in 0..crate::object_table::count() {
                let Some(object) = crate::object_table::get(id) else {
                    return STATUS_EPERM;
                };
                if object.object_type_id == kind && !object.is_deleted() {
                    let mut uid = [0; 32];
                    if gkostd::mm::guest::copy_in(object.arena.base, &mut uid).is_err() {
                        return STATUS_EPERM;
                    }
                    return crate::kcall::wire::write_out_slice(view.a2, view.a3, &uid);
                }
            }
            STATUS_EPERM
        }
        _ => invalid,
    }
}
