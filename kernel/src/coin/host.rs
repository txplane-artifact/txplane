//! Snapshot/plan bridge. Coin business executes once, in native Host code.
use kernel_abi::selected_suite::coin::{
    basic::{Request, Service},
    bridge as wire,
};

use super::*;
static INPUT: gkostd::cell::PinnedBuffer<[u8; wire::MAX_PACKET]> =
    gkostd::cell::PinnedBuffer::new([0; wire::MAX_PACKET]);
static RESPONSE: gkostd::cell::PinnedBuffer<[u8; wire::MAX_PACKET]> =
    gkostd::cell::PinnedBuffer::new([0; wire::MAX_PACKET]);
fn broken() -> ! {
    crate::gate_error::terminate_internal(
        crate::gate_error::exit::EXECUTION_PROFILE,
        "txplane: invalid native Coin bridge result\n",
    )
}
fn mode(access: Access) -> u32 {
    match access {
        Access::Read => 1,
        Access::Write => 2,
        Access::Consume => 3,
    }
}
// These three operations only use their explicitly supplied Coin objects.
// Keep registration material/error ordering unchanged for the other services.
fn registration_snapshot(
    request: Request<'_>,
    query: impl FnOnce() -> txplane_coin::Result<Option<txplane_coin::Registration>>,
) -> txplane_coin::Result<Option<txplane_coin::Registration>> {
    if matches!(
        request,
        Request::Transfer { .. } | Request::Split { .. } | Request::Join { .. }
    ) {
        Ok(None)
    } else {
        query()
    }
}
pub(super) fn execute(
    objects: &mut KernelObjects,
    request: Request<'_>,
    capacity: u32,
) -> txplane_coin::Result<([u8; 80], usize)> {
    let mut context = ENVIRONMENT.with(|slot| match *slot {
        Some(env) => wire::Context {
            sender: env.sender,
            sender_error: 0,
            registration_error: 0,
            registered: false,
            treasury: [0; 32],
            metadata: [0; 32],
            identity: env.transaction_identity,
            ids_created: env.ids_created,
        },
        None => wire::Context {
            sender: [0; 32],
            sender_error: txplane_coin::AUTHORITY.0,
            registration_error: 0,
            registered: false,
            treasury: [0; 32],
            metadata: [0; 32],
            identity: 0,
            ids_created: 64,
        },
    });
    match registration_snapshot(request, || objects.registration()) {
        Ok(Some(registration)) => {
            context.registered = true;
            context.treasury = registration.treasury;
            context.metadata = registration.metadata;
        }
        Ok(None) => {}
        Err(error) => context.registration_error = error.0,
    }
    let mut materials = [wire::Material::EMPTY; 2];
    let mut handles = [None; 2];
    let mut count = 0usize;
    let mut snapshot = |uid, access| {
        let index = count;
        count += 1;
        materials[index].uid = uid;
        materials[index].access = mode(access);
        match objects.resolve(uid, access) {
            Ok(object) => {
                materials[index].object_type = object.object_type;
                materials[index].logical_length = object.logical_length;
                materials[index].record = object.record;
                handles[index] = Some(object.handle);
            }
            Err(error) => materials[index].error = error.0,
        }
    };
    match request {
        Request::Bind { uid, .. } | Request::Amount { uid, .. } => snapshot(uid, Access::Read),
        Request::Mint { treasury, .. } => snapshot(treasury, Access::Write),
        Request::Split { coin, .. } => snapshot(coin, Access::Write),
        Request::Join { target, source } => {
            snapshot(target, Access::Write);
            snapshot(source, Access::Consume);
        }
        Request::Burn { treasury, coin } => {
            snapshot(treasury, Access::Write);
            snapshot(coin, Access::Consume);
        }
        Request::Transfer { coin, .. } | Request::DestroyZero { coin } => snapshot(coin, Access::Consume),
        Request::Register { .. } | Request::Zero => {}
    }
    let length = INPUT
        .with_mut(|bytes| wire::encode_input(bytes, context, request, capacity, &materials[..count]))
        .unwrap_or_else(|| broken());
    let (status, length) = gkostd::hcall::invoke_buffers(
        gkostd::hcall::Operation::COIN_NATIVE,
        &INPUT,
        length as u32,
        &RESPONSE,
        wire::MAX_PACKET as u32,
    );
    if status != kernel_abi::gate::HCALL_OK || length as usize > wire::MAX_PACKET {
        broken();
    }
    RESPONSE.with(|bytes| {
        let plan = wire::Plan::decode(&bytes[..length as usize]).unwrap_or_else(|| broken());
        if plan.error != 0 {
            if !matches!(
                plan.error,
                kernel_abi::selected_suite::coin::COIN_ERROR_INVALID
                    | kernel_abi::selected_suite::coin::COIN_ERROR_AUTHORITY
                    | kernel_abi::selected_suite::coin::COIN_ERROR_CAPACITY
                    | kernel_abi::selected_suite::coin::COIN_ERROR_SUPPLY
                    | kernel_abi::selected_suite::coin::COIN_ERROR_REGISTERED
            ) {
                broken();
            }
            return Err(Error(plan.error));
        }
        if plan.output.len() != request.service().result_bytes() || plan.output.len() > capacity as usize {
            broken();
        }
        let expected: &[u32] = match request.service() {
            Service::Register => &[
                wire::FRESH,
                wire::FRESH,
                wire::FRESH,
                wire::CREATE,
                wire::CREATE,
                wire::CREATE,
            ],
            Service::Mint | Service::Split => &[wire::FRESH, wire::CREATE, wire::WRITE],
            Service::Join | Service::Burn => &[wire::DELETE, wire::WRITE],
            Service::Transfer => &[wire::TRANSFER],
            Service::DestroyZero => &[wire::DELETE],
            Service::Zero => &[wire::FRESH, wire::CREATE],
            Service::Bind => &[wire::BIND],
            Service::Amount => &[],
        };
        if !plan.actions().map(|action| action.tag).eq(expected.iter().copied()) {
            broken();
        }
        // Validate the complete envelope and capability references before applying
        // any object mutation. Do not repeat amount/supply business arithmetic.
        let mut fresh_uids = [[0; 32]; 3];
        let mut allocated = 0usize;
        let mut used = [false; 3];
        for action in plan.actions() {
            match action.tag {
                wire::FRESH => {
                    let ordinal = context
                        .ids_created
                        .checked_add(allocated as u64 + 1)
                        .filter(|n| *n <= 64)
                        .unwrap_or_else(|| broken());
                    if action.target as usize != allocated || action.data != transaction_uid(context.identity, ordinal)
                    {
                        broken();
                    }
                    fresh_uids[allocated].copy_from_slice(action.data);
                    allocated += 1;
                }
                wire::CREATE => {
                    let uid: &[u8] = &action.data[..32];
                    let index = fresh_uids[..allocated]
                        .iter()
                        .position(|candidate| candidate.as_slice() == uid)
                        .unwrap_or_else(|| broken());
                    if used[index] {
                        broken();
                    }
                    used[index] = true;
                    let valid = match action.target {
                        TX_COIN_TYPE | TREASURY_TYPE => action.data.len() == 40,
                        METADATA_TYPE => action.data.len() <= 32 + kernel_abi::selected_suite::coin::MAX_METADATA_BYTES,
                        CURRENCY_REGISTRY_TYPE => action.data.len() == 162,
                        _ => false,
                    };
                    if !valid {
                        broken();
                    }
                }
                wire::WRITE | wire::DELETE | wire::TRANSFER | wire::BIND => {
                    let index = action.target as usize;
                    if index >= count || handles[index].is_none() || materials[index].error != 0 {
                        broken();
                    }
                    if (action.tag == wire::WRITE && materials[index].access < 2)
                        || (matches!(action.tag, wire::DELETE | wire::TRANSFER) && materials[index].access != 3)
                        || (action.tag == wire::BIND && materials[index].access != 1)
                    {
                        broken();
                    }
                }
                _ => broken(),
            }
        }
        if used[..allocated].iter().any(|value| !*value) {
            broken();
        }
        let mut output = [0; 80];
        output[..plan.output.len()].copy_from_slice(plan.output);
        for action in plan.actions() {
            match action.tag {
                wire::FRESH => {
                    if objects.fresh_uid()?.as_slice() != action.data {
                        broken();
                    }
                }
                wire::CREATE => {
                    objects.create(action.target, action.data[..32].try_into().unwrap(), &action.data[32..])?
                }
                wire::WRITE => objects.write(handles[action.target as usize].unwrap(), action.offset, action.data)?,
                wire::DELETE => objects.delete(handles[action.target as usize].unwrap())?,
                wire::TRANSFER => objects.transfer(
                    handles[action.target as usize].unwrap(),
                    action.data.try_into().unwrap(),
                )?,
                wire::BIND => {
                    let kind = u32::from_le_bytes(action.data.try_into().unwrap());
                    let view = objects.bind(materials[action.target as usize].uid, kind)?;
                    output[..24].copy_from_slice(&view);
                }
                _ => broken(),
            }
        }
        Ok((output, plan.output.len()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn experimental_operations_do_not_query_registration() {
        for request in [
            Request::Transfer {
                coin: [1; 32],
                recipient: [2; 32],
            },
            Request::Split {
                coin: [1; 32],
                amount: 1,
            },
            Request::Join {
                target: [1; 32],
                source: [2; 32],
            },
        ] {
            assert!(
                registration_snapshot(request, || panic!("unexpected registration query"))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn other_services_preserve_registration_results_and_errors() {
        for request in [
            Request::Bind {
                uid: [1; 32],
                object_type: 0,
            },
            Request::Register { metadata: &[] },
            Request::Mint {
                treasury: [1; 32],
                amount: 1,
            },
            Request::Burn {
                treasury: [1; 32],
                coin: [2; 32],
            },
            Request::DestroyZero { coin: [1; 32] },
            Request::Zero,
            Request::Amount {
                uid: [1; 32],
                object_type: 0,
            },
        ] {
            let registration = registration_snapshot(request, || {
                Ok(Some(txplane_coin::Registration {
                    treasury: [3; 32],
                    metadata: [4; 32],
                }))
            })
            .unwrap()
            .unwrap();
            assert_eq!(registration.treasury, [3; 32]);
            assert_eq!(registration.metadata, [4; 32]);
            assert_eq!(
                registration_snapshot(request, || Err(txplane_coin::AUTHORITY)).err(),
                Some(txplane_coin::AUTHORITY)
            );
        }
    }
}
