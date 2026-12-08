//! Client of the ten independently registered basic Coin services.
use crate::{call, object::ObjectHandle};
use txplane_abi::suite::stable_v1::{
    coin::basic::{Request, Service},
    coin::*,
    context::services,
    entry_abi::ObjectValueSlotV1,
};

fn unavailable() -> ! {
    crate::runtime::unsupported::abort_status(
        b"basic coin extension unavailable",
        COIN_ERROR_INVALID as i32,
    )
}
fn invoke(request: Request<'_>, output: &mut [u8]) -> usize {
    let mut bytes = alloc::vec![0;request.byte_len()];
    request
        .encode(&mut bytes)
        .expect("invalid basic coin request");
    invoke_current(request.service() as u32, &bytes, output)
}
fn invoke_current(id: u32, bytes: &[u8], output: &mut [u8]) -> usize {
    match call::invoke_function_dynamic(id, bytes, output) {
        Ok(length) => length,
        Err(error) => crate::runtime::unsupported::abort_status(b"coin service", error.status),
    }
}
pub fn environment() -> CoinEnvironmentV1 {
    let mut bytes = [0; CoinEnvironmentV1::BYTE_LEN];
    let length = invoke_current(services::ENVIRONMENT, &[], &mut bytes);
    CoinEnvironmentV1::decode(&bytes[..length]).expect("malformed environment")
}
pub(crate) fn transaction_context() -> TransactionContextV1 {
    let mut bytes = [0; TransactionContextV1::BYTE_LEN];
    assert_eq!(
        invoke_current(services::TRANSACTION, &[], &mut bytes),
        bytes.len()
    );
    TransactionContextV1::decode(&bytes).expect("malformed transaction context")
}
pub(crate) fn epoch_start_ms() -> u64 {
    transaction_context().epoch_start_ms
}
pub(crate) fn sponsor() -> crate::option::Option<crate::address::Address> {
    match transaction_context().sponsor {
        Some(address) => crate::option::some(crate::address::from_bytes(address)),
        None => crate::option::none(),
    }
}
pub fn fresh_uid() -> [u8; 32] {
    let mut bytes = [0; 32];
    assert_eq!(invoke_current(services::FRESH_UID, &[], &mut bytes), 32);
    bytes
}
pub fn bind(uid: [u8; 32], object_type: u32) -> ObjectHandle {
    let mut bytes = [0; 24];
    assert_eq!(invoke(Request::Bind { uid, object_type }, &mut bytes), 24);
    ObjectHandle::from_view(ObjectValueSlotV1::from_le_bytes(&bytes)).expect("malformed coin Grant")
}
pub(crate) const MINT: u32 = Service::Mint as u32;
pub(crate) const SPLIT: u32 = Service::Split as u32;
pub(crate) const JOIN: u32 = Service::Join as u32;
pub(crate) const BURN: u32 = Service::Burn as u32;
pub(crate) const DESTROY_ZERO: u32 = Service::DestroyZero as u32;
pub(crate) fn command(
    operation: u32,
    primary: [u8; 32],
    secondary: [u8; 32],
    amount: u64,
    result: &mut [u8],
) -> usize {
    let request = match operation {
        MINT => Request::Mint {
            treasury: primary,
            amount,
        },
        SPLIT => Request::Split {
            coin: primary,
            amount,
        },
        JOIN => Request::Join {
            target: primary,
            source: secondary,
        },
        BURN => Request::Burn {
            treasury: primary,
            coin: secondary,
        },
        DESTROY_ZERO => Request::DestroyZero { coin: primary },
        _ => unavailable(),
    };
    invoke(request, result)
}
pub(crate) fn amount(uid: [u8; 32], supply: bool) -> u64 {
    let mut bytes = [0; 8];
    assert_eq!(
        invoke(
            Request::Amount {
                uid,
                object_type: if supply { TREASURY_TYPE } else { TX_COIN_TYPE }
            },
            &mut bytes
        ),
        8
    );
    u64::from_le_bytes(bytes)
}
pub(crate) fn register(payload: &[u8], response: &mut [u8]) -> usize {
    invoke(Request::Register { metadata: payload }, response)
}
pub(crate) fn transfer(uid: [u8; 32], kind: u32, recipient: [u8; 32]) {
    if kind != TX_COIN_TYPE {
        unavailable();
    }
    assert_eq!(
        invoke(
            Request::Transfer {
                coin: uid,
                recipient
            },
            &mut []
        ),
        0
    );
}
pub(crate) fn zero(response: &mut [u8]) -> usize {
    invoke(Request::Zero, response)
}
pub(crate) fn system_uid(kind: u32) -> [u8; 32] {
    let mut response = [0; 32];
    assert_eq!(
        invoke_current(
            services::FRAMEWORK_OBJECT,
            &kind.to_le_bytes(),
            &mut response
        ),
        32
    );
    response
}
pub(crate) fn sender() -> crate::address::Address {
    crate::address::from_bytes(environment().sender)
}
pub(crate) fn epoch() -> u64 {
    environment().epoch
}
pub(crate) fn transaction_identity() -> u64 {
    environment().transaction_identity
}
pub(crate) fn ids_created() -> u64 {
    environment().ids_created
}
pub(crate) fn derive_id(identity: &[u8], ordinal: u64) -> crate::address::Address {
    let id = if identity.len() == 32 {
        let context = transaction_context();
        assert_eq!(
            identity, &context.digest,
            "digest is not the current transaction"
        );
        context.transaction_id
    } else {
        u64::from_le_bytes(identity.try_into().expect("invalid transaction identity"))
    };
    crate::address::from_bytes(transaction_uid(id, ordinal))
}

// Deferred SDK APIs fail locally; they have no wire contract or Kernel backend.
pub(crate) fn resource(_: u32, _: [u8; 32], _: [u8; 32], _: u64) -> ([u8; 32], u64, u64) {
    unavailable()
}
pub(crate) fn update_metadata(_: [u8; 32], _: [u8; 32], _: &[u8]) {
    unavailable()
}
pub(crate) fn freeze(_: [u8; 32]) {
    unavailable()
}
pub(crate) fn share(_: [u8; 32]) {
    unavailable()
}
pub(crate) fn field(_: u32, _: [u8; 32], _: [u8; 32], _: u64) -> u64 {
    unavailable()
}
pub(crate) fn attach_resource(_: [u8; 32], _: [u8; 32], _: bool) {
    unavailable()
}
