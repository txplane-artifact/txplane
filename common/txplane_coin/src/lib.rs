#![no_std]

//! Basic Coin semantics shared by builtin RV32, PIC RV32 and native providers.
//! Object authority and mutations belong to the backend, not to serialized UIDs.
//! An error aborts the enclosing transaction; this library does not implement
//! local rollback, catch-and-continue, persistent state, or a ledger commit.

use txplane_abi::suite::stable_v1::coin::{
    self, CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
    basic::{MAX_RESULT_BYTES, Request, Uid},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub u32);
pub const INVALID: Error = Error(coin::COIN_ERROR_INVALID);
pub const AUTHORITY: Error = Error(coin::COIN_ERROR_AUTHORITY);
pub const SUPPLY: Error = Error(coin::COIN_ERROR_SUPPLY);
pub const REGISTERED: Error = Error(coin::COIN_ERROR_REGISTERED);
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Consume,
}

/// Snapshot obtained through a checked object service. The handle remains
/// backend-owned and must be checked again when a mutation is applied.
pub struct Object<H> {
    pub handle: H,
    pub object_type: u32,
    pub logical_length: u32,
    pub record: [u8; 40],
}

pub struct Registration {
    pub treasury: Uid,
    pub metadata: Uid,
}

/// Capability boundary. Implementations derive caller/provider authority from
/// trusted execution state. They must not trust an in-band "coin mode" flag.
/// Every mutation is transaction-private, tracked, and subject to common limits.
pub trait Objects {
    type Handle: Copy;
    fn sender(&self) -> Result<[u8; 32]>;
    fn registration(&mut self) -> Result<Option<Registration>>;
    fn resolve(&mut self, uid: Uid, access: Access) -> Result<Object<Self::Handle>>;
    fn bind(&mut self, uid: Uid, object_type: u32) -> Result<[u8; 24]>;
    fn fresh_uid(&mut self) -> Result<Uid>;
    /// Initialize a controlled object with UID followed by body.
    fn create(&mut self, object_type: u32, uid: Uid, body: &[u8]) -> Result<()>;
    fn write(&mut self, object: Self::Handle, offset: u32, bytes: &[u8]) -> Result<()>;
    fn delete(&mut self, object: Self::Handle) -> Result<()>;
    fn transfer(&mut self, object: Self::Handle, recipient: [u8; 32]) -> Result<()>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct Output {
    bytes: [u8; MAX_RESULT_BYTES],
    len: usize,
}
impl Output {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    fn empty() -> Self {
        Self {
            bytes: [0; MAX_RESULT_BYTES],
            len: 0,
        }
    }
    fn append(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }
    fn record(&mut self, uid: Uid, amount: u64) {
        self.append(&uid);
        self.append(&amount.to_le_bytes());
    }
}

fn resolve<O: Objects>(
    objects: &mut O,
    uid: Uid,
    kind: u32,
    access: Access,
) -> Result<Object<O::Handle>> {
    let object = objects.resolve(uid, access)?;
    if object.object_type != kind || object.logical_length != 40 || object.record[..32] != uid {
        return Err(AUTHORITY);
    }
    Ok(object)
}
fn value<H>(object: &Object<H>) -> u64 {
    u64::from_le_bytes(object.record[32..40].try_into().expect("fixed record"))
}

/// Execute exactly one complete basic operation. Output capacity is checked
/// before any mutation. Backend/semantic failures must terminate the transaction.
#[inline(always)]
pub fn execute<O: Objects>(
    objects: &mut O,
    request: Request<'_>,
    capacity: usize,
) -> Result<Output> {
    if capacity < request.service().result_bytes() {
        return Err(INVALID);
    }
    let mut out = Output::empty();
    match request {
        Request::Bind { uid, object_type } => {
            if !matches!(object_type, TX_COIN_TYPE | TREASURY_TYPE | METADATA_TYPE) {
                return Err(INVALID);
            }
            out.append(&objects.bind(uid, object_type)?);
        }
        Request::Register { metadata } => {
            if !coin::valid_metadata_body(metadata) {
                return Err(INVALID);
            }
            if objects.sender()? != [0; 32] {
                return Err(AUTHORITY);
            }
            if objects.registration()?.is_some() {
                return Err(REGISTERED);
            }
            let treasury = objects.fresh_uid()?;
            let meta = objects.fresh_uid()?;
            let registry = objects.fresh_uid()?;
            objects.create(TREASURY_TYPE, treasury, &0u64.to_le_bytes())?;
            objects.create(METADATA_TYPE, meta, metadata)?;
            let mut body = [0; 130];
            body[..32].copy_from_slice(&treasury);
            body[32..64].copy_from_slice(&meta);
            objects.create(CURRENCY_REGISTRY_TYPE, registry, &body)?;
            out.append(&treasury);
            out.append(&meta);
        }
        Request::Mint { treasury, amount } => {
            let registration = objects.registration()?.ok_or(AUTHORITY)?;
            if registration.treasury != treasury {
                return Err(AUTHORITY);
            }
            let cap = resolve(objects, treasury, TREASURY_TYPE, Access::Write)?;
            let supply = value(&cap).checked_add(amount).ok_or(SUPPLY)?;
            let uid = objects.fresh_uid()?;
            objects.create(TX_COIN_TYPE, uid, &amount.to_le_bytes())?;
            objects.write(cap.handle, 32, &supply.to_le_bytes())?;
            out.record(uid, amount);
            out.record(treasury, supply);
        }
        Request::Split { coin, amount } => {
            let source = resolve(objects, coin, TX_COIN_TYPE, Access::Write)?;
            let remaining = value(&source).checked_sub(amount).ok_or(AUTHORITY)?;
            let uid = objects.fresh_uid()?;
            objects.create(TX_COIN_TYPE, uid, &amount.to_le_bytes())?;
            objects.write(source.handle, 32, &remaining.to_le_bytes())?;
            out.record(uid, amount);
            out.record(coin, remaining);
        }
        Request::Join { target, source } => {
            if target == source {
                return Err(INVALID);
            }
            let dst = resolve(objects, target, TX_COIN_TYPE, Access::Write)?;
            let src = resolve(objects, source, TX_COIN_TYPE, Access::Consume)?;
            let amount = value(&dst).checked_add(value(&src)).ok_or(SUPPLY)?;
            objects.delete(src.handle)?;
            objects.write(dst.handle, 32, &amount.to_le_bytes())?;
            out.record(target, amount);
        }
        Request::Burn { treasury, coin } => {
            let registration = objects.registration()?.ok_or(AUTHORITY)?;
            if registration.treasury != treasury {
                return Err(AUTHORITY);
            }
            let cap = resolve(objects, treasury, TREASURY_TYPE, Access::Write)?;
            let src = resolve(objects, coin, TX_COIN_TYPE, Access::Consume)?;
            let burned = value(&src);
            let remaining = value(&cap).checked_sub(burned).ok_or(SUPPLY)?;
            objects.delete(src.handle)?;
            objects.write(cap.handle, 32, &remaining.to_le_bytes())?;
            out.append(&burned.to_le_bytes());
            out.append(&remaining.to_le_bytes());
        }
        Request::Transfer { coin, recipient } => {
            let source = resolve(objects, coin, TX_COIN_TYPE, Access::Consume)?;
            objects.transfer(source.handle, recipient)?;
        }
        Request::DestroyZero { coin } => {
            let source = resolve(objects, coin, TX_COIN_TYPE, Access::Consume)?;
            if value(&source) != 0 {
                return Err(AUTHORITY);
            }
            objects.delete(source.handle)?;
        }
        Request::Zero => {
            objects.registration()?.ok_or(AUTHORITY)?;
            let uid = objects.fresh_uid()?;
            objects.create(TX_COIN_TYPE, uid, &0u64.to_le_bytes())?;
            out.record(uid, 0);
        }
        Request::Amount { uid, object_type } => {
            if !matches!(object_type, TX_COIN_TYPE | TREASURY_TYPE) {
                return Err(INVALID);
            }
            let source = resolve(objects, uid, object_type, Access::Read)?;
            out.append(&value(&source).to_le_bytes());
        }
    }
    debug_assert_eq!(out.len, request.service().result_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests;

pub mod native;
