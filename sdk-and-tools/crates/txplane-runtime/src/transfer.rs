//! Typed transfer compatibility facade. Only native `Coin` transfer is backed
//! by the current basic Coin services and requires an authenticated Grant.
//! Other types, including TreasuryCap and CoinMetadata, abort; share/freeze
//! entrypoints are unsupported. No retired host opcode fallback is provided.
use crate::{address::Address, bcs::BcsSerializable, KeyAbility, StoreAbility};

/// Transfer a native Coin using its admitted Grant. Other types abort.
/// The generic signature is retained for source compatibility, not arbitrary-object support.
pub fn transfer<T: KeyAbility + BcsSerializable>(_obj: T, _recipient: Address) {
    let kind = match core::any::type_name::<T>()
        .rsplit("::")
        .next()
        .unwrap_or("")
    {
        "Coin" => 0x434f0001,
        "TreasuryCap" => 0x434f0002,
        "CoinMetadata" => 0x434f0003,
        _ => 0,
    };
    let bytes = _obj.to_bcs_bytes();
    crate::coin_service::transfer(
        bytes
            .get(..32)
            .expect("object missing UID")
            .try_into()
            .unwrap(),
        kind,
        _recipient.0,
    );
}
/// Same native-Coin-only backend as [`transfer`].
pub fn public_transfer<T: KeyAbility + StoreAbility + BcsSerializable>(obj: T, recipient: Address) {
    transfer(obj, recipient)
}
/// Compatibility API: Unsupported: typed share/freeze service is not implemented; calls abort
#[deprecated(note = "Unsupported: typed share/freeze service is not implemented; calls abort")]
pub fn freeze_object<T: KeyAbility + BcsSerializable>(_obj: T) {
    let bytes = _obj.to_bcs_bytes();
    crate::coin_service::freeze(bytes[..32].try_into().unwrap());
}
/// Compatibility API: Unsupported: typed share/freeze service is not implemented; calls abort
#[deprecated(note = "Unsupported: typed share/freeze service is not implemented; calls abort")]
#[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
pub fn public_freeze_object<T: KeyAbility + StoreAbility + BcsSerializable>(obj: T) {
    freeze_object(obj)
}
/// Compatibility API: Unsupported: typed share/freeze service is not implemented; calls abort
#[deprecated(note = "Unsupported: typed share/freeze service is not implemented; calls abort")]
pub fn share_object<T: KeyAbility + BcsSerializable>(_obj: T) {
    let bytes = _obj.to_bcs_bytes();
    crate::coin_service::share(bytes[..32].try_into().unwrap());
}
/// Compatibility API: Unsupported: typed share/freeze service is not implemented; calls abort
#[deprecated(note = "Unsupported: typed share/freeze service is not implemented; calls abort")]
#[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
pub fn public_share_object<T: KeyAbility + StoreAbility + BcsSerializable>(obj: T) {
    share_object(obj)
}
