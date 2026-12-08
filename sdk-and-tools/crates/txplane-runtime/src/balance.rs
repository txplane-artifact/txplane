//! Compatibility Balance/Supply representations used by native Coin wrappers.
//!
//! Amount accessors remain usable through basic Coin services. Managed-resource
//! creation, conversion, mutation and attachment have no production backend.
//! Unit-test cached arithmetic is a local model, not a service implementation.

use crate::bcs::BcsSerializable;
use crate::coin::{self, Coin};
use crate::tx_context::TxContext;

use crate::address::{self};
use crate::{abilities, gr_assert};

/// ----------------------
/// Error codes
/// ----------------------
/// For when trying to destroy a non-zero balance.
pub const E_NON_ZERO: u64 = 0;
/// For when an overflow is happening on Supply operations.
pub const E_OVERFLOW: u64 = 1;
/// For when trying to withdraw more than there is.
pub const E_NOT_ENOUGH: u64 = 2;
/// Sender is not @0x0 the system address.
pub const E_NOT_SYSTEM_ADDRESS: u64 = 3;
/// Reserved error code for an invalid native currency.
pub const E_NOT_TX_COIN: u64 = 4;

/// ----------------------
/// Supply Data Structure
/// ----------------------
/// TX supply. Used for minting and burning.
/// Wrapped into a `TreasuryCap` in the `Coin` module.
#[abilities(store)]
pub struct Supply {
    value: u64,
    resource: address::Address,
}

/// ----------------------
/// Balance Data Structure
/// ----------------------
/// Storable balance - an inner struct of a Coin type.
/// Can be used to store coins which don't need the key ability.
#[abilities(store)]
pub struct Balance {
    value: u64,
    resource: address::Address,
}

/// ----------------------
/// Balance Implementation
/// ----------------------
/// Convert the concrete TX balance into a transferable coin.
impl Balance {
    /// Allows calling `.into_coin()` on a `Balance` to turn it into a coin.
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    #[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
    pub fn into_coin(self, ctx: &mut TxContext) -> Coin {
        coin::from_balance(self, ctx)
    }
}

impl Balance {
    /// Get the amount stored in a `Balance`.
    pub fn value(&self) -> u64 {
        #[cfg(test)]
        {
            return self.value;
        }
        #[cfg(not(test))]
        if self.resource == address::zero() {
            self.value
        } else {
            crate::coin_service::amount(self.resource.0, false)
        }
    }

    /// Load a ledger resource through its actual owner or writable parent.
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn load(id: crate::object::ID) -> Self {
        let view = crate::coin_service::bind(id.to_address().0, 0x434f0001);
        let mut bytes = [0; 41];
        view.read_at(0, &mut bytes);
        assert_eq!(bytes[40], 1, "not a managed resource");
        Self::bound(
            u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            bytes[..32].try_into().unwrap(),
        )
    }
    /// Persist this resource under the parent. Its UID remains a reference, not authority.
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn attach(mut self, parent: &mut crate::object::ObjectHandle) -> Self {
        self.ensure_resource();
        let mut uid = [0; 32];
        parent.read_at(0, &mut uid);
        crate::coin_service::attach_resource(uid, self.uid(), false);
        self
    }
    pub(crate) fn bound(value: u64, uid: [u8; 32]) -> Self {
        Self {
            value,
            resource: address::from_bytes(uid),
        }
    }
    pub(crate) fn cached(value: u64) -> Self {
        Self {
            value,
            resource: address::zero(),
        }
    }
    pub(crate) fn uid(&self) -> [u8; 32] {
        self.resource.0
    }
    pub(crate) fn consume(self) {
        self.destruct();
    }
    pub(crate) fn ensure_resource(&mut self) {
        if self.resource == address::zero() {
            assert_eq!(self.value, 0, "unbacked balance");
            let (uid, value, _) = crate::coin_service::resource(32, [0; 32], [0; 32], 0);
            *self = Self::bound(value, uid);
        }
    }
    /// Join genuine resources; cached amounts do not authorize ledger changes.
    /// Compatibility API: Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support
    #[deprecated(
        note = "Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support"
    )]
    pub fn join(&mut self, balance: Balance) -> u64 {
        if self.resource == address::zero() && balance.resource == address::zero() {
            #[cfg(test)]
            {
                self.value = self.value.checked_add(balance.value).expect("E_OVERFLOW");
                balance.destruct();
                return self.value;
            }
            #[cfg(not(test))]
            {
                assert_eq!(self.value, 0, "unbacked balance");
                assert_eq!(balance.value, 0, "unbacked balance");
                balance.destruct();
                return 0;
            }
        }
        if self.resource == address::zero() {
            assert_eq!(self.value, 0, "unbacked balance");
            let (_, uid) = balance.destruct();
            self.resource = uid;
        } else if balance.resource != address::zero() {
            let (_, value, _) = crate::coin_service::resource(26, self.uid(), balance.uid(), 0);
            self.value = value;
            balance.destruct();
        } else {
            assert_eq!(balance.value, 0, "unbacked balance");
            balance.destruct();
        }
        self.value()
    }
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn split(&mut self, value: u64) -> Self {
        if self.resource == address::zero() {
            #[cfg(test)]
            {
                gr_assert!(self.value >= value, "E_NOT_ENOUGH");
                self.value -= value;
                return Self::cached(value);
            }
            #[cfg(not(test))]
            {
                self.ensure_resource();
            }
        }
        let (uid, amount, remainder) =
            crate::coin_service::resource(25, self.uid(), [0; 32], value);
        self.value = remainder;
        Self::bound(amount, uid)
    }
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    #[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
    pub fn withdraw_all(&mut self) -> Self {
        let value = self.value();
        self.split(value)
    }
    /// Compatibility API: Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support
    #[deprecated(
        note = "Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support"
    )]
    pub fn destroy_zero(self) {
        if self.resource == address::zero() {
            gr_assert!(self.value == 0, "E_NON_ZERO");
        } else {
            assert_eq!(
                crate::coin_service::command(31, self.uid(), [0; 32], 0, &mut []),
                0
            );
        }
        self.destruct();
    }
}

/// ----------------------
/// Supply Implementation
/// ----------------------
impl Supply {
    /// Load a ledger resource through its actual owner or writable parent.
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn load(id: crate::object::ID) -> Self {
        let view = crate::coin_service::bind(id.to_address().0, 0x434f0002);
        let mut bytes = [0; 41];
        view.read_at(0, &mut bytes);
        assert_eq!(bytes[40], 1, "not a managed resource");
        Self::bound(
            u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            bytes[..32].try_into().unwrap(),
        )
    }
    /// Persist this resource under the parent. Its UID remains a reference, not authority.
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn attach(mut self, parent: &mut crate::object::ObjectHandle) -> Self {
        assert_ne!(self.resource, address::zero(), "unbound supply");
        let mut uid = [0; 32];
        parent.read_at(0, &mut uid);
        crate::coin_service::attach_resource(uid, self.uid(), true);
        self
    }
    pub(crate) fn bound(value: u64, uid: [u8; 32]) -> Self {
        Self {
            value,
            resource: address::from_bytes(uid),
        }
    }
    pub(crate) fn cached(value: u64) -> Self {
        Self {
            value,
            resource: address::zero(),
        }
    }
    pub(crate) fn uid(&self) -> [u8; 32] {
        self.resource.0
    }
    pub fn supply_value(&self) -> u64 {
        #[cfg(test)]
        {
            return self.value;
        }
        #[cfg(not(test))]
        if self.resource == address::zero() {
            self.value
        } else {
            crate::coin_service::amount(self.uid(), true)
        }
    }
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn increase_supply(&mut self, value: u64) -> Balance {
        if self.resource == address::zero() {
            #[cfg(test)]
            {
                self.value = self.value.checked_add(value).expect("E_OVERFLOW");
                return Balance::cached(value);
            }
            #[cfg(not(test))]
            {
                crate::runtime::unsupported::abort(b"unbound supply");
            }
        }
        let (uid, amount, total) = crate::coin_service::resource(24, self.uid(), [0; 32], value);
        self.value = total;
        Balance::bound(amount, uid)
    }
    /// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
    )]
    pub fn decrease_supply(&mut self, balance: Balance) -> u64 {
        if self.resource == address::zero() {
            #[cfg(test)]
            {
                let value = balance.value;
                gr_assert!(self.value >= value, "E_OVERFLOW");
                self.value -= value;
                balance.destruct();
                return value;
            }
            #[cfg(not(test))]
            {
                crate::runtime::unsupported::abort(b"unbound supply");
            }
        }
        let mut result = [0; 16];
        assert_eq!(
            crate::coin_service::command(27, self.uid(), balance.uid(), 0, &mut result),
            16
        );
        self.value = u64::from_le_bytes(result[8..].try_into().unwrap());
        balance.destruct();
        u64::from_le_bytes(result[..8].try_into().unwrap())
    }
    /// Irreversibly retire mint/burn authority, retaining the chain supply receipt.
    /// Compatibility API: Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support
    #[deprecated(
        note = "Managed-resource backend is unavailable; zero-value shortcuts do not provide ledger mutation support"
    )]
    pub fn destroy_supply(self) -> u64 {
        if self.resource == address::zero() {
            let (value, _) = self.destruct();
            return value;
        }
        let (_, value, _) = crate::coin_service::resource(29, self.uid(), [0; 32], 0);
        self.destruct();
        value
    }
}

/// ----------------------
/// Public Functions
/// ----------------------
/// Create supply for the concrete TX currency.
/// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
)]
pub fn create_supply(_: crate::tx_coin::TXCOIN) -> Supply {
    #[cfg(test)]
    {
        return Supply::cached(0);
    }
    #[cfg(not(test))]
    {
        let mut registration = [0; 64];
        assert_eq!(
            crate::coin_service::register(&[0, 0, 0, 0, 0], &mut registration),
            64
        );
        let (uid, value, _) =
            crate::coin_service::resource(28, registration[..32].try_into().unwrap(), [0; 32], 0);
        Supply::bound(value, uid)
    }
}

/// Create a zero TX balance.
pub fn zero() -> Balance {
    Balance::cached(0)
}

/// ----------------------
/// System Functions (Internal)
/// ----------------------
#[allow(unused)]
/// CAUTION: this function creates a `Balance` without increasing the supply.
/// It should only be called by the epoch change system txn to create staking rewards,
/// and nowhere else.
///
/// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
)]
pub fn create_staking_rewards(value: u64, ctx: &TxContext) -> Balance {
    gr_assert!(ctx.sender() == address::zero(), "E_NOT_SYSTEM_ADDRESS");
    let (uid, value, _) = crate::coin_service::resource(34, [0; 32], [0; 32], value);
    Balance::bound(value, uid)
}

#[allow(unused)]
/// CAUTION: this function destroys a `Balance` without decreasing the supply.
/// It should only be called by the epoch change system txn to destroy storage rebates,
/// and nowhere else.
///
/// Compatibility API: Unsupported: managed Balance/Supply service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply service is not implemented; use native Coin operations"
)]
pub fn destroy_storage_rebates(balance: Balance, ctx: &TxContext) {
    gr_assert!(ctx.sender() == address::zero(), "E_NOT_SYSTEM_ADDRESS");

    // Explicitly destruct balance since it only has store ability
    assert_eq!(
        crate::coin_service::command(35, balance.uid(), [0; 32], 0, &mut []),
        0
    );
    balance.destruct();
}

/// ----------------------
/// Test-Only Functions (public for contract testing)
/// ----------------------

/// Create a TX balance for testing purposes.
#[cfg(any(test, feature = "coin-testing"))]
pub fn create_for_testing(value: u64) -> Balance {
    Balance::cached(value)
}

/// Destroy a TX balance for testing purposes.
#[cfg(any(test, feature = "coin-testing"))]
pub fn destroy_for_testing(balance: Balance) -> u64 {
    let value = balance.value;
    // Explicitly destruct balance since it only has store ability
    balance.destruct();
    value
}

// #[cfg(test)]
/// Create a TX supply for testing purposes.
#[cfg(any(test, feature = "coin-testing"))]
pub fn create_supply_for_testing() -> Supply {
    Supply::cached(0)
}

#[cfg(test)]
#[allow(deprecated)] // Exercise the retained local arithmetic model only.
mod tests {
    use super::*;
    use crate::bcs::BcsDeserializable;

    #[test]
    fn local_model_supply_tracks_mint_split_join_and_burn() {
        let mut supply = create_supply(crate::tx_coin::TXCOIN);
        let mut balance = supply.increase_supply(100);
        let part = balance.split(30);
        assert_eq!(balance.value(), 70);
        assert_eq!(balance.join(part), 100);
        assert_eq!(supply.decrease_supply(balance), 100);
        assert_eq!(supply.destroy_supply(), 0);
    }

    #[test]
    fn local_model_supply_accepts_u64_max_and_zero_mint_at_the_limit() {
        let mut supply = create_supply(crate::tx_coin::TXCOIN);
        let balance = supply.increase_supply(u64::MAX);
        supply.increase_supply(0).destroy_zero();
        assert_eq!(supply.supply_value(), u64::MAX);
        assert_eq!(supply.decrease_supply(balance), u64::MAX);
        assert_eq!(supply.destroy_supply(), 0);
    }

    #[test]
    fn concrete_balance_serializes_value_and_resource_reference() {
        let balance =
            Balance::from_bcs_bytes(&[123u64.to_le_bytes().as_slice(), &[0; 32]].concat()).unwrap();
        assert_eq!(
            balance.to_bcs_bytes(),
            [123u64.to_le_bytes().as_slice(), &[0; 32]].concat()
        );
        assert_eq!(destroy_for_testing(balance), 123);
    }

    #[test]
    #[should_panic(expected = "E_OVERFLOW")]
    fn local_model_balance_join_rejects_overflow_in_release_as_well_as_debug() {
        let mut balance = create_for_testing(u64::MAX);
        balance.join(create_for_testing(1));
    }

    #[test]
    #[should_panic(expected = "E_OVERFLOW")]
    fn supply_rejects_overflow() {
        let mut supply = create_supply(crate::tx_coin::TXCOIN);
        supply.increase_supply(u64::MAX);
        supply.increase_supply(1);
    }
}
