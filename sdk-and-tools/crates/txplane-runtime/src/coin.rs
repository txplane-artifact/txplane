//! Concrete native Coin operations plus explicitly deprecated extension facades.
//!
//! Basic registration, amount, mint, split/join, burn and transfer use admitted
//! FUNCTION services. Metadata updates and managed resources have no production
//! backend; their compatibility entrypoints abort. Regulated Coin APIs are retired.

use crate::balance::{self, Balance, Supply};
/// Defines the `Coin` type - platform wide representation of fungible
/// tokens and coins. `Coin` can be described as a secure wrapper around
/// `Balance` type.
use crate::bcs::{BcsDeserializable, BcsSerializable};

use crate::object::{self, ID, UID};
use crate::transfer;
use crate::tx_context::TxContext;
use crate::url::{self, Url};
use crate::{abilities, gr_assert};
use crate::{
    address::Address,
    ascii,
    option::{self, Option},
    string,
    vector::{Vec, VectorExt},
};

/// A type passed to create_supply is not a one-time witness.
pub const E_BAD_WITNESS: u64 = 0;
/// Invalid arguments are passed to a function.
pub const E_INVALID_ARG: u64 = 1;
/// Trying to split a coin more times than its balance allows.
pub const E_NOT_ENOUGH: u64 = 2;

/// The concrete TX coin object.
#[abilities(key, store)]
pub struct Coin {
    id: UID,
    balance: Balance,
}

/// Metadata for the single concrete TX currency.
#[abilities(key, store)]
pub struct CoinMetadata {
    id: UID,
    /// Number of decimal places the coin uses.
    /// A coin with `value` N and `decimals` D should be shown as N / 10^D
    /// E.g., a coin with `value` 7002 and decimals 3 should be displayed as 7.002
    /// This is metadata for display usage only.
    decimals: u8,
    /// Name for the token
    name: string::String,
    /// Symbol for the token
    symbol: ascii::String,
    /// Description of the token
    description: string::String,
    /// URL for the token logo
    icon_url: Option<Url>,
}

/// Capability allowing the bearer to mint and burn TX coins.
#[abilities(key, store)]
pub struct TreasuryCap {
    id: UID,
    total_supply: Supply,
}

impl TreasuryCap {
    fn from_native(bytes: &[u8]) -> Self {
        let uid: [u8; 32] = bytes[..32].try_into().unwrap();
        Self {
            id: UID::from_bcs_bytes(&uid).unwrap(),
            total_supply: Supply::bound(u64::from_le_bytes(bytes[32..40].try_into().unwrap()), uid),
        }
    }
    /// Load a treasury snapshot only through a current-frame authenticated Grant.
    pub fn load(id: ID) -> Self {
        let view = crate::coin_service::bind(id.to_address().0, 0x434f0002);
        let mut bytes = [0; 40];
        view.read_at(0, &mut bytes);
        Self::from_native(&bytes)
    }

    // === Supply <-> TreasuryCap morphing and accessors ===

    /// Return the total TX supply.
    pub fn total_supply(&self) -> u64 {
        self.total_supply.supply_value()
    }

    /// Unwrap `TreasuryCap` getting the `Supply`.
    ///
    /// Operation is irreversible. Supply cannot be converted into a `TreasuryCap` due
    /// to different security guarantees (TreasuryCap can be created only once for a type)
    /// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
    )]
    pub fn treasury_into_supply(self) -> Supply {
        let (uid, value, _) = crate::coin_service::resource(28, self.id.to_address().0, [0; 32], 0);
        self.destruct();
        Supply::bound(value, uid)
    }

    /// Get immutable reference to the treasury's `Supply`.
    pub fn supply_immut(&self) -> &Supply {
        &self.total_supply
    }

    /// Get mutable reference to the treasury's `Supply`.
    pub fn supply_mut(&mut self) -> &mut Supply {
        &mut self.total_supply
    }

    /// Mint some TX units as a `Balance` and increase the total
    /// supply in `cap` accordingly.
    /// Aborts if `value` + `cap.total_supply` > U64_MAX
    /// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
    )]
    #[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
    pub fn mint_balance(&mut self, value: u64) -> Balance {
        self.total_supply.increase_supply(value)
    }

    // === Update coin metadata ===

    /// Update name of the coin in `CoinMetadata`
    /// Compatibility API: Unsupported: metadata update service is not implemented; production calls abort
    #[deprecated(
        note = "Unsupported: metadata update service is not implemented; production calls abort"
    )]
    pub fn update_name(&self, metadata: &mut CoinMetadata, name: string::String) {
        metadata.name = name;
        #[cfg(not(test))]
        {
            let bytes = metadata.to_bcs_bytes();
            crate::coin_service::update_metadata(
                self.id.to_address().0,
                metadata.id.to_address().0,
                &bytes[32..],
            );
        }
    }

    /// Update the symbol of the coin in `CoinMetadata`
    /// Compatibility API: Unsupported: metadata update service is not implemented; production calls abort
    #[deprecated(
        note = "Unsupported: metadata update service is not implemented; production calls abort"
    )]
    pub fn update_symbol(&self, metadata: &mut CoinMetadata, symbol: ascii::String) {
        metadata.symbol = symbol;
        #[cfg(not(test))]
        {
            let bytes = metadata.to_bcs_bytes();
            crate::coin_service::update_metadata(
                self.id.to_address().0,
                metadata.id.to_address().0,
                &bytes[32..],
            );
        }
    }

    /// Update the description of the coin in `CoinMetadata`
    /// Compatibility API: Unsupported: metadata update service is not implemented; production calls abort
    #[deprecated(
        note = "Unsupported: metadata update service is not implemented; production calls abort"
    )]
    pub fn update_description(&self, metadata: &mut CoinMetadata, description: string::String) {
        metadata.description = description;
        #[cfg(not(test))]
        {
            let bytes = metadata.to_bcs_bytes();
            crate::coin_service::update_metadata(
                self.id.to_address().0,
                metadata.id.to_address().0,
                &bytes[32..],
            );
        }
    }

    /// Update the url of the coin in `CoinMetadata`
    /// Compatibility API: Unsupported: metadata update service is not implemented; production calls abort
    #[deprecated(
        note = "Unsupported: metadata update service is not implemented; production calls abort"
    )]
    pub fn update_icon_url(&self, metadata: &mut CoinMetadata, url: ascii::String) {
        metadata.icon_url = option::some(url::new(url));
        #[cfg(not(test))]
        {
            let bytes = metadata.to_bcs_bytes();
            crate::coin_service::update_metadata(
                self.id.to_address().0,
                metadata.id.to_address().0,
                &bytes[32..],
            );
        }
    }
}

impl Coin {
    pub fn load(id: ID) -> Self {
        let view = crate::coin_service::bind(id.to_address().0, 0x434f0001);
        let mut bytes = [0; 40];
        view.read_at(0, &mut bytes);
        Self::from_native(&bytes)
    }
    fn from_native(bytes: &[u8]) -> Self {
        let uid: [u8; 32] = bytes[..32].try_into().unwrap();
        Self {
            id: UID::from_bcs_bytes(&uid).unwrap(),
            balance: Balance::bound(u64::from_le_bytes(bytes[32..40].try_into().unwrap()), uid),
        }
    }
    /// Authenticate this UID and publish a read-only coin VIEW. Amount mutation
    /// remains behind the admitted service even when the logical Grant has WRITE.
    pub fn object_view(&self) -> crate::object::ObjectHandle {
        crate::coin_service::bind(self.id.to_address().0, 0x434f0001)
    }

    // === Balance <-> Coin accessors and type morphing ===

    /// Public getter for the coin's value
    pub fn value(&self) -> u64 {
        self.balance.value()
    }

    /// Get immutable reference to the balance of a coin.
    pub fn balance(&self) -> &Balance {
        &self.balance
    }

    /// Get a mutable reference to the balance of a coin.
    pub fn balance_mut(&mut self) -> &mut Balance {
        &mut self.balance
    }

    /// Destruct a Coin wrapper and keep the balance.
    /// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
    #[deprecated(
        note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
    )]
    pub fn into_balance(self) -> Balance {
        let (uid, value, _) = crate::coin_service::resource(22, self.id.to_address().0, [0; 32], 0);
        self.destruct();
        Balance::bound(value, uid)
    }

    // === Base Coin functionality ===

    /// Consume the coin `c` and add its value to `self`.
    /// Aborts if `c.value + self.value > U64_MAX`
    pub fn join(&mut self, c: Self) {
        let mut response = [0; 40];
        assert_eq!(
            crate::coin_service::command(
                crate::coin_service::JOIN,
                self.id.to_address().0,
                c.id.to_address().0,
                0,
                &mut response
            ),
            40
        );
        let updated = Coin::from_native(&response);
        let (_, balance) = updated.destruct();
        self.balance = balance;
        c.destruct();
    }

    /// Split coin `self` to two coins, one with balance `split_amount`,
    /// and the remaining balance is left is `self`.
    pub fn split(&mut self, split_amount: u64, ctx: &mut TxContext) -> Self {
        let _ = ctx;
        let mut response = [0; 80];
        assert_eq!(
            crate::coin_service::command(
                crate::coin_service::SPLIT,
                self.id.to_address().0,
                [0; 32],
                split_amount,
                &mut response
            ),
            80
        );
        let updated = Coin::from_native(&response[40..]);
        let (_, balance) = updated.destruct();
        self.balance = balance;
        Coin::from_native(&response[..40])
    }

    /// Split coin `self` into `n - 1` coins with equal balances. The remainder is left in
    /// `self`. Return newly created coins.
    pub fn divide_into_n(&mut self, n: u64, ctx: &mut TxContext) -> Vec<Self> {
        gr_assert!(n > 0, E_INVALID_ARG);
        gr_assert!(n <= self.value(), E_NOT_ENOUGH);

        let mut vec = Vec::new();
        let mut i = 0;
        let split_amount = self.value() / n;
        while i < n - 1 {
            vec.push_back(self.split(split_amount, ctx));
            i += 1;
        }
        vec
    }

    /// Destroy a coin with value zero
    pub fn destroy_zero(self) {
        let mut response = [];
        assert_eq!(
            crate::coin_service::command(
                crate::coin_service::DESTROY_ZERO,
                self.id.to_address().0,
                [0; 32],
                0,
                &mut response
            ),
            0
        );
        self.destruct();
    }
}

impl CoinMetadata {
    // === Get coin metadata fields for on-chain consumption ===

    pub fn get_decimals(&self) -> u8 {
        self.decimals
    }

    pub fn get_name(&self) -> string::String {
        self.name.clone()
    }

    pub fn get_symbol(&self) -> ascii::String {
        self.symbol.clone()
    }

    pub fn get_description(&self) -> string::String {
        self.description.clone()
    }

    pub fn get_icon_url(&self) -> Option<Url> {
        self.icon_url.clone()
    }
}
/// Wrap a balance into a Coin to make it transferable.
/// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
)]
pub fn from_balance(balance: Balance, ctx: &mut TxContext) -> Coin {
    let _ = ctx;
    let mut balance = balance;
    balance.ensure_resource();
    let (uid, value, _) = crate::coin_service::resource(23, balance.uid(), [0; 32], 0);
    balance.consume();
    Coin::from_native(&[uid.as_slice(), value.to_le_bytes().as_slice()].concat())
}

/// Take a `Coin` worth of `value` from `Balance`.
/// Aborts if `value > balance.value`
/// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
)]
#[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
pub fn take(balance: &mut Balance, value: u64, ctx: &mut TxContext) -> Coin {
    from_balance(balance.split(value), ctx)
}

/// Put a `Coin` to the `Balance`.
/// Compatibility API: Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations
#[deprecated(
    note = "Unsupported: managed Balance/Supply conversion service is not implemented; use native Coin operations"
)]
#[allow(deprecated)] // Intentional forwarding within a deprecated compatibility API.
pub fn put(balance: &mut Balance, coin: Coin) {
    balance.join(coin.into_balance());
}

/// Make any Coin with a zero value. Useful for placeholding
/// bids/payments or preemptively making empty balances.
pub fn zero(ctx: &mut TxContext) -> Coin {
    let _ = ctx;
    let mut response = [0; 40];
    assert_eq!(crate::coin_service::zero(&mut response), 40);
    Coin::from_native(&response)
}

// === Registering new coin types and managing the coin supply ===

/// Create the concrete TX currency and return its treasury and metadata.
/// The chain registry must enforce that the currency is registered only once.
pub fn create_currency(
    witness: crate::tx_coin::TXCOIN,
    decimals: u8,
    symbol: Vec<u8>,
    name: Vec<u8>,
    description: Vec<u8>,
    icon_url: Option<Url>,
    ctx: &mut TxContext,
) -> (TreasuryCap, CoinMetadata) {
    let _ = (witness, ctx);
    let name = string::utf8(name);
    let symbol = ascii::from_bytes(symbol);
    let description = string::utf8(description);
    let mut payload = alloc::vec![decimals];
    payload.extend(name.to_bcs_bytes());
    payload.extend(symbol.to_bcs_bytes());
    payload.extend(description.to_bcs_bytes());
    payload.extend(icon_url.to_bcs_bytes());
    let mut response = [0; 64];
    assert_eq!(crate::coin_service::register(&payload, &mut response), 64);
    (
        TreasuryCap {
            id: UID::from_bcs_bytes(&response[..32]).unwrap(),
            total_supply: Supply::bound(0, response[..32].try_into().unwrap()),
        },
        CoinMetadata {
            id: UID::from_bcs_bytes(&response[32..]).unwrap(),
            decimals,
            name,
            symbol,
            description,
            icon_url,
        },
    )
}

/// Create a coin worth `value` and increase the total supply
/// in `cap` accordingly.
pub fn mint(cap: &mut TreasuryCap, value: u64, ctx: &mut TxContext) -> Coin {
    let _ = ctx;
    let mut response = [0; 80];
    assert_eq!(
        crate::coin_service::command(
            crate::coin_service::MINT,
            cap.id.to_address().0,
            [0; 32],
            value,
            &mut response
        ),
        80
    );
    let updated = TreasuryCap::from_native(&response[40..]);
    let (_, supply) = updated.destruct();
    cap.total_supply = supply;
    Coin::from_native(&response[..40])
}

/// Destroy the coin `c` and decrease the total supply in `cap`
/// accordingly.
pub fn burn(cap: &mut TreasuryCap, c: Coin) -> u64 {
    let mut response = [0; 16];
    assert_eq!(
        crate::coin_service::command(
            crate::coin_service::BURN,
            cap.id.to_address().0,
            c.id.to_address().0,
            0,
            &mut response
        ),
        16
    );
    let supply = u64::from_le_bytes(response[8..].try_into().unwrap());
    cap.total_supply = Supply::bound(supply, cap.id.to_address().0);
    c.destruct();
    u64::from_le_bytes(response[..8].try_into().unwrap())
}

// === Entrypoints ===

/// Mint `amount` of `Coin` and send it to `recipient`. Invokes `mint()`.
pub fn mint_and_transfer(
    c: &mut TreasuryCap,
    amount: u64,
    recipient: Address,
    ctx: &mut TxContext,
) {
    transfer::public_transfer(mint(c, amount, ctx), recipient);
}

// === Test-only code ===

/// Mint TX coins for testing purposes only
#[cfg(any(test, feature = "coin-testing"))]
pub fn mint_for_testing(value: u64, ctx: &mut TxContext) -> Coin {
    // Create balance directly for testing (bypassing supply tracking)
    Coin {
        id: object::new(ctx),
        balance: balance::create_for_testing(value),
    }
}

/// Unsupported test-only burn: always aborts when deleting the legacy UID.
/// Use the native Coin burn operation with an admitted treasury binding for
/// real lifecycle tests; constructing a testing Coin alone provides no Grant.
#[cfg(any(test, feature = "coin-testing"))]
#[deprecated(
    note = "Unsupported: always aborts through UID::delete; use the native Coin burn path"
)]
#[allow(deprecated)] // Preserve fail-closed behavior of this compatibility helper.
pub fn burn_for_testing(coin: Coin) -> u64 {
    let (uid, balance) = coin.destruct();
    uid.delete();
    balance::destroy_for_testing(balance)
}

/// Create a TX treasury for testing purposes.
#[cfg(any(test, feature = "coin-testing"))]
pub fn create_treasury_cap_for_testing(ctx: &mut TxContext) -> TreasuryCap {
    TreasuryCap {
        id: object::new(ctx),
        total_supply: balance::create_supply_for_testing(),
    }
}

// === Deprecated code ===

/// Deprecated: Get supply reference
pub fn supply(treasury: &mut TreasuryCap) -> &Supply {
    &treasury.total_supply
}

/// Deprecated: CurrencyCreated event
#[allow(unused)]
#[abilities(copy, drop)]
pub struct CurrencyCreated {
    decimals: u8,
}

#[cfg(test)]
#[allow(deprecated)] // Metadata mutations here are a cfg(test) local model only.
mod tests {
    use super::*;
    use crate::bcs::BcsDeserializable;

    #[test]
    fn tx_coin_is_a_concrete_uid_and_balance_record() {
        let mut bytes = alloc::vec![7u8; 32];
        bytes.extend_from_slice(&42u64.to_le_bytes());
        let coin: crate::tx_coin::TXCoin = Coin::from_native(&bytes);
        assert_eq!(coin.value(), 42);
        bytes.extend_from_slice(&[7u8; 32]);
        assert_eq!(coin.to_bcs_bytes(), bytes);
        assert_eq!(object::id(&coin).to_bytes(), alloc::vec![7u8; 32]);
        let (_, balance) = coin.destruct();
        assert_eq!(balance::destroy_for_testing(balance), 42);
    }

    #[test]
    fn local_metadata_model_roundtrips_without_exercising_update_service() {
        let treasury = TreasuryCap::from_native(&[0u8; 40]);
        let mut metadata = CoinMetadata {
            id: UID::from_bcs_bytes(&[1u8; 32]).unwrap(),
            decimals: 9,
            name: string::utf8(b"TX".to_vec()),
            symbol: ascii::from_bytes(b"TX".to_vec()),
            description: string::utf8(b"TX currency".to_vec()),
            icon_url: option::none(),
        };
        treasury.update_name(&mut metadata, string::utf8(b"Tx Coin".to_vec()));
        treasury.update_symbol(&mut metadata, ascii::from_bytes(b"TXC".to_vec()));
        treasury.update_description(&mut metadata, string::utf8(b"updated".to_vec()));
        treasury.update_icon_url(
            &mut metadata,
            ascii::from_bytes(b"https://example.com/tx.png".to_vec()),
        );
        assert_eq!(metadata.get_decimals(), 9);
        assert!(metadata.get_name() == string::utf8(b"Tx Coin".to_vec()));
        assert!(metadata.get_symbol() == ascii::from_bytes(b"TXC".to_vec()));
        assert!(metadata.get_description() == string::utf8(b"updated".to_vec()));
        assert!(metadata.get_icon_url().is_some());
        let bytes = metadata.to_bcs_bytes();
        assert_eq!(
            CoinMetadata::from_bcs_bytes(&bytes).unwrap().to_bcs_bytes(),
            bytes
        );
    }
}
