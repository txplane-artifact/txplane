//! Single concrete currency used by the restored coin framework.
//!
//! Multi-currency generics are deliberately outside the current alignment scope.
use crate::abilities;

/// Source-level issuance witness. The chain must enforce unique registration;
/// a Rust zero-sized witness cannot provide that guarantee by itself.
#[abilities(drop)]
pub struct TXCOIN;

/// The concrete equivalent of the former `Coin<SUI>` specialization.
pub type TXCoin = crate::coin::Coin;

/// Stable currency key for the single-currency registry and deny list.
pub const CURRENCY_KEY: &[u8] = b"0x1::tx_coin::TXCOIN";
