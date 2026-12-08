/// This module provides handy functionality for wallets and `sui::coin::Coin` management.
use crate::coin::Coin;
use crate::gr_assert;
use crate::transfer;
use crate::tx_context::TxContext;
use crate::{
    address::Address,
    vector::{Vec, VectorExt},
};

/// Error code for when empty vector is supplied into join function.
pub const E_NO_COINS: u64 = 0;

/// Transfer `c` to the sender of the current transaction
pub fn keep(c: Coin, ctx: &TxContext) {
    transfer::public_transfer(c, ctx.sender());
}

/// Split coin `self` to two coins, one with balance `split_amount`,
/// and the remaining balance is left in `self`.
/// The split coin is transferred to the sender.
pub fn split(coin: &mut Coin, split_amount: u64, ctx: &mut TxContext) {
    let split_coin = coin.split(split_amount, ctx);
    keep(split_coin, ctx);
}

/// Split coin `self` into multiple coins, each with balance specified
/// in `split_amounts`. Remaining balance is left in `self`.
/// All split coins are transferred to the sender.
pub fn split_vec(self_coin: &mut Coin, split_amounts: Vec<u64>, ctx: &mut TxContext) {
    let mut i = 0;
    let len = split_amounts.length();
    while i < len {
        split(self_coin, *split_amounts.borrow(i), ctx);
        i += 1;
    }
}

/// Send `amount` units of `c` to `recipient`
/// Aborts with `E_NOT_ENOUGH` if `amount` is greater than the coin's value
pub fn split_and_transfer(c: &mut Coin, amount: u64, recipient: Address, ctx: &mut TxContext) {
    let split_coin = c.split(amount, ctx);
    transfer::public_transfer(split_coin, recipient);
}

/// Divide coin `self` into `n - 1` coins with equal balances. If the balance is
/// not evenly divisible by `n`, the remainder is left in `self`.
/// All divided coins are transferred to the sender.
pub fn divide_and_keep(self_coin: &mut Coin, n: u64, ctx: &mut TxContext) {
    let mut vec = self_coin.divide_into_n(n, ctx);
    let mut i = 0;
    let len = vec.length();
    while i < len {
        let coin = vec.pop_back();
        transfer::public_transfer(coin, ctx.sender());
        i += 1;
    }
    vec.destroy_empty();
}

/// Join `coin` into `self`. Re-exports `coin::join` function.
/// Deprecated: you should call `coin.join(other)` directly.
#[deprecated(note = "Use coin::join directly instead")]
pub fn join(self_coin: &mut Coin, coin: Coin) {
    self_coin.join(coin);
}

/// Join everything in `coins` with `self`
pub fn join_vec(self_coin: &mut Coin, mut coins: Vec<Coin>) {
    let mut i = 0;
    let len = coins.length();
    while i < len {
        let coin = coins.pop_back();
        self_coin.join(coin);
        i += 1;
    }
    // safe because we've drained the vector
    coins.destroy_empty();
}

/// Join a vector of `Coin` into a single object and transfer it to `receiver`.
pub fn join_vec_and_transfer(mut coins: Vec<Coin>, receiver: Address) {
    gr_assert!(coins.length() > 0, E_NO_COINS);

    let mut self_coin = coins.pop_back();
    join_vec(&mut self_coin, coins);
    transfer::public_transfer(self_coin, receiver);
}
