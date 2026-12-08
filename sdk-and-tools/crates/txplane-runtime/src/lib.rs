//! # txplane-runtime
//!
//! Statically linked contract SDK facade (`0x1::txplane_runtime` ABI namespace).
//!
//! Common types, codecs, formatting, assertions, allocator support and thin
//! CallGate request stubs are linked into each Logical Module. This crate does
//! not implement Kernel object authority or isolated functional system
//! services; those remain behind KCALL and have no ELF `DT_NEEDED` relation to
//! user members.
//!
//! Abilities: traits in this crate; `#[abilities]` / `entry_*` from sibling `txplane-derive`
//! (re-exported below).

#![no_std]
#![recursion_limit = "256"]

extern crate alloc;
/// Allow `#[abilities]` expanders to resolve `::txplane_runtime::…` inside this crate.
extern crate self as txplane_runtime;

pub mod abi_guest;
mod ability;
pub mod auth;
/// Contract-facing KCALL request/response facade. Keeping the stubs in this
/// crate lets the ABI collector treat `txplane-runtime` as the sole system
/// dependency of ordinary user contracts.
pub mod call;
pub mod codec;
pub mod coin;
pub use call::syscalls as coin_service;
pub mod tx_coin;
pub mod balance;
pub mod pay;
pub mod dynamic_field;
pub mod tx_context;
pub mod transfer;
pub mod collection;
pub mod contract_helpers;
pub use contract_helpers::{emit_event, fail, state_checkpoint, STATE_CHECKPOINT_CAPACITY};
pub mod crypto;
#[doc(hidden)]
pub mod entry_adapter;
pub mod error;
pub mod event;
pub mod function {
    //! Ordinary-contract facade for Profile-selected Suite4 FUNCTION KCALLs.
    pub use crate::call::invoke_function_dynamic as invoke;
}
#[cfg(feature = "governance")]
pub mod governance;
pub mod macros;
pub mod object;
pub mod group;
pub mod runtime;
mod types;

// --- Contract macros ---
//
// The implementation lives in the sibling proc-macro crate because Rust does
// not allow a normal runtime crate to also be a proc-macro crate.  Consumers
// only need this re-exported Txplane API.
pub use txplane_derive::{
    entry_value,
    abilities, entry, entry_function, entry_method, txplane_no_erase, txplane_pub,
};
#[cfg(feature = "t6-group")]
pub use txplane_derive::{group_call, group_export};

// --- Ability traits (derive paths: ::txplane_runtime::KeyAbility, …) ---
pub use ability::{
    __PreventUserClone, __PreventUserCopy, __PreventUserDrop, __PreventUserKey, __PreventUserStore,
    CopyAbility, DropAbility, KeyAbility, Phantom, StoreAbility,
};

// #[macro_export] macros (print!/println!/group_call!/gr_assert!) live at the
// crate root automatically.
#[doc(hidden)]
pub use runtime::memory::arena_init;
#[doc(hidden)]
pub use runtime::memory::arena_init_if_needed;
pub use runtime::{
    _print, _print_fmt, _print_str, _println, _println_fmt, _println_str, PicArg,
    PRINT_EVENT_TOPICS, PRINT_EVENT_TYPE,
};
pub use call::{KcallError, KcallResult};
pub use runtime::{memory, panic};
#[allow(deprecated)] // Keep historical imports available during migration.
pub use runtime::{AbiResult, RetCode};

#[allow(dead_code)]
pub enum Abilities {}

// ---------------------------------------------------------------------------
// Short path aliases used by migrated sources
// ---------------------------------------------------------------------------
pub mod address {
    pub use crate::types::address::*;
}
pub mod ascii {
    pub use crate::collection::ascii::*;
}
pub mod string {
    pub use crate::collection::string::*;
}
pub mod option {
    pub use crate::collection::option::*;
}
pub mod vector {
    pub use crate::collection::vector::*;
}
pub mod bcs {
    pub use crate::codec::bcs::*;
}
pub mod type_name {
    pub use crate::types::type_name::*;
}
pub mod hash {
    pub use crate::types::hash::*;
}
pub mod u8 {
    pub use crate::types::u8::*;
}
pub mod u16 {
    pub use crate::types::u16::*;
}
pub mod u32 {
    pub use crate::types::u32::*;
}
pub mod u64 {
    pub use crate::types::u64::*;
}
pub mod url {
    pub use crate::types::url::*;
}
pub use types::ObjectId;
// ---------------------------------------------------------------------------
// Ability + BCS impls for stdlib leaf types (former crate::lib.rs)
// ---------------------------------------------------------------------------
use collection::ascii::{Char as AsciiChar, String as AsciiString};
use collection::option::Option as GrOption;
use collection::string::String as Utf8String;
use types::address::Address;
use types::type_name::TypeName;

impl_basic_abilities! {
    full:
        AsciiChar,
        AsciiString,
        Utf8String,
        TypeName,
        Address,
}

impl_container_abilities! {
    full:
        GrOption,
}

/// Compatibility wrapper for the scalar BCS encoder (`false = 0`, `true = 1`).
pub fn serialize_bool(value: bool) -> alloc::vec::Vec<u8> {
    codec::BcsSerializable::to_bcs_bytes(&value)
}

pub fn deserialize_bool(bytes: &[u8]) -> codec::BcsResult<bool> {
    if bytes.len() > 1 {
        return Err(codec::BcsError::InvalidInput);
    }
    if bytes.is_empty() {
        return Err(codec::BcsError::InsufficientBytes);
    }
    match bytes[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(codec::BcsError::InvalidInput),
    }
}

impl codec::BcsSerializable for bool {
    const FIXED_SIZE: Option<usize> = Some(1);

    #[inline]
    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        vector::Vec::from([u8::from(*self)])
    }

    fn write_bcs<W: codec::BcsWriter + ?Sized>(&self, writer: &mut W) -> codec::BcsResult<()> {
        writer.write(&[u8::from(*self)])
    }
}

impl codec::BcsDeserializable for bool {
    fn read_bcs(reader: &mut codec::BcsReader<'_>) -> codec::BcsResult<Self> {
        deserialize_bool(reader.take(1)?)
    }
}
