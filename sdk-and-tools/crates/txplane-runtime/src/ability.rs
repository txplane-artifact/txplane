//! Ability traits used by `#[txplane_runtime::abilities]` (from `txplane-derive`).
//!

use alloc::vec::Vec;

/// Type can be stored in global state.
pub trait StoreAbility {}

/// Type can be copied by value.
pub trait CopyAbility {}

/// Type can be explicitly destroyed.
pub trait DropAbility {}

/// Type has a globally unique key identity.
pub trait KeyAbility {}

/// Marker for phantom type parameters in the abilities macro (`T: phantom`).
pub trait Phantom {}

pub trait __PreventUserClone {}
pub trait __PreventUserCopy {}
pub trait __PreventUserKey {}
pub trait __PreventUserStore {}
pub trait __PreventUserDrop {}

impl<T: Clone> __PreventUserClone for T {}
impl<T: Copy> __PreventUserCopy for T {}
impl<T: KeyAbility> __PreventUserKey for T {}
impl<T: StoreAbility> __PreventUserStore for T {}
impl<T: DropAbility> __PreventUserDrop for T {}

/// Batch-impl ability traits for primitive / leaf types.
#[macro_export]
macro_rules! impl_basic_abilities {
    (full: $($ty:ty),* $(,)?) => {
        $(
            impl $crate::StoreAbility for $ty {}
            impl $crate::CopyAbility for $ty {}
            impl $crate::DropAbility for $ty {}
        )*
    };
    (store_drop: $($ty:ty),* $(,)?) => {
        $(
            impl $crate::StoreAbility for $ty {}
            impl $crate::DropAbility for $ty {}
        )*
    };
}

/// Batch-impl conditional ability traits for containers.
#[macro_export]
macro_rules! impl_container_abilities {
    (full: $($container:ident),* $(,)?) => {
        $(
            impl<T: $crate::StoreAbility> $crate::StoreAbility for $container<T> {}
            impl<T: $crate::CopyAbility> $crate::CopyAbility for $container<T> {}
            impl<T: $crate::DropAbility> $crate::DropAbility for $container<T> {}
        )*
    };
    (store_drop: $($container:ident),* $(,)?) => {
        $(
            impl<T: $crate::StoreAbility> $crate::StoreAbility for $container<T> {}
            impl<T: $crate::DropAbility> $crate::DropAbility for $container<T> {}
        )*
    };
    (two_param_store_drop: $($container:ident),* $(,)?) => {
        $(
            impl<K: $crate::StoreAbility, V: $crate::StoreAbility> $crate::StoreAbility for $container<K, V> {}
            impl<K: $crate::DropAbility, V: $crate::DropAbility> $crate::DropAbility for $container<K, V> {}
        )*
    };
}

impl_basic_abilities! {
    full:
        u8, u16, u32, u64, u128, usize,
        i8, i16, i32, i64, i128, isize,
        f32, f64,
        bool, char,
}

impl_container_abilities! {
    full:
        Vec,
}

impl<T: StoreAbility, const N: usize> StoreAbility for [T; N] {}
impl<T: CopyAbility, const N: usize> CopyAbility for [T; N] {}
impl<T: DropAbility, const N: usize> DropAbility for [T; N] {}

impl<T: StoreAbility> StoreAbility for [T] {}
impl<T: CopyAbility> CopyAbility for [T] {}
impl<T: DropAbility> DropAbility for [T] {}

macro_rules! impl_tuple_abilities {
    ($($T:ident),*) => {
        impl<$($T: StoreAbility),*> StoreAbility for ($($T,)*) {}
        impl<$($T: CopyAbility),*> CopyAbility for ($($T,)*) {}
        impl<$($T: DropAbility),*> DropAbility for ($($T,)*) {}
    };
}

impl_tuple_abilities!();
impl_tuple_abilities!(T1);
impl_tuple_abilities!(T1, T2);
impl_tuple_abilities!(T1, T2, T3);
impl_tuple_abilities!(T1, T2, T3, T4);
impl_tuple_abilities!(T1, T2, T3, T4, T5);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7, T8);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7, T8, T9);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11);
impl_tuple_abilities!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12);
