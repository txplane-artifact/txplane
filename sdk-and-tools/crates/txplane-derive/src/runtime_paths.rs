//! Runtime path mapping for generated code.
//!
//! Expanded tokens reference **`txplane_runtime`** (single package / single address surface).

/// Runtime path constants for generated code.
pub struct RuntimePaths;

impl RuntimePaths {
    pub const SDK_ROOT: &'static str = "::txplane_runtime";

    pub const KEY_ABILITY: &'static str = "::txplane_runtime::KeyAbility";
    pub const STORE_ABILITY: &'static str = "::txplane_runtime::StoreAbility";
    pub const COPY_ABILITY: &'static str = "::txplane_runtime::CopyAbility";
    pub const DROP_ABILITY: &'static str = "::txplane_runtime::DropAbility";

    pub const BCS_SERIALIZABLE: &'static str = "::txplane_runtime::codec::BcsSerializable";
    pub const BCS_DESERIALIZABLE: &'static str = "::txplane_runtime::codec::BcsDeserializable";

    pub const PREVENT_CLONE: &'static str = "::txplane_runtime::__PreventUserClone";
    pub const PREVENT_COPY: &'static str = "::txplane_runtime::__PreventUserCopy";
    pub const PREVENT_KEY: &'static str = "::txplane_runtime::__PreventUserKey";
    pub const PREVENT_STORE: &'static str = "::txplane_runtime::__PreventUserStore";
    pub const PREVENT_DROP: &'static str = "::txplane_runtime::__PreventUserDrop";
}

impl RuntimePaths {
    pub fn path_tokens(path: &'static str) -> proc_macro2::TokenStream {
        path.parse()
            .unwrap_or_else(|_| panic!("Invalid path string: {}", path))
    }

    pub fn key_ability() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::KEY_ABILITY)
    }

    pub fn store_ability() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::STORE_ABILITY)
    }

    pub fn copy_ability() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::COPY_ABILITY)
    }

    pub fn drop_ability() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::DROP_ABILITY)
    }

    pub fn bcs_serializable() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::BCS_SERIALIZABLE)
    }

    pub fn bcs_deserializable() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::BCS_DESERIALIZABLE)
    }

    pub fn prevent_clone() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::PREVENT_CLONE)
    }

    pub fn prevent_copy() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::PREVENT_COPY)
    }

    pub fn prevent_key() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::PREVENT_KEY)
    }

    pub fn prevent_store() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::PREVENT_STORE)
    }

    pub fn prevent_drop() -> proc_macro2::TokenStream {
        Self::path_tokens(Self::PREVENT_DROP)
    }
}
