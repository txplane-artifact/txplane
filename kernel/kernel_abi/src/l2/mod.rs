//! Kernel-private Stable ABI V1 runtime adapters.
//!
//! Cross-component records are imported from [`txplane_abi`]. This module
//! contains Kernel-context validation and placement/runtime carriers layered on
//! shared records. It owns no wire family and is not a second public ABI crate.

pub mod function_entries;
pub mod kernel_module_validation;
pub mod module_image_seal;
pub mod service_bindings;
