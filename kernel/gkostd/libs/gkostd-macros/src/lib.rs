// SPDX-License-Identifier: MPL-2.0

//! Proc macros for [`gkostd`] (pool guest-kernel runtime).

use proc_macro::TokenStream;
use quote::quote;
use syn::{Ident, ItemFn, ItemStatic, LitStr, parse_macro_input};

/// Exports a static with its Rust identifier as a stable linker symbol.
#[proc_macro_attribute]
pub fn exported(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStatic);
    quote!(
        // SAFETY: The consuming crate owns the unique exported identifier.
        #[unsafe(no_mangle)]
        #item
    )
    .into()
}

/// Exports a function with its Rust identifier as a stable linker symbol.
#[proc_macro_attribute]
pub fn exported_fn(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemFn);
    quote!(
        // SAFETY: The consuming crate owns the unique exported identifier.
        #[unsafe(no_mangle)]
        #item
    )
    .into()
}

/// Places a function or static in an audited linker section without opening unsafe-code
/// linting in the consuming Kernel module.
#[proc_macro_attribute]
pub fn link_section(attr: TokenStream, item: TokenStream) -> TokenStream {
    let section = parse_macro_input!(attr as LitStr);
    let item = parse_macro_input!(item as syn::Item);
    if !matches!(item, syn::Item::Fn(_) | syn::Item::Static(_)) {
        return syn::Error::new_spanned(item, "expected a function or static")
            .to_compile_error()
            .into();
    }
    quote!(
        // SAFETY: Linker layout tests validate every section registered here.
        #[unsafe(link_section = #section)]
        #item
    )
    .into()
}

/// Places a function in an audited executable linker section. Kernel layout
/// checks remain responsible for section permissions and fixed helper addresses.
#[proc_macro_attribute]
pub fn link_section_fn(attr: TokenStream, item: TokenStream) -> TokenStream {
    let section = parse_macro_input!(attr as LitStr);
    let item = parse_macro_input!(item as ItemFn);
    quote!(
        // SAFETY: Linker layout tests validate every section registered here.
        #[unsafe(link_section = #section)]
        #item
    )
    .into()
}

/// Replaces a zero-argument `fn() -> u32` body with the address of one linker
/// symbol. The unsafe extern declaration remains owned by this runtime macro.
#[proc_macro_attribute]
pub fn linker_address(attr: TokenStream, item: TokenStream) -> TokenStream {
    let symbol = parse_macro_input!(attr as Ident);
    let function = parse_macro_input!(item as ItemFn);
    let visibility = &function.vis;
    let signature = &function.sig;
    quote!(
        #visibility #signature {
            unsafe extern "C" {
                static #symbol: u8;
            }
            ::core::ptr::addr_of!(#symbol) as u32
        }
    )
    .into()
}

/// Marks the pool guest kernel entry; emits `__gkostd_main` (no task scheduler epilogue).
#[proc_macro_attribute]
pub fn main(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let main_fn = parse_macro_input!(item as ItemFn);
    let main_fn_name = &main_fn.sig.ident;

    quote!(
        // SAFETY: The name does not collide with other symbols.
        #[unsafe(no_mangle)]
        extern "Rust" fn __gkostd_main() -> ! {
            #main_fn_name();
        }

        #[expect(unused)]
        #main_fn
    )
    .into()
}

/// Overrides the weak default `__gkostd_panic_handler` in gkostd.
#[proc_macro_attribute]
pub fn panic_handler(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let handler_fn = parse_macro_input!(item as ItemFn);
    let handler_fn_name = &handler_fn.sig.ident;

    quote!(
        // SAFETY: The name does not collide with other symbols.
        #[unsafe(no_mangle)]
        extern "Rust" fn __gkostd_panic_handler(info: &::core::panic::PanicInfo) -> ! {
            #handler_fn_name(info);
        }

        #[expect(unused)]
        #handler_fn
    )
    .into()
}

/// Registers the global frame allocator static for gkostd.
#[proc_macro_attribute]
pub fn global_frame_allocator(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStatic);
    let static_name = &item.ident;

    quote!(
        // SAFETY: The name does not collide with other symbols.
        #[unsafe(no_mangle)]
        static __GLOBAL_FRAME_ALLOCATOR_REF: &'static dyn ::gkostd::mm::frame::GlobalFrameAllocator =
            &#static_name;

        #item
    )
    .into()
}

/// Registers the global heap allocator static for gkostd.
#[proc_macro_attribute]
pub fn global_heap_allocator(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStatic);
    let static_name = &item.ident;

    quote!(
        // SAFETY: The name does not collide with other symbols.
        #[unsafe(no_mangle)]
        static __GLOBAL_HEAP_ALLOCATOR_REF: &'static dyn ::gkostd::mm::heap::GlobalHeapAllocator =
            &#static_name;

        #item
    )
    .into()
}

/// Registers the layout → [`SlotInfo`] map used by the heap dispatcher.
#[proc_macro_attribute]
pub fn global_heap_allocator_slot_map(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemFn);
    let fn_name = &item.sig.ident;

    quote!(
        // SAFETY: The name does not collide with other symbols.
        #[unsafe(no_mangle)]
        const extern "Rust" fn __global_heap_slot_info_from_layout(
            layout: ::core::alloc::Layout,
        ) -> ::core::option::Option<::gkostd::mm::heap::SlotInfo> {
            #fn_name(layout)
        }

        #item
    )
    .into()
}
