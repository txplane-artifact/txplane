use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{parse_macro_input, Attribute, Expr, Ident, ItemFn, Meta, Pat, Token};

struct GroupExportConfig {
    module: Ident,
}

fn parse_config(attr: TokenStream2) -> syn::Result<GroupExportConfig> {
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let nested = parser.parse2(attr)?;
    let mut module = None;
    for meta in nested {
        match meta {
            Meta::NameValue(value) if value.path.is_ident("module") => {
                let Expr::Path(path) = value.value else {
                    return Err(syn::Error::new_spanned(
                        value,
                        "group_export: `module` expects an identifier",
                    ));
                };
                module = path.path.get_ident().cloned();
                if module.is_none() {
                    return Err(syn::Error::new_spanned(
                        path,
                        "group_export: `module` expects a single identifier",
                    ));
                }
            }
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "group_export: only `module = ident` is supported",
                ));
            }
        }
    }
    let module = module.ok_or_else(|| {
        syn::Error::new(
            proc_macro2::Span::call_site(),
            "group_export: missing required `module = ident`",
        )
    })?;
    Ok(GroupExportConfig { module })
}

fn is_group_export_attr(attribute: &Attribute) -> bool {
    attribute.path().is_ident("group_export")
        || attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "group_export")
}

/// Generate the ordinary RV32 ABI symbol referenced by `GroupExportV1`.
///
/// Group exports intentionally have a separate symbol namespace from external
/// `#[entry]` wrappers. The attribute keeps the source function available for
/// normal Rust calls and emits `group_<module>_<function>` as the loader target.
/// The first T6 fixture uses scalar arguments/returns; the wrapper preserves
/// the declared Rust signature so the compiler remains the ABI authority.
pub fn group_export_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut function = parse_macro_input!(item as ItemFn);
    let config = match parse_config(attr.into()) {
        Ok(config) => config,
        Err(error) => return error.to_compile_error().into(),
    };

    if function.sig.receiver().is_some() {
        return syn::Error::new_spanned(
            &function.sig,
            "group_export: methods are not supported; use a free function",
        )
        .to_compile_error()
        .into();
    }
    if !function.sig.generics.params.is_empty()
        || function
            .sig
            .generics
            .where_clause
            .as_ref()
            .is_some_and(|clause| !clause.predicates.is_empty())
    {
        return syn::Error::new_spanned(
            &function.sig.generics,
            "group_export: generic functions are not supported",
        )
        .to_compile_error()
        .into();
    }
    for argument in &function.sig.inputs {
        let syn::FnArg::Typed(argument) = argument else {
            continue;
        };
        if !matches!(&*argument.pat, Pat::Ident(_)) {
            return syn::Error::new_spanned(
                &argument.pat,
                "group_export: parameters must use simple identifiers",
            )
            .to_compile_error()
            .into();
        }
    }

    function.vis = syn::parse_quote!(pub);
    function
        .attrs
        .retain(|attribute| !is_group_export_attr(attribute));

    let function_name = function.sig.ident.clone();
    let export_name = format_ident!("group_{}_{}", config.module, function_name);
    let argument_names = function.sig.inputs.iter().filter_map(|argument| {
        let syn::FnArg::Typed(argument) = argument else {
            return None;
        };
        let Pat::Ident(pattern) = &*argument.pat else {
            return None;
        };
        Some(pattern.ident.clone())
    });
    let inputs = &function.sig.inputs;
    let output = &function.sig.output;

    let specs = std::env::var("TXPLANE_GROUP_SPECS").unwrap_or_default();
    let specs: serde_json::Value = serde_json::from_str(&specs).unwrap_or_default();
    let export = specs["exports"].as_array().and_then(|a| {
        a.iter()
            .find(|e| e["name"].as_str() == Some(&function_name.to_string()))
    });
    let legacy=function.sig.inputs.len()==1
        &&function.sig.inputs.iter().all(|arg|matches!(arg,syn::FnArg::Typed(a) if matches!(a.ty.as_ref(),syn::Type::Path(p) if p.path.is_ident("u32"))))
        &&matches!(&function.sig.output,syn::ReturnType::Type(_,ty) if matches!(ty.as_ref(),syn::Type::Path(p) if p.path.is_ident("u32")));
    if !legacy && !export.is_some_and(|e| e["abi_version"] == 2) {
        return syn::Error::new_spanned(
            &function.sig,
            "new group signatures require generated version-2 source bindings from build.rs",
        )
        .to_compile_error()
        .into();
    }
    if let Some(export) = export.filter(|e| e["abi_version"] == 2) {
        let hash = crate::group_call::signature_hash(export);
        let types: Vec<_> = function
            .sig
            .inputs
            .iter()
            .filter_map(|a| {
                if let syn::FnArg::Typed(a) = a {
                    Some(&a.ty)
                } else {
                    None
                }
            })
            .collect();
        let args: Vec<_> = argument_names.collect();
        return quote!{
            #function
            #[no_mangle] #[inline(never)]
            pub unsafe extern "C" fn #export_name(ptr:u32,len:u32)->u32 {
                ::txplane_runtime::arena_init_if_needed();
                unsafe{let _=::core::ptr::read_volatile(::core::ptr::addr_of!(::txplane_runtime::call::__txplane_member_runtime_v1).cast::<u32>());}
                let input=unsafe{::txplane_runtime::group::arguments(ptr,len,[#(#hash),*])};
                let mut remaining=input;
                if !(true #(&& ::txplane_runtime::entry_adapter::input_is_valid::<#types>(&mut remaining))*)||!remaining.is_empty(){::txplane_runtime::fail(0xF104,b"group input encoding or alias");}
                let mut remaining=input;
                #(let #args=::txplane_runtime::entry_adapter::decode_input::<#types>(&mut remaining);)*
                self::#function_name(#(#args),*)
            }
        }.into();
    }
    quote! {
        #function

        #[no_mangle]
        #[inline(never)]
        pub extern "C" fn #export_name(#inputs) #output {
            ::txplane_runtime::arena_init_if_needed();
            // Keep the loader-owned per-member cell in this independently
            // linked ELF without requiring a user-visible retention call.
            unsafe {
                let _ = ::core::ptr::read_volatile(
                    ::core::ptr::addr_of!(
                        ::txplane_runtime::call::__txplane_member_runtime_v1
                    ).cast::<u32>(),
                );
            }
            self::#function_name(#(#argument_names),*)
        }
    }
    .into()
}
