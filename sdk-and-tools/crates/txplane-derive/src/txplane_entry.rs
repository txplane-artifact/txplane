use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::token::Comma;
use syn::{
    parse_macro_input, parse_quote, Attribute, Expr, ExprLit, ItemFn, Lit, Meta, PatType, Receiver,
    ReturnType, Token, Type,
};

use crate::move_module_name::move_module_name_from_span;

fn attr_path_last_is(a: &Attribute, name: &str) -> bool {
    a.path().is_ident(name) || a.path().segments.last().is_some_and(|s| s.ident == name)
}

fn is_entry_attr(a: &Attribute) -> bool {
    attr_path_last_is(a, "entry")
}

struct EntryConfig {
    module: Option<syn::Ident>,
    self_binding: Option<syn::Ident>,
}

fn parse_entry_config2(attr: TokenStream2) -> syn::Result<EntryConfig> {
    if attr.is_empty() {
        return Ok(EntryConfig {
            module: None,
            self_binding: None,
        });
    }

    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let nested = parser.parse2(attr.clone())?;

    let mut module = None;
    let mut self_binding = None;

    for meta in nested {
        match meta {
            Meta::NameValue(name_value) if name_value.path.is_ident("module") => {
                let syn::Expr::Path(expr_path) = &name_value.value else {
                    return Err(syn::Error::new_spanned(
                        &name_value,
                        "entry: `module` expects an identifier",
                    ));
                };
                let Some(ident) = expr_path.path.get_ident().cloned() else {
                    return Err(syn::Error::new_spanned(
                        &name_value,
                        "entry: `module` expects a single identifier",
                    ));
                };
                module = Some(ident);
            }
            Meta::NameValue(_) => {
                return Err(syn::Error::new_spanned(
                    meta,
                    "entry: only optional `module = ident` is supported",
                ));
            }
            Meta::Path(_) | Meta::List(_) => {}
        }
    }

    // Optional legacy: single string literal for self binding name
    let legacy_parser = Punctuated::<Expr, Comma>::parse_terminated;
    if let Ok(punctuated) = legacy_parser.parse2(attr) {
        let strings: Vec<String> = punctuated
            .into_iter()
            .filter_map(|e| {
                if let Expr::Lit(ExprLit {
                    lit: Lit::Str(s), ..
                }) = e
                {
                    Some(s.value())
                } else {
                    None
                }
            })
            .collect();
        if strings.len() == 1 {
            self_binding = Some(syn::parse_str(&strings[0])?);
        } else if strings.len() > 1 {
            return Err(syn::Error::new(
                proc_macro2::Span::call_site(),
                "entry: at most one string argument (optional `self` binding name)",
            ));
        }
    }

    Ok(EntryConfig {
        module,
        self_binding,
    })
}

#[derive(Clone)]
enum ValueKind {
    LeScalar,
    Bcs(Type),
}

fn type_as_path_ident_str(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        _ => None,
    }
}

fn classify_scalar_or_bcs(ty: &Type) -> ValueKind {
    if let Some(s) = type_as_path_ident_str(ty) {
        match s.as_str() {
            "u8" | "i8" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64" | "u128" | "i128"
            | "bool" => return ValueKind::LeScalar,
            _ => {}
        }
    }
    ValueKind::Bcs(ty.clone())
}

fn classify_return(ret: &ReturnType) -> Result<Option<ValueKind>, syn::Error> {
    match ret {
        ReturnType::Default => Ok(None),
        ReturnType::Type(_, ty) => {
            if let Type::Tuple(t) = &**ty {
                if t.elems.is_empty() {
                    return Ok(None);
                }
                if t.elems.len() < 2
                    || t.elems.iter().any(
                        |element| !matches!(element, Type::Path(path) if path.path.is_ident("u32")),
                    )
                {
                    return Err(syn::Error::new_spanned(
                        ty,
                        "ordinary entry tuple returns require u32 values within the selected profile capacity",
                    ));
                }
            }
            Ok(Some(classify_scalar_or_bcs(ty)))
        }
    }
}

#[derive(Clone)]
enum ParamClass {
    ByValue(Type),
    MutRef(Type),
    ImmRef(Type),
    SliceU8,
}

fn is_u8_byte_slice_type(ty: &Type) -> bool {
    if let Type::Slice(s) = ty {
        if let Type::Path(p) = s.elem.as_ref() {
            return p.path.is_ident("u8");
        }
    }
    false
}

fn classify_param(pat_ty: &PatType) -> Result<ParamClass, syn::Error> {
    match &*pat_ty.ty {
        Type::Reference(type_ref) => {
            if is_u8_byte_slice_type(&*type_ref.elem) && type_ref.mutability.is_none() {
                return Ok(ParamClass::SliceU8);
            }
            match (type_ref.mutability, &*type_ref.elem) {
                (Some(_), t) if is_u8_byte_slice_type(t) => Err(syn::Error::new_spanned(
                    &pat_ty.ty,
                    "entry (ABI): &mut [u8] is not supported",
                )),
                (Some(_), _) => Ok(ParamClass::MutRef((*type_ref.elem).clone())),
                (None, Type::Path(_) | Type::Array(_)) => {
                    Ok(ParamClass::ImmRef((*type_ref.elem).clone()))
                }
                (None, _) => Err(syn::Error::new_spanned(
                    &pat_ty.ty,
                    "entry (ABI): unsupported immutable reference; use a named type or &[u8]",
                )),
            }
        }
        ty => Ok(ParamClass::ByValue(ty.clone())),
    }
}

fn receiver_to_param_class(r: &Receiver) -> Result<ParamClass, syn::Error> {
    let self_ty: Type = parse_quote!(Self);
    if r.reference.is_none() {
        return Ok(ParamClass::ByValue(self_ty));
    }
    if r.mutability.is_some() {
        Ok(ParamClass::MutRef(self_ty))
    } else {
        Ok(ParamClass::ImmRef(self_ty))
    }
}

fn gen_decode_by_value(
    v: &syn::Ident,
    bi: &syn::Ident,
    di: &syn::Ident,
    ty: &Type,
) -> syn::Result<TokenStream2> {
    let vk = classify_scalar_or_bcs(ty);
    Ok(match vk {
        ValueKind::LeScalar => {
            let Some(name) = type_as_path_ident_str(ty) else {
                return Err(syn::Error::new_spanned(
                    ty,
                    "entry (ABI): expected a named type path for scalar",
                ));
            };
            match name.as_str() {
                "u8" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 1, "u8 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 1, "u8 payload");
                    let #v: u8 = #bi[0];
                },
                "i8" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 1, "i8 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 1, "i8 payload");
                    let #v: i8 = #bi[0] as i8;
                },
                "u16" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 2, "u16 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 2, "u16 payload");
                    let #v = u16::from_le_bytes([#bi[0], #bi[1]]);
                },
                "i16" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 2, "i16 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 2, "i16 payload");
                    let #v = i16::from_le_bytes([#bi[0], #bi[1]]);
                },
                "u32" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 4, "u32 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 4, "u32 payload");
                    let #v = u32::from_le_bytes([#bi[0], #bi[1], #bi[2], #bi[3]]);
                },
                "i32" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 4, "i32 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 4, "i32 payload");
                    let #v = i32::from_le_bytes([#bi[0], #bi[1], #bi[2], #bi[3]]);
                },
                "u64" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 8, "u64 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 8, "u64 payload");
                    let #v = u64::from_le_bytes([
                        #bi[0], #bi[1], #bi[2], #bi[3], #bi[4], #bi[5], #bi[6], #bi[7],
                    ]);
                },
                "i64" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 8, "i64 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 8, "i64 payload");
                    let #v = i64::from_le_bytes([
                        #bi[0], #bi[1], #bi[2], #bi[3], #bi[4], #bi[5], #bi[6], #bi[7],
                    ]);
                },
                "u128" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 16, "u128 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 16, "u128 payload");
                    let #v = u128::from_le_bytes([
                        #bi[0], #bi[1], #bi[2], #bi[3], #bi[4], #bi[5], #bi[6], #bi[7],
                        #bi[8], #bi[9], #bi[10], #bi[11], #bi[12], #bi[13], #bi[14], #bi[15],
                    ]);
                },
                "i128" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 16, "i128 byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 16, "i128 payload");
                    let #v = i128::from_le_bytes([
                        #bi[0], #bi[1], #bi[2], #bi[3], #bi[4], #bi[5], #bi[6], #bi[7],
                        #bi[8], #bi[9], #bi[10], #bi[11], #bi[12], #bi[13], #bi[14], #bi[15],
                    ]);
                },
                "bool" => quote! {
                    txplane_runtime::gr_assert_eq!(#di.byte_len, 1, "bool byte_len");
                    txplane_runtime::gr_assert_eq!(#bi.len() as u32, 1, "bool payload");
                    let #v = #bi[0] != 0;
                },
                _ => unreachable!(),
            }
        }
        ValueKind::Bcs(ty) => quote! {
            txplane_runtime::gr_assert_eq!(
                #bi.len() as u32,
                #di.byte_len,
                "BCS by-value payload vs descriptor"
            );
            let #v = ::txplane_runtime::bcs::from_bytes::<#ty>(#bi)
                .expect("BCS decode (by-value)");
        },
    })
}

fn gen_byte_len_preflight(class: &ParamClass, di: &syn::Ident, bi: &syn::Ident) -> TokenStream2 {
    match class {
        ParamClass::ByValue(_) => quote! {},
        ParamClass::SliceU8 => quote! {
            txplane_runtime::gr_assert!(!#bi.is_empty() || #di.byte_len == 0, "slice arg empty");
            txplane_runtime::gr_assert_eq!(
                #bi.len() as u32,
                #di.byte_len,
                "slice len vs descriptor"
            );
        },
        ParamClass::MutRef(_) => quote! {
            txplane_runtime::gr_assert!(!#bi.is_empty(), "mut ref payload empty");
            txplane_runtime::gr_assert_eq!(
                #bi.len() as u32,
                #di.byte_len,
                "mut ref payload vs descriptor"
            );
        },
        ParamClass::ImmRef(_) => quote! {
            txplane_runtime::gr_assert!(!#bi.is_empty(), "imm ref BCS empty");
            txplane_runtime::gr_assert_eq!(
                #bi.len() as u32,
                #di.byte_len,
                "imm ref BCS len vs descriptor"
            );
        },
    }
}

fn encode_return_element(ty: &Type, value_ident: &syn::Ident) -> TokenStream2 {
    if let Type::Tuple(tuple) = ty {
        // classify_return has checked the u32 shape; the generated assertion
        // checks the selected runtime profile without a second quota constant.
        // Encode directly: generic BCS tuple implementations need not cover
        // every protocol arity, and no growing allocation is needed here.
        let fields: Vec<_> = (0..tuple.elems.len()).map(syn::Index::from).collect();
        let count = fields.len();
        let size = 4 * count;
        return quote! {{
            const { assert!(#count <= ::txplane_runtime::call::ENTRY_SCALAR_LIMIT,
                "entry return exceeds the selected profile capacity"); }
            let mut bytes = [0u8; #size];
            #(bytes[4 * #fields..4 * #fields + 4]
                .copy_from_slice(&#value_ident.#fields.to_le_bytes());)*
            bytes
        }};
    }
    quote! {
        ::txplane_runtime::bcs::to_bytes(&#value_ident)
    }
}

pub(crate) fn expand_entry(attr: TokenStream, input: ItemFn) -> syn::Result<TokenStream2> {
    expand_entry2(attr.into(), input)
}

pub(crate) fn expand_entry2(attr: TokenStream2, mut input: ItemFn) -> syn::Result<TokenStream2> {
    if !input.sig.generics.params.is_empty()
        || input
            .sig
            .generics
            .where_clause
            .as_ref()
            .is_some_and(|clause| !clause.predicates.is_empty())
    {
        return Err(syn::Error::new_spanned(
            &input.sig.generics,
            "ABI-visible TxPlane entries must be monomorphic; instantiate the concrete entry in source",
        ));
    }
    let config = parse_entry_config2(attr)?;

    // An `#[entry]` function is part of the contract's public ABI even when
    // the author writes it as a private Rust helper.  Keep the source-level
    // ergonomics small and make the visibility visible to fork-rustc's ABI
    // collector; the generated wrapper is public as well, so this does not
    // widen the callable surface beyond an already-declared entry.
    input.vis = parse_quote!(pub);

    let ret_kind = classify_return(&input.sig.output)?;
    let (impl_generics, ty_generics, where_clause) = input.sig.generics.split_for_impl();
    let turbofish = ty_generics.as_turbofish();
    let has_generics = !input.sig.generics.params.is_empty();

    input.attrs.retain(|a| !is_entry_attr(a));

    let fn_name = &input.sig.ident;
    let module_ident = match &config.module {
        Some(module) => module.clone(),
        None => {
            let inferred = move_module_name_from_span(input.sig.ident.span())?;
            syn::Ident::new(&inferred, input.sig.ident.span())
        }
    };
    let entry_name = format_ident!("entry_{}_{}", module_ident, fn_name);
    let keep_name = format_ident!("__KEEP_{}", entry_name);
    let marker_name = format_ident!("__txplane_entry_marker_v1_{}_{}", module_ident, fn_name);

    const TXPLANE_PUBLIC_DOC_MARKER: &str = "\n\ntxplane_visibility(public)\n\n";
    const TXPLANE_ENTRY_DOC_MARKER: &str = "\n\ntxplane_is_entry\n\n";
    let entry_export_symbol = format!("entry_{}_{}", module_ident, fn_name);
    let entry_export_doc_marker =
        format!("\n\ntxplane-metadata:entry_export name={entry_export_symbol}\n\n");
    input
        .attrs
        .push(parse_quote!(#[doc = #TXPLANE_PUBLIC_DOC_MARKER]));
    input
        .attrs
        .push(parse_quote!(#[doc = #TXPLANE_ENTRY_DOC_MARKER]));
    input
        .attrs
        .push(parse_quote!(#[doc = #entry_export_doc_marker]));

    let is_method = input.sig.receiver().is_some();
    let self_binding = config
        .self_binding
        .unwrap_or_else(|| format_ident!("instance"));

    let mut classes: Vec<ParamClass> = Vec::new();
    if let Some(recv) = input.sig.receiver() {
        classes.push(receiver_to_param_class(&recv)?);
    }
    for arg in &input.sig.inputs {
        let syn::FnArg::Typed(pat_ty) = arg else {
            continue;
        };
        classes.push(classify_param(pat_ty)?);
    }

    let n = classes.len();
    let n_lit = n as u32;

    let mut decode_block = TokenStream2::new();
    let mut call_args = TokenStream2::new();
    let mut writebacks = TokenStream2::new();

    for (i, class) in classes.iter().enumerate() {
        let di = format_ident!("d{}", i);
        let bi = format_ident!("b{}", i);
        let v: syn::Ident = if is_method && i == 0 {
            self_binding.clone()
        } else {
            format_ident!("__abi_v{}", i)
        };

        let pass_check = match class {
            ParamClass::ByValue(_) => quote! {
                txplane_runtime::gr_assert_eq!(
                    #di.pass_mode,
                    ::txplane_runtime::abi_guest::ABI_PASS_MODE_BY_VALUE,
                    "ByValue pass mode"
                );
            },
            ParamClass::SliceU8 => quote! {},
            ParamClass::MutRef(_) => quote! {
                txplane_runtime::gr_assert_eq!(
                    #di.pass_mode,
                    ::txplane_runtime::abi_guest::ABI_PASS_MODE_BY_MUTABLE_REF,
                    "ByMut pass mode"
                );
            },
            ParamClass::ImmRef(_) => quote! {
                txplane_runtime::gr_assert_eq!(
                    #di.pass_mode,
                    ::txplane_runtime::abi_guest::ABI_PASS_MODE_BY_IMMUTABLE_REF,
                    "ByImm pass mode"
                );
            },
        };

        let abi_region_checks = match class {
            ParamClass::SliceU8 => quote! {
                ::txplane_runtime::abi_guest::assert_pass_mode_for_slice_u8(#di);
            },
            _ => quote! {
                ::txplane_runtime::abi_guest::assert_pass_mode_region(#di);
                #pass_check
            },
        };

        let pre = gen_byte_len_preflight(class, &di, &bi);

        let decode = match class {
            ParamClass::ByValue(ty) => gen_decode_by_value(&v, &bi, &di, ty)?,
            ParamClass::SliceU8 => quote! {
                #pre
                let #v: &[u8] = #bi.as_slice();
            },
            ParamClass::MutRef(inner_ty) => quote! {
                #pre
                let mut #v = core::mem::ManuallyDrop::new(
                    ::txplane_runtime::bcs::from_bytes::<#inner_ty>(#bi)
                        .expect("BCS decode (mutable reference)"),
                );
            },
            ParamClass::ImmRef(inner_ty) => quote! {
                #pre
                let #v = ::txplane_runtime::bcs::from_bytes::<#inner_ty>(#bi)
                    .expect("BCS decode (immutable reference)");
            },
        };

        decode_block.extend(quote! {
            let (#di, #bi) = &call_args[#i];
            #abi_region_checks
        });

        match class {
            ParamClass::ByValue(ty) => {
                if matches!(classify_scalar_or_bcs(ty), ValueKind::LeScalar) {
                    decode_block.extend(quote! { #decode });
                } else {
                    decode_block.extend(quote! {
                        #pre
                        #decode
                    });
                }
            }
            ParamClass::SliceU8 | ParamClass::MutRef(_) | ParamClass::ImmRef(_) => {
                decode_block.extend(quote! { #decode });
            }
        }

        match class {
            ParamClass::MutRef(_) => call_args.extend(quote! { &mut *#v, }),
            ParamClass::ImmRef(_) => call_args.extend(quote! { &#v, }),
            ParamClass::ByValue(_) | ParamClass::SliceU8 => call_args.extend(quote! { #v, }),
        }

        if let ParamClass::MutRef(inner_ty) = class.clone() {
            writebacks.extend(quote! {
                let _wb = ::txplane_runtime::bcs::to_bytes(&*#v as &#inner_ty);
                ::txplane_runtime::abi_guest::append_writeback_payload(&parsed, #di, &_wb);
            });
        }
    }

    let call_expr = if is_method {
        let method_ident = fn_name;
        quote! { Self::#method_ident #turbofish ( #call_args ) }
    } else {
        quote! { #fn_name #turbofish ( #call_args ) }
    };

    let write_return = match ret_kind {
        None => quote! {
            #call_expr;
            // A unit entry has no ordinary Suite 4 return payload.  Preserve
            // the existing descriptor marker for the compatibility prelink
            // path, but terminate with an empty KCALL_RETURN payload.
            let __abi_ret_inner: ::txplane_runtime::vector::Vec<::txplane_runtime::vector::Vec<u8>> =
                ::txplane_runtime::vector::Vec::new();
            let __abi_ret_bytes = ::txplane_runtime::bcs::to_bytes(&__abi_ret_inner);
            ::txplane_runtime::abi_guest::write_return_descriptor(
                parsed.base, &parsed.header, &__abi_ret_bytes);
            #writebacks
            ::txplane_runtime::call::return_value(&[]);
        },
        Some(ValueKind::LeScalar) | Some(ValueKind::Bcs(_)) => {
            let ret_ty = match &input.sig.output {
                ReturnType::Type(_, t) => t.as_ref(),
                _ => unreachable!(),
            };
            let element_bytes = encode_return_element(ret_ty, &format_ident!("__abi_result"));
            quote! {
                let __abi_result = #call_expr;
                // Suite 4 ordinary returns are the direct typed payload.  The
                // legacy Vec<Vec<u8>> envelope is not part of the Entry ABI.
                let __abi_ret_bytes = #element_bytes;
                ::txplane_runtime::abi_guest::write_return_descriptor(
                    parsed.base, &parsed.header, &__abi_ret_bytes);
                #writebacks
                ::txplane_runtime::call::return_value(&__abi_ret_bytes);
            }
        }
    };

    if input.sig.inputs.iter().any(|arg| matches!(arg, syn::FnArg::Typed(arg) if txplane_build::entry::is_unsupported_object_parameter(&arg.ty))) {
        return Err(syn::Error::new_spanned(&input.sig, "ObjectRef/ObjectMut parameters are not supported"));
    }
    let runner_body = quote! { #decode_block #write_return };

    let entry_body = quote! {
        let frame_id = ::txplane_runtime::abi_guest::current_frame_id();
        if frame_id == 0 {
            txplane_runtime::arena_init();
        }
        let abi_base = ::txplane_runtime::abi_guest::current_active_abi_base();
        let mut parsed_opt = ::txplane_runtime::abi_guest::try_parse_parsed_abi_at(abi_base);
        txplane_runtime::gr_assert!(!parsed_opt.vec.is_empty(), "entry: ABI parse failed");
        let parsed = parsed_opt.extract();
        let abi_args = ::txplane_runtime::abi_guest::load_abi_arguments(&parsed);
        if frame_id != 0 {
            txplane_runtime::gr_assert!(
                !abi_args.is_empty(),
                "cross-call entry requires function prefix"
            );
        }
        let mut call_args: ::txplane_runtime::vector::Vec<(
            ::txplane_runtime::abi_guest::AbiArgumentDescriptorV1,
            ::txplane_runtime::vector::Vec<u8>,
        )> = ::txplane_runtime::vector::Vec::new();
        let mut idx =
            ::txplane_runtime::abi_guest::ABI_POOL_INDEX_BUSINESS_BASE as usize;
        while idx < abi_args.len() {
            let (desc, payload) = &abi_args[idx];
            call_args.push((*desc, payload.clone()));
            idx += 1;
        }
        txplane_runtime::gr_assert_eq!(
            call_args.len() as u32,
            #n_lit,
            "ABI arg count mismatch"
        );
        #runner_body
    };

    let entry_fn = if has_generics {
        quote! {
            pub fn #entry_name #impl_generics() #where_clause {
                #entry_body
            }
        }
    } else if is_method {
        quote! {
            #[no_mangle]
            #[inline(never)]
            pub extern "C" fn #entry_name() {
                #entry_body
            }
        }
    } else {
        quote! {
            // Stable contracts use txplane_domain_entry! to dispatch and return
            // values. Retain only a non-callable ABI discovery marker here.
            #[allow(unexpected_cfgs)]
            #[cfg(txplane_stable_entry)]
            #[no_mangle]
            #[used]
            #[allow(non_upper_case_globals)]
            pub static #marker_name: u8 = 1;

            #[allow(unexpected_cfgs)]
            #[cfg(not(txplane_stable_entry))]
            #[no_mangle]
            #[inline(never)]
            pub extern "C" fn #entry_name() {
                #entry_body
            }

            #[allow(unexpected_cfgs)]
            #[cfg(not(txplane_stable_entry))]
            #[used]
            #[allow(non_upper_case_globals)]
            static #keep_name: extern "C" fn() = #entry_name;
        }
    };

    Ok(quote! {
        #input
        #entry_fn
    })
}

pub fn entry_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);
    match expand_entry(attr, input) {
        Ok(t) => t.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_entry_keeps_callable_rust_handler_without_legacy_runtime_dependencies() {
        let input: ItemFn = syn::parse_quote! { fn value() -> u32 { 7 } };
        let expanded = expand_entry2(quote!(module = demo), input).unwrap();
        let fixed = expand_entry2(quote!(module = demo), syn::parse_quote! {
            fn fixed(input: &[u8; 16384]) -> &[u8; 16384] { input }
        }).unwrap();
        let dynamic = expand_entry2(quote!(module = demo), syn::parse_quote! {
            fn dynamic(input: &[u8]) -> &[u8] { input }
        }).unwrap();
        let directory =
            std::env::temp_dir().join(format!("txplane-stable-marker-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let source = directory.join("check.rs");
        let binary = directory.join("check");
        // No legacy ABI parser or BCS implementation is linked. The handler
        // must remain callable and the metadata marker must survive compilation.
        std::fs::write(
            &source,
            quote! {
                #expanded
                #fixed
                #dynamic
                fn main() {
                    assert_eq!(value(), 7);
                    assert_eq!(__txplane_entry_marker_v1_demo_value, 1);
                    let bytes = [9u8; 16384];
                    assert_eq!(fixed(&bytes), &bytes);
                    assert_eq!(dynamic(&bytes[..16376]), &bytes[..16376]);
                    assert_eq!(__txplane_entry_marker_v1_demo_fixed, 1);
                    assert_eq!(__txplane_entry_marker_v1_demo_dynamic, 1);
                }
            }
            .to_string(),
        )
        .unwrap();
        let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let built = std::process::Command::new(compiler)
            .args([
                "--cfg",
                "txplane_stable_entry",
                "--check-cfg",
                "cfg(txplane_stable_entry)",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        assert!(std::process::Command::new(binary)
            .status()
            .unwrap()
            .success());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn ordinary_tuple_returns_are_bounded_scalar_words() {
        for ty in [
            quote!((u32, u32)),
            quote!((u32, u32, u32)),
            quote!((u32, u32, u32, u32)),
            quote!((u32, u32, u32, u32, u32)),
        ] {
            let output: ReturnType = syn::parse2(quote!(-> #ty)).unwrap();
            assert!(classify_return(&output).unwrap().is_some());
        }
        for ty in [
            quote!((u32,)),
            quote!((u32, u64)),
            quote!(((u32, u32), u32)),
        ] {
            let output: ReturnType = syn::parse2(quote!(-> #ty)).unwrap();
            assert!(classify_return(&output).is_err());
        }
    }

    #[test]
    fn wide_return_encoder_runs_without_bcs_tuple_arity_limits() {
        let directory =
            std::env::temp_dir().join(format!("txplane-wide-return-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        for count in [5usize, 128, 129] {
            let fields = vec![quote!(u32); count];
            let ty: Type = syn::parse2(quote!((#(#fields),*))).unwrap();
            let output: ReturnType = syn::parse2(quote!(-> #ty)).unwrap();
            assert!(classify_return(&output).is_ok());
            let values: Vec<_> = (0..count as u32).collect();
            let encoded = encode_return_element(&ty, &format_ident!("value"));
            let program = quote! {
                extern crate self as txplane_runtime;
                pub mod call { pub const ENTRY_SCALAR_LIMIT: usize = 128; }
                fn main() {
                    let value = (#(#values),*);
                    let bytes = #encoded;
                    assert_eq!(bytes.len(), #count * 4);
                    for (i, word) in bytes.chunks_exact(4).enumerate() {
                        assert_eq!(word, (i as u32).to_le_bytes());
                    }
                }
            };
            let source = directory.join("check.rs");
            let binary = directory.join("check");
            std::fs::write(&source, program.to_string()).unwrap();
            let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let built = std::process::Command::new(compiler)
                .arg(&source)
                .arg("-o")
                .arg(&binary)
                .output()
                .unwrap();
            if count <= 128 {
                assert!(
                    built.status.success(),
                    "{}",
                    String::from_utf8_lossy(&built.stderr)
                );
                assert!(std::process::Command::new(binary)
                    .status()
                    .unwrap()
                    .success());
            } else {
                assert!(!built.status.success());
                assert!(String::from_utf8_lossy(&built.stderr).contains("entry return exceeds"));
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn entry_promotes_private_source_function_for_abi_collection() {
        let input: ItemFn = syn::parse_quote! {
            fn boot() {}
        };
        let expanded = expand_entry2(quote!(module = demo), input).unwrap();
        let text = expanded.to_string();
        assert!(text.contains("pub fn boot"));
    }

    #[test]
    fn suite4_scalar_return_is_a_direct_payload() {
        let input: ItemFn = syn::parse_quote! { fn value() -> u32 { 7 } };
        let text = expand_entry2(quote!(module = demo), input)
            .unwrap()
            .to_string();
        assert!(text.contains("return_value (& __abi_ret_bytes)"));
        assert!(!text.contains("__abi_ret_inner"));
    }

    #[test]
    fn suite4_unit_return_keeps_empty_terminal_payload() {
        let input: ItemFn = syn::parse_quote! { fn nothing() {} };
        let text = expand_entry2(quote!(module = demo), input)
            .unwrap()
            .to_string();
        assert!(text.contains("return_value (& [])"));
        assert!(text.contains("__abi_ret_inner"));
    }
}
