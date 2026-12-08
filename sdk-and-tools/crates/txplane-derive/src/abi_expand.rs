use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::token::Comma;
use syn::{
    parse_macro_input, parse_quote, Attribute, Expr, ExprLit, ItemFn, Lit, PatType, Receiver,
    ReturnType, Type,
};

/// `entry_method` or `txplane_runtime::entry_method` (and the same shape for `entry_function`).
fn attr_path_last_is(a: &Attribute, name: &str) -> bool {
    a.path().is_ident(name) || a.path().segments.last().is_some_and(|s| s.ident == name)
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
            | "bool" => {
                return ValueKind::LeScalar;
            }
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
                return Err(syn::Error::new_spanned(
                    ty,
                    "entry_function (ABI): only `()` or a single return type is supported",
                ));
            }
            Ok(Some(classify_scalar_or_bcs(ty)))
        }
    }
}

/// How one parameter is passed under ABI v1.
#[derive(Clone)]
enum ParamClass {
    ByValue(Type),
    /// `&mut T` — BCS from REF_INPUT, write back via WRITEBACK
    MutRef(Type),
    /// `&T` (non-mut) — BCS snapshot, no writeback
    ImmRef(Type),
    /// `&[u8]` — raw payload, length from descriptor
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
                    "entry_function (ABI): &mut [u8] is not supported",
                )),
                (Some(_), _) => Ok(ParamClass::MutRef((*type_ref.elem).clone())),
                (None, Type::Path(_)) => Ok(ParamClass::ImmRef((*type_ref.elem).clone())),
                (None, _) => Err(syn::Error::new_spanned(
                    &pat_ty.ty,
                    "entry_function (ABI): unsupported immutable reference; use a named type or &[u8]",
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

/// Optional string literal: binding name for decoded leading `self` (default `instance`).
/// Removed trailing `share_object` / `transfer` side effects; rely on ABI `WRITEBACK` for mutable params.
fn parse_entry_method_attr(attr: &TokenStream) -> syn::Result<syn::Ident> {
    if attr.is_empty() {
        return Ok(format_ident!("instance"));
    }
    let parser = Punctuated::<Expr, Comma>::parse_terminated;
    let punctuated: Punctuated<Expr, Comma> = parser.parse(attr.clone())?;
    let res: Vec<String> = punctuated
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
    if res.is_empty() {
        return Ok(format_ident!("instance"));
    }
    if res.len() > 1 {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "entry_method: at most one string argument (optional `self` decode binding name; default `instance`)",
        ));
    }
    let k = res[0].as_str();
    if k == "share_object" || k == "transfer" {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "entry_method: `share_object` / `transfer` suffix was removed; use `#[txplane_runtime::entry_method]` \
             and rely on ABI WRITEBACK for `&mut` parameters (optional single string: `self` binding name).",
        ));
    }
    syn::parse_str(k)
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
                    "entry_function (ABI): expected a named type path for scalar",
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
            let #v = ::txplane_runtime::codec::from_bytes::<#ty>(#bi).expect("BCS decode (by-value)");
        },
    })
}

fn gen_byte_len_preflight(class: &ParamClass, di: &syn::Ident, bi: &syn::Ident) -> TokenStream2 {
    match class {
        ParamClass::ByValue(ty) => match classify_scalar_or_bcs(ty) {
            ValueKind::LeScalar => quote! {},
            ValueKind::Bcs(_) => quote! {},
        },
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

pub(crate) fn expand_entry_function_abi(mut input: ItemFn) -> syn::Result<TokenStream2> {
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
    let ret_kind = classify_return(&input.sig.output)?;
    let (impl_generics, ty_generics, where_clause) = input.sig.generics.split_for_impl();
    let turbofish = ty_generics.as_turbofish();

    input
        .attrs
        .retain(|a| !attr_path_last_is(a, "entry_function"));

    let fn_name = &input.sig.ident;
    let entry_wrapper = format_ident!("entry_{}", fn_name);

    let mut classes: Vec<ParamClass> = Vec::new();
    for arg in &input.sig.inputs {
        let syn::FnArg::Typed(pat_ty) = arg else {
            return Err(syn::Error::new_spanned(
                arg,
                "entry_function (ABI): `self` is not supported; use `entry_method`",
            ));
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

        let v = format_ident!("__abi_v{}", i);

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
                    ::txplane_runtime::codec::from_bytes::<#inner_ty>(#bi)
                        .expect("BCS decode (mut ref)"),
                );
            },
            ParamClass::ImmRef(inner_ty) => {
                quote! {
                    #pre
                    let #v = ::txplane_runtime::codec::from_bytes::<#inner_ty>(#bi)
                        .expect("BCS decode (imm ref)");
                }
            }
        };

        decode_block.extend(quote! {
            let (#di, #bi) = &abi_args[#i];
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
                let _wb = ::txplane_runtime::codec::to_bytes(&*#v as &#inner_ty);
                ::txplane_runtime::abi_guest::append_writeback_payload(parsed, #di, &_wb);
            });
        }
    }

    let runner_body = match ret_kind {
        None => quote! {
            #decode_block
            #fn_name #turbofish (#call_args);
            ::txplane_runtime::abi_guest::write_return_descriptor(
                parsed.base, &parsed.header, &[]);
            #writebacks
        },
        Some(ValueKind::LeScalar) => {
            let ret_ty = match &input.sig.output {
                ReturnType::Type(_, t) => t,
                _ => unreachable!(),
            };
            if let Some(name) = type_as_path_ident_str(ret_ty) {
                if name == "bool" {
                    quote! {
                        #decode_block
                        let result = #fn_name #turbofish (#call_args);
                        ::txplane_runtime::abi_guest::write_return_descriptor(
                            parsed.base,
                            &parsed.header,
                            &[result as u8],
                        );
                        #writebacks
                    }
                } else {
                    quote! {
                        #decode_block
                        let result = #fn_name #turbofish (#call_args);
                        ::txplane_runtime::abi_guest::write_return_descriptor(
                            parsed.base,
                            &parsed.header,
                            result.to_le_bytes().as_ref(),
                        );
                        #writebacks
                    }
                }
            } else {
                return Err(syn::Error::new_spanned(
                    ret_ty,
                    "entry_function (ABI): expected a named scalar return type",
                ));
            }
        }
        Some(ValueKind::Bcs(ty)) => quote! {
            #decode_block
            let result = #fn_name #turbofish (#call_args);
            let result_bytes = ::txplane_runtime::codec::to_bytes(&result as &#ty);
            ::txplane_runtime::abi_guest::write_return_descriptor(
                parsed.base,
                &parsed.header,
                &result_bytes,
            );
            #writebacks
        },
    };

    Ok(quote! {
        #input

        pub fn #entry_wrapper #impl_generics(
            parsed: &::txplane_runtime::abi_guest::ParsedAbi,
            abi_args: &[(::txplane_runtime::abi_guest::AbiArgumentDescriptorV1, txplane_runtime::collection::vector::Vec<u8>)],
        ) #where_clause {
            txplane_runtime::gr_assert_eq!(abi_args.len() as u32, #n_lit, "ABI arg count mismatch");

            #runner_body
        }
    })
}

pub(crate) fn expand_entry_method_abi(
    attr: &TokenStream,
    mut input: ItemFn,
) -> syn::Result<TokenStream2> {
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
            "ABI-visible TxPlane methods must be monomorphic; instantiate the concrete method in source",
        ));
    }
    let ret_kind = classify_return(&input.sig.output)?;
    let (impl_generics, ty_generics, where_clause) = input.sig.generics.split_for_impl();
    let turbofish = ty_generics.as_turbofish();

    input
        .attrs
        .retain(|a| !attr_path_last_is(a, "entry_method"));

    let recv_opt = input.sig.receiver();
    let Some(recv) = recv_opt.as_ref() else {
        return Err(syn::Error::new_spanned(
            &input.sig,
            "entry_method (ABI v1): expected a `self` receiver; use `entry_function` for a free function",
        ));
    };

    let self_binding = parse_entry_method_attr(attr)?;
    let fn_name = &input.sig.ident;
    let entry_wrapper = format_ident!("entry_{}", fn_name);

    let mut classes: Vec<ParamClass> = Vec::new();
    classes.push(receiver_to_param_class(recv)?);
    // In syn 2, `self` appears both in `sig.receiver()` and as `FnArg::Receiver` at the front of `sig.inputs` —
    // only handle `FnArg::Typed`, 1:1 with the receiver's `ParamClass`; do not duplicate or treat Receiver as an error.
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
        let v: syn::Ident = if i == 0 {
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
                    ::txplane_runtime::codec::from_bytes::<#inner_ty>(#bi)
                        .expect("BCS decode (mut ref)"),
                );
            },
            ParamClass::ImmRef(inner_ty) => {
                quote! {
                    #pre
                    let #v = ::txplane_runtime::codec::from_bytes::<#inner_ty>(#bi)
                        .expect("BCS decode (imm ref)");
                }
            }
        };

        decode_block.extend(quote! {
            let (#di, #bi) = &abi_args[#i];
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
                let _wb = ::txplane_runtime::codec::to_bytes(&*#v as &#inner_ty);
                ::txplane_runtime::abi_guest::append_writeback_payload(parsed, #di, &_wb);
            });
        }
    }

    let method_ident = &input.sig.ident;
    let runner_body = match ret_kind {
        None => quote! {
            #decode_block
            Self::#method_ident #turbofish ( #call_args );
            ::txplane_runtime::abi_guest::write_return_descriptor(
                parsed.base, &parsed.header, &[]);
            #writebacks
        },
        Some(ValueKind::LeScalar) => {
            let ret_ty = match &input.sig.output {
                ReturnType::Type(_, t) => t,
                _ => unreachable!(),
            };
            if let Some(name) = type_as_path_ident_str(ret_ty) {
                if name == "bool" {
                    quote! {
                        #decode_block
                        let result = Self::#method_ident #turbofish ( #call_args );
                        ::txplane_runtime::abi_guest::write_return_descriptor(
                            parsed.base,
                            &parsed.header,
                            &[result as u8],
                        );
                        #writebacks
                    }
                } else {
                    quote! {
                        #decode_block
                        let result = Self::#method_ident #turbofish ( #call_args );
                        ::txplane_runtime::abi_guest::write_return_descriptor(
                            parsed.base,
                            &parsed.header,
                            result.to_le_bytes().as_ref(),
                        );
                        #writebacks
                    }
                }
            } else {
                return Err(syn::Error::new_spanned(
                    ret_ty,
                    "entry_method (ABI): expected a named scalar return type",
                ));
            }
        }
        Some(ValueKind::Bcs(ty)) => quote! {
            #decode_block
            let result = Self::#method_ident #turbofish ( #call_args );
            let result_bytes = ::txplane_runtime::codec::to_bytes(&result as &#ty);
            ::txplane_runtime::abi_guest::write_return_descriptor(
                parsed.base,
                &parsed.header,
                &result_bytes,
            );
            #writebacks
        },
    };

    Ok(quote! {
        #input

        pub fn #entry_wrapper #impl_generics(
            parsed: &::txplane_runtime::abi_guest::ParsedAbi,
            abi_args: &[(::txplane_runtime::abi_guest::AbiArgumentDescriptorV1, txplane_runtime::collection::vector::Vec<u8>)],
        ) #where_clause {
            txplane_runtime::gr_assert_eq!(abi_args.len() as u32, #n_lit, "ABI arg count mismatch");

            #runner_body
        }
    })
}

/// `#[txplane_runtime::entry_function]` uses ABI v1 only (`parsed` + `write_return`); `legacy` / old `Args` cursor path removed.
pub fn entry_call_function_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    if !attr.is_empty() {
        if let Ok(i) = syn::parse2::<syn::Ident>(TokenStream2::from(attr)) {
            if i == "legacy" {
                return syn::Error::new(
                    proc_macro2::Span::call_site(),
                    "entry_function(legacy) removed: use ABI v1 `#[txplane_runtime::entry_function]`; generics are monomorphized by the caller via turbofish (same as old entry.rs)",
                )
                .to_compile_error()
                .into();
            }
        }
    }
    let input = parse_macro_input!(item as ItemFn);
    match expand_entry_function_abi(input) {
        Ok(t) => t.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

/// `#[txplane_runtime::entry_method]` expands to ABI v1 `entry_*(parsed, rest)`, matching `abi_probe` arg / writeback order.
pub fn entry_call_method_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);
    match expand_entry_method_abi(&attr, input) {
        Ok(t) => t.into(),
        Err(e) => e.to_compile_error().into(),
    }
}
