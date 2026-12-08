use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{parenthesized, parse_macro_input, Expr, Ident, Result, Token};

struct GroupCall {
    member: Ident,
    export: Ident,
    arguments: Punctuated<Expr, Token![,]>,
}

impl Parse for GroupCall {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let member = input.parse()?;
        input.parse::<Token![::]>()?;
        let export = input.parse()?;
        let content;
        parenthesized!(content in input);
        let arguments = content.parse_terminated(Expr::parse, Token![,])?;
        if !input.is_empty() {
            return Err(input.error("unexpected tokens after group call"));
        }
        Ok(Self {
            member,
            export,
            arguments,
        })
    }
}

pub fn group_call_impl(input: TokenStream) -> TokenStream {
    let call = parse_macro_input!(input as GroupCall);
    let import_map = std::env::var("TXPLANE_GROUP_IMPORTS").unwrap_or_default();
    match expand_group_call(call, &import_map) {
        Ok(expanded) => expanded.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

fn expand_group_call(call: GroupCall, import_map: &str) -> Result<TokenStream2> {
    let target = format!("{}::{}", call.member, call.export);
    let import_id = import_map
        .split(';')
        .filter_map(|entry| entry.rsplit_once('='))
        .find_map(|(name, value)| (name == target).then_some(value))
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| {
            syn::Error::new_spanned(&call.member, "build script emitted an invalid ImportID")
        })?
        .ok_or_else(|| {
            syn::Error::new_spanned(
                &call.member,
                format!(
                    "no generated ImportID for `{target}`; call txplane_build::emit_build_script_from_manifest() from build.rs"
                ),
            )
        })?;
    let specs = std::env::var("TXPLANE_GROUP_SPECS").unwrap_or_default();
    if let Ok(specs) = serde_json::from_str::<serde_json::Value>(&specs) {
        if let Some(export) = specs["imports"][&target].get("export") {
            let params = export["parameters"].as_array().unwrap();
            if params.len() != call.arguments.len() {
                return Err(syn::Error::new_spanned(
                    &call.member,
                    "group argument count mismatch",
                ));
            }
            if export["abi_version"] == 2 {
                let hash = signature_hash(export);
                let names: Vec<_> = (0..params.len())
                    .map(|i| quote::format_ident!("__group_arg_{}", i))
                    .collect();
                let args = &call.arguments;
                let borrow = names
                    .iter()
                    .zip(args)
                    .map(|(name, arg)| quote! {let #name=&#arg;});
                let sizes = names.iter().zip(params).map(|(arg, ty)| {
                    let expected = ty.as_str().unwrap();
                    quote! {size=::txplane_runtime::group::argument_size(#arg,#expected,size);}
                });
                let encode = names.iter().zip(params).map(|(arg, ty)| {
                    let expected = ty.as_str().unwrap();
                    quote! {::txplane_runtime::group::append(&mut packet,#arg,#expected);}
                });
                return Ok(
                    quote! {{#(#borrow)*let mut size=0usize;#(#sizes)*let mut packet=::txplane_runtime::group::packet_with_capacity([#(#hash),*],size);#(#encode)* unsafe{::txplane_runtime::group::invoke(#import_id,packet)}}},
                );
            }
        }
    }
    if call.arguments.len() != 1 {
        return Err(syn::Error::new_spanned(
            &call.member,
            "missing versioned group signature",
        ));
    }
    let argument = call.arguments.first().unwrap();
    Ok(quote! {{
        ::txplane_runtime::call::invoke_group_u32(#import_id, #argument)
    }})
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    #[test]
    fn lowers_named_call_to_generated_import_id() {
        let call: GroupCall = syn::parse2(quote!(settlement_hub::settle_demo(seed))).unwrap();
        let expanded = expand_group_call(
            call,
            "market_front::market_callback=0;settlement_hub::settle_demo=1",
        )
        .unwrap()
        .to_string();
        assert!(expanded.contains("invoke_group_u32"));
        assert!(expanded.contains("1u32"));
        assert!(expanded.contains("seed"));
    }

    #[test]
    fn rejects_target_missing_from_build_map() {
        let call: GroupCall = syn::parse2(quote!(missing::export(value))).unwrap();
        let error = expand_group_call(call, "callee::export=0").unwrap_err();
        assert!(error.to_string().contains("no generated ImportID"));
    }
}

pub(crate) fn signature_hash(export: &serde_json::Value) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(serde_json::to_vec(&(2u32, &export["parameters"], &export["returns"])).unwrap())
        .to_vec()
}
