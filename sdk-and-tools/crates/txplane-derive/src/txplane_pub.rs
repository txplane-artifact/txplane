//! Function visibility marker for Txplane ABI generation.

use proc_macro::TokenStream;
use syn::{parse::ParseStream, parse_quote, Ident, ImplItem, ItemFn, ItemImpl, Visibility};

const TXPLANE_PUBLIC_DOC_MARKER: &str = "\n\ntxplane_visibility(public)\n\n";
const TXPLANE_PACKAGE_DOC_MARKER: &str = "\n\ntxplane_visibility(package)\n\n";

struct TxplanePubAttr {
    mode: Ident,
}

impl syn::parse::Parse for TxplanePubAttr {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        Ok(Self {
            mode: input.parse()?,
        })
    }
}

fn visibility_doc_marker(attr: TokenStream) -> Result<&'static str, TokenStream> {
    if attr.is_empty() {
        return Ok(TXPLANE_PUBLIC_DOC_MARKER);
    }
    let TxplanePubAttr { mode } =
        syn::parse(attr).map_err(|error| TokenStream::from(error.to_compile_error()))?;
    match mode.to_string().as_str() {
        "package" => Ok(TXPLANE_PACKAGE_DOC_MARKER),
        other => Err(syn::Error::new(
            mode.span(),
            format!(
                "unknown txplane_pub mode `{other}`; use `#[txplane_pub]` or `#[txplane_pub(package)]`"
            ),
        )
        .to_compile_error()
        .into()),
    }
}

fn push_visibility_marker(attrs: &mut Vec<syn::Attribute>, marker: &str) {
    attrs.push(parse_quote!(#[doc = #marker]));
}

fn should_mark_impl_method(method: &syn::ImplItemFn, is_trait_impl: bool) -> bool {
    match &method.vis {
        Visibility::Public(_) => true,
        Visibility::Restricted(restricted) => restricted
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "crate"),
        Visibility::Inherited if is_trait_impl => true,
        _ => false,
    }
}

pub fn txplane_pub_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let marker = match visibility_doc_marker(attr) {
        Ok(marker) => marker,
        Err(error) => return error,
    };

    if let Ok(mut function) = syn::parse::<ItemFn>(item.clone()) {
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
                "ABI-visible TxPlane functions must be monomorphic",
            )
            .to_compile_error()
            .into();
        }
        push_visibility_marker(&mut function.attrs, marker);
        return quote::quote!(#function).into();
    }

    if let Ok(mut implementation) = syn::parse::<ItemImpl>(item) {
        let is_trait_impl = implementation.trait_.is_some();
        for item in &mut implementation.items {
            if let ImplItem::Fn(method) = item {
                if should_mark_impl_method(method, is_trait_impl) {
                    if !method.sig.generics.params.is_empty()
                        || method
                            .sig
                            .generics
                            .where_clause
                            .as_ref()
                            .is_some_and(|clause| !clause.predicates.is_empty())
                    {
                        return syn::Error::new_spanned(
                            &method.sig.generics,
                            "ABI-visible TxPlane methods must be monomorphic",
                        )
                        .to_compile_error()
                        .into();
                    }
                    push_visibility_marker(&mut method.attrs, marker);
                }
            }
        }
        return quote::quote!(#implementation).into();
    }

    syn::Error::new(
        proc_macro2::Span::call_site(),
        "`#[txplane_pub]` must be applied to a function or an `impl` block",
    )
    .to_compile_error()
    .into()
}
