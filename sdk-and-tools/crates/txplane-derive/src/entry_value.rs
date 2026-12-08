use proc_macro2::TokenStream;
use quote::quote;

pub fn expand(attr: TokenStream, tokens: TokenStream) -> syn::Result<TokenStream> {
    let item: syn::ItemStruct = syn::parse2(tokens)?;
    let mut source = item.clone();
    source.attrs.push(syn::parse_quote!(#[entry_value(#attr)]));
    let schema =
        txplane_build::value::schema(&source).map_err(|e| syn::Error::new_spanned(&item, e))?;
    let name = &item.ident;
    let fields: Vec<_> = item
        .fields
        .iter()
        .map(|field| field.ident.as_ref().unwrap())
        .collect();
    let types: Vec<_> = item.fields.iter().map(|field| &field.ty).collect();
    let canonical = schema.canonical;
    let tag = schema.tag;
    let type_checks = item.fields.iter().map(|field| {
        let name = &field.ident;
        if txplane_build::entry::is_string(&field.ty) {
            quote! { let _: &::txplane_runtime::string::String = &self.#name; }
        } else if txplane_build::entry::is_vector_u32(&field.ty) {
            quote! { let _: &::txplane_runtime::vector::Vec<::core::primitive::u32> = &self.#name; }
        } else {
            quote! { let _: &::core::primitive::u32 = &self.#name; }
        }
    });
    let max_elements = txplane_build::txplane_artifact::entry_abi::VECTOR_U32_MAX_ELEMENTS;
    let max_string = txplane_build::txplane_artifact::entry_abi::STRING_MAX_BYTES;
    let check_string = item.fields.iter().filter(|field| txplane_build::entry::is_string(&field.ty)).map(|field| {
        let name = &field.ident;
        quote! { if self.#name.as_bytes().len() > #max_string { return Err(::txplane_runtime::codec::BcsError::InvalidInput); } }
    });
    let check_vector = item.fields.iter().filter(|field| txplane_build::entry::is_vector_u32(&field.ty)).map(|field| {
        let name = &field.ident;
        quote! { if self.#name.len() > #max_elements { return Err(::txplane_runtime::codec::BcsError::InvalidInput); } }
    });
    Ok(quote! {
        #item
        impl #name {
            pub const ENTRY_SCHEMA: &'static str = #canonical;
            pub const ENTRY_TYPE_TAG: u32 = #tag;
        }
        impl ::txplane_runtime::DropAbility for #name {}
        unsafe impl ::txplane_runtime::group::GroupArgument for #name {
            fn group_schema()->&'static str {Self::ENTRY_SCHEMA}
            fn group_len(&self)->Option<usize>{::txplane_runtime::codec::encoded_len(self).ok()}
            fn append_group(&self,out:&mut ::txplane_runtime::vector::Vec<u8>)->bool {::txplane_runtime::group::append_ordinary(self,out)}
        }
        impl ::txplane_runtime::entry_adapter::InputValue for #name {
            fn validate(input: &mut &[u8]) -> bool {
                #(
                    if !<#types as ::txplane_runtime::entry_adapter::InputValue>::validate(input) { return false; }
                )*
                true
            }
            fn decode(input: &mut &[u8]) -> Option<Self> {
                Some(Self { #(#fields: <#types as ::txplane_runtime::entry_adapter::InputValue>::decode(input)?),* })
            }
        }
        impl ::txplane_runtime::codec::BcsSerializable for #name {
            fn write_bcs<W: ::txplane_runtime::codec::BcsWriter + ?Sized>(&self, writer: &mut W) -> ::txplane_runtime::codec::BcsResult<()> {
                #(#type_checks)*
                #(#check_vector)*
                #(#check_string)*
                #(::txplane_runtime::codec::BcsSerializable::write_bcs(&self.#fields, writer)?;)*
                Ok(())
            }
        }
        impl ::txplane_runtime::codec::BcsDeserializable for #name {
            fn read_bcs(reader: &mut ::txplane_runtime::codec::BcsReader<'_>) -> ::txplane_runtime::codec::BcsResult<Self> {
                let bytes = reader.remaining();
                let mut remaining = bytes;
                if !<Self as ::txplane_runtime::entry_adapter::InputValue>::validate(&mut remaining) {
                    return Err(::txplane_runtime::codec::BcsError::InvalidInput);
                }
                let consumed = bytes.len() - remaining.len();
                let mut input = reader.take(consumed)?;
                <Self as ::txplane_runtime::entry_adapter::InputValue>::decode(&mut input)
                    .ok_or(::txplane_runtime::codec::BcsError::InvalidInput)
            }
        }
    })
}
