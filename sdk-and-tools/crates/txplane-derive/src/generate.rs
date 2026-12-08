use crate::macro_types::MacroAbilities;
use crate::runtime_paths::RuntimePaths;
use quote::{format_ident, quote, ToTokens};
use syn::{parse_quote, Data, DeriveInput, Field, Fields, Visibility, WherePredicate};

struct PreparedContext<'a> {
    input: &'a DeriveInput,
    abilities: MacroAbilities,
    struct_name: &'a syn::Ident,
    vis: &'a syn::Visibility,
    is_struct: bool,
    is_unit_struct: bool,
    original_fields: Vec<Field>,
    field_definitions: Vec<proc_macro2::TokenStream>,
    field_types: Vec<syn::Type>,
}

struct BehaviorPieces {
    destruct_impl: proc_macro2::TokenStream,
    default_impl: proc_macro2::TokenStream,
    ability_impls: Vec<proc_macro2::TokenStream>,
    clone_derive: proc_macro2::TokenStream,
    clone_manual_impl: proc_macro2::TokenStream,
    bcs_derive: proc_macro2::TokenStream,
}

struct DefinitionPieces {
    coherence_impls: proc_macro2::TokenStream,
    struct_definition: proc_macro2::TokenStream,
}

struct ExpandPieces {
    behavior: BehaviorPieces,
    definition: DefinitionPieces,
}

/// Generate complete struct and trait implementations based on abilities macro parameters
pub fn generate_expanded_struct(
    input: &DeriveInput,
    abilities: MacroAbilities,
) -> syn::Result<proc_macro2::TokenStream> {
    let ctx = prepare_context(input, abilities)?;
    let pieces = build_expand_pieces(&ctx)?;
    Ok(assemble_expanded(&ctx, pieces))
}

// ---------- Context and fields ----------

fn prepare_context<'a>(
    input: &'a DeriveInput,
    abilities: MacroAbilities,
) -> syn::Result<PreparedContext<'a>> {
    let struct_name = &input.ident;
    let vis = &input.vis;

    let (original_fields, is_struct) = collect_fields_and_validate(input, abilities)?;

    let (field_definitions, field_types) = collect_field_definition_and_types(&original_fields);
    let is_unit_struct = is_unit_struct(&original_fields);

    Ok(PreparedContext {
        input,
        abilities,
        struct_name,
        vis,
        is_struct,
        is_unit_struct,
        original_fields,
        field_definitions,
        field_types,
    })
}

fn collect_fields_and_validate(
    input: &DeriveInput,
    abilities: MacroAbilities,
) -> syn::Result<(Vec<Field>, bool)> {
    let (original_fields, is_struct) = extract_fields(input)?;
    if is_struct {
        validate_no_pub_fields(&original_fields)?;
        validate_key_struct_first_field(abilities, &original_fields)?;
    }
    Ok((original_fields, is_struct))
}

fn collect_field_definition_and_types(
    original_fields: &[Field],
) -> (Vec<proc_macro2::TokenStream>, Vec<syn::Type>) {
    original_fields
        .iter()
        .filter_map(|field| {
            let name = field.ident.as_ref()?;
            let ty = &field.ty;
            let vis = &field.vis;
            let attrs = &field.attrs;
            Some((
                quote! {
                    #(#attrs)*
                    #vis #name: #ty,
                },
                ty.clone(),
            ))
        })
        .unzip()
}

fn is_unit_struct(original_fields: &[Field]) -> bool {
    original_fields.is_empty()
}

// ---------- Expand pipeline ----------

fn build_expand_pieces(ctx: &PreparedContext<'_>) -> syn::Result<ExpandPieces> {
    let behavior = build_behavior_pieces(ctx)?;
    let definition = build_definition_pieces(ctx, &behavior);

    Ok(ExpandPieces {
        behavior,
        definition,
    })
}

fn build_behavior_pieces(ctx: &PreparedContext<'_>) -> syn::Result<BehaviorPieces> {
    let destruct_impl = if ctx.is_struct {
        generate_destruct_method(ctx.abilities, &ctx.original_fields)
    } else {
        generate_enum_destruct_method()
    };

    let default_impl = if ctx.is_struct {
        generate_default_method(ctx.input)
    } else {
        generate_enum_default_method(ctx.input)
    };

    let field_type_refs: Vec<&syn::Type> = ctx.field_types.iter().collect();
    let ability_impls =
        generate_ability_trait_impls(ctx.abilities, ctx.struct_name, &field_type_refs)?;

    let (clone_derive, clone_manual_impl) = generate_clone_parts(ctx);

    let bcs_derive = generate_bcs_parts(ctx);

    Ok(BehaviorPieces {
        destruct_impl,
        default_impl,
        ability_impls,
        clone_derive,
        clone_manual_impl,
        bcs_derive,
    })
}

fn build_definition_pieces(
    ctx: &PreparedContext<'_>,
    behavior: &BehaviorPieces,
) -> DefinitionPieces {
    let coherence_impls = generate_coherence_impls(ctx.abilities, ctx.struct_name);

    let struct_definition = generate_struct_definition(
        ctx.input,
        ctx.is_struct,
        ctx.is_unit_struct,
        behavior.clone_derive.clone(),
        &ctx.field_definitions,
        ctx.vis,
        ctx.struct_name,
    );

    DefinitionPieces {
        coherence_impls,
        struct_definition,
    }
}

fn assemble_expanded(ctx: &PreparedContext<'_>, pieces: ExpandPieces) -> proc_macro2::TokenStream {
    let struct_name = ctx.struct_name;
    let BehaviorPieces {
        destruct_impl,
        default_impl,
        ability_impls,
        clone_derive: _clone_derive,
        clone_manual_impl,
        bcs_derive,
    } = pieces.behavior;
    let DefinitionPieces {
        coherence_impls,
        struct_definition,
    } = pieces.definition;
    let ability_doc = format!(
        " txplane_abilities({}) ",
        ctx.abilities.to_ability_doc_list()
    );
    let doc_attr = syn::LitStr::new(&ability_doc, proc_macro2::Span::call_site());

    quote! {
        #coherence_impls
        #[doc = #doc_attr]
        #[repr(C)]
        #struct_definition
        #bcs_derive
        impl #struct_name {
            #destruct_impl
        }
        #(#ability_impls)*
        #clone_manual_impl
        #default_impl
    }
}

// ---------- Field constraints ----------

/// Deduplicates where predicates by type + trait bound, preserving first occurrence order.
fn dedup_where_predicates(predicates: Vec<WherePredicate>) -> Vec<WherePredicate> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::with_capacity(predicates.len());
    for p in predicates {
        let key = p.to_token_stream().to_string();
        if seen.insert(key) {
            result.push(p);
        }
    }
    result
}

/// Deduplicates constraint TokenStreams by string form, preserving first occurrence order.
fn dedup_constraint_tokens(
    constraints: Vec<proc_macro2::TokenStream>,
) -> Vec<proc_macro2::TokenStream> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::with_capacity(constraints.len());
    for c in constraints {
        let key = c.to_string();
        if seen.insert(key) {
            result.push(c);
        }
    }
    result
}

// ---------- Clone ----------

fn generate_clone_parts(
    ctx: &PreparedContext<'_>,
) -> (proc_macro2::TokenStream, proc_macro2::TokenStream) {
    if !ctx.abilities.has_copy() {
        return (quote! {}, quote! {});
    }

    if ctx.is_struct {
        return generate_struct_clone_parts(ctx);
    }

    generate_enum_clone_parts(ctx)
}

fn generate_struct_clone_parts(
    ctx: &PreparedContext<'_>,
) -> (proc_macro2::TokenStream, proc_macro2::TokenStream) {
    let struct_name = ctx.struct_name;
    let has_phantom_data = ctx
        .original_fields
        .iter()
        .any(|f| is_phantom_data_type(&f.ty));
    if !has_phantom_data {
        return (quote! { #[derive(Clone)] }, quote! {});
    }

    let field_clones: Vec<_> = ctx
        .original_fields
        .iter()
        .filter_map(|f| {
            let name = f.ident.as_ref()?;
            if is_phantom_data_type(&f.ty) {
                Some(quote! { #name: ::core::marker::PhantomData })
            } else {
                Some(quote! { #name: self.#name.clone() })
            }
        })
        .collect();

    (
        quote! {},
        quote! {
            impl ::core::clone::Clone for #struct_name {
                fn clone(&self) -> Self {
                    #struct_name {
                        #(#field_clones,)*
                    }
                }
            }
        },
    )
}

fn generate_enum_clone_parts(
    ctx: &PreparedContext<'_>,
) -> (proc_macro2::TokenStream, proc_macro2::TokenStream) {
    let struct_name = ctx.struct_name;
    let enum_variants = if let Data::Enum(data_enum) = &ctx.input.data {
        data_enum
            .variants
            .iter()
            .map(|variant| {
                let variant_name = &variant.ident;
                match &variant.fields {
                    Fields::Unit => {
                        quote! { #struct_name::#variant_name => #struct_name::#variant_name }
                    }
                    Fields::Named(fields) => {
                        let field_patterns: Vec<_> = fields
                            .named
                            .iter()
                            .map(|f| {
                                let name = f.ident.as_ref().expect("named field");
                                if is_phantom_data_type(&f.ty) {
                                    quote! { #name: _ }
                                } else {
                                    quote! { #name }
                                }
                            })
                            .collect();
                        let field_clones: Vec<_> = fields
                            .named
                            .iter()
                            .map(|f| {
                                let name = f
                                    .ident
                                    .as_ref()
                                    .expect("abilities macro only supports named fields");
                                if is_phantom_data_type(&f.ty) {
                                    quote! { #name: ::core::marker::PhantomData }
                                } else {
                                    quote! { #name: (*#name).clone() }
                                }
                            })
                            .collect();
                        quote! {
                            #struct_name::#variant_name { #(#field_patterns),* } =>
                            #struct_name::#variant_name { #(#field_clones),* }
                        }
                    }
                    Fields::Unnamed(fields) => {
                        let field_count = fields.unnamed.len();
                        let field_idents: Vec<_> = (0..field_count)
                            .map(|i| format_ident!("__field{}", i))
                            .collect();
                        let field_clones: Vec<_> = fields
                            .unnamed
                            .iter()
                            .zip(&field_idents)
                            .map(|(f, ident)| {
                                if is_phantom_data_type(&f.ty) {
                                    quote! { ::core::marker::PhantomData }
                                } else {
                                    quote! { (#ident).clone() }
                                }
                            })
                            .collect();
                        quote! {
                            #struct_name::#variant_name(#(ref #field_idents),*) =>
                            #struct_name::#variant_name(#(#field_clones),*)
                        }
                    }
                }
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    (
        quote! {},
        quote! {
            impl ::core::clone::Clone for #struct_name {
                fn clone(&self) -> Self {
                    match self {
                        #(#enum_variants,)*
                    }
                }
            }
        },
    )
}

// ---------- BCS ----------

fn generate_bcs_parts(ctx: &PreparedContext<'_>) -> proc_macro2::TokenStream {
    let bcs_serializable = RuntimePaths::bcs_serializable();
    let bcs_deserializable = RuntimePaths::bcs_deserializable();

    if !ctx.is_struct {
        return build_enum_bcs_parts(
            ctx.input,
            ctx.struct_name,
            &bcs_serializable,
            &bcs_deserializable,
        );
    }

    build_struct_bcs_parts(ctx, &bcs_serializable, &bcs_deserializable)
}

fn build_enum_bcs_parts(
    input: &DeriveInput,
    struct_name: &syn::Ident,
    bcs_serializable: &proc_macro2::TokenStream,
    bcs_deserializable: &proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    generate_enum_bcs_impl(input, struct_name, bcs_serializable, bcs_deserializable)
}

fn build_struct_bcs_parts(
    ctx: &PreparedContext<'_>,
    bcs_serializable: &proc_macro2::TokenStream,
    bcs_deserializable: &proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let serializable_fields: Vec<_> = ctx
        .original_fields
        .iter()
        .filter(|f| !is_phantom_data_type(&f.ty))
        .collect();
    let serializable_field_names: Vec<_> = serializable_fields
        .iter()
        .filter_map(|f| f.ident.as_ref())
        .collect();
    let serializable_field_types: Vec<_> = serializable_fields.iter().map(|f| &f.ty).collect();
    let phantom_field_inits: Vec<_> = ctx
        .original_fields
        .iter()
        .filter_map(|f| {
            if is_phantom_data_type(&f.ty) {
                f.ident
                    .as_ref()
                    .map(|name| quote! { #name: ::core::marker::PhantomData })
            } else {
                None
            }
        })
        .collect();
    generate_struct_bcs_impl(
        ctx.struct_name,
        &serializable_field_names,
        &serializable_field_types,
        &phantom_field_inits,
        bcs_serializable,
        bcs_deserializable,
    )
}

// Helper function to generate BCS implementation for structs
fn generate_struct_bcs_impl(
    struct_name: &syn::Ident,
    serializable_field_names: &[&syn::Ident],
    serializable_field_types: &[&syn::Type],
    phantom_field_inits: &[proc_macro2::TokenStream],
    bcs_serializable: &proc_macro2::TokenStream,
    bcs_deserializable: &proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    {
        // Local decoder bindings must not reuse user field names (e.g. `reader`).
        let decoded_fields: Vec<_> = (0..serializable_field_names.len())
            .map(|i| format_ident!("__txplane_bcs_field_{}", i))
            .collect();
        let mut bcs_serializable_constraints = Vec::new();
        let mut bcs_deserializable_constraints = Vec::new();

        for ty in serializable_field_types {
            if !is_phantom_data_type(ty) {
                let generic_params = extract_generic_type_params(ty);

                for param_ty in generic_params {
                    bcs_serializable_constraints.push(quote! { #param_ty: #bcs_serializable });
                    bcs_deserializable_constraints.push(quote! { #param_ty: #bcs_deserializable });
                }

                bcs_serializable_constraints.push(quote! { #ty: #bcs_serializable });
                bcs_deserializable_constraints.push(quote! { #ty: #bcs_deserializable });
            }
        }

        let bcs_serializable_constraints = dedup_constraint_tokens(bcs_serializable_constraints);
        let bcs_deserializable_constraints =
            dedup_constraint_tokens(bcs_deserializable_constraints);

        quote! {
            impl #bcs_serializable for #struct_name
            where
                #(#bcs_serializable_constraints,)*
            {
                fn write_bcs<__TxplaneBcsWriter: ::txplane_runtime::codec::BcsWriter + ?Sized>(
                    &self,
                    __txplane_bcs_writer: &mut __TxplaneBcsWriter,
                ) -> ::txplane_runtime::codec::BcsResult<()> {
                    #(
                        #bcs_serializable::write_bcs(&self.#serializable_field_names, __txplane_bcs_writer)?;
                    )*
                    Ok(())
                }
            }

            impl #bcs_deserializable for #struct_name
            where
                #(#bcs_deserializable_constraints,)*
            {
                fn read_bcs(reader: &mut ::txplane_runtime::codec::BcsReader<'_>) -> ::txplane_runtime::codec::BcsResult<Self> {
                    #(
                        let #decoded_fields = <#serializable_field_types as ::txplane_runtime::codec::BcsDeserializable>::read_bcs(reader)?;
                    )*

                    Ok(#struct_name {
                        #(#serializable_field_names: #decoded_fields,)*
                        #(#phantom_field_inits,)*
                    })
                }
            }
        }
    }
}

/// Generate BCS implementation for enums
fn generate_enum_bcs_impl(
    input: &DeriveInput,
    struct_name: &syn::Ident,
    bcs_serializable: &proc_macro2::TokenStream,
    bcs_deserializable: &proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let Data::Enum(data_enum) = &input.data else {
        return quote! {};
    };

    // Collect all field types from all variants (excluding PhantomData)
    let mut all_field_types = Vec::new();
    for variant in &data_enum.variants {
        match &variant.fields {
            Fields::Named(fields) => {
                for field in &fields.named {
                    if !is_phantom_data_type(&field.ty) {
                        all_field_types.push(&field.ty);
                    }
                }
            }
            Fields::Unnamed(fields) => {
                for field in &fields.unnamed {
                    if !is_phantom_data_type(&field.ty) {
                        all_field_types.push(&field.ty);
                    }
                }
            }
            Fields::Unit => {}
        }
    }

    // Generate BCS trait constraints
    let mut bcs_serializable_constraints = Vec::new();
    let mut bcs_deserializable_constraints = Vec::new();

    // Add BCS constraints for all field types
    for ty in &all_field_types {
        bcs_serializable_constraints.push(quote! { #ty: #bcs_serializable });
        bcs_deserializable_constraints.push(quote! { #ty: #bcs_deserializable });
    }

    let bcs_serializable_constraints = dedup_constraint_tokens(bcs_serializable_constraints);
    let bcs_deserializable_constraints = dedup_constraint_tokens(bcs_deserializable_constraints);

    // Generate match arms for serialization
    let serialize_arms: Vec<_> = data_enum
        .variants
        .iter()
        .enumerate()
        .map(|(idx, variant)| {
            let variant_name = &variant.ident;
            let variant_index = idx as u32;

            match &variant.fields {
                Fields::Unit => {
                    quote! {
                        #struct_name::#variant_name => {
                            __txplane_bcs_writer.write(&(#variant_index).to_le_bytes())?;
                        }
                    }
                }
                Fields::Named(fields) => {
                    let field_names: Vec<_> = fields
                        .named
                        .iter()
                        .filter(|f| !is_phantom_data_type(&f.ty))
                        .filter_map(|f| f.ident.as_ref())
                        .collect();

                    // Bind fields under generated names so user names cannot shadow the sink.
                    let field_bindings: Vec<_> = (0..field_names.len())
                        .map(|i| format_ident!("__txplane_bcs_value_{}", i))
                        .collect();

                    quote! {
                        #struct_name::#variant_name { #(#field_names: ref #field_bindings,)* .. } => {
                            __txplane_bcs_writer.write(&(#variant_index).to_le_bytes())?;
                            #(
                                #bcs_serializable::write_bcs(#field_bindings, __txplane_bcs_writer)?;
                            )*
                        }
                    }
                }
                Fields::Unnamed(fields) => {
                    let field_idents: Vec<_> = fields.unnamed.iter().enumerate()
                        .filter(|(_, f)| !is_phantom_data_type(&f.ty))
                        .map(|(i, _)| format_ident!("__field{}", i))
                        .collect();
                    let patterns: Vec<_> = fields.unnamed.iter().enumerate()
                        .map(|(i, f)| {
                            if is_phantom_data_type(&f.ty) {
                                quote! { _ }
                            } else {
                                let ident = format_ident!("__field{}", i);
                                quote! { ref #ident }
                            }
                        })
                        .collect();

                    quote! {
                        #struct_name::#variant_name(#(#patterns),*) => {
                            __txplane_bcs_writer.write(&(#variant_index).to_le_bytes())?;
                            #(
                                #bcs_serializable::write_bcs(#field_idents, __txplane_bcs_writer)?;
                            )*
                        }
                    }
                }
            }
        })
        .collect();

    // Generate match arms for deserialization
    let deserialize_arms: Vec<_> = data_enum.variants.iter().enumerate().map(|(idx, variant)| {
        let variant_name = &variant.ident;
        let variant_index = idx as u32;

        match &variant.fields {
            Fields::Unit => {
                quote! {
                    #variant_index => {
                        Ok(#struct_name::#variant_name)
                    }
                }
            }
            Fields::Named(fields) => {
                let serializable_fields: Vec<_> = fields.named.iter()
                    .filter(|f| !is_phantom_data_type(&f.ty))
                    .collect();
                let field_names: Vec<_> = serializable_fields.iter()
                    .filter_map(|f| f.ident.as_ref())
                    .collect();
                let field_types: Vec<_> = serializable_fields.iter()
                    .map(|f| &f.ty)
                    .collect();

                let decoded_fields: Vec<_> = (0..field_names.len())
                    .map(|i| format_ident!("__txplane_bcs_field_{}", i))
                    .collect();

                // Generate PhantomData field initializations
                let phantom_inits: Vec<_> = fields.named.iter()
                    .filter_map(|f| {
                        if is_phantom_data_type(&f.ty) {
                            f.ident.as_ref().map(|name| {
                                quote! { #name: ::core::marker::PhantomData }
                            })
                        } else {
                            None
                        }
                    })
                    .collect();

                quote! {
                    #variant_index => {
                        #(
                            let #decoded_fields = <#field_types as ::txplane_runtime::codec::BcsDeserializable>::read_bcs(reader)?;
                        )*

                        Ok(#struct_name::#variant_name {
                            #(#field_names: #decoded_fields,)*
                            #(#phantom_inits,)*
                        })
                    }
                }
            }
            Fields::Unnamed(fields) => {
                let serializable_fields: Vec<_> = fields.unnamed.iter().enumerate()
                    .filter(|(_, f)| !is_phantom_data_type(&f.ty))
                    .collect();
                let field_idents: Vec<_> = serializable_fields.iter()
                    .map(|(i, _)| format_ident!("__field{}", i))
                    .collect();
                let field_types: Vec<_> = serializable_fields.iter()
                    .map(|(_, f)| &f.ty)
                    .collect();

                // Phantom fields carry no bytes but retain their tuple positions.
                let field_inits: Vec<_> = fields.unnamed.iter().enumerate()
                    .map(|(i, f)| {
                        if is_phantom_data_type(&f.ty) {
                            quote! { ::core::marker::PhantomData }
                        } else {
                            let ident = format_ident!("__field{}", i);
                            quote! { #ident }
                        }
                    })
                    .collect();

                quote! {
                    #variant_index => {
                        #(
                            let #field_idents = <#field_types as ::txplane_runtime::codec::BcsDeserializable>::read_bcs(reader)?;
                        )*

                        Ok(#struct_name::#variant_name(
                            #(#field_inits,)*
                        ))
                    }
                }
            }
        }
    }).collect();

    quote! {
        impl #bcs_serializable for #struct_name
        where
            #(#bcs_serializable_constraints,)*
        {
            fn write_bcs<__TxplaneBcsWriter: ::txplane_runtime::codec::BcsWriter + ?Sized>(
                &self,
                __txplane_bcs_writer: &mut __TxplaneBcsWriter,
            ) -> ::txplane_runtime::codec::BcsResult<()> {
                match self {
                    #(#serialize_arms)*
                }
                Ok(())
            }
        }

        impl #bcs_deserializable for #struct_name
        where
            #(#bcs_deserializable_constraints,)*
        {
            fn read_bcs(reader: &mut ::txplane_runtime::codec::BcsReader<'_>) -> ::txplane_runtime::codec::BcsResult<Self> {
                let variant_index = <u32 as ::txplane_runtime::codec::BcsDeserializable>::read_bcs(reader)?;

                match variant_index {
                    #(#deserialize_arms)*
                    _ => Err(::txplane_runtime::codec::BcsError::InvalidInput)
                }
            }
        }
    }
}

// ---------- Drop and coherence ----------

/// Generates Prevent* marker trait impls when COPY/KEY/STORE/DROP are absent.
fn generate_coherence_impls(
    abilities: MacroAbilities,
    struct_name: &syn::Ident,
) -> proc_macro2::TokenStream {
    let mut out = proc_macro2::TokenStream::new();
    if !abilities.has_copy() {
        let prevent_clone = RuntimePaths::prevent_clone();
        let prevent_copy = RuntimePaths::prevent_copy();
        out.extend(quote! {
            impl #prevent_clone for #struct_name {}
            impl #prevent_copy for #struct_name {}
        });
    }
    if !abilities.has_key() {
        let prevent_key = RuntimePaths::prevent_key();
        out.extend(quote! {
            impl #prevent_key for #struct_name {}
        });
    }
    if !abilities.has_store() {
        let prevent_store = RuntimePaths::prevent_store();
        out.extend(quote! {
            impl #prevent_store for #struct_name {}
        });
    }
    if !abilities.has_drop() {
        let prevent_drop = RuntimePaths::prevent_drop();
        out.extend(quote! {
            impl #prevent_drop for #struct_name {}
        });
    }
    out
}

/// Generates the struct or enum definition (clone_derive, fields or variants).
fn generate_struct_definition(
    input: &DeriveInput,
    is_struct: bool,
    is_unit_struct: bool,
    clone_derive: proc_macro2::TokenStream,
    field_definitions: &[proc_macro2::TokenStream],
    vis: &syn::Visibility,
    struct_name: &syn::Ident,
) -> proc_macro2::TokenStream {
    if is_struct {
        if is_unit_struct {
            quote! { #clone_derive #vis struct #struct_name; }
        } else {
            quote! {
                #clone_derive
                #vis struct #struct_name {
                    #(#field_definitions)*
                }
            }
        }
    } else if let Data::Enum(data_enum) = &input.data {
        let variants = &data_enum.variants;
        quote! { #clone_derive #vis enum #struct_name { #variants } }
    } else {
        quote! {}
    }
}

// ---------- Field extraction ----------

/// Extracts all fields from the DeriveInput struct or enum.
fn extract_fields(input: &DeriveInput) -> syn::Result<(Vec<Field>, bool)> {
    match &input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(fields) => Ok((fields.named.iter().cloned().collect(), true)),
            Fields::Unnamed(fields) => Ok((fields.unnamed.iter().cloned().collect(), true)),
            Fields::Unit => Ok((Vec::new(), true)),
        },
        Data::Enum(data_enum) => {
            let mut fields = Vec::new();
            for variant in &data_enum.variants {
                match &variant.fields {
                    Fields::Named(fields_named) => {
                        fields.extend(fields_named.named.iter().cloned());
                    }
                    Fields::Unnamed(fields_unnamed) => {
                        fields.extend(fields_unnamed.unnamed.iter().cloned());
                    }
                    Fields::Unit => {} // No fields for unit variants
                }
            }
            Ok((fields, false))
        }
        _ => Err(syn::Error::new_spanned(
            input,
            "can only extract fields from structs",
        )),
    }
}

// ---------- Ability impls ----------

/// Generates trait impls for the requested abilities.
/// Constrains concrete fields according to each requested ability.
fn generate_ability_trait_impls(
    abilities: MacroAbilities,
    struct_name: &syn::Ident,
    field_types: &[&syn::Type],
) -> syn::Result<Vec<proc_macro2::TokenStream>> {
    let mut impls = Vec::new();
    let key_ability = RuntimePaths::key_ability();
    let store_ability = RuntimePaths::store_ability();
    let copy_ability = RuntimePaths::copy_ability();
    let drop_ability = RuntimePaths::drop_ability();

    fn where_with_extra(extra: Vec<proc_macro2::TokenStream>) -> proc_macro2::TokenStream {
        let all = dedup_constraint_tokens(extra);
        if all.is_empty() {
            quote! {}
        } else {
            quote! { where #(#all),* }
        }
    }

    if abilities.has_key() {
        let extra = generate_trait_constraints(field_types, "StoreAbility")?;
        let where_ts = where_with_extra(extra);
        impls.push(quote! {
            impl #key_ability for #struct_name #where_ts {}
        });
    }

    if abilities.has_store() {
        let extra = generate_trait_constraints(field_types, "StoreAbility")?;
        let where_ts = where_with_extra(extra);
        impls.push(quote! {
            impl #store_ability for #struct_name #where_ts {}
        });
    }

    if abilities.has_copy() {
        let extra = generate_trait_constraints(field_types, "CopyAbility")?;
        let where_ts = where_with_extra(extra);
        impls.push(quote! {
            impl #copy_ability for #struct_name #where_ts {}
        });
    }

    if abilities.has_drop() {
        let extra = generate_trait_constraints(field_types, "DropAbility")?;
        let where_ts = where_with_extra(extra);
        impls.push(quote! {
            impl #drop_ability for #struct_name #where_ts {}
        });
    }

    Ok(impls)
}

// ---------- Type predicates and constraints ----------

/// Returns whether the type is `PhantomData`.
fn is_phantom_data_type(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(type_path) => {
            if let Some(segment) = type_path.path.segments.last() {
                segment.ident == "PhantomData"
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Extracts type arguments from concrete field types, skipping PhantomData.
fn extract_generic_type_params(ty: &syn::Type) -> Vec<&syn::Type> {
    let mut params = Vec::new();

    if let syn::Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            if segment.ident == "PhantomData" {
                return params;
            }
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                for arg in &args.args {
                    if let syn::GenericArgument::Type(param_ty) = arg {
                        params.push(param_ty);
                        params.extend(extract_generic_type_params(param_ty));
                    }
                }
            }
        }
    }

    params
}

/// Generates where-clause trait constraints for field types.
fn generate_trait_constraints(
    field_types: &[&syn::Type],
    trait_name: &str,
) -> syn::Result<Vec<proc_macro2::TokenStream>> {
    let sdk_root = RuntimePaths::SDK_ROOT;
    let path_str = format!("{}::{}", sdk_root, trait_name);
    let path: proc_macro2::TokenStream = path_str.parse().map_err(|_| {
        syn::Error::new(
            proc_macro2::Span::call_site(),
            format!("invalid trait path for constraint: {}", path_str),
        )
    })?;
    let mut out = Vec::with_capacity(field_types.len());
    for ty in field_types.iter().filter(|ty| !is_phantom_data_type(ty)) {
        out.push(quote! { #ty: #path });
    }
    Ok(out)
}

// ---------- Default ----------

fn generate_default_method(input: &DeriveInput) -> proc_macro2::TokenStream {
    let ident = &input.ident;

    let (original_fields, _is_struct) = match extract_fields(input) {
        Ok(fields) => fields,
        Err(_) => return quote! {},
    };

    let mut field_inits = Vec::new();
    let mut field_default_bounds = Vec::new();

    for field in &original_fields {
        let fname = field
            .ident
            .as_ref()
            .expect("abilities macro only supports named fields");
        let ty = &field.ty;

        field_inits.push(quote! { #fname: ::core::default::Default::default() });

        if !is_phantom_data_type(ty) {
            let pred: WherePredicate = parse_quote! { #ty: ::core::default::Default };
            field_default_bounds.push(pred);
        }
    }

    let preds = dedup_where_predicates(field_default_bounds);

    let default_where = if preds.is_empty() {
        quote! {}
    } else {
        quote! { where #(#preds),* }
    };

    quote! {
        impl ::core::default::Default for #ident #default_where {
            #[inline]
            fn default() -> Self {
                Self {
                    #(#field_inits,)*
                }
            }
        }
    }
}

/// Generates Default impl for enum; returns first variant with all fields Default::default().
fn generate_enum_default_method(input: &DeriveInput) -> proc_macro2::TokenStream {
    let ident = &input.ident;

    let Data::Enum(data_enum) = &input.data else {
        return quote! {};
    };

    if data_enum.variants.is_empty() {
        return quote! {};
    }

    let first_variant = &data_enum.variants[0];
    let variant_name = &first_variant.ident;
    let mut field_default_bounds = Vec::new();

    let variant_init = match &first_variant.fields {
        Fields::Unit => quote! { #ident::#variant_name },
        Fields::Named(fields) => {
            let mut field_inits = Vec::new();
            for field in &fields.named {
                let fname = field
                    .ident
                    .as_ref()
                    .expect("abilities macro only supports named fields");
                let ty = &field.ty;
                if is_phantom_data_type(ty) {
                    field_inits.push(quote! { #fname: ::core::marker::PhantomData });
                } else {
                    field_inits.push(quote! { #fname: ::core::default::Default::default() });
                    let pred: WherePredicate = parse_quote! { #ty: ::core::default::Default };
                    field_default_bounds.push(pred);
                }
            }
            quote! { #ident::#variant_name { #(#field_inits),* } }
        }
        Fields::Unnamed(fields) => {
            let mut field_inits = Vec::new();
            for field in &fields.unnamed {
                let ty = &field.ty;
                if is_phantom_data_type(ty) {
                    field_inits.push(quote! { ::core::marker::PhantomData });
                } else {
                    field_inits.push(quote! { ::core::default::Default::default() });
                    let pred: WherePredicate = parse_quote! { #ty: ::core::default::Default };
                    field_default_bounds.push(pred);
                }
            }
            quote! { #ident::#variant_name(#(#field_inits),*) }
        }
    };

    let preds = dedup_where_predicates(field_default_bounds);

    let default_where = if preds.is_empty() {
        quote! {}
    } else {
        quote! { where #(#preds),* }
    };

    quote! {
        impl ::core::default::Default for #ident #default_where {
            #[inline]
            fn default() -> Self {
                #variant_init
            }
        }
    }
}

// ---------- Destruct ----------

/// Generates the destruct method returning a tuple of all non-system fields.
fn generate_destruct_method(
    _abilities: MacroAbilities,
    fields: &[Field],
) -> proc_macro2::TokenStream {
    if fields.is_empty() {
        return quote! {
            fn destruct(mut self) -> () {
                ::core::mem::forget(self);
                ()
            }
        };
    }

    let mut field_takes = Vec::new();
    let mut field_types = Vec::new();
    let mut tmp_idents = Vec::new();

    for (i, field) in fields.iter().enumerate() {
        let name = field
            .ident
            .as_ref()
            .expect("abilities macro destruct only supports named fields");
        let ty = &field.ty;
        let tmp_ident = format_ident!("__gr_f{}", i);

        // if abilities.has_key() && name == "id" {
        //     field_takes.push(quote! {
        //         ::core::mem::forget(&mut self.#name);
        //     });
        // } else {
        field_takes.push(quote! {
            let #tmp_ident = ::core::mem::take(&mut self.#name);
        });
        tmp_idents.push(tmp_ident);
        field_types.push(ty);
        // }
    }

    if field_types.len() == 1 {
        let single_ty = field_types[0];
        let single_id = &tmp_idents[0];

        quote! {
            #[inline]
            fn destruct(mut self) -> #single_ty {
                #(#field_takes)*
                ::core::mem::forget(self);
                #single_id
            }
        }
    } else {
        quote! {
            #[inline]
            fn destruct(mut self) -> ( #( #field_types ),* ) {
                // self._moved = true;

                #(#field_takes)*

                ::core::mem::forget(self);
                ( #( #tmp_idents ),* )
            }
        }
    }
}

/// Generates the enum destruct method (returns unit).
fn generate_enum_destruct_method() -> proc_macro2::TokenStream {
    quote! {
        fn destruct(mut self) -> () {
            ::core::mem::forget(self);
            ()
        }
    }
}

// ---------- Validation ----------

/// Validates that a struct with KEY ability has first field `id: UID`.
fn validate_key_struct_first_field(abilities: MacroAbilities, fields: &[Field]) -> syn::Result<()> {
    if !abilities.has_key() {
        return Ok(());
    }

    if fields.is_empty() {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "structs with KEY ability must have fields with first field being 'id: UID'",
        ));
    }

    let first_field = &fields[0];

    if let Some(field_name) = &first_field.ident {
        if field_name != "id" {
            return Err(syn::Error::new_spanned(
                first_field,
                format!(
                    "first field of KEY struct must be named 'id', found '{}'",
                    field_name
                ),
            ));
        }
    } else {
        return Err(syn::Error::new_spanned(
            first_field,
            "first field of KEY struct must be named field 'id: UID'",
        ));
    }

    let field_type = &first_field.ty;
    let field_type_str = quote! { #field_type }.to_string();
    let is_uid_type = field_type_str == "UID";

    if !is_uid_type {
        return Err(syn::Error::new_spanned(
            field_type,
            format!(
                "first field of KEY struct must be type 'UID', found '{}'",
                field_type_str
            ),
        ));
    }

    Ok(())
}

/// Disallows public fields; moved here from the validate module for performance.
fn validate_no_pub_fields(fields: &[Field]) -> syn::Result<()> {
    for field in fields {
        if let Visibility::Public(_) = &field.vis {
            return Err(syn::Error::new_spanned(
                field,
                "Public fields are not permitted - all fields must remain private \
                 to maintain type invariants",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::{parse_quote, DeriveInput, Field};

    // -------------------------------------------------------------------------
    // extract_fields
    // -------------------------------------------------------------------------

    #[test]
    fn extract_fields_named_struct() {
        let input: DeriveInput = parse_quote! {
            struct TestStruct {
                field1: u32,
                field2: String,
            }
        };
        let (fields, is_struct) = extract_fields(&input).unwrap();
        assert!(is_struct);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].ident.as_ref().unwrap().to_string(), "field1");
        assert_eq!(fields[1].ident.as_ref().unwrap().to_string(), "field2");
    }

    #[test]
    fn extract_fields_tuple_struct() {
        let input: DeriveInput = parse_quote! {
            struct TupleStruct(u32, String);
        };
        let (fields, is_struct) = extract_fields(&input).unwrap();
        assert!(is_struct);
        assert_eq!(fields.len(), 2);
        assert!(fields[0].ident.is_none());
        assert!(fields[1].ident.is_none());
    }

    #[test]
    fn extract_fields_unit_struct() {
        let input: DeriveInput = parse_quote! {
            struct UnitStruct;
        };
        let (fields, is_struct) = extract_fields(&input).unwrap();
        assert!(is_struct);
        assert_eq!(fields.len(), 0);
    }

    #[test]
    fn extract_fields_enum_collects_variant_fields_and_returns_is_struct_false() {
        let input: DeriveInput = parse_quote! {
            enum E {
                A { x: u32 },
                B(u64),
                C,
            }
        };
        let (fields, is_struct) = extract_fields(&input).unwrap();
        assert!(!is_struct);
        assert_eq!(fields.len(), 2, "A has 1 field, B has 1, C has 0");
    }

    // -------------------------------------------------------------------------
    // collect_field_definition_and_types
    // -------------------------------------------------------------------------

    #[test]
    fn collected_fields_preserve_attributes_visibility_and_types() {
        let fields: Vec<Field> = vec![
            parse_quote! { #[doc = "value"] pub(crate) field1: u32 },
            parse_quote! { field2: String },
        ];
        let (field_definitions, field_types) = collect_field_definition_and_types(&fields);
        assert_eq!(
            quote! { #(#field_definitions)* }.to_string(),
            quote! { #[doc = "value"] pub(crate) field1: u32, field2: String, }.to_string()
        );
        assert_eq!(
            quote! { #(#field_types),* }.to_string(),
            quote! { u32, String }.to_string()
        );
    }

    // -------------------------------------------------------------------------
    // is_phantom_data_type
    // -------------------------------------------------------------------------

    #[test]
    fn is_phantom_data_type_identifies_phantom_and_rejects_others() {
        assert!(is_phantom_data_type(&parse_quote! { PhantomData<T> }));
        assert!(!is_phantom_data_type(&parse_quote! { u32 }));
        assert!(is_phantom_data_type(
            &parse_quote! { std::marker::PhantomData<T> }
        ));
    }

    // -------------------------------------------------------------------------
    // validate_no_pub_fields
    // -------------------------------------------------------------------------

    #[test]
    fn validate_no_pub_fields_ok_when_all_private() {
        let fields: Vec<Field> = vec![
            parse_quote! { field1: u32 },
            parse_quote! { field2: String },
        ];
        assert!(validate_no_pub_fields(&fields).is_ok());
    }

    #[test]
    fn validate_no_pub_fields_err_when_any_public() {
        let fields: Vec<Field> = vec![
            parse_quote! { field1: u32 },
            parse_quote! { pub field2: String },
        ];
        let err = validate_no_pub_fields(&fields).unwrap_err();
        assert!(err.to_string().contains("Public fields are not permitted"));
    }

    // -------------------------------------------------------------------------
    // validate_key_struct_first_field
    // -------------------------------------------------------------------------

    #[test]
    fn validate_key_struct_first_field_ok_id_uid() {
        let fields: Vec<Field> = vec![parse_quote! { id: UID }, parse_quote! { value: u64 }];
        let abilities = MacroAbilities::new(MacroAbilities::KEY);
        assert!(validate_key_struct_first_field(abilities, &fields).is_ok());
    }

    #[test]
    fn validate_key_struct_first_field_err_wrong_name() {
        let fields: Vec<Field> = vec![
            parse_quote! { wrong_name: UID },
            parse_quote! { value: u64 },
        ];
        let abilities = MacroAbilities::new(MacroAbilities::KEY);
        let err = validate_key_struct_first_field(abilities, &fields).unwrap_err();
        assert!(err
            .to_string()
            .contains("first field of KEY struct must be named 'id'"));
    }

    #[test]
    fn validate_key_struct_first_field_err_wrong_type() {
        let fields: Vec<Field> = vec![parse_quote! { id: u64 }, parse_quote! { value: u64 }];
        let abilities = MacroAbilities::new(MacroAbilities::KEY);
        let err = validate_key_struct_first_field(abilities, &fields).unwrap_err();
        assert!(err
            .to_string()
            .contains("first field of KEY struct must be type 'UID'"));
    }

    #[test]
    fn validate_key_struct_first_field_err_no_fields() {
        let fields: Vec<Field> = vec![];
        let abilities = MacroAbilities::new(MacroAbilities::KEY);
        let err = validate_key_struct_first_field(abilities, &fields).unwrap_err();
        assert!(err
            .to_string()
            .contains("structs with KEY ability must have fields"));
    }

    #[test]
    fn validate_key_struct_first_field_skipped_for_non_key_ability() {
        let fields: Vec<Field> = vec![parse_quote! { value: u64 }];
        let abilities = MacroAbilities::new(MacroAbilities::COPY);
        assert!(validate_key_struct_first_field(abilities, &fields).is_ok());
    }

    // -------------------------------------------------------------------------
    // generate_destruct_method
    // -------------------------------------------------------------------------

    #[test]
    fn generate_destruct_method_single_field() {
        let fields: Vec<Field> = vec![parse_quote! { value: u64 }];
        let out = generate_destruct_method(MacroAbilities::new(MacroAbilities::DROP), &fields);
        let s = out.to_string();
        assert!(s.contains("fn destruct") && s.contains("u64"));
    }

    #[test]
    fn generate_destruct_method_multiple_fields() {
        let fields: Vec<Field> = vec![
            parse_quote! { field1: u64 },
            parse_quote! { field2: String },
        ];
        let out = generate_destruct_method(MacroAbilities::new(MacroAbilities::DROP), &fields);
        assert!(out.to_string().contains("fn destruct"));
    }

    #[test]
    fn generate_destruct_method_no_fields_returns_unit() {
        let fields: Vec<Field> = vec![];
        let out = generate_destruct_method(MacroAbilities::new(MacroAbilities::DROP), &fields);
        assert!(out.to_string().contains("()"));
    }

    // -------------------------------------------------------------------------
    // dedup_where_predicates
    // -------------------------------------------------------------------------

    #[test]
    fn dedup_where_predicates_empty() {
        assert!(super::dedup_where_predicates(vec![]).is_empty());
    }

    #[test]
    fn dedup_where_predicates_single_preserved() {
        let preds = vec![parse_quote! { T: core::fmt::Debug }];
        assert_eq!(super::dedup_where_predicates(preds).len(), 1);
    }

    #[test]
    fn dedup_where_predicates_removes_duplicate_same_type_bound() {
        let preds = vec![
            parse_quote! { H: core::fmt::Debug },
            parse_quote! { H: core::default::Default },
            parse_quote! { H: core::fmt::Debug },
        ];
        assert_eq!(super::dedup_where_predicates(preds).len(), 2);
    }

    #[test]
    fn dedup_where_predicates_preserves_distinct_bounds() {
        let preds = vec![
            parse_quote! { T: core::fmt::Debug },
            parse_quote! { H: core::default::Default },
        ];
        assert_eq!(super::dedup_where_predicates(preds).len(), 2);
    }

    #[test]
    fn dedup_where_predicates_multiple_duplicates_same_param() {
        let preds = vec![
            parse_quote! { T: core::fmt::Debug },
            parse_quote! { T: core::default::Default },
            parse_quote! { T: core::fmt::Debug },
            parse_quote! { T: core::default::Default },
        ];
        assert_eq!(super::dedup_where_predicates(preds).len(), 2);
    }
}
