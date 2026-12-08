//! Input validation for the abilities macro.

use crate::macro_types::MacroAbilities;
use syn::{Data, DeriveInput};

/// Validates that the macro input is a struct/enum and ability combination is valid.
pub fn validate_input(input: &DeriveInput, abilities: MacroAbilities) -> syn::Result<()> {
    validate_struct(input)?;
    if !input.generics.params.is_empty()
        || input
            .generics
            .where_clause
            .as_ref()
            .is_some_and(|clause| !clause.predicates.is_empty())
    {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "ABI-visible TxPlane types must be concrete; define a monomorphic type",
        ));
    }
    validate_ability_constraints(abilities)?;
    Ok(())
}

/// Ensures the macro is only applied to struct or enum types.
fn validate_struct(input: &DeriveInput) -> syn::Result<()> {
    match &input.data {
        Data::Struct(_) => Ok(()),
        Data::Enum(_) => Ok(()),
        _ => Err(syn::Error::new_spanned(
            input,
            "abilities macro can only be applied to structs.",
        )),
    }
}

/// Validates ability combination against Sui Move semantics (e.g. KEY cannot coexist with COPY/DROP).
fn validate_ability_constraints(abilities: MacroAbilities) -> syn::Result<()> {
    if !abilities.is_valid() {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "Invalid ability combination: KEY cannot coexist with COPY or DROP",
        ));
    }
    Ok(())
}
