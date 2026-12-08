//! Macro argument parsing.

use crate::macro_types::MacroAbilities;
use syn::{parse::Parser, punctuated::Punctuated, Ident, Token};

/// Parses the ability identifier list from macro arguments.
pub fn parse_abilities(args: proc_macro2::TokenStream) -> syn::Result<MacroAbilities> {
    if args.is_empty() {
        return Ok(MacroAbilities::empty());
    }

    // Parse comma-separated idents with syn
    let idents = Punctuated::<Ident, Token![,]>::parse_terminated.parse2(args)?;

    // Collect ident strings for MacroAbilities
    let ident_strs: Vec<String> = idents.iter().map(|i| i.to_string()).collect();
    let ident_refs: Vec<&str> = ident_strs.iter().map(|s| s.as_str()).collect();

    // Parse via macro types
    MacroAbilities::parse_from_idents(&ident_refs).map_err(|msg| {
        syn::Error::new(
            proc_macro2::Span::call_site(),
            format!("{msg}. supported abilities are: key, store, copy, drop"),
        )
    })
}
