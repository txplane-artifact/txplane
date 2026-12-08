//! Source-level external entry declarations. These are build inputs, not a new wire format.
use std::collections::BTreeSet;
use syn::{
    Ident, LitInt, LitStr, Token, braced, parenthesized,
    parse::{Parse, ParseStream},
    visit::Visit,
};
pub use txplane_artifact::MAX_SCALAR_POSITIONS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryMode {
    Shared,
    Independent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: u32,
    pub name: String,
    pub parameters: Vec<String>,
    pub object_slots: Vec<txplane_artifact::ObjectSlotV1>,
}

#[derive(Clone, Debug)]
pub struct EntryTable {
    pub module: String,
    pub mode: EntryMode,
    pub entries: Vec<Entry>,
}

impl EntryTable {
    pub fn symbol(&self, entry: &Entry) -> String {
        match self.mode {
            EntryMode::Shared => "__txplane_domain_entry".into(),
            EntryMode::Independent => format!("__txplane_entry_{}_{}", self.module, entry.name),
        }
    }
}

/// Rust array spellings for the shared fixed bytes256 wire type. References
/// borrow the same payload; nested arrays represent multiple type positions.
pub fn fixed_byte_types(ty: &syn::Type) -> Option<Vec<String>> {
    let ty = if let syn::Type::Reference(r) = ty {
        r.elem.as_ref()
    } else {
        ty
    };
    let syn::Type::Array(array) = ty else {
        return None;
    };
    let syn::Expr::Lit(length) = &array.len else {
        return None;
    };
    let syn::Lit::Int(length) = &length.lit else {
        return None;
    };
    let count = length.base10_parse::<usize>().ok()?;
    let positions = match array.elem.as_ref() {
        syn::Type::Path(p) if p.path.is_ident("u8") => {
            if count == 0 || count > txplane_artifact::MAX_FIXED_BYTE_POSITIONS * 256 {
                return None;
            }
            return Some(vec![if count == 256 {
                "bytes256".into()
            } else {
                format!("fixed_bytes:{count}")
            }]);
        }
        syn::Type::Array(inner)
            if matches!(inner.elem.as_ref(), syn::Type::Path(p) if p.path.is_ident("u8"))
                && fixed_byte_types(&array.elem)? == ["bytes256"] =>
        {
            count
        }
        _ => return None,
    };
    if positions == 0 || positions > txplane_artifact::MAX_FIXED_BYTE_POSITIONS {
        return None;
    }
    Some(vec!["bytes256".into(); positions])
}

/// Explicit source spellings for ordinary entry values. Dynamic bounds are
/// declaration data, never inferred from packet contents or erased Rust slices.
pub fn ordinary_entry_types(ty: &syn::Type) -> Option<Vec<String>> {
    if let Some(fixed) = fixed_byte_types(ty) {
        return Some(fixed);
    }
    if let syn::Type::Path(path) = ty {
        if path.path.is_ident("u32") {
            return Some(vec!["u32".into()]);
        }
    }
    if let syn::Type::Macro(mac) = ty {
        if mac.mac.path.segments.last()?.ident == "bounded_bytes" {
            let bound = syn::parse2::<LitInt>(mac.mac.tokens.clone())
                .ok()?
                .base10_parse::<u32>()
                .ok()?;
            txplane_artifact::ordinary_type_tag(&format!("bytes:{bound}"))?;
            return Some(vec![format!("bytes:{bound}")]);
        }
    }
    None
}

struct Declaration(Option<EntryTable>);

fn key(input: ParseStream, expected: &str) -> syn::Result<()> {
    let name: Ident = input.parse()?;
    if name != expected {
        return Err(syn::Error::new(
            name.span(),
            format!("expected `{expected}`"),
        ));
    }
    Ok(())
}

/// Source spelling of the first bounded dynamic input type.
pub fn is_vector_u32(ty: &syn::Type) -> bool {
    let syn::Type::Path(path) = ty else {
        return false;
    };
    let Some(segment) = path.path.segments.last() else {
        return false;
    };
    if segment.ident != "Vec" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(args) = &segment.arguments else {
        return false;
    };
    args.args.len() == 1
        && matches!(args.args.first(), Some(syn::GenericArgument::Type(syn::Type::Path(p))) if p.path.is_ident("u32"))
}

pub fn is_string(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "String" && matches!(s.arguments, syn::PathArguments::None)))
}

pub fn is_unsupported_object_parameter(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|s| s.ident == "ObjectRef" || s.ident == "ObjectMut"))
}

impl Parse for Declaration {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        key(input, "module")?;
        input.parse::<Token![=]>()?;
        let module = input.parse::<LitStr>()?.value();
        input.parse::<Token![,]>()?;
        let mut mode = EntryMode::Shared;
        let field: Ident = input.parse()?;
        let field = if field == "mode" {
            input.parse::<Token![=]>()?;
            let value: Ident = input.parse()?;
            mode = match value.to_string().as_str() {
                "shared" => EntryMode::Shared,
                "independent" => EntryMode::Independent,
                _ => {
                    return Err(syn::Error::new(
                        value.span(),
                        "entry mode must be shared or independent",
                    ));
                }
            };
            input.parse::<Token![,]>()?;
            input.parse::<Ident>()?
        } else {
            field
        };
        if field == "transaction" {
            // The explicit low-level handler API is unchanged, including historical fixtures.
            // Parse the remaining tokens as an expression list after `=`.
            input.parse::<Token![=]>()?;
            input.parse::<syn::Path>()?;
            input.parse::<Token![,]>()?;
            key(input, "external")?;
            input.parse::<Token![=]>()?;
            input.parse::<syn::Path>()?;
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
            if !input.is_empty() {
                key(input, "envelope_error")?;
                input.parse::<Token![=]>()?;
                input.parse::<syn::ExprTuple>()?;
                if input.peek(Token![,]) {
                    input.parse::<Token![,]>()?;
                }
            }
            return Ok(Self(None));
        }
        if field != "entries" {
            return Err(syn::Error::new(field.span(), "expected entries table"));
        }
        let content;
        braced!(content in input);
        let mut entries = Vec::new();
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        while !content.is_empty() {
            let id_literal: LitInt = content.parse()?;
            let id = id_literal.base10_parse::<u32>()?;
            content.parse::<Token![=>]>()?;
            let name: Ident = content.parse()?;
            let parameters = if content.peek(syn::token::Paren) {
                let args;
                parenthesized!(args in content);
                let types = args.parse_terminated(syn::Type::parse, Token![,])?;
                let mut result = Vec::new();
                for (index, ty) in types.iter().enumerate() {
                    match ty {
                        ty if is_unsupported_object_parameter(ty) => {
                            return Err(syn::Error::new_spanned(
                                ty,
                                "ObjectRef/ObjectMut parameters are not supported",
                            ));
                        }
                        syn::Type::Path(p) if p.path.is_ident("u32") => result.push("u32".into()),
                        ty if is_string(ty) && index + 1 == types.len() => {
                            result.push("string".into())
                        }
                        ty if is_vector_u32(ty) && index + 1 == types.len() => {
                            result.push("vector<u32>".into())
                        }
                        syn::Type::Path(p) if p.path.is_ident("bytes") && types.len() == 1 => {
                            result.push("&vector<u8>".into())
                        }
                        syn::Type::Macro(m)
                            if m.mac
                                .path
                                .segments
                                .last()
                                .is_some_and(|s| s.ident == "object_view")
                                && types.len() == 1 =>
                        {
                            result.push("u32".into())
                        }
                        ty if ordinary_entry_types(ty).is_some() => {
                            result.extend(ordinary_entry_types(ty).unwrap());
                        }
                        syn::Type::Path(p) if p.path.get_ident().is_some() => {
                            result.push(format!("@struct:{}", p.path.get_ident().unwrap()))
                        }
                        _ => {
                            return Err(syn::Error::new(
                                name.span(),
                                "unsupported external entry argument shape",
                            ));
                        }
                    }
                }
                if result.len() > MAX_SCALAR_POSITIONS {
                    return Err(syn::Error::new(
                        name.span(),
                        format!("entry supports at most {MAX_SCALAR_POSITIONS} u32 arguments"),
                    ));
                }
                result
            } else {
                let fields;
                braced!(fields in content);
                let first: Ident = fields.parse()?;
                fields.parse::<Token![:]>()?;
                let result = if first == "with" {
                    fields.parse::<syn::Path>()?;
                    // Bare `with` remains the zero-argument object-scope adapter.
                    // Typed custom decoders must declare the business signature;
                    // metadata collection still checks it against the real handler.
                    if fields.peek(Token![,]) {
                        fields.parse::<Token![,]>()?;
                    }
                    if fields.is_empty() {
                        Vec::new()
                    } else {
                        key(&fields, "parameters")?;
                        fields.parse::<Token![:]>()?;
                        let args;
                        parenthesized!(args in fields);
                        let types = args.parse_terminated(syn::Type::parse, Token![,])?;
                        if types.is_empty() {
                            return Err(args.error("custom adapter parameters are empty"));
                        }
                        let mut ordinary = Vec::new();
                        for ty in &types {
                            ordinary.extend(ordinary_entry_types(ty).ok_or_else(|| {
                                args.error("unsupported custom adapter parameter")
                            })?);
                        }
                        if ordinary.len() > MAX_SCALAR_POSITIONS {
                            return Err(args.error("too many custom adapter positions"));
                        }
                        ordinary
                    }
                } else if first == "transaction" {
                    key(&fields, "u32")?;
                    fields.parse::<Token![,]>()?;
                    key(&fields, "external")?;
                    fields.parse::<Token![:]>()?;
                    fields.parse::<syn::TypeMacro>()?;
                    vec!["u32".into()]
                } else {
                    return Err(syn::Error::new(first.span(), "unsupported entry adapter"));
                };
                if fields.peek(Token![,]) {
                    fields.parse::<Token![,]>()?;
                }
                if !fields.is_empty() {
                    return Err(fields.error("unexpected entry adapter fields"));
                }
                result
            };
            if !ids.insert(id) || !names.insert(name.to_string()) {
                return Err(syn::Error::new(
                    name.span(),
                    "duplicate EntryID or handler in entry table",
                ));
            }
            entries.push(Entry {
                id,
                name: name.to_string(),
                parameters,
                object_slots: Vec::new(),
            });
            if !content.is_empty() {
                content.parse::<Token![,]>()?;
            }
        }
        if entries.is_empty() || ids.iter().copied().ne(0..entries.len() as u32) {
            return Err(content.error("EntryIDs must be dense from zero"));
        }
        Ok(Self(Some(EntryTable {
            module,
            mode,
            entries,
        })))
    }
}

/// Read the same `entries` table consumed by the runtime macro. Never guess a
/// default when a declaration is malformed or more than one is active.
pub fn entry_table(syntax: &syn::File) -> Result<Option<EntryTable>, String> {
    #[derive(Default)]
    struct Scanner {
        declarations: Vec<Option<EntryTable>>,
        error: Option<String>,
    }
    impl<'ast> Visit<'ast> for Scanner {
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "txplane_domain_entry")
            {
                match syn::parse2::<Declaration>(mac.tokens.clone()) {
                    Ok(value) => self.declarations.push(value.0),
                    Err(error) => {
                        self.error = Some(format!("invalid txplane_domain_entry!: {error}"))
                    }
                }
            }
        }
    }
    let mut scanner = Scanner::default();
    scanner.visit_file(syntax);
    if let Some(error) = scanner.error {
        return Err(error);
    }
    if scanner.declarations.len() > 1 {
        return Err("multiple active txplane_domain_entry! declarations".into());
    }
    let schemas = crate::value::schemas(syntax)?;
    let mut table = scanner.declarations.pop().flatten();
    if let Some(table) = &mut table {
        for entry in &mut table.entries {
            for parameter in &mut entry.parameters {
                if let Some(name) = parameter.strip_prefix("@struct:") {
                    *parameter = schemas
                        .get(name)
                        .ok_or_else(|| format!("unknown or unmarked struct value `{name}`"))?
                        .canonical
                        .clone();
                }
            }
            for (index, parameter) in entry.parameters.iter().enumerate() {
                if let Some(tag) = txplane_artifact::ordinary_type_tag(parameter) {
                    if txplane_artifact::entry_abi::dynamic_ordinary_size(tag).is_some()
                        && index + 1 != entry.parameters.len()
                    {
                        return Err("dynamic struct value must be the last parameter".into());
                    }
                }
            }
        }
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_vectors_are_input_only_and_last() {
        let table = scan("txplane_domain_entry!(module = \"probe\", entries {0 => sum(Vec<u32>), 1 => base(u32, Vec<u32>)});").unwrap().unwrap();
        assert_eq!(table.entries[0].parameters, ["vector<u32>"]);
        assert_eq!(table.entries[1].parameters, ["u32", "vector<u32>"]);
        for shape in [
            "Vec<u64>",
            "Vec<Vec<u32>>",
            "Vec<u32>, u32",
            "Vec<u32>, Vec<u32>",
        ] {
            assert!(
                scan(&format!(
                    "txplane_domain_entry!(module = \"probe\", entries {{0 => sum({shape})}});"
                ))
                .is_err()
            );
        }
    }
    fn scan(source: &str) -> Result<Option<EntryTable>, String> {
        entry_table(&syn::parse_file(source).unwrap())
    }
    #[test]
    fn ordinary_bytes_declarations_keep_explicit_bounds_and_fixed_identity() {
        for (spelling, expected) in [
            ("&[u8; 1]", "fixed_bytes:1"),
            ("&[u8; 256]", "bytes256"),
            ("[u8; 16384]", "fixed_bytes:16384"),
            ("bounded_bytes!(16376)", "bytes:16376"),
        ] {
            let ty: syn::Type = syn::parse_str(spelling).unwrap();
            assert_eq!(ordinary_entry_types(&ty), Some(vec![expected.to_owned()]));
        }
        for spelling in [
            "[u8; 0]",
            "[u8; 16385]",
            "bounded_bytes!(16385)",
            "&[u8]",
            "BoundedBytes<'_, 16384>",
        ] {
            assert!(ordinary_entry_types(&syn::parse_str(spelling).unwrap()).is_none());
        }
    }

    #[test]
    fn modes_and_ids_are_declared_not_inferred_from_function_order() {
        for mode in ["shared", "independent"] {
            let table = scan(&format!("txplane_runtime::txplane_domain_entry!(module = \"probe\", mode = {mode}, entries {{ 1 => second(u32), 0 => first() }});")).unwrap().unwrap();
            assert_eq!(table.entries[0].id, 1);
            assert_eq!(table.entries[0].parameters, ["u32"]);
            assert_eq!(
                table.symbol(&table.entries[0]),
                if mode == "shared" {
                    "__txplane_domain_entry"
                } else {
                    "__txplane_entry_probe_second"
                }
            );
        }
    }
    #[test]
    fn invalid_declarations_do_not_fall_back_to_shared() {
        for entries in [
            "0 => first(), 0 => second()",
            "0 => first(), 1 => first()",
            "1 => first()",
            "0 => first(u64)",
            "",
        ] {
            assert!(scan(&format!("txplane_runtime::txplane_domain_entry!(module = \"probe\", entries {{ {entries} }});")).is_err());
        }
        assert!(
            scan("txplane_domain_entry!(module = \"probe\", mode = typo, entries {0 => first()});")
                .is_err()
        );
    }
    #[test]
    fn low_level_handlers_remain_explicit() {
        assert!(
            scan("txplane_domain_entry!(module = \"probe\", transaction = tx, external = ext,);")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn custom_decoder_signature_is_explicit_and_checked() {
        for mode in ["shared", "independent"] {
            let table = scan(&format!(
                "txplane_domain_entry!(module = \"probe\", mode = {mode}, entries {{
                    0 => objects {{ with: decode_objects }},
                    1 => counted {{ with: decode_counted, parameters: (u32) }},
                }});"
            ))
            .unwrap()
            .unwrap();
            assert!(table.entries[0].parameters.is_empty());
            assert_eq!(table.entries[1].parameters, ["u32"]);
        }
        assert!(scan("txplane_domain_entry!(module = \"probe\", entries {0 => counted { with: decode_counted, parameters: (u32, u32) }});").is_ok());
        for shape in ["u64", ""] {
            assert!(
                scan(&format!(
                    "txplane_domain_entry!(module = \"probe\", entries {{
                    0 => counted {{ with: decode_counted, parameters: ({shape}) }}
                }});"
                ))
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod removed_object_tests {
    use super::*;
    #[test]
    fn typed_object_parameters_and_object_schema_properties_are_rejected() {
        for kind in ["ObjectRef", "ObjectMut"] {
            let text = format!(
                "#[entry_value(id=11,version=1)] struct Order{{price:u32}} txplane_domain_entry!(module=\"probe\",entries{{0=>inspect({kind}<Order>)}});"
            );
            assert!(entry_table(&syn::parse_file(&text).unwrap()).is_err());
        }
        let text = "#[entry_value(id=11,version=1,object_type=7,layout=1)] struct Order{price:u32}";
        assert!(crate::value::schemas(&syn::parse_file(text).unwrap()).is_err());
    }
}
