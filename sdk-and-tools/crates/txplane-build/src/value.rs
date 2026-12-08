//! One source schema parser shared by entry declarations and the attribute macro.
use syn::{Fields, ItemStruct, LitInt};
use txplane_artifact::entry_abi::{STRUCT_VALUE_MAX_FIELDS, StructValueSchema, StructValueShape};

pub struct ValueSchema {
    pub canonical: String,
    pub tag: u32,
}

pub fn schema(item: &ItemStruct) -> Result<ValueSchema, String> {
    if item.ident == "String" || item.ident == "Vec" {
        return Err("String and Vec are reserved SDK value type names".into());
    }
    let attrs: Vec<_> = item
        .attrs
        .iter()
        .filter(|a| {
            a.path()
                .segments
                .last()
                .is_some_and(|s| s.ident == "entry_value")
        })
        .collect();
    if attrs.len() != 1 {
        return Err(
            "struct values require exactly one #[entry_value(id = ..., version = ...)]".into(),
        );
    }
    let mut id = None;
    let mut version = None;
    attrs[0]
        .parse_nested_meta(|meta| {
            let target = if meta.path.is_ident("id") {
                &mut id
            } else if meta.path.is_ident("version") {
                &mut version
            } else {
                return Err(
                    meta.error("expected id or version; typed object parameters are not supported")
                );
            };
            if target.is_some() {
                return Err(meta.error("duplicate schema property"));
            }
            *target = Some(meta.value()?.parse::<LitInt>()?.base10_parse::<u32>()?);
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    if !item.generics.params.is_empty() || item.generics.where_clause.is_some() {
        return Err("struct value generics are not supported".into());
    }
    if item
        .attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
    {
        return Err("conditional struct schemas are not supported".into());
    }
    let Fields::Named(fields) = &item.fields else {
        return Err("struct values require named fields".into());
    };
    if fields.named.is_empty() || fields.named.len() > STRUCT_VALUE_MAX_FIELDS {
        return Err(format!(
            "struct values require 1..={STRUCT_VALUE_MAX_FIELDS} fields"
        ));
    }
    let mut names = Vec::new();
    let mut vector_tail = false;
    let mut string_tail = false;
    for (index, field) in fields.named.iter().enumerate() {
        if field.attrs.iter().any(|a| !a.path().is_ident("doc")) {
            return Err(
                "struct value fields cannot carry conditional or encoding attributes".into(),
            );
        }
        match &field.ty {
            syn::Type::Path(p) if p.path.is_ident("u32") => {}
            ty if crate::entry::is_vector_u32(ty) && index + 1 == fields.named.len() => {
                vector_tail = true
            }
            ty if crate::entry::is_string(ty) && index + 1 == fields.named.len() => {
                string_tail = true
            }
            _ => {
                return Err(
                    "struct value fields support u32 and an optional final Vec<u32> or String only"
                        .into(),
                );
            }
        }
        names.push(field.ident.as_ref().unwrap().to_string());
    }
    let shape = StructValueShape {
        id: id.ok_or("missing schema id")?,
        version: version.ok_or("missing schema version")?,
        fields: names.len(),
        vector_tail,
        string_tail,
    };
    let tag = shape
        .tag()
        .ok_or("schema id must be 1..=32767 and version 1..=255")?;
    let family = if vector_tail {
        "struct_u32_vec"
    } else if string_tail {
        "struct_u32_string"
    } else {
        "struct_u32"
    };
    let canonical = format!(
        "{family}<{},{};{}>",
        shape.id,
        shape.version,
        names.join(",")
    );
    StructValueSchema::parse(&canonical)
        .ok_or("field names must be distinct ASCII identifiers up to 63 bytes")?;
    Ok(ValueSchema { canonical, tag })
}

pub fn schemas(
    syntax: &syn::File,
) -> Result<std::collections::BTreeMap<String, ValueSchema>, String> {
    use syn::visit::Visit;
    #[derive(Default)]
    struct Scanner {
        items: Vec<ItemStruct>,
    }
    impl<'a> Visit<'a> for Scanner {
        fn visit_item_struct(&mut self, item: &'a ItemStruct) {
            if item.attrs.iter().any(|a| {
                a.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "entry_value")
            }) {
                self.items.push(item.clone());
            }
        }
    }
    let mut scanner = Scanner::default();
    scanner.visit_file(syntax);
    let mut result = std::collections::BTreeMap::new();
    let mut identities = std::collections::BTreeSet::new();
    for item in scanner.items {
        let value = schema(&item)?;
        let identity = StructValueShape::from_tag(value.tag).unwrap();
        if !identities.insert((identity.id, identity.version)) {
            return Err("duplicate struct schema id/version in member".into());
        }
        if result.insert(item.ident.to_string(), value).is_some() {
            return Err("ambiguous struct value name".into());
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_schema_and_duplicate_identity_validation() {
        for fields in [
            "price:u32, quantity:u32",
            "id:u32, name:String",
            "id:u32, values:Vec<u32>",
        ] {
            let source = format!("#[entry_value(id=1,version=1)] struct Value {{ {fields} }}");
            assert!(schemas(&syn::parse_file(&source).unwrap()).is_ok());
        }
        for fields in [
            "",
            "value:bool",
            "value:u64",
            "name:String, id:u32",
            "value:ObjectHandle",
            "value:Vec<Vec<u32>>",
            "#[cfg(any())] value:u32",
        ] {
            let source = format!("#[entry_value(id=1,version=1)] struct Value {{ {fields} }}");
            assert!(
                schemas(&syn::parse_file(&source).unwrap()).is_err(),
                "{fields}"
            );
        }
        let duplicate = syn::parse_file("#[entry_value(id=1,version=1)] struct A { a:u32 } #[entry_value(id=1,version=1)] struct B { b:u32 }").unwrap();
        assert!(schemas(&duplicate).is_err());
        for count in [64, 65] {
            let fields = (0..count)
                .map(|i| format!("f{i}:u32"))
                .collect::<Vec<_>>()
                .join(",");
            let source = format!("#[entry_value(id=1,version=1)] struct Value {{ {fields} }}");
            assert_eq!(
                schemas(&syn::parse_file(&source).unwrap()).is_ok(),
                count == 64
            );
        }
    }
}
