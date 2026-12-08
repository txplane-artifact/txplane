//! Versioned TxPlane deployment metadata embedded in JSON `package.abi`.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::Visit;
use syn::{FnArg, ItemFn, ReturnType, Type};
use toml::Value as TomlValue;
use txplane_artifact::{
    CONTRACT_MANIFEST_METADATA_KEY, CONTRACT_MANIFEST_METADATA_KEY_TEXT, CONTRACT_MANIFEST_SCHEMA,
    ContractManifestEnvelopeV1, ContractManifestV1,
};
use txplane_build::entry::{EntryTable, entry_table};
use txplane_build::group::{GroupCall as GroupCallSpec, group_calls, scan_group_sources};

const DEFAULT_DOMAIN_ID_BASE: i64 = 1;
mod project_configuration {
    include!(concat!(env!("OUT_DIR"), "/sdk_config.rs"));
}
const DEFAULT_HEAP_SIZE: i64 = project_configuration::DEFAULT_HEAP_BYTES as i64;
const DEFAULT_STACK_SIZE: i64 = project_configuration::DEFAULT_STACK_BYTES as i64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TargetProfile {
    StableV1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GroupExportSpec {
    abi_version: u32,
    name: String,
    group_export_id: u32,
    rva_symbol: String,
    parameters: Vec<String>,
    returns: Vec<String>,
}

/// Embed the versioned deployment manifest into the member's JSON ABI.
///
/// The protocol manifest is mandatory for a user BPA, but the repetitive
/// parts are generated from the collected ABI.  A basic member does not need
/// a `[package.metadata.txplane]` table; the collector supplies its defaults.
/// The optional `contract_manifest` table remains the override point for
/// resource budgets, logical dependencies and object policy. T6 group
/// exports/imports are inferred from the `group_export` and `group_call!`
/// source markers.
pub fn embed_contract_manifest(
    manifest_path: &Path,
    out_dir: &Path,
    member_index: u32,
    target_profile: Option<TargetProfile>,
) -> Result<()> {
    let source = fs::read_to_string(manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let cargo: toml::Value = source
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;
    let package = cargo
        .get("package")
        .context("Cargo.toml missing [package]")?;
    let package_name = package
        .get("name")
        .and_then(toml::Value::as_str)
        .context("Cargo.toml missing package.name")?;
    // Package 0x1 is the built-in runtime catalogue.  It intentionally
    // contains many logical modules and is admitted through the system
    // package path, so it does not use a user ContractManifest envelope.
    let is_system_package = package
        .get("metadata")
        .and_then(|value| value.get("txplane"))
        .and_then(|value| value.get("package_id"))
        .and_then(TomlValue::as_str)
        == Some("0x1");
    if is_system_package {
        if target_profile.is_some() {
            bail!(
                "--target-profile stable-v1 checks user contracts; the system runtime catalogue uses its separate admission path"
            );
        }
        return Ok(());
    }
    let contract = package
        .get("metadata")
        .and_then(|value| value.get("txplane"))
        .and_then(|value| value.get("contract_manifest"))
        .cloned()
        .unwrap_or_else(|| TomlValue::Table(toml::map::Map::new()));

    let abi_path = out_dir.join("package.abi");
    let abi_bytes = fs::read(&abi_path).with_context(|| format!("read {}", abi_path.display()))?;
    let mut modules: Vec<Value> = serde_json::from_slice(&abi_bytes)
        .with_context(|| format!("parse JSON {}", abi_path.display()))?;
    if modules.len() != 1 {
        bail!(
            "{}: contract_manifest requires exactly one logical module, found {}",
            manifest_path.display(),
            modules.len()
        );
    }

    let elf_path = out_dir.join(format!("{package_name}.so"));
    let elf_bytes = fs::read(&elf_path).with_context(|| format!("read {}", elf_path.display()))?;
    let exported_symbols = exported_metadata_symbols(&elf_bytes)
        .with_context(|| format!("read exported entry metadata from {}", elf_path.display()))?;
    let public_entries = public_entry_names(&modules[0], package_name, &exported_symbols)?;
    validate_public_entry_monomorphic(&modules[0], &public_entries)?;
    let mut contract = contract;
    {
        let table = contract
            .as_table_mut()
            .context("package.metadata.txplane.contract_manifest must be a table")?;
        insert_default(table, "schema", TomlValue::Integer(1));
        insert_default(table, "member", TomlValue::String(package_name.to_owned()));
        // A missing claim denotes a singleton member.  Use the deterministic
        // workspace member index as the local claim suffix so two undeclared
        // members in one BPA cannot accidentally share domain 1.
        let default_domain_id = workspace_default_domain_id(manifest_path)?
            .unwrap_or_else(|| default_domain_id_for_member(member_index));
        insert_default(table, "domain_id", TomlValue::Integer(default_domain_id));
        if !table.contains_key("member_index") {
            table.insert(
                "member_index".to_owned(),
                TomlValue::Integer(default_domain_member_index(manifest_path, package_name)?),
            );
        }
        insert_default(table, "heap_size", TomlValue::Integer(DEFAULT_HEAP_SIZE));
        insert_default(table, "stack_size", TomlValue::Integer(DEFAULT_STACK_SIZE));
        if table.contains_key("instruction_budget") {
            eprintln!(
                "warning: USER contract_manifest.instruction_budget is deprecated and does not limit execution; transaction Gas is authoritative"
            );
        }

        if !table.contains_key("dependencies") {
            let inferred = infer_logical_dependencies(package);
            if !inferred.is_empty() {
                table.insert(
                    "dependencies".to_owned(),
                    TomlValue::Array(inferred.into_iter().map(TomlValue::String).collect()),
                );
            }
        }

        if !table.contains_key("group_exports") {
            let group_sources = scan_group_sources(manifest_path).map_err(anyhow::Error::msg)?;
            let group_names = txplane_build::group::exports(&group_sources.syntax, package_name)
                .map_err(anyhow::Error::msg)?
                .into_iter()
                .map(|e| e.name)
                .collect();
            let mut projection = modules[0].clone();
            normalize_group_value_signatures(&group_sources.syntax, &group_names, &mut projection)?;
            let inferred = infer_group_exports(package_name, &projection, &exported_symbols)?;
            if !inferred.is_empty() {
                table.insert(
                    "group_exports".to_owned(),
                    TomlValue::Array(
                        inferred
                            .iter()
                            .map(group_export_to_toml)
                            .collect::<Vec<_>>(),
                    ),
                );
                println!("  group exports: generated from #[txplane_runtime::group_export]");
            }
        }

        if !table.contains_key("group_imports") {
            let calls = discover_group_calls(manifest_path)?;
            if !calls.is_empty() {
                let imports = resolve_group_imports(manifest_path, &calls)?;
                table.insert("group_imports".to_owned(), TomlValue::Array(imports));
                println!("  group imports: generated from group_call! call sites");
            }
        }
    }

    // Bind generated code to the source interface even when metadata overrides are supplied.
    let group_sources = scan_group_sources(manifest_path).map_err(anyhow::Error::msg)?;
    let source_exports = txplane_build::group::exports(&group_sources.syntax, package_name)
        .map_err(anyhow::Error::msg)?;
    for source in source_exports {
        let row = contract
            .get("group_exports")
            .and_then(TomlValue::as_array)
            .and_then(|a| {
                a.iter()
                    .find(|v| v.get("name").and_then(TomlValue::as_str) == Some(&source.name))
            })
            .context("source group export is missing from metadata")?;
        if row.get("group_export_id").and_then(TomlValue::as_integer)
            != Some(source.group_export_id as i64)
            || row.get("rva_symbol").and_then(TomlValue::as_str) != Some(source.rva_symbol.as_str())
            || row
                .get("abi_version")
                .and_then(TomlValue::as_integer)
                .unwrap_or(1)
                != source.abi_version as i64
            || row.get("parameters") != Some(&string_array_value(source.parameters))
            || row.get("returns") != Some(&string_array_value(source.returns))
        {
            bail!("group export metadata overrides the compiled source ABI");
        }
    }
    let calls = discover_group_calls(manifest_path)?;
    if !calls.is_empty() {
        let expected = resolve_group_imports(manifest_path, &calls)?;
        let actual = contract
            .get("group_imports")
            .and_then(TomlValue::as_array)
            .context("missing group imports")?;
        let mut canonical = actual.clone();
        for row in &mut canonical {
            row.as_table_mut()
                .context("group import table")?
                .entry("abi_version")
                .or_insert(TomlValue::Integer(1));
        }
        if canonical != expected {
            bail!("group import metadata overrides generated bindings");
        }
    }

    // Group exports are ordinary RV32 C-ABI symbols, not transaction entries.
    // The old implementation removed their names from `public_entries`, which
    // incorrectly required every group export to also be an `#[entry]`. Validate
    // the generated symbol directly and keep the two namespaces independent.
    for symbol in manifest_group_export_symbols(&contract)? {
        if !exported_symbols.contains(&symbol) {
            bail!(
                "{}: declared group export symbol `{}` is missing from the ELF",
                manifest_path.display(),
                symbol
            );
        }
    }

    let sources = scan_group_sources(manifest_path).map_err(anyhow::Error::msg)?;
    let declaration = entry_table(&sources.syntax).map_err(anyhow::Error::msg)?;
    normalize_scalar_tuple_returns(&sources.syntax, &public_entries, &mut modules[0])?;
    let mut entry_projection = modules[0].clone();
    normalize_fixed_bytes_signatures(
        &sources.syntax,
        &public_entries,
        declaration.as_ref(),
        &mut entry_projection,
    )?;
    normalize_value_signatures(&sources.syntax, &public_entries, &mut entry_projection)?;
    let mut inferred_entries =
        infer_manifest_entries(package_name, &entry_projection, &public_entries)?;
    if let Some(declaration) = &declaration {
        apply_entry_declaration(package_name, declaration, &mut inferred_entries)?;
    }
    let explicit_entries = contract
        .as_table()
        .and_then(|table| table.get("entries"))
        .cloned();
    let had_explicit_entries = explicit_entries.is_some();
    let merged_entries =
        merge_manifest_entries(explicit_entries.as_ref(), inferred_entries.clone())?;
    if declaration.is_some() {
        validate_entry_overrides(&inferred_entries, &merged_entries)?;
    }
    for entry in merged_entries.as_array().context("entry array")? {
        let symbol = entry
            .get("rva_symbol")
            .and_then(TomlValue::as_str)
            .context("entry rva_symbol")?;
        if !exported_symbols.contains(symbol) {
            bail!(
                "external entry symbol `{symbol}` is missing from the ELF; no implicit fallback to shared dispatcher or ELF e_entry"
            );
        }
    }
    let table = contract
        .as_table_mut()
        .context("package.metadata.txplane.contract_manifest must be a table")?;
    table.insert("entries".to_owned(), merged_entries);
    if !had_explicit_entries {
        println!("  contract manifest entries: generated from package.abi");
    } else {
        println!("  contract manifest entries: ABI defaults merged with overrides");
    }

    normalize_entry_security_metadata(&mut contract)?;
    validate_contract_manifest(package_name, &contract)?;
    let declared_entries = manifest_entry_names(&contract)?;
    let canonical_manifest: ContractManifestV1 = contract
        .try_into()
        .context("decode contract_manifest using shared txplane-artifact model")?;

    if public_entries != declared_entries {
        bail!(
            "{}: contract_manifest entries {:?} do not match public entries {:?}",
            manifest_path.display(),
            declared_entries,
            public_entries
        );
    }

    if let Some(TargetProfile::StableV1) = target_profile {
        txplane_artifact::preflight::check_stable_manifest(&canonical_manifest)?;
        println!(
            "  target preflight: stable-v1 (entry ABI checked; transaction capacity unresolved; execution not run)"
        );
    }

    let envelope = ContractManifestEnvelopeV1 {
        schema: CONTRACT_MANIFEST_SCHEMA,
        package: package_name.to_owned(),
        manifest: canonical_manifest,
    };
    let payload_bytes =
        serde_json::to_vec(&envelope).context("encode contract manifest payload")?;
    let key_bytes = CONTRACT_MANIFEST_METADATA_KEY;
    let metadata = modules[0]
        .get_mut("metadata")
        .and_then(Value::as_array_mut)
        .context("package.abi module has no metadata array")?;
    metadata.retain(|entry| {
        entry
            .get("key")
            .and_then(Value::as_array)
            .map(|bytes| {
                bytes
                    .iter()
                    .filter_map(Value::as_u64)
                    .map(|byte| byte as u8)
                    .collect::<Vec<_>>()
                    != key_bytes
            })
            .unwrap_or(true)
    });
    metadata.push(json!({
        "key": key_bytes,
        "value": payload_bytes,
    }));

    let output = txplane_build::output::OutputTransaction::new(out_dir)?;
    {
        use std::io::{BufWriter, Write};
        let mut writer = BufWriter::new(output.create(Path::new("package.abi"))?);
        serde_json::to_writer(&mut writer, &modules).context("serialize enriched package.abi")?;
        writer.flush()?;
    }
    output
        .publish(&[PathBuf::from("package.abi")])
        .with_context(|| format!("publish {}", abi_path.display()))?;
    println!(
        "  contract manifest: {} ({} public entries)",
        CONTRACT_MANIFEST_METADATA_KEY_TEXT,
        public_entries.len()
    );
    Ok(())
}

fn insert_default(table: &mut toml::map::Map<String, TomlValue>, key: &str, value: TomlValue) {
    table.entry(key.to_owned()).or_insert(value);
}

/// Make deployment metadata deterministic without making users hand-sort the
/// two entry-local tables.  BindingID remains the authoritative order; caller
/// references are sorted lexically before the chain resolves them to handles.
fn normalize_entry_security_metadata(manifest: &mut TomlValue) -> Result<()> {
    let entries = manifest
        .get_mut("entries")
        .and_then(TomlValue::as_array_mut)
        .context("contract_manifest.entries must be an array of tables")?;
    for entry in entries {
        let table = entry
            .as_table_mut()
            .context("each contract_manifest.entries item must be a table")?;
        if let Some(callers) = table.get_mut("caller_contracts") {
            let values = callers
                .as_array_mut()
                .context("entry.caller_contracts must be an array")?;
            values.sort_by(|left, right| {
                left.as_str()
                    .unwrap_or_default()
                    .cmp(right.as_str().unwrap_or_default())
            });
        }
        if let Some(bindings) = table.get_mut("security_bindings") {
            let values = bindings
                .as_array_mut()
                .context("entry.security_bindings must be an array of tables")?;
            values.sort_by_key(|binding| {
                binding
                    .get("binding_id")
                    .and_then(TomlValue::as_integer)
                    .unwrap_or(i64::MAX)
            });
        }
    }
    Ok(())
}

fn default_domain_id_for_member(member_index: u32) -> i64 {
    DEFAULT_DOMAIN_ID_BASE + i64::from(member_index)
}

fn default_domain_member_index(manifest_path: &Path, package_name: &str) -> Result<i64> {
    let Some(members) = crate::project::ordered_workspace_members(manifest_path)? else {
        return Ok(0);
    };
    let target = members
        .iter()
        .position(|member| member.package_name == package_name)
        .context("contract is absent from its workspace member order")?;
    let domains = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let source = fs::read_to_string(&member.manifest_path)?;
            let cargo: TomlValue = source.parse()?;
            let explicit = cargo
                .get("package")
                .and_then(|v| v.get("metadata"))
                .and_then(|v| v.get("txplane"))
                .and_then(|v| v.get("contract_manifest"))
                .and_then(|v| v.get("domain_id"));
            if let Some(value) = explicit {
                let id = value
                    .as_integer()
                    .context("contract domain_id must be an integer")?;
                anyhow::ensure!(id > 0, "contract domain_id must be positive");
                return Ok(id);
            }
            Ok(
                workspace_default_domain_id(&member.manifest_path)?.unwrap_or(
                    default_domain_id_for_member(u32::try_from(index).context("too many members")?),
                ),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(domain_member_index(&domains, target))
}

fn domain_member_index(domains: &[i64], target: usize) -> i64 {
    domains[..target]
        .iter()
        .filter(|domain| **domain == domains[target])
        .count() as i64
}

#[cfg(test)]
mod default_domain_tests {
    use super::{DEFAULT_DOMAIN_ID_BASE, default_domain_id_for_member, domain_member_index};

    #[test]
    fn member_indices_are_dense_within_each_domain_not_the_bpa() {
        for (domains, expected) in [
            (vec![1, 2, 3], vec![0, 0, 0]),
            (vec![70, 70, 70], vec![0, 1, 2]),
            (vec![70, 71, 70], vec![0, 0, 1]),
        ] {
            assert_eq!(
                (0..domains.len())
                    .map(|i| domain_member_index(&domains, i))
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn undeclared_members_get_distinct_local_domain_claims() {
        assert_eq!(default_domain_id_for_member(0), DEFAULT_DOMAIN_ID_BASE);
        assert_eq!(default_domain_id_for_member(1), DEFAULT_DOMAIN_ID_BASE + 1);
        assert_eq!(default_domain_id_for_member(2), DEFAULT_DOMAIN_ID_BASE + 2);
    }
}

fn infer_logical_dependencies(package: &TomlValue) -> Vec<String> {
    let Some(dependencies) = package
        .get("metadata")
        .and_then(|value| value.get("txplane"))
        .and_then(|value| value.get("dependencies"))
        .and_then(TomlValue::as_table)
    else {
        return Vec::new();
    };

    let mut names = dependencies
        .iter()
        .filter_map(|(name, value)| {
            (value.as_str() == Some("self")).then_some(name.replace('-', "_"))
        })
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names
}

fn infer_group_exports(
    package_name: &str,
    module: &Value,
    exported_symbols: &BTreeSet<String>,
) -> Result<Vec<GroupExportSpec>> {
    let definitions = module
        .get("function_defs")
        .and_then(Value::as_array)
        .context("package.abi module has no function_defs")?;
    let handles = module
        .get("function_handles")
        .and_then(Value::as_array)
        .context("package.abi module has no function_handles")?;
    let identifiers = module
        .get("identifiers")
        .and_then(Value::as_array)
        .context("package.abi module has no identifiers")?;
    let signatures = module
        .get("signatures")
        .and_then(Value::as_array)
        .context("package.abi module has no signatures")?;

    let mut exports = Vec::new();
    for definition in definitions {
        if definition.get("visibility").and_then(Value::as_str) != Some("Public") {
            continue;
        }
        let handle_index = definition
            .get("function")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("group export has invalid function handle index")?;
        let handle = handles
            .get(handle_index)
            .context("group export references missing function handle")?;
        let name_index = handle
            .get("name")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("group export has invalid name index")?;
        let name = identifiers
            .get(name_index)
            .and_then(Value::as_str)
            .context("group export has invalid identifier")?;
        let rva_symbol = format!("group_{package_name}_{name}");
        if !exported_symbols.contains(&rva_symbol) {
            continue;
        }
        let parameters = signature_strings(
            signatures,
            handle
                .get("parameters")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .context("group export has invalid parameter signature index")?,
        )?;
        let returns = signature_strings(
            signatures,
            handle
                .get("return_")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .context("group export has invalid return signature index")?,
        )?;
        exports.push(GroupExportSpec {
            abi_version: if parameters == ["u32"] { 1 } else { 2 },
            name: name.to_owned(),
            group_export_id: 0,
            rva_symbol,
            parameters,
            returns,
        });
    }
    exports.sort_by(|left, right| left.name.cmp(&right.name));
    for (group_export_id, export) in exports.iter_mut().enumerate() {
        export.group_export_id = group_export_id as u32;
    }
    Ok(exports)
}

fn group_export_to_toml(export: &GroupExportSpec) -> TomlValue {
    TomlValue::Table(toml::map::Map::from_iter([
        (
            "abi_version".to_owned(),
            TomlValue::Integer(export.abi_version as i64),
        ),
        ("name".to_owned(), TomlValue::String(export.name.clone())),
        (
            "group_export_id".to_owned(),
            TomlValue::Integer(i64::from(export.group_export_id)),
        ),
        (
            "rva_symbol".to_owned(),
            TomlValue::String(export.rva_symbol.clone()),
        ),
        (
            "parameters".to_owned(),
            string_array_value(export.parameters.clone()),
        ),
        (
            "returns".to_owned(),
            string_array_value(export.returns.clone()),
        ),
    ]))
}

fn discover_group_calls(manifest_path: &Path) -> Result<Vec<GroupCallSpec>> {
    let sources = scan_group_sources(manifest_path).map_err(anyhow::Error::msg)?;
    group_calls(&sources.syntax).map_err(anyhow::Error::msg)
}

fn resolve_group_imports(manifest_path: &Path, calls: &[GroupCallSpec]) -> Result<Vec<TomlValue>> {
    let mut imports = Vec::with_capacity(calls.len());
    for (import_id, call) in calls.iter().enumerate() {
        let target_manifest = workspace_member_manifest(manifest_path, &call.target_member)?;
        let target_package = read_package_name(&target_manifest)?;
        // Resolve the frozen T6 scalar ABI from the target's source declaration.
        // Requiring target package.abi here creates an impossible build order for
        // a legitimate A -> B -> A closed group. The BPA linker later compares
        // this declaration with the target member's independently generated ABI
        // and exported ELF symbol before emitting LinkBindings.
        let exports = discover_group_exports_from_source(&target_manifest, &target_package)?;
        let export = exports
            .iter()
            .find(|export| export.name == call.export_name)
            .with_context(|| {
                let available = exports
                    .iter()
                    .map(|export| export.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "group call target {} has no export `{}` (available: [{}])",
                    call.target_member, call.export_name, available
                )
            })?;
        imports.push(TomlValue::Table(toml::map::Map::from_iter([
            ("import_id".to_owned(), TomlValue::Integer(import_id as i64)),
            (
                "abi_version".to_owned(),
                TomlValue::Integer(export.abi_version as i64),
            ),
            (
                "target_member".to_owned(),
                TomlValue::String(call.target_member.clone()),
            ),
            (
                "group_export_id".to_owned(),
                TomlValue::Integer(i64::from(export.group_export_id)),
            ),
            (
                "parameters".to_owned(),
                string_array_value(export.parameters.clone()),
            ),
            (
                "returns".to_owned(),
                string_array_value(export.returns.clone()),
            ),
        ])));
    }
    Ok(imports)
}

#[derive(Default)]
struct GroupExportSourceVisitor {
    exports: Vec<Result<(String, String, Vec<String>, Vec<String>)>>,
}

impl<'ast> Visit<'ast> for GroupExportSourceVisitor {
    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if let Some(attribute) = function.attrs.iter().find(|attribute| {
            attribute
                .path()
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "group_export")
        }) {
            self.exports
                .push(parse_group_export_source(function, attribute));
        }
        syn::visit::visit_item_fn(self, function);
    }
}

fn parse_group_export_source(
    function: &ItemFn,
    attribute: &syn::Attribute,
) -> Result<(String, String, Vec<String>, Vec<String>)> {
    let mut module = None;
    attribute
        .parse_nested_meta(|meta| {
            if !meta.path.is_ident("module") {
                return Err(meta.error("group_export only supports `module = ident`"));
            }
            let path: syn::Path = meta.value()?.parse()?;
            let ident = path
                .get_ident()
                .ok_or_else(|| meta.error("group_export module must be one identifier"))?;
            module = Some(ident.to_string());
            Ok(())
        })
        .with_context(|| format!("parse group_export attribute on `{}`", function.sig.ident))?;
    let module = module
        .with_context(|| format!("group_export `{}` is missing `module`", function.sig.ident))?;

    let mut parameters = Vec::new();
    for input in &function.sig.inputs {
        let FnArg::Typed(argument) = input else {
            bail!("group_export `{}` cannot be a method", function.sig.ident);
        };
        parameters.push(if txplane_build::entry::is_vector_u32(&argument.ty) {
            "vector<u32>".into()
        } else {
            group_scalar_abi_type(&argument.ty)?
        });
    }
    let returns = match &function.sig.output {
        ReturnType::Default => Vec::new(),
        ReturnType::Type(_, ty) => vec![group_scalar_abi_type(ty)?],
    };
    if returns != ["u32"]
        || parameters.len() > 128
        || parameters
            .iter()
            .enumerate()
            .any(|(i, t)| t == "vector<u32>" && i + 1 != parameters.len())
    {
        bail!(
            "group_export `{}::{}` must use the frozen T6 signature `(u32) -> u32`",
            module,
            function.sig.ident
        );
    }
    Ok((module, function.sig.ident.to_string(), parameters, returns))
}

fn group_scalar_abi_type(ty: &Type) -> Result<String> {
    let Type::Path(path) = ty else {
        bail!("T6 group ABI currently supports only the scalar type `u32`");
    };
    let Some(ident) = path.path.get_ident() else {
        bail!("T6 group ABI currently supports only the scalar type `u32`");
    };
    if ident != "u32" {
        bail!("T6 group ABI currently supports only the scalar type `u32`");
    }
    Ok("u32".to_owned())
}

fn discover_group_exports_from_source(
    manifest_path: &Path,
    package_name: &str,
) -> Result<Vec<GroupExportSpec>> {
    let sources = scan_group_sources(manifest_path).map_err(anyhow::Error::msg)?;
    txplane_build::group::exports(&sources.syntax, package_name)
        .map_err(anyhow::Error::msg)
        .map(|exports| {
            exports
                .into_iter()
                .map(|e| GroupExportSpec {
                    abi_version: e.abi_version,
                    name: e.name,
                    group_export_id: e.group_export_id,
                    rva_symbol: e.rva_symbol,
                    parameters: e.parameters,
                    returns: e.returns,
                })
                .collect()
        })
}

fn workspace_member_manifest(current: &Path, target_member: &str) -> Result<PathBuf> {
    let workspace = find_workspace_manifest(current)?;
    let root = workspace
        .parent()
        .context("workspace manifest has no parent")?;
    let workspace_text =
        fs::read_to_string(&workspace).with_context(|| format!("read {}", workspace.display()))?;
    let cargo: TomlValue = workspace_text
        .parse()
        .with_context(|| format!("parse {}", workspace.display()))?;
    let members = cargo
        .get("workspace")
        .and_then(|value| value.get("members"))
        .and_then(TomlValue::as_array)
        .context("workspace.members is missing")?;
    let normalized_target = target_member.replace('-', "_");
    for member in members.iter().filter_map(TomlValue::as_str) {
        let path = root.join(member);
        let manifest = if path.is_file() {
            path
        } else {
            path.join("Cargo.toml")
        };
        if !manifest.is_file() {
            continue;
        }
        let name = read_package_name(&manifest)?;
        if name == target_member || name.replace('-', "_") == normalized_target {
            return Ok(manifest);
        }
    }
    bail!(
        "group call target member `{target_member}` is not a member of workspace {}",
        workspace.display()
    )
}

fn find_workspace_manifest(current: &Path) -> Result<PathBuf> {
    let mut directory = current.parent();
    while let Some(dir) = directory {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            let text = fs::read_to_string(&candidate)
                .with_context(|| format!("read {}", candidate.display()))?;
            let cargo: TomlValue = text
                .parse()
                .with_context(|| format!("parse {}", candidate.display()))?;
            if cargo.get("workspace").is_some() {
                return Ok(candidate);
            }
        }
        directory = dir.parent();
    }
    bail!(
        "group_call! requires a Cargo workspace so target members can be resolved from {}",
        current.display()
    )
}

fn read_package_name(manifest_path: &Path) -> Result<String> {
    let text = fs::read_to_string(manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let cargo: TomlValue = text
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;
    cargo
        .get("package")
        .and_then(|value| value.get("name"))
        .and_then(TomlValue::as_str)
        .map(ToOwned::to_owned)
        .with_context(|| {
            format!(
                "Cargo.toml missing package.name: {}",
                manifest_path.display()
            )
        })
}

/// Read the optional workspace-wide protection-domain claim.
///
/// A closed group normally consists of several independently built member
/// crates. Repeating the same `domain_id` in every member manifest is both
/// noisy and easy to get wrong, so the workspace may provide one default. A
/// member-level `contract_manifest.domain_id` still wins through
/// `insert_default`'s normal override semantics.
fn workspace_default_domain_id(manifest_path: &Path) -> Result<Option<i64>> {
    let workspace = match find_workspace_manifest(manifest_path) {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    let text =
        fs::read_to_string(&workspace).with_context(|| format!("read {}", workspace.display()))?;
    let cargo: TomlValue = text
        .parse()
        .with_context(|| format!("parse {}", workspace.display()))?;
    let txplane = cargo
        .get("workspace")
        .and_then(|value| value.get("metadata"))
        .and_then(|value| value.get("txplane"));
    let workspace_contract_manifest = txplane.and_then(|value| value.get("contract_manifest"));
    if let Some(members) = workspace_contract_manifest.and_then(|value| value.get("members")) {
        let members = members
            .as_array()
            .context("workspace.metadata.txplane.contract_manifest.members must be an array")?;
        if members.is_empty() {
            bail!("workspace.metadata.txplane.contract_manifest.members must not be empty");
        }
        let package_name = read_package_name(manifest_path)?;
        let mut listed = false;
        for member in members {
            let member = member.as_str().context(
                "workspace.metadata.txplane.contract_manifest.members must contain strings",
            )?;
            let target = workspace_member_manifest(manifest_path, member)?;
            let target_name = read_package_name(&target)?;
            if target_name == package_name
                || target_name.replace('-', "_") == package_name.replace('-', "_")
            {
                if listed {
                    bail!(
                        "workspace.metadata.txplane.contract_manifest.members contains duplicate member `{member}`"
                    );
                }
                listed = true;
            }
        }
        if !listed {
            return Ok(None);
        }
    }
    let value = txplane
        .and_then(|value| value.get("contract_manifest"))
        .and_then(|value| value.get("domain_id"))
        // Keep the first workspace-level spelling accepted for compatibility
        // with the initial T6 fixture. The nested form is canonical because
        // it mirrors package.metadata.txplane.contract_manifest.
        .or_else(|| txplane.and_then(|value| value.get("domain_id")));
    let Some(value) = value else {
        return Ok(None);
    };
    let domain_id = value
        .as_integer()
        .context("workspace.metadata.txplane.contract_manifest.domain_id must be an integer")?;
    if domain_id <= 0 {
        bail!("workspace.metadata.txplane.contract_manifest.domain_id must be positive");
    }
    Ok(Some(domain_id))
}

fn merge_manifest_entries(explicit: Option<&TomlValue>, inferred: TomlValue) -> Result<TomlValue> {
    let inferred_entries = inferred
        .as_array()
        .context("inferred contract entries are not an array")?;
    let mut by_name = inferred_entries
        .iter()
        .filter_map(|entry| {
            entry
                .get("name")
                .and_then(TomlValue::as_str)
                .map(|name| (name.to_owned(), entry.clone()))
        })
        .collect::<std::collections::BTreeMap<_, _>>();

    let Some(explicit) = explicit else {
        return Ok(inferred);
    };
    let explicit_entries = explicit
        .as_array()
        .context("contract_manifest.entries must be an array of tables")?;
    let mut seen = BTreeSet::new();
    for value in explicit_entries {
        let entry = value
            .as_table()
            .context("each contract_manifest.entries item must be a table")?;
        let name = entry
            .get("name")
            .and_then(TomlValue::as_str)
            .context("contract manifest entry is missing name")?;
        if !seen.insert(name.to_owned()) {
            bail!("duplicate contract manifest entry name `{name}`");
        }
        let merged = by_name.get_mut(name).ok_or_else(|| {
            anyhow::anyhow!("contract manifest entry `{name}` is not a public ABI entry")
        })?;
        let merged = merged
            .as_table_mut()
            .context("inferred contract entry is not a table")?;
        for (key, value) in entry {
            merged.insert(key.clone(), value.clone());
        }
    }

    Ok(TomlValue::Array(by_name.into_values().collect()))
}

fn infer_manifest_entries(
    _package_name: &str,
    module: &Value,
    public_entries: &BTreeSet<String>,
) -> Result<TomlValue> {
    let definitions = module
        .get("function_defs")
        .and_then(Value::as_array)
        .context("package.abi module has no function_defs")?;
    let handles = module
        .get("function_handles")
        .and_then(Value::as_array)
        .context("package.abi module has no function_handles")?;
    let identifiers = module
        .get("identifiers")
        .and_then(Value::as_array)
        .context("package.abi module has no identifiers")?;
    let signatures = module
        .get("signatures")
        .and_then(Value::as_array)
        .context("package.abi module has no signatures")?;

    let mut entries = Vec::new();
    for definition in definitions {
        if definition.get("visibility").and_then(Value::as_str) != Some("Public")
            || definition.get("is_entry").and_then(Value::as_bool) != Some(true)
        {
            continue;
        }
        let handle = definition
            .get("function")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry has invalid function handle index")?;
        let handle = handles
            .get(handle)
            .context("public entry references missing function handle")?;
        let name_index = handle
            .get("name")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry handle has invalid name index")?;
        let name = identifiers
            .get(name_index)
            .and_then(Value::as_str)
            .context("public entry has invalid identifier")?;
        if !public_entries.contains(name) {
            continue;
        }
        let parameters = signature_strings(
            signatures,
            handle
                .get("parameters")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .context("public entry has invalid parameter signature index")?,
        )?;
        let returns = signature_strings(
            signatures,
            handle
                .get("return_")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .context("public entry has invalid return signature index")?,
        )?;
        let mut entry = toml::map::Map::new();
        entry.insert("name".to_owned(), TomlValue::String(name.to_owned()));
        entry.insert(
            "entry_id".to_owned(),
            TomlValue::Integer(entries.len() as i64),
        );
        entry.insert(
            "rva_symbol".to_owned(),
            TomlValue::String("__txplane_domain_entry".to_owned()),
        );
        entry.insert("parameters".to_owned(), string_array_value(parameters));
        entry.insert("returns".to_owned(), string_array_value(returns));
        entries.push(TomlValue::Table(entry));
    }
    Ok(TomlValue::Array(entries))
}

/// The fork collector currently lowers a Rust tuple return to an opaque U64.
/// Recover only the SDK's bounded ordinary scalar tuple from the active Rust
/// entry declaration. Append a signature: never mutate the shared U64 entry
/// used by other handles, parameters, or unrelated functions.
fn normalize_scalar_tuple_returns(
    syntax: &syn::File,
    public: &BTreeSet<String>,
    module: &mut Value,
) -> Result<()> {
    #[derive(Default)]
    struct Tuples {
        entries: Vec<(String, usize)>,
    }
    impl<'a> Visit<'a> for Tuples {
        fn visit_item_fn(&mut self, f: &'a ItemFn) {
            if f.attrs
                .iter()
                .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "entry"))
            {
                if let ReturnType::Type(_, ty) = &f.sig.output {
                    if let Type::Tuple(tuple) = ty.as_ref() {
                        if tuple.elems.len() >= 2
                            && tuple
                                .elems
                                .iter()
                                .all(|t| matches!(t, Type::Path(p) if p.path.is_ident("u32")))
                        {
                            self.entries
                                .push((f.sig.ident.to_string(), tuple.elems.len()));
                        }
                    }
                }
            }
        }
    }
    let mut visitor = Tuples::default();
    visitor.visit_file(syntax);
    let mut seen = BTreeSet::new();
    for (name, count) in visitor.entries {
        if !public.contains(&name) {
            continue;
        }
        if count > txplane_build::entry::MAX_SCALAR_POSITIONS {
            bail!("entry `{name}` return exceeds the selected profile capacity");
        }
        if !seen.insert(name.clone()) {
            bail!("ambiguous scalar tuple return for entry `{name}`");
        }
        let identifiers = module["identifiers"]
            .as_array()
            .context("entry identifiers")?;
        let handles = module["function_handles"]
            .as_array()
            .context("entry handles")?;
        let indexes = handles
            .iter()
            .enumerate()
            .filter_map(|(i, h)| {
                (h["name"]
                    .as_u64()
                    .and_then(|n| identifiers.get(n as usize))
                    .and_then(Value::as_str)
                    == Some(name.as_str()))
                .then_some(i)
            })
            .collect::<Vec<_>>();
        if indexes.len() != 1 {
            bail!("missing/ambiguous collected tuple entry `{name}`");
        }
        let handle = indexes[0];
        let old = module["function_handles"][handle]["return_"]
            .as_u64()
            .context("entry return signature")? as usize;
        let expected = json!(vec!["U32"; count]);
        let signatures = module["signatures"]
            .as_array_mut()
            .context("entry signatures")?;
        let collected = signatures
            .get(old)
            .context("missing collected return signature")?;
        if collected != &json!(["U64"]) && collected != &expected {
            bail!("unexpected collector signature for scalar tuple entry `{name}`");
        }
        if collected == &expected {
            continue;
        }
        let new_index = signatures.len();
        signatures.push(expected);
        module["function_handles"][handle]["return_"] = json!(new_index);
    }
    Ok(())
}

/// The collector's Move type projection does not preserve Rust fixed-array
/// lengths. Recover only explicit, bounded byte arrays from the entry source,
/// and append signatures so unrelated handles sharing a signature stay intact.
fn normalize_fixed_bytes_signatures(
    syntax: &syn::File,
    public: &BTreeSet<String>,
    declaration: Option<&txplane_build::entry::EntryTable>,
    module: &mut Value,
) -> Result<()> {
    #[derive(Default)]
    struct Functions(Vec<ItemFn>);
    impl<'a> Visit<'a> for Functions {
        fn visit_item_fn(&mut self, f: &'a ItemFn) {
            if f.attrs
                .iter()
                .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "entry"))
            {
                self.0.push(f.clone());
            }
        }
    }
    let mut functions = Functions::default();
    functions.visit_file(syntax);
    let mut seen = BTreeSet::new();
    for f in functions.0 {
        let name = f.sig.ident.to_string();
        if !public.contains(&name) {
            continue;
        }
        if !seen.insert(name.clone()) {
            bail!("ambiguous fixed-byte entry `{name}`");
        }
        let declared = declaration.and_then(|table| table.entries.iter().find(|e| e.name == name));
        let mut position = 0usize;
        let parameters = f.sig.inputs.iter().map(|arg| {
            let FnArg::Typed(arg) = arg else { return None; };
            let ordinary = txplane_build::entry::ordinary_entry_types(&arg.ty);
            let ordinary = ordinary.or_else(|| {
                let syn::Type::Reference(reference) = arg.ty.as_ref() else { return None; };
                let syn::Type::Slice(slice) = reference.elem.as_ref() else { return None; };
                if !matches!(slice.elem.as_ref(), syn::Type::Path(path) if path.path.is_ident("u8")) { return None; }
                let kind = declared?.parameters.get(position)?;
                (kind.starts_with("bytes:") && txplane_artifact::ordinary_type_tag(kind).is_some()).then(|| vec![kind.clone()])
            })?;
            position += ordinary.len();
            Some(ordinary)
        }).collect::<Option<Vec<_>>>();
        let returns = match &f.sig.output {
            ReturnType::Type(_, ty) => {
                txplane_build::entry::ordinary_entry_types(ty).or_else(|| {
                    // A borrowed Rust slice is the general dynamic return facade.
                    // Unlike an input slice, it has a fixed default declaration;
                    // deployment may narrow that bound, never widen it.
                    let Type::Reference(reference) = ty.as_ref() else {
                        return None;
                    };
                    let Type::Slice(slice) = reference.elem.as_ref() else {
                        return None;
                    };
                    (reference.mutability.is_none()
                    && matches!(slice.elem.as_ref(), Type::Path(path) if path.path.is_ident("u8")))
                    .then(|| vec![format!("bytes:{}", txplane_artifact::MAX_ORDINARY_RETURN_BYTES)])
                })
            }
            _ => None,
        };
        for (field, types) in [
            (
                "parameters",
                parameters.map(|v| v.into_iter().flatten().collect::<Vec<_>>()),
            ),
            ("return_", returns),
        ] {
            let Some(types) = types.filter(|v| !v.is_empty()) else {
                continue;
            };
            if types.iter().all(|kind| kind == "u32") {
                continue;
            }
            let tags = types
                .iter()
                .map(|t| {
                    txplane_artifact::ordinary_type_tag(t)
                        .map(|_| Value::String(t.clone()))
                        .context("unsupported ordinary type")
                })
                .collect::<Result<Vec<_>>>()?;
            let handles = module["function_handles"]
                .as_array()
                .context("entry handles")?;
            let indexes = handles
                .iter()
                .enumerate()
                .filter_map(|(i, h)| {
                    let n = h["name"].as_u64()? as usize;
                    (module["identifiers"][n].as_str() == Some(name.as_str())).then_some(i)
                })
                .collect::<Vec<_>>();
            if indexes.len() != 1 {
                bail!("missing/ambiguous collected fixed-byte entry `{name}`");
            }
            let signatures = module["signatures"]
                .as_array_mut()
                .context("entry signatures")?;
            let index = signatures.len();
            signatures.push(Value::Array(tags));
            module["function_handles"][indexes[0]][field] = json!(index);
        }
    }
    Ok(())
}

/// Preserve explicit Rust struct/String schemas instead of the collector's datatype index.
fn normalize_value_signatures(
    syntax: &syn::File,
    public: &BTreeSet<String>,
    module: &mut Value,
) -> Result<()> {
    normalize_value_types(syntax, public, module)
}
fn normalize_group_value_signatures(
    syntax: &syn::File,
    public: &BTreeSet<String>,
    module: &mut Value,
) -> Result<()> {
    normalize_value_types(syntax, public, module)
}
fn normalize_value_types(
    syntax: &syn::File,
    public: &BTreeSet<String>,
    module: &mut Value,
) -> Result<()> {
    let schemas = txplane_build::value::schemas(syntax).map_err(anyhow::Error::msg)?;
    #[derive(Default)]
    struct Functions(Vec<ItemFn>);
    impl<'a> Visit<'a> for Functions {
        fn visit_item_fn(&mut self, function: &'a ItemFn) {
            if function.attrs.iter().any(|a| {
                a.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "entry" || s.ident == "group_export")
            }) {
                self.0.push(function.clone());
            }
        }
    }
    let mut functions = Functions::default();
    functions.visit_file(syntax);
    for function in functions.0 {
        let name = function.sig.ident.to_string();
        if !public.contains(&name) {
            continue;
        }
        let has_values = function.sig.inputs.iter().any(|input| {
            let FnArg::Typed(input) = input else { return false; };
            if txplane_build::entry::is_string(&input.ty) { return true; }
            matches!(input.ty.as_ref(), Type::Path(path) if path.path.segments.last().is_some_and(|segment| schemas.contains_key(&segment.ident.to_string())))
        });
        if !has_values {
            continue;
        }
        let handles = module["function_handles"]
            .as_array()
            .context("entry handles")?;
        let indexes: Vec<_> = handles
            .iter()
            .enumerate()
            .filter_map(|(index, h)| {
                let id = h["name"].as_u64()? as usize;
                (module["identifiers"][id].as_str() == Some(name.as_str())).then_some(index)
            })
            .collect();
        if indexes.len() != 1 {
            bail!("missing or ambiguous value entry `{name}`");
        }
        let handle = indexes[0];
        let signature = module["function_handles"][handle]["parameters"]
            .as_u64()
            .context("parameter signature")? as usize;
        let mut types = module["signatures"][signature]
            .as_array()
            .context("parameters")?
            .clone();
        if types.len() != function.sig.inputs.len() {
            bail!("collected parameter count mismatch for `{name}`");
        }
        let mut changed = false;
        for (index, input) in function.sig.inputs.iter().enumerate() {
            let FnArg::Typed(input) = input else {
                continue;
            };
            let Type::Path(path) = input.ty.as_ref() else {
                continue;
            };
            let Some(segment) = path.path.segments.last() else {
                continue;
            };
            let spelling = segment.ident.to_string();
            let canonical = if txplane_build::entry::is_string(&input.ty) {
                Some("string".to_owned())
            } else {
                schemas
                    .get(&spelling)
                    .map(|schema| schema.canonical.clone())
            };
            let Some(canonical) = canonical else {
                continue;
            };
            let datatype = types[index]
                .get("Datatype")
                .and_then(Value::as_u64)
                .context("ordinary struct parameter must collect as a concrete datatype")?
                as usize;
            let collected_name = module["datatype_handles"][datatype]["name"]
                .as_u64()
                .context("datatype name")? as usize;
            if module["identifiers"][collected_name].as_str() != Some(spelling.as_str()) {
                bail!("collected struct does not match source type `{spelling}`");
            }
            if canonical == "string" {
                let owner = module["datatype_handles"][datatype]["module"]
                    .as_u64()
                    .context("String module")? as usize;
                let name = module["module_handles"][owner]["name"]
                    .as_u64()
                    .context("String module name")? as usize;
                let address = module["module_handles"][owner]["address"]
                    .as_u64()
                    .context("String module address")? as usize;
                if module["identifiers"][name].as_str() != Some("string")
                    || module["address_identifiers"][address]
                        .as_str()
                        .is_none_or(|value| value.trim_start_matches('0') != "1")
                {
                    bail!("String parameters require txplane_runtime::string::String");
                }
            }
            types[index] = Value::String(canonical);
            changed = true;
        }
        if changed {
            let signatures = module["signatures"].as_array_mut().context("signatures")?;
            let index = signatures.len();
            signatures.push(Value::Array(types));
            module["function_handles"][handle]["parameters"] = json!(index);
        }
    }
    Ok(())
}

fn string_array_value(values: Vec<String>) -> TomlValue {
    TomlValue::Array(values.into_iter().map(TomlValue::String).collect())
}

fn apply_entry_declaration(
    package_name: &str,
    table: &EntryTable,
    inferred: &mut TomlValue,
) -> Result<()> {
    if table.module != package_name {
        bail!(
            "entry declaration module `{}` does not match package `{package_name}`",
            table.module
        );
    }
    let entries = inferred.as_array_mut().context("entry array")?;
    if entries.len() != table.entries.len() {
        bail!("entry declaration does not cover exactly the collected #[entry] functions");
    }
    for entry in entries.iter_mut() {
        let name = entry
            .get("name")
            .and_then(TomlValue::as_str)
            .context("entry name")?;
        let declared = table
            .entries
            .iter()
            .find(|e| e.name == name)
            .with_context(|| {
                format!("collected entry `{name}` is missing from txplane_domain_entry!")
            })?;
        if entry.get("parameters") != Some(&string_array_value(declared.parameters.clone())) {
            bail!(
                "entry `{name}` parameter mismatch between txplane_domain_entry! and package.abi"
            );
        }
        let fields = entry.as_table_mut().context("entry fields")?;
        if !declared.object_slots.is_empty() {
            fields.insert(
                "object_slots".into(),
                TomlValue::try_from(&declared.object_slots)?,
            );
        }
        fields.insert(
            "entry_id".into(),
            TomlValue::Integer(i64::from(declared.id)),
        );
        fields.insert(
            "rva_symbol".into(),
            TomlValue::String(table.symbol(declared)),
        );
    }
    entries.sort_by_key(|entry| entry["entry_id"].as_integer().unwrap_or(-1));
    Ok(())
}

fn validate_entry_overrides(inferred: &TomlValue, merged: &TomlValue) -> Result<()> {
    let actual = merged.as_array().context("merged entries")?;
    for expected in inferred.as_array().context("inferred entries")? {
        let name = expected.get("name").context("entry name")?;
        let entry = actual
            .iter()
            .find(|e| e.get("name") == Some(name))
            .context("missing generated entry")?;
        for field in ["entry_id", "rva_symbol", "parameters", "returns"] {
            if entry.get(field) != expected.get(field) {
                // A borrowed byte slice is the general dynamic return facade. A
                // deployment may narrow its default body bound; this keeps
                // the same eight-byte wire head and Kernel validation still
                // checks the selected bound before copying or publication.
                if field == "returns"
                    && narrows_default_bytes_returns(expected.get(field), entry.get(field))
                {
                    continue;
                }
                bail!(
                    "entry {name} overrides generated {field}; change the Rust entry declaration instead"
                );
            }
        }
    }
    Ok(())
}

fn narrows_default_bytes_returns(expected: Option<&TomlValue>, actual: Option<&TomlValue>) -> bool {
    let (Some(expected), Some(actual)) = (
        expected.and_then(TomlValue::as_array),
        actual.and_then(TomlValue::as_array),
    ) else {
        return false;
    };
    expected.len() == actual.len()
        && expected.iter().zip(actual).all(|(expected, actual)| {
            if expected == actual {
                return true;
            }
            let default = format!("bytes:{}", txplane_artifact::MAX_ORDINARY_RETURN_BYTES);
            expected.as_str() == Some(default.as_str())
                && actual.as_str().is_some_and(|kind| {
                    kind.strip_prefix("bytes:")
                        .and_then(|bound| bound.parse::<u32>().ok())
                        .is_some_and(|bound| {
                            bound <= txplane_artifact::MAX_ORDINARY_RETURN_BYTES
                                && kind == format!("bytes:{bound}")
                        })
                })
        })
}

#[cfg(test)]
mod entry_declaration_tests {
    use super::*;

    #[test]
    fn bounded_tuple_returns_correct_only_the_selected_handle_not_shared_signatures() {
        let syntax = syn::parse_file(
            "#[txplane_runtime::entry(module = demo)] pub fn pair() -> (u32,u32) {(1,2)}",
        )
        .unwrap();
        let mut module = json!({"identifiers": ["pair", "other"], "signatures": [["U64"]],
            "function_handles": [{"name": 0, "parameters": 0, "return_": 0}, {"name": 1, "return_": 0}]});
        let public = BTreeSet::from(["pair".to_owned()]);
        normalize_scalar_tuple_returns(&syntax, &public, &mut module).unwrap();
        assert_eq!(module["signatures"], json!([["U64"], ["U32", "U32"]]));
        assert_eq!(module["function_handles"][0]["parameters"], json!(0));
        assert_eq!(module["function_handles"][1]["return_"], json!(0));
        assert_eq!(module["function_handles"][0]["return_"], json!(1));
        let once = module.clone();
        normalize_scalar_tuple_returns(&syntax, &public, &mut module).unwrap();
        assert_eq!(module, once);
        module["signatures"][1] = json!(["U8"]);
        assert!(normalize_scalar_tuple_returns(&syntax, &public, &mut module).is_err());
    }

    #[test]
    fn wide_tuple_metadata_preserves_all_scalar_returns() {
        for count in [5, 128, 129] {
            let types = vec!["u32"; count].join(",");
            let syntax = syn::parse_file(&format!(
                "#[txplane_runtime::entry(module = demo)] pub fn wide() -> ({types}) {{loop {{}}}}"
            ))
            .unwrap();
            let public = BTreeSet::from(["wide".to_owned()]);
            let mut module = json!({"identifiers": ["wide"], "signatures": [["U64"]],
                "function_handles": [{"name": 0, "parameters": 0, "return_": 0}]});
            let result = normalize_scalar_tuple_returns(&syntax, &public, &mut module);
            if count == 129 {
                assert!(result.unwrap_err().to_string().contains("exceeds"));
                continue;
            }
            result.unwrap();
            let signature = module["function_handles"][0]["return_"].as_u64().unwrap() as usize;
            assert_eq!(module["signatures"][signature], json!(vec!["U32"; count]));
            assert_eq!(module["signatures"][0], json!(["U64"]));
        }
    }

    fn entries() -> TomlValue {
        toml::from_str::<TomlValue>(
            r#"
[[entries]]
name = "sum"
entry_id = 0
rva_symbol = "__txplane_domain_entry"
parameters = ["u32", "u32"]
returns = ["u32"]
[[entries]]
name = "ping"
entry_id = 1
rva_symbol = "__txplane_domain_entry"
parameters = []
returns = ["u32"]
"#,
        )
        .unwrap()["entries"]
            .clone()
    }

    fn table(mode: &str) -> EntryTable {
        let syntax = syn::parse_file(&format!(r#"txplane_runtime::txplane_domain_entry!(module = "probe", mode = {mode}, entries {{ 0 => ping(), 1 => sum(u32, u32) }});"#)).unwrap();
        entry_table(&syntax).unwrap().unwrap()
    }

    #[test]
    fn both_modes_follow_declaration_ids_and_preserve_abi_returns() {
        for mode in ["shared", "independent"] {
            let mut inferred = entries();
            apply_entry_declaration("probe", &table(mode), &mut inferred).unwrap();
            let entries = inferred.as_array().unwrap();
            assert_eq!(entries[0]["name"].as_str(), Some("ping"));
            assert_eq!(entries[1]["entry_id"].as_integer(), Some(1));
            assert_eq!(
                entries[1]["returns"],
                string_array_value(vec!["u32".into()])
            );
            assert_eq!(
                entries[1]["rva_symbol"].as_str(),
                Some(if mode == "shared" {
                    "__txplane_domain_entry"
                } else {
                    "__txplane_entry_probe_sum"
                })
            );
        }
    }

    #[test]
    fn rejects_wrong_arguments_missing_entries_and_wrong_module() {
        let mut inferred = entries();
        inferred.as_array_mut().unwrap()[0]["parameters"] = string_array_value(vec!["u32".into()]);
        assert!(
            apply_entry_declaration("probe", &table("shared"), &mut inferred)
                .unwrap_err()
                .to_string()
                .contains("parameter mismatch")
        );
        assert!(apply_entry_declaration("other", &table("independent"), &mut entries()).is_err());
        let mut missing = entries();
        missing.as_array_mut().unwrap().pop();
        assert!(apply_entry_declaration("probe", &table("shared"), &mut missing).is_err());
    }

    #[test]
    fn custom_decoder_does_not_bypass_collected_signature_checks() {
        let syntax = syn::parse_file(
            r#"txplane_domain_entry!(module = "probe", entries {
            0 => ping { with: decode_objects },
            1 => sum { with: decode_counted, parameters: (u32) },
        });"#,
        )
        .unwrap();
        let table = entry_table(&syntax).unwrap().unwrap();
        let mut inferred = entries();
        // The collected two-parameter handler must not be silently changed.
        assert!(
            apply_entry_declaration("probe", &table, &mut inferred)
                .unwrap_err()
                .to_string()
                .contains("parameter mismatch")
        );
        let mut inferred = entries();
        inferred.as_array_mut().unwrap()[0]["parameters"] = string_array_value(vec!["u32".into()]);
        apply_entry_declaration("probe", &table, &mut inferred).unwrap();
        assert_eq!(
            inferred.as_array().unwrap()[1]["parameters"],
            string_array_value(vec!["u32".into()])
        );
    }

    #[test]
    fn policy_overrides_allowed_but_no_symbol_id_or_signature_fallback() {
        let mut inferred = entries();
        apply_entry_declaration("probe", &table("independent"), &mut inferred).unwrap();
        let mut merged = inferred.clone();
        merged.as_array_mut().unwrap()[0]
            .as_table_mut()
            .unwrap()
            .insert("visibility".into(), TomlValue::String("root_only".into()));
        validate_entry_overrides(&inferred, &merged).unwrap();
        for (field, value) in [
            ("entry_id", TomlValue::Integer(1)),
            (
                "rva_symbol",
                TomlValue::String("__txplane_domain_entry".into()),
            ),
            ("parameters", string_array_value(vec!["u32".into()])),
            ("returns", string_array_value(Vec::new())),
        ] {
            let mut bad = merged.clone();
            bad.as_array_mut().unwrap()[0]
                .as_table_mut()
                .unwrap()
                .insert(field.into(), value);
            assert!(
                validate_entry_overrides(&inferred, &bad)
                    .unwrap_err()
                    .to_string()
                    .contains(field)
            );
        }
    }
}

fn signature_strings(signatures: &[Value], index: usize) -> Result<Vec<String>> {
    let signature = signatures
        .get(index)
        .and_then(Value::as_array)
        .context("entry signature is not an array")?;
    signature.iter().map(abi_type_string).collect()
}

fn abi_type_string(value: &Value) -> Result<String> {
    if let Some(name) = value.as_str() {
        let primitive = match name {
            "Bool" => "bool",
            "U8" => "u8",
            "U16" => "u16",
            "U32" => "u32",
            "U64" => "u64",
            "U128" => "u128",
            "U256" => "u256",
            "I8" => "i8",
            "I16" => "i16",
            "I32" => "i32",
            "I64" => "i64",
            "I128" => "i128",
            "I256" => "i256",
            "Address" => "address",
            "Signer" => "signer",
            other => other,
        };
        return Ok(primitive.to_owned());
    }
    let object = value
        .as_object()
        .context("entry signature type must be a string or object")?;
    if let Some(inner) = object.get("Vector") {
        return Ok(format!("vector<{}>", abi_type_string(inner)?));
    }
    if let Some(inner) = object.get("Reference") {
        return Ok(format!("&{}", abi_type_string(inner)?));
    }
    if let Some(inner) = object.get("MutableReference") {
        return Ok(format!("&mut {}", abi_type_string(inner)?));
    }
    if let Some(index) = object.get("Datatype") {
        return Ok(format!("datatype_{}", canonical_json_scalar(index)?));
    }
    if let Some(index) = object.get("TypeParameter") {
        bail!("generic entry signature is not concrete: TypeParameter {index}");
    }
    bail!("unsupported ABI entry signature type: {value}")
}

fn canonical_json_scalar(value: &Value) -> Result<String> {
    if let Some(number) = value.as_u64() {
        return Ok(number.to_string());
    }
    if let Some(name) = value.as_str() {
        return Ok(name.to_owned());
    }
    bail!("ABI datatype index must be an integer or string")
}

fn validate_contract_manifest(package_name: &str, manifest: &toml::Value) -> Result<()> {
    let table = manifest
        .as_table()
        .context("package.metadata.txplane.contract_manifest must be a table")?;
    if table.get("schema").and_then(toml::Value::as_integer) != Some(1) {
        bail!("contract_manifest.schema must be 1");
    }
    if table.get("member").and_then(toml::Value::as_str) != Some(package_name) {
        bail!("contract_manifest.member must equal package.name `{package_name}`");
    }
    required_nonnegative_integer(table, "member_index")?;
    required_positive_integer(table, "domain_id")?;
    required_positive_integer(table, "heap_size")?;
    required_positive_integer(table, "stack_size")?;
    if table.contains_key("instruction_budget") {
        required_nonnegative_integer(table, "instruction_budget")?;
    }

    if let Some(dependencies) = table.get("dependencies") {
        string_array(dependencies, "contract_manifest.dependencies")?;
    }
    if let Some(types) = table.get("event_types") {
        positive_integer_array(types, "contract_manifest.event_types")?;
        let types = types.as_array().unwrap();
        if types.len() > txplane_artifact::MAX_MEMBER_EVENT_DECLARATIONS as usize
            || types.windows(2).any(|w| w[0].as_integer() >= w[1].as_integer()) {
            bail!("contract_manifest.event_types must be strictly sorted and at most 64");
        }
    }
    if let Some(types) = table.get("creatable_object_types") {
        positive_integer_array(types, "contract_manifest.creatable_object_types")?;
    }
    if let Some(imports) = table.get("object_type_imports") {
        let rows = imports.as_array().context("object_type_imports must be an array")?;
        let mut names = BTreeSet::new();
        for row in rows {
            let row = row.as_table().context("object_type_imports requires tables")?;
            let alias = required_positive_integer(row, "local_type_id")?;
            u32::try_from(alias).context("local_type_id exceeds u32")?;
            u32::try_from(required_positive_integer(row, "defining_type_id")?)
                .context("defining_type_id exceeds u32")?;
            if row.get("defining_contract").and_then(toml::Value::as_str).unwrap_or("").is_empty()
                || !names.insert(alias)
            {
                bail!("type imports require a unique alias and a defining contract");
            }
        }
    }
    if let Some(objects) = table.get("bound_objects") {
        validate_bound_objects(objects)?;
    }
    if let Some(exports) = table.get("group_exports") {
        validate_group_exports(package_name, exports)?;
    }
    if let Some(imports) = table.get("group_imports") {
        validate_group_imports(imports)?;
    }
    if let Some(imports) = table.get("call_imports") {
        validate_call_imports(imports)?;
    }

    let entries = table
        .get("entries")
        .and_then(toml::Value::as_array)
        .context("contract_manifest.entries must be a non-empty array of tables")?;
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for entry in entries {
        let entry = entry
            .as_table()
            .context("each contract_manifest.entries item must be a table")?;
        let name = entry
            .get("name")
            .and_then(toml::Value::as_str)
            .context("contract manifest entry is missing name")?;
        if !names.insert(name) {
            bail!("duplicate contract manifest entry name `{name}`");
        }
        let id = required_nonnegative_integer(entry, "entry_id")?;
        if !ids.insert(id) {
            bail!("duplicate contract manifest entry_id {id}");
        }
        let symbol = entry
            .get("rva_symbol")
            .and_then(toml::Value::as_str)
            .context("contract manifest entry is missing rva_symbol")?;
        if symbol.is_empty() {
            bail!("entry `{name}` rva_symbol must not be empty");
        }
        string_array(
            entry
                .get("parameters")
                .context("contract manifest entry is missing parameters")?,
            "entry.parameters",
        )?;
        string_array(
            entry
                .get("returns")
                .context("contract manifest entry is missing returns")?,
            "entry.returns",
        )?;
        if let Some(slots) = entry.get("object_slots") {
            validate_object_slots(slots)?;
        }
        validate_entry_security_metadata(entry)?;
    }
    for expected in 0..entries.len() as i64 {
        if !ids.contains(&expected) {
            bail!("contract manifest entry ids must be dense from 0; missing {expected}");
        }
    }
    Ok(())
}

fn validate_entry_security_metadata(entry: &toml::Table) -> Result<()> {
    let visibility = entry
        .get("visibility")
        .and_then(toml::Value::as_str)
        .unwrap_or("public");
    if !matches!(visibility, "public" | "root_only" | "caller_set") {
        bail!("entry visibility must be `public`, `root_only`, or `caller_set`");
    }
    let caller_contracts = entry.get("caller_contracts");
    if let Some(value) = caller_contracts {
        string_array(value, "entry.caller_contracts")?;
        let callers = value.as_array().expect("validated string array");
        if visibility != "caller_set" && !callers.is_empty() {
            bail!("entry.caller_contracts is only valid for caller_set visibility");
        }
        if visibility == "caller_set" && callers.is_empty() {
            bail!("caller_set entries require at least one caller_contract");
        }
        let mut sorted = callers
            .iter()
            .filter_map(toml::Value::as_str)
            .collect::<Vec<_>>();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            bail!("entry.caller_contracts must not contain duplicates");
        }
    } else if visibility == "caller_set" {
        bail!("caller_set entries require caller_contracts");
    }

    let Some(bindings) = entry.get("security_bindings") else {
        return Ok(());
    };
    let bindings = bindings
        .as_array()
        .context("entry.security_bindings must be an array of tables")?;
    let mut ids = BTreeSet::new();
    for binding in bindings {
        let binding = binding
            .as_table()
            .context("each entry.security_bindings item must be a table")?;
        let binding_id = required_nonnegative_integer(binding, "binding_id")?;
        if !ids.insert(binding_id) {
            bail!("duplicate entry security binding_id {binding_id}");
        }
        required_positive_integer(binding, "module_id")?;
        let hook_mask = required_positive_integer(binding, "hook_mask")?;
        // Entry bindings may only select CALL_ENTER and TX_EFFECT_CHECK;
        // KCALL_REQUEST is a profile/KCallID binding, never an entry field.
        if hook_mask & !0b101 != 0 {
            bail!("entry security binding hook_mask may only use CALL_ENTER/TX_EFFECT_CHECK");
        }
        if binding.contains_key("config_offset") || binding.contains_key("config_length") {
            bail!(
                "entry security binding offsets are chain-generated; declare `config = [byte, ...]` instead"
            );
        }
        if let Some(config) = binding.get("config") {
            let bytes = config
                .as_array()
                .context("entry security binding config must be a byte array")?;
            for byte in bytes {
                let value = byte
                    .as_integer()
                    .context("entry security binding config must contain integers")?;
                if !(0..=u8::MAX as i64).contains(&value) {
                    bail!("entry security binding config values must be in 0..=255");
                }
            }
        }
    }
    for expected in 0..bindings.len() as i64 {
        if !ids.contains(&expected) {
            bail!("entry security binding ids must be dense from 0; missing {expected}");
        }
    }
    Ok(())
}

fn validate_group_exports(package_name: &str, value: &toml::Value) -> Result<()> {
    let exports = value
        .as_array()
        .context("contract_manifest.group_exports must be an array of tables")?;
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (expected, export) in exports.iter().enumerate() {
        let export = export
            .as_table()
            .context("each group_exports item must be a table")?;
        let name = export
            .get("name")
            .and_then(toml::Value::as_str)
            .context("group export is missing name")?;
        if !names.insert(name) {
            bail!("duplicate group export name `{name}`");
        }
        let id = required_nonnegative_integer(export, "group_export_id")?;
        if !ids.insert(id) {
            bail!("duplicate group_export_id {id}");
        }
        if id != expected as i64 {
            bail!("group export ids must be dense and ordered from zero; item {expected} has {id}");
        }
        let symbol = export
            .get("rva_symbol")
            .and_then(toml::Value::as_str)
            .context("group export is missing rva_symbol")?;
        let expected_symbol = format!("group_{package_name}_{name}");
        if symbol != expected_symbol {
            bail!("group export `{name}` rva_symbol must be `{expected_symbol}`");
        }
        string_array(
            export
                .get("parameters")
                .context("group export is missing parameters")?,
            "group_export.parameters",
        )?;
        string_array(
            export
                .get("returns")
                .context("group export is missing returns")?,
            "group_export.returns",
        )?;
    }
    Ok(())
}

fn validate_group_imports(value: &toml::Value) -> Result<()> {
    let imports = value
        .as_array()
        .context("contract_manifest.group_imports must be an array of tables")?;
    let mut ids = BTreeSet::new();
    for (expected, import) in imports.iter().enumerate() {
        let import = import
            .as_table()
            .context("each group_imports item must be a table")?;
        let id = required_nonnegative_integer(import, "import_id")?;
        if !ids.insert(id) {
            bail!("duplicate group import_id {id}");
        }
        if id != expected as i64 {
            bail!("group import ids must be dense and ordered from zero; item {expected} has {id}");
        }
        let target = import
            .get("target_member")
            .and_then(toml::Value::as_str)
            .context("group import is missing target_member")?;
        if target.is_empty() {
            bail!("group import target_member cannot be empty");
        }
        required_nonnegative_integer(import, "group_export_id")?;
        string_array(
            import
                .get("parameters")
                .context("group import is missing parameters")?,
            "group_import.parameters",
        )?;
        string_array(
            import
                .get("returns")
                .context("group import is missing returns")?,
            "group_import.returns",
        )?;
    }
    Ok(())
}

fn validate_call_imports(value: &toml::Value) -> Result<()> {
    let imports = value
        .as_array()
        .context("contract_manifest.call_imports must be an array of tables")?;
    let mut ids = BTreeSet::new();
    for import in imports {
        let import = import
            .as_table()
            .context("each call_imports item must be a table")?;
        let id = required_nonnegative_integer(import, "import_id")?;
        if !ids.insert(id) {
            bail!("duplicate call import_id {id}");
        }
        let target = import
            .get("target_contract")
            .and_then(toml::Value::as_str)
            .context("call import is missing target_contract")?;
        if target.is_empty() {
            bail!("call import target_contract cannot be empty");
        }
        required_nonnegative_integer(import, "target_entry_id")?;
        if let Some(parameters) = import.get("parameters") {
            string_array(parameters, "call_import.parameters")?;
        }
        if let Some(returns) = import.get("returns") {
            string_array(returns, "call_import.returns")?;
        }
        if let Some(slots) = import.get("object_slots") {
            validate_object_slots(slots)?;
        }
    }
    for expected in 0..imports.len() as i64 {
        if !ids.contains(&expected) {
            bail!("call import ids must be dense from 0; missing {expected}");
        }
    }
    Ok(())
}

fn validate_object_slots(value: &toml::Value) -> Result<()> {
    let slots = value
        .as_array()
        .context("entry.object_slots must be an array of tables")?;
    for slot in slots {
        let slot = slot
            .as_table()
            .context("each entry.object_slots item must be a table")?;
        required_nonnegative_integer(slot, "position")?;
        match slot.get("direction").and_then(toml::Value::as_str) {
            Some("input" | "return") => {}
            _ => bail!("object slot direction must be `input` or `return`"),
        }
        let policy_id = required_nonnegative_integer(slot, "policy_id")?;
        let source = slot.get("source").and_then(toml::Value::as_str);
        if !matches!(source, Some("sender_provided" | "domain_bound")) {
            bail!("object slot source must be `sender_provided` or `domain_bound`");
        }
        let returning = slot.get("direction").and_then(toml::Value::as_str) == Some("return");
        let key = if returning && !slot.contains_key("bound_state_key") {
            0
        } else {
            required_nonnegative_integer(slot, "bound_state_key")?
        };
        if returning && (source != Some("sender_provided") || key != 0) {
            bail!("return object slots must be unkeyed sender_provided handles");
        }
        match source {
            Some("domain_bound") if key == 0 || policy_id != u32::MAX as i64 => {
                bail!("domain_bound object slot requires a non-zero key and policy_id=4294967295")
            }
            Some("sender_provided") if !matches!(policy_id, 1 | 2 | 3 | 16..) => {
                bail!("sender_provided policy_id must be built-in 1/2/3 or >=16")
            }
            _ => {}
        }
        required_positive_integer(slot, "object_type_id")?;
        required_positive_integer(slot, "layout_ref")?;
    }
    Ok(())
}

fn validate_bound_objects(value: &toml::Value) -> Result<()> {
    let objects = value
        .as_array()
        .context("contract_manifest.bound_objects must be an array of tables")?;
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for object in objects {
        let object = object
            .as_table()
            .context("each contract_manifest.bound_objects item must be a table")?;
        let id = required_positive_integer(object, "object_id")?;
        let key = required_positive_integer(object, "bound_state_key")?;
        if !ids.insert(id) || !keys.insert(key) {
            bail!("bound object ids and bound_state_keys must be unique");
        }
        match object.get("access").and_then(toml::Value::as_str) {
            Some("read" | "write" | "write_delete") => {}
            _ => bail!("bound object access must be `read`, `write`, or `write_delete`"),
        }
    }
    Ok(())
}

fn required_nonnegative_integer(table: &toml::Table, field: &str) -> Result<i64> {
    match table.get(field).and_then(toml::Value::as_integer) {
        Some(value) if value >= 0 => Ok(value),
        _ => bail!("{field} must be a non-negative integer"),
    }
}

fn required_positive_integer(table: &toml::Table, field: &str) -> Result<i64> {
    match table.get(field).and_then(toml::Value::as_integer) {
        Some(value) if value > 0 => Ok(value),
        _ => bail!("{field} must be a positive integer"),
    }
}

fn string_array(value: &toml::Value, field: &str) -> Result<()> {
    let array = value
        .as_array()
        .with_context(|| format!("{field} must be an array"))?;
    if array.iter().any(|item| item.as_str().is_none()) {
        bail!("{field} must contain only strings");
    }
    if array
        .iter()
        .filter_map(toml::Value::as_str)
        .any(|item| item.contains("TypeParameter"))
    {
        bail!("{field} must use concrete ABI types; generic type parameters are not supported");
    }
    Ok(())
}

fn positive_integer_array(value: &toml::Value, field: &str) -> Result<()> {
    let array = value
        .as_array()
        .with_context(|| format!("{field} must be an array"))?;
    if array
        .iter()
        .any(|item| !matches!(item.as_integer(), Some(value) if value > 0))
    {
        bail!("{field} must contain only positive integers");
    }
    Ok(())
}

fn manifest_entry_names(manifest: &toml::Value) -> Result<BTreeSet<String>> {
    manifest
        .get("entries")
        .and_then(toml::Value::as_array)
        .context("contract_manifest.entries is missing")?
        .iter()
        .map(|entry| {
            entry
                .get("name")
                .and_then(toml::Value::as_str)
                .map(ToOwned::to_owned)
                .context("contract manifest entry has no name")
        })
        .collect()
}

fn manifest_group_export_symbols(manifest: &toml::Value) -> Result<BTreeSet<String>> {
    manifest
        .get("group_exports")
        .and_then(toml::Value::as_array)
        .map(|exports| {
            exports
                .iter()
                .map(|export| {
                    export
                        .get("rva_symbol")
                        .and_then(toml::Value::as_str)
                        .map(ToOwned::to_owned)
                        .context("group export has no rva_symbol")
                })
                .collect()
        })
        .unwrap_or_else(|| Ok(BTreeSet::new()))
}

/// Return defined global functions and validated non-callable entry markers.
///
/// The fork-rustc ABI JSON marks every public Rust function as an entry-shaped
/// definition. `#[entry]` emits either a legacy wrapper or a one-byte v1 marker
/// in Stable builds. Markers establish declarations, not callable addresses;
/// the manifest still resolves the real shared/independent dispatcher. This parser
/// avoids depending on a host `readelf` binary during metadata generation.
fn exported_metadata_symbols(elf: &[u8]) -> Result<BTreeSet<String>> {
    const ELF_HEADER_LEN: usize = 52;
    const SECTION_HEADER_LEN: usize = 40;
    const SYMBOL_LEN: usize = 16;
    const SHT_DYNSYM: u32 = 11;

    if elf.len() < ELF_HEADER_LEN || &elf[..4] != b"\x7fELF" {
        bail!("not an ELF32 image");
    }
    if elf[4] != 1 || elf[5] != 1 {
        bail!("entry metadata requires little-endian ELF32");
    }

    let read_u16 = |offset: usize, field: &str| -> Result<u16> {
        let bytes = elf
            .get(offset..offset.saturating_add(2))
            .with_context(|| format!("ELF {field} is truncated"))?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    };
    let read_u32 = |offset: usize, field: &str| -> Result<u32> {
        let bytes = elf
            .get(offset..offset.saturating_add(4))
            .with_context(|| format!("ELF {field} is truncated"))?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };

    let section_offset = usize::try_from(read_u32(32, "section offset")?)
        .context("ELF section offset overflows usize")?;
    let section_size = usize::from(read_u16(46, "section entry size")?);
    let section_count = usize::from(read_u16(48, "section count")?);
    if section_size < SECTION_HEADER_LEN {
        bail!("ELF section header is smaller than ELF32 requires");
    }

    let section_at = |index: usize| -> Result<&[u8]> {
        let start = section_offset
            .checked_add(
                index
                    .checked_mul(section_size)
                    .context("ELF section offset overflows")?,
            )
            .context("ELF section offset overflows")?;
        elf.get(start..start.saturating_add(SECTION_HEADER_LEN))
            .with_context(|| format!("ELF section header {index} is truncated"))
    };

    let mut symbols = BTreeSet::new();
    for index in 0..section_count {
        let section = section_at(index)?;
        if read_u32_from(section, 4) != SHT_DYNSYM {
            continue;
        }
        let symbol_offset = usize::try_from(read_u32_from(section, 16))
            .context("ELF dynamic symbol offset overflows usize")?;
        let symbol_size = usize::try_from(read_u32_from(section, 20))
            .context("ELF dynamic symbol size overflows usize")?;
        let string_index = usize::try_from(read_u32_from(section, 24))
            .context("ELF dynamic string index overflows usize")?;
        let entry_size = usize::try_from(read_u32_from(section, 36))
            .context("ELF dynamic symbol entry size overflows usize")?;
        if entry_size < SYMBOL_LEN || symbol_size % entry_size != 0 || string_index >= section_count
        {
            bail!("ELF dynamic symbol table is malformed");
        }
        let symbols_bytes = elf
            .get(symbol_offset..symbol_offset.saturating_add(symbol_size))
            .context("ELF dynamic symbol table is truncated")?;
        let strings_section = section_at(string_index)?;
        let strings_offset = usize::try_from(read_u32_from(strings_section, 16))
            .context("ELF dynamic string offset overflows usize")?;
        let strings_size = usize::try_from(read_u32_from(strings_section, 20))
            .context("ELF dynamic string size overflows usize")?;
        let strings = elf
            .get(strings_offset..strings_offset.saturating_add(strings_size))
            .context("ELF dynamic string table is truncated")?;

        for symbol in symbols_bytes
            .chunks_exact(entry_size)
            .map(|entry| &entry[..SYMBOL_LEN])
        {
            let kind = symbol[12] & 0x0f;
            // Keep functions separate from metadata objects by their names;
            // unrelated exported objects cannot become callable entries.
            if symbol[12] >> 4 != 1 || !matches!(kind, 1 | 2) {
                continue;
            }
            let section_index = u16::from_le_bytes([symbol[14], symbol[15]]);
            if section_index == 0 {
                continue;
            }
            let name_offset = usize::try_from(read_u32_from(symbol, 0))
                .context("ELF dynamic symbol name offset overflows usize")?;
            let Some(tail) = strings.get(name_offset..) else {
                continue;
            };
            let end = tail
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(tail.len());
            if end == 0 {
                continue;
            }
            let name = String::from_utf8_lossy(&tail[..end]).into_owned();
            if name.starts_with("__txplane_entry_marker_v1_") {
                if kind != 1 || read_u32_from(symbol, 8) != 1 || section_index >= 0xff00 {
                    bail!("malformed entry marker `{name}`");
                }
                // GNU objcopy can leave dynsym section indexes unchanged after
                // removing sections. Resolve the byte by its actual allocated
                // virtual address, as the loader does, not that stale index.
                let address = read_u32_from(symbol, 4);
                let mut stored = None;
                for index in 0..section_count {
                    let storage = section_at(index)?;
                    if read_u32_from(storage, 4) != 1 || read_u32_from(storage, 8) & 2 == 0 {
                        continue;
                    }
                    let Some(relative) = address.checked_sub(read_u32_from(storage, 12)) else {
                        continue;
                    };
                    if relative >= read_u32_from(storage, 20) {
                        continue;
                    }
                    let offset = (read_u32_from(storage, 16) as usize)
                        .checked_add(relative as usize)
                        .context("entry marker offset overflow")?;
                    if stored.is_some() {
                        bail!("entry marker `{name}` has ambiguous storage");
                    }
                    stored = Some(
                        *elf.get(offset)
                            .context("entry marker storage is truncated")?,
                    );
                }
                if stored != Some(1) {
                    bail!("invalid entry marker storage or version for `{name}`");
                }
            } else if kind != 2 {
                continue;
            }
            symbols.insert(name);
        }
    }
    Ok(symbols)
}

fn read_u32_from(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn public_entry_names(
    module: &Value,
    package_name: &str,
    exported_symbols: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let definitions = module
        .get("function_defs")
        .and_then(Value::as_array)
        .context("package.abi module has no function_defs")?;
    let handles = module
        .get("function_handles")
        .and_then(Value::as_array)
        .context("package.abi module has no function_handles")?;
    let identifiers = module
        .get("identifiers")
        .and_then(Value::as_array)
        .context("package.abi module has no identifiers")?;
    let mut names = BTreeSet::new();
    for definition in definitions {
        if definition.get("visibility").and_then(Value::as_str) != Some("Public")
            || definition.get("is_entry").and_then(Value::as_bool) != Some(true)
        {
            continue;
        }
        let handle = definition
            .get("function")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry has invalid function handle index")?;
        let name_index = handles
            .get(handle)
            .and_then(|value| value.get("name"))
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry handle has invalid name index")?;
        let name = identifiers
            .get(name_index)
            .and_then(Value::as_str)
            .context("public entry has invalid identifier")?;
        // fork-rustc reports public helpers as entry-shaped too. Require a
        // legacy wrapper or a validated Stable marker plus a real dispatcher.
        // Group exports remain a separate capability.
        let entry_symbol = format!("entry_{package_name}_{name}");
        let marker = format!("__txplane_entry_marker_v1_{package_name}_{name}");
        let stable = exported_symbols.contains(&marker);
        if stable
            && !exported_symbols.contains("__txplane_domain_entry")
            && !exported_symbols.contains(&format!("__txplane_entry_{package_name}_{name}"))
        {
            bail!("Stable entry `{name}` has no exported dispatcher");
        }
        if !stable && !exported_symbols.contains(&entry_symbol) {
            continue;
        }
        if !names.insert(name.to_owned()) {
            bail!("duplicate public entry `{name}` in package.abi");
        }
    }
    Ok(names)
}

fn validate_public_entry_monomorphic(
    module: &Value,
    public_entries: &BTreeSet<String>,
) -> Result<()> {
    let definitions = module
        .get("function_defs")
        .and_then(Value::as_array)
        .context("package.abi module has no function_defs")?;
    let handles = module
        .get("function_handles")
        .and_then(Value::as_array)
        .context("package.abi module has no function_handles")?;
    let identifiers = module
        .get("identifiers")
        .and_then(Value::as_array)
        .context("package.abi module has no identifiers")?;
    for definition in definitions {
        if definition.get("visibility").and_then(Value::as_str) != Some("Public")
            || definition.get("is_entry").and_then(Value::as_bool) != Some(true)
        {
            continue;
        }
        let handle = definition
            .get("function")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry has invalid function handle index")?;
        let name_index = handles
            .get(handle)
            .and_then(|value| value.get("name"))
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("public entry handle has invalid name index")?;
        let name = identifiers
            .get(name_index)
            .and_then(Value::as_str)
            .context("public entry has invalid identifier")?;
        if !public_entries.contains(name) {
            continue;
        }
        if handles
            .get(handle)
            .and_then(|value| value.get("type_parameters"))
            .and_then(Value::as_array)
            .is_some_and(|params| !params.is_empty())
        {
            bail!("public entry functions must be monomorphic (no type_parameters)");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_bytes_signatures_use_declared_input_and_actual_return_bounds() {
        let syntax = syn::parse_file(r#"
            #[entry] fn echo(value: &[u8]) -> &[u8] { value }
            txplane_domain_entry! { module = "bytes", entries { 0 => echo(bounded_bytes!(16376)), } }
        "#).unwrap();
        let declaration = entry_table(&syntax).unwrap().unwrap();
        let mut module = json!({"identifiers": ["echo"], "function_handles": [{"name": 0, "parameters": 0, "return_": 1}],
            "signatures": [["&vector<u8>"], ["u32"]]});
        normalize_fixed_bytes_signatures(
            &syntax,
            &BTreeSet::from(["echo".into()]),
            Some(&declaration),
            &mut module,
        )
        .unwrap();
        for (field, bound) in [("parameters", 16376), ("return_", 16384)] {
            let index = module["function_handles"][0][field].as_u64().unwrap() as usize;
            assert_eq!(
                module["signatures"][index],
                json!([format!("bytes:{bound}")])
            );
        }
        assert_eq!(module["signatures"][0], json!(["&vector<u8>"]));
        let default = string_array_value(vec!["bytes:16384".into()]);
        for bound in [0, 16, 16376, 16384] {
            let narrow = string_array_value(vec![format!("bytes:{bound}")]);
            assert!(narrows_default_bytes_returns(Some(&default), Some(&narrow)));
        }
        for types in [
            vec!["bytes:16385"],
            vec!["fixed_bytes:16"],
            vec!["u32"],
            vec![],
            vec!["bytes:16", "bytes:16"],
        ] {
            let bad = string_array_value(types.into_iter().map(str::to_owned).collect());
            assert!(!narrows_default_bytes_returns(Some(&default), Some(&bad)));
        }
        let narrow = string_array_value(vec!["bytes:16".into()]);
        assert!(!narrows_default_bytes_returns(
            Some(&narrow),
            Some(&default)
        ));
    }

    #[test]
    fn validates_foundation_shape_and_rejects_missing_public_entry() {
        let manifest: toml::Value = r#"
schema = 1
member = "root_a"
member_index = 0
domain_id = 1
heap_size = 65536
stack_size = 65536
instruction_budget = 5000000
dependencies = ["worker_b"]
creatable_object_types = [61447]

[[bound_objects]]
object_id = 61445
bound_state_key = 1
access = "read"

[[entries]]
name = "run"
entry_id = 0
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = []

[[entries.object_slots]]
position = 0
direction = "input"
policy_id = 4294967295
source = "domain_bound"
bound_state_key = 1
object_type_id = 61447
layout_ref = 1
"#
        .parse()
        .unwrap();
        validate_contract_manifest("root_a", &manifest).unwrap();
        let mut compatibility = manifest.clone();
        compatibility
            .as_table_mut()
            .unwrap()
            .remove("instruction_budget");
        validate_contract_manifest("root_a", &compatibility).unwrap();
        compatibility
            .as_table_mut()
            .unwrap()
            .insert("instruction_budget".into(), TomlValue::Integer(0));
        validate_contract_manifest("root_a", &compatibility).unwrap();

        let module = json!({
            "function_defs": [{"function": 0, "visibility": "Public", "is_entry": true}],
            "function_handles": [{"name": 0}],
            "identifiers": ["run"]
        });
        let exports = BTreeSet::from(["entry_demo_run".to_owned()]);
        assert_eq!(
            public_entry_names(&module, "demo", &exports).unwrap(),
            BTreeSet::from(["run".to_owned()])
        );
        assert_ne!(
            public_entry_names(&module, "demo", &exports).unwrap(),
            BTreeSet::from(["other".to_owned()])
        );
    }

    #[test]
    fn ignores_public_helper_without_entry_wrapper_export() {
        let module = json!({
            "function_defs": [
                {"function": 0, "visibility": "Public", "is_entry": true},
                {"function": 1, "visibility": "Public", "is_entry": true}
            ],
            "function_handles": [{"name": 0}, {"name": 1}],
            "identifiers": ["fibonacci", "boot"]
        });
        let exports = BTreeSet::from(["entry_fib_boot".to_owned()]);
        assert_eq!(
            public_entry_names(&module, "fib", &exports).unwrap(),
            BTreeSet::from(["boot".to_owned()])
        );
        let exports = BTreeSet::from([
            "__txplane_entry_marker_v1_fib_boot".to_owned(),
            "__txplane_domain_entry".to_owned(),
        ]);
        assert_eq!(
            public_entry_names(&module, "fib", &exports).unwrap(),
            BTreeSet::from(["boot".to_owned()])
        );
    }

    #[test]
    fn does_not_classify_group_export_wrapper_as_entry() {
        let module = json!({
            "function_defs": [
                {"function": 0, "visibility": "Public", "is_entry": true},
                {"function": 1, "visibility": "Public", "is_entry": true}
            ],
            "function_handles": [{"name": 0}, {"name": 1}],
            "identifiers": ["settle", "helper"]
        });
        let exports = BTreeSet::from(["group_demo_settle".to_owned()]);
        assert_eq!(
            public_entry_names(&module, "demo", &exports).unwrap(),
            BTreeSet::new()
        );
    }

    #[test]
    fn infers_entries_and_signatures_from_collected_abi() {
        let module = json!({
            "function_defs": [
                {"function": 0, "visibility": "Private", "is_entry": false},
                {"function": 1, "visibility": "Public", "is_entry": true},
            ],
            "function_handles": [
                {"name": 0, "parameters": 0, "return_": 0},
                {"name": 1, "parameters": 1, "return_": 2},
            ],
            "identifiers": ["helper", "run"],
            "signatures": [[], ["U32", {"Vector": "U8"}], ["U64"]],
        });
        let names = BTreeSet::from(["run".to_owned()]);
        let entries = infer_manifest_entries("demo", &module, &names)
            .unwrap()
            .as_array()
            .unwrap()
            .to_owned();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"].as_str(), Some("run"));
        assert_eq!(entries[0]["entry_id"].as_integer(), Some(0));
        assert_eq!(
            entries[0]["rva_symbol"].as_str(),
            Some("__txplane_domain_entry")
        );
        assert_eq!(
            entries[0]["parameters"].as_array().unwrap(),
            &vec![
                TomlValue::String("u32".into()),
                TomlValue::String("vector<u8>".into())
            ]
        );
        assert_eq!(
            entries[0]["returns"].as_array().unwrap(),
            &vec![TomlValue::String("u64".into())]
        );
    }

    #[test]
    fn defaults_logical_dependencies_to_self_metadata() {
        let package = toml::Value::try_from(json!({
            "metadata": {
                "txplane": {
                    "dependencies": {"worker-b": "self", "txplane-runtime": "0x1"}
                }
            }
        }))
        .unwrap();
        assert_eq!(infer_logical_dependencies(&package), ["worker_b"]);
    }

    #[test]
    fn merges_partial_entry_override_without_repeating_abi_fields() {
        let inferred = TomlValue::Array(vec![TomlValue::Table(toml::map::Map::from_iter([
            ("name".into(), TomlValue::String("run".into())),
            ("entry_id".into(), TomlValue::Integer(0)),
            (
                "rva_symbol".into(),
                TomlValue::String("entry_demo_run".into()),
            ),
            ("parameters".into(), string_array_value(vec!["u32".into()])),
            ("returns".into(), string_array_value(Vec::new())),
        ]))]);
        // The public TOML shape is an array; this fixture only proves that
        // an override does not discard inferred ABI fields.
        let explicit = TomlValue::Array(vec![TomlValue::Table(toml::map::Map::from_iter([
            ("name".into(), TomlValue::String("run".into())),
            ("object_slots".into(), TomlValue::Array(Vec::new())),
        ]))]);
        let merged = merge_manifest_entries(Some(&explicit), inferred)
            .unwrap()
            .as_array()
            .unwrap()
            .to_owned();
        assert_eq!(merged[0]["parameters"].as_array().unwrap().len(), 1);
        assert!(merged[0].get("object_slots").is_some());
    }

    #[test]
    fn normalizes_t7_caller_and_binding_order() {
        let mut manifest = TomlValue::try_from(json!({
            "entries": [{
                "name": "guarded",
                "visibility": "caller_set",
                "caller_contracts": ["0x2::z", "0x2::a"],
                "security_bindings": [
                    {"binding_id": 1, "module_id": 17, "hook_mask": 4},
                    {"binding_id": 0, "module_id": 16, "hook_mask": 1}
                ]
            }]
        }))
        .unwrap();
        normalize_entry_security_metadata(&mut manifest).unwrap();
        let entry = manifest["entries"][0].as_table().unwrap();
        assert_eq!(
            entry["caller_contracts"].as_array().unwrap(),
            &vec![
                TomlValue::String("0x2::a".into()),
                TomlValue::String("0x2::z".into())
            ]
        );
        assert_eq!(
            entry["security_bindings"][0]["binding_id"].as_integer(),
            Some(0)
        );
        validate_entry_security_metadata(entry).unwrap();
    }

    #[test]
    fn rejects_invalid_t7_entry_security_metadata() {
        let entry: TomlValue = toml::from_str(
            r#"
visibility = "caller_set"
caller_contracts = []
security_bindings = [{ binding_id = 0, module_id = 16, hook_mask = 2 }]
"#,
        )
        .unwrap();
        let error = validate_entry_security_metadata(entry.as_table().unwrap()).unwrap_err();
        assert!(error.to_string().contains("caller_set entries require"));

        let entry: TomlValue = toml::from_str(
            r#"
visibility = "public"
security_bindings = [{ binding_id = 0, module_id = 16, hook_mask = 2 }]
"#,
        )
        .unwrap();
        let error = validate_entry_security_metadata(entry.as_table().unwrap()).unwrap_err();
        assert!(error.to_string().contains("CALL_ENTER/TX_EFFECT_CHECK"));
    }

    #[test]
    fn infers_group_export_from_annotated_elf_symbol_and_abi_signature() {
        let module = json!({
            "function_defs": [
                {"function": 0, "visibility": "Public", "is_entry": true},
                {"function": 1, "visibility": "Public", "is_entry": true},
                {"function": 2, "visibility": "Public", "is_entry": true}
            ],
            "function_handles": [
                {"name": 0, "parameters": 0, "return_": 1},
                {"name": 1, "parameters": 2, "return_": 2},
                {"name": 3, "parameters": 2, "return_": 1}
            ],
            "identifiers": ["add_one", "group_group_callee_add_one", "boot", "unused"],
            "signatures": [["U32"], ["U32"], []]
        });
        let symbols = BTreeSet::from(["group_group_callee_add_one".to_owned()]);

        let exports = infer_group_exports("group_callee", &module, &symbols).unwrap();

        assert_eq!(
            exports,
            vec![GroupExportSpec {
                abi_version: 1,
                name: "add_one".to_owned(),
                group_export_id: 0,
                rva_symbol: "group_group_callee_add_one".to_owned(),
                parameters: vec!["u32".to_owned()],
                returns: vec!["u32".to_owned()],
            }]
        );
    }

    #[test]
    fn rejects_noncanonical_group_export_order() {
        let exports = TomlValue::try_from(json!([
            {
                "name": "second",
                "group_export_id": 1,
                "rva_symbol": "group_demo_second",
                "parameters": [],
                "returns": []
            },
            {
                "name": "first",
                "group_export_id": 0,
                "rva_symbol": "group_demo_first",
                "parameters": [],
                "returns": []
            }
        ]))
        .unwrap();
        let error = validate_group_exports("demo", &exports).expect_err("order must be canonical");
        assert!(error.to_string().contains("dense and ordered"));
    }

    #[test]
    fn rejects_noncanonical_group_import_order() {
        let imports = TomlValue::try_from(json!([
            {
                "import_id": 1,
                "target_member": "callee",
                "group_export_id": 0,
                "parameters": [],
                "returns": []
            },
            {
                "import_id": 0,
                "target_member": "callee",
                "group_export_id": 0,
                "parameters": [],
                "returns": []
            }
        ]))
        .unwrap();
        let error = validate_group_imports(&imports).expect_err("order must be canonical");
        assert!(error.to_string().contains("dense and ordered"));
    }

    #[test]
    fn return_ownership_has_no_bound_key_but_input_declarations_still_require_it() {
        let slot = json!({"position":0,"direction":"return","policy_id":3,
            "source":"sender_provided","object_type_id":7,"layout_ref":1});
        assert!(validate_object_slots(&TomlValue::try_from(json!([slot.clone()])).unwrap()).is_ok());
        for (field, value) in [("bound_state_key", json!(42)), ("direction", json!("input")),
            ("source", json!("domain_bound"))] {
            let mut bad = slot.clone();
            bad[field] = value;
            assert!(validate_object_slots(&TomlValue::try_from(json!([bad])).unwrap()).is_err());
        }
    }

    #[test]
    fn discovers_namespaced_group_call_macro_without_manual_ids() {
        let syntax = syn::parse_file(
            r#"
            fn invoke(value: u32) {
                txplane_runtime::group_call!(group_callee::add_one(value));
            }
            "#,
        )
        .unwrap();
        assert_eq!(
            group_calls(&syntax).unwrap(),
            vec![GroupCallSpec {
                target_member: "group_callee".to_owned(),
                export_name: "add_one".to_owned(),
            }]
        );
    }

    #[test]
    fn reads_group_export_abi_from_source_without_target_artifacts() {
        let syntax = syn::parse_file(
            r#"
            #[txplane_runtime::group_export(module = group_callee)]
            pub fn add_one(value: u32) -> u32 {
                value + 1
            }
            "#,
        )
        .unwrap();
        let mut visitor = GroupExportSourceVisitor::default();
        visitor.visit_file(&syntax);

        assert_eq!(visitor.exports.len(), 1);
        assert_eq!(
            visitor.exports.pop().unwrap().unwrap(),
            (
                "group_callee".to_owned(),
                "add_one".to_owned(),
                vec!["u32".to_owned()],
                vec!["u32".to_owned()],
            )
        );
    }
}
