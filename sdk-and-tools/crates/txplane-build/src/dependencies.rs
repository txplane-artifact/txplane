//! Unified `[package.metadata.txplane.dependencies]` parsing.
//!
//! The obsolete `address_map` namespace is rejected with a migration hint.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

const ACCOUNT_ADDRESS_LEN: usize = 32;
const PUBLISHED_ID_HEX_LEN: usize = 64;

/// How a Cargo dependency name is wired for tooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    /// Same BPA member (`"self"`).
    SelfModule,
    /// A sequential ledger PackageId (`"0x1"`, `"0x10"`, …). These addresses
    /// are also BPA immediate package dependencies.
    Prelinked,
    /// Published external package (64-hex ObjectID) — ABI + BPA immediate deps.
    Published,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyEntry {
    pub crate_name: String,
    pub kind: DependencyKind,
    /// 32-byte account address / object id (Move `AccountAddress` layout).
    pub address: [u8; ACCOUNT_ADDRESS_LEN],
    /// Optional thin-module / ELF stem when it differs from the crate name.
    pub module_stem: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DependencyManifest {
    pub entries: Vec<DependencyEntry>,
}

impl DependencyManifest {
    pub fn entry(&self, crate_name: &str) -> Option<&DependencyEntry> {
        self.entries.iter().find(|e| e.crate_name == crate_name)
    }

    pub fn internal_self_names(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.kind == DependencyKind::SelfModule)
            .map(|e| e.crate_name.clone())
            .collect()
    }

    pub fn published_object_ids(&self) -> Vec<[u8; ACCOUNT_ADDRESS_LEN]> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for entry in &self.entries {
            if entry.kind != DependencyKind::Published {
                continue;
            }
            if seen.insert(entry.address) {
                out.push(entry.address);
            }
        }
        out
    }

    /// Every external package identity that must be retained by a BPA.
    ///
    /// Consumers that write a BPA must additionally require each external address
    /// cell to encode a positive sequential `u64` PackageId. `self` edges remain
    /// package-local and are omitted here.
    pub fn package_ids(&self) -> Vec<[u8; ACCOUNT_ADDRESS_LEN]> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for entry in &self.entries {
            if entry.kind == DependencyKind::SelfModule {
                continue;
            }
            if seen.insert(entry.address) {
                out.push(entry.address);
            }
        }
        out
    }

    pub fn abi_address_map(&self) -> HashMap<String, [u8; ACCOUNT_ADDRESS_LEN]> {
        let mut map = HashMap::new();
        for entry in &self.entries {
            map.insert(entry.crate_name.clone(), entry.address);
        }
        map
    }

    pub fn abi_module_stems(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for entry in &self.entries {
            if let Some(stem) = &entry.module_stem {
                map.insert(entry.crate_name.clone(), stem.clone());
            }
        }
        map
    }
}

/// Parse `Cargo.toml` at `manifest_path` and return unified dependency metadata.
pub fn parse_dependency_manifest(manifest_path: &Path) -> Result<DependencyManifest, String> {
    let content = fs::read_to_string(manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest: toml::Table = content
        .parse()
        .map_err(|e| format!("parse {}: {e}", manifest_path.display()))?;
    parse_dependency_manifest_from_toml(&manifest, manifest_path)
}

pub fn parse_dependency_manifest_from_toml(
    manifest: &toml::Table,
    manifest_path: &Path,
) -> Result<DependencyManifest, String> {
    manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .ok_or_else(|| format!("missing package.name in {}", manifest_path.display()))?;

    let metadata = manifest
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.as_table());

    let mut entries: HashMap<String, DependencyEntry> = HashMap::new();

    if metadata.and_then(|m| m.get("address_map")).is_some() {
        return Err(format!(
            "package.metadata.address_map is no longer supported in {}; use package.metadata.txplane.dependencies instead",
            manifest_path.display()
        ));
    }

    if let Some(txplane) = metadata
        .and_then(|m| m.get("txplane"))
        .and_then(|t| t.as_table())
    {
        if let Some(deps) = txplane.get("dependencies").and_then(|d| d.as_table()) {
            for (crate_name, value) in deps {
                let entry = parse_dependency_value(crate_name, value, manifest_path)?;
                entries.insert(crate_name.clone(), entry);
            }
        }
    }

    Ok(DependencyManifest {
        entries: entries.into_values().collect(),
    })
}

fn parse_dependency_value(
    crate_name: &str,
    value: &toml::Value,
    manifest_path: &Path,
) -> Result<DependencyEntry, String> {
    match value {
        toml::Value::String(s) => parse_dependency_string(crate_name, s, None, manifest_path),
        toml::Value::Integer(_) => {
            let address = parse_prelinked_scalar(value, manifest_path, crate_name)?;
            Ok(DependencyEntry {
                crate_name: crate_name.to_string(),
                kind: DependencyKind::Prelinked,
                address,
                module_stem: None,
            })
        }
        toml::Value::Table(t) => parse_dependency_table(crate_name, t, manifest_path),
        _ => Err(format!(
            "{}: dependency '{}' must be a string, integer, or inline table",
            manifest_path.display(),
            crate_name
        )),
    }
}

fn parse_dependency_table(
    crate_name: &str,
    table: &toml::Table,
    manifest_path: &Path,
) -> Result<DependencyEntry, String> {
    if table.get("self").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(DependencyEntry {
            crate_name: crate_name.to_string(),
            kind: DependencyKind::SelfModule,
            address: [0u8; ACCOUNT_ADDRESS_LEN],
            module_stem: None,
        });
    }

    let address_cell = table
        .get("address")
        .or_else(|| table.get("package"))
        .or_else(|| table.get("addr"))
        .ok_or_else(|| {
            format!(
                "{}: dependency '{}' table needs address | package | addr, or self = true",
                manifest_path.display(),
                crate_name
            )
        })?;

    let force_publish = table.get("publish").and_then(|v| v.as_bool()) == Some(true);
    let module_stem = table
        .get("module")
        .or_else(|| table.get("stem"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    let address_str = address_cell_to_string(address_cell)?;
    parse_dependency_string(crate_name, &address_str, module_stem, manifest_path).map(
        |mut entry| {
            if force_publish && entry.kind == DependencyKind::Prelinked {
                entry.kind = DependencyKind::Published;
            }
            entry
        },
    )
}

fn address_cell_to_string(value: &toml::Value) -> Result<String, String> {
    match value {
        toml::Value::String(s) => Ok(s.clone()),
        toml::Value::Integer(n) => Ok(format!("0x{n:x}")),
        _ => Err("address field must be a string or integer".to_string()),
    }
}

fn parse_dependency_string(
    crate_name: &str,
    raw: &str,
    module_stem: Option<String>,
    manifest_path: &Path,
) -> Result<DependencyEntry, String> {
    if raw == "self" {
        return Ok(DependencyEntry {
            crate_name: crate_name.to_string(),
            kind: DependencyKind::SelfModule,
            address: [0u8; ACCOUNT_ADDRESS_LEN],
            module_stem,
        });
    }

    let hex = raw.strip_prefix("0x").unwrap_or(raw);
    if hex.len() == PUBLISHED_ID_HEX_LEN && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let address = parse_object_id_hex(hex)?;
        let kind = if address[..ACCOUNT_ADDRESS_LEN - 8]
            .iter()
            .all(|byte| *byte == 0)
        {
            DependencyKind::Prelinked
        } else {
            DependencyKind::Published
        };
        return Ok(DependencyEntry {
            crate_name: crate_name.to_string(),
            kind,
            address,
            module_stem,
        });
    }

    let address = parse_prelinked_hex(hex, manifest_path, crate_name)?;
    Ok(DependencyEntry {
        crate_name: crate_name.to_string(),
        kind: DependencyKind::Prelinked,
        address,
        module_stem,
    })
}

fn parse_prelinked_scalar(
    value: &toml::Value,
    manifest_path: &Path,
    crate_name: &str,
) -> Result<[u8; ACCOUNT_ADDRESS_LEN], String> {
    match value {
        toml::Value::Integer(n) => prelinked_from_integer(*n),
        toml::Value::String(s) => {
            let hex = s.strip_prefix("0x").unwrap_or(s.as_str());
            parse_prelinked_hex(hex, manifest_path, crate_name)
        }
        _ => Err(format!(
            "{}: prelinked dependency '{}' must be integer or string",
            manifest_path.display(),
            crate_name
        )),
    }
}

fn prelinked_from_integer(n: i64) -> Result<[u8; ACCOUNT_ADDRESS_LEN], String> {
    if n <= 0 {
        return Err(format!(
            "sequential PackageId must be positive; use 'self' for a package-local dependency: {n}"
        ));
    }
    let mut buf = [0u8; ACCOUNT_ADDRESS_LEN];
    let bytes = (n as u64).to_be_bytes();
    buf[ACCOUNT_ADDRESS_LEN - 8..].copy_from_slice(&bytes);
    Ok(buf)
}

fn parse_prelinked_hex(
    hex: &str,
    manifest_path: &Path,
    crate_name: &str,
) -> Result<[u8; ACCOUNT_ADDRESS_LEN], String> {
    if hex.is_empty() {
        return Err(format!(
            "{}: empty prelinked address for '{}'",
            manifest_path.display(),
            crate_name
        ));
    }
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "{}: invalid hex for prelinked dependency '{}'",
            manifest_path.display(),
            crate_name
        ));
    }
    if hex.len() <= 16 {
        let value = u64::from_str_radix(hex, 16)
            .map_err(|e| format!("parse sequential PackageId '{hex}': {e}"))?;
        if value == 0 {
            return Err(format!(
                "{}: dependency '{}' has PackageId 0; use 'self' for a package-local dependency",
                manifest_path.display(),
                crate_name
            ));
        }
        let mut out = [0u8; ACCOUNT_ADDRESS_LEN];
        out[ACCOUNT_ADDRESS_LEN - 8..].copy_from_slice(&value.to_be_bytes());
        return Ok(out);
    }
    Err(format!(
        "{}: dependency '{}' must be a hexadecimal u64 PackageId or a 64-hex address cell",
        manifest_path.display(),
        crate_name
    ))
}

fn parse_object_id_hex(hex: &str) -> Result<[u8; ACCOUNT_ADDRESS_LEN], String> {
    if hex.len() != PUBLISHED_ID_HEX_LEN {
        return Err(format!(
            "expected {PUBLISHED_ID_HEX_LEN} hex chars for ObjectID, got {}",
            hex.len()
        ));
    }
    let mut out = [0u8; ACCOUNT_ADDRESS_LEN];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        out[i] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex nibble: {byte}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_python_build_order_fixtures() {
        let fixtures: toml::Table = include_str!("../tests/dependency_metadata_cases.toml")
            .parse()
            .unwrap();
        for case in fixtures["case"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let parsed = case["manifest"]
                .as_str()
                .unwrap()
                .parse::<toml::Table>()
                .map_err(|error| error.to_string())
                .and_then(|manifest| {
                    parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml"))
                        .map_err(|error| error.to_string())
                });
            if case.get("invalid").and_then(toml::Value::as_bool) == Some(true) {
                assert!(parsed.is_err(), "{name}");
            } else {
                let expected: BTreeSet<String> = case["expected_self"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(parsed.unwrap().internal_self_names(), expected, "{name}");
            }
        }
    }

    fn manifest_with(deps_toml: &str) -> toml::Table {
        let content = format!(
            r#"
[package]
name = "demo"
version = "0.1.0"

[package.metadata.txplane.dependencies]
{deps_toml}
"#
        );
        content.parse().unwrap()
    }

    #[test]
    fn short_string_is_prelinked() {
        let manifest = manifest_with(
            r#"
txplane_runtime = "0x1"
object = "0x2"
"#,
        );
        let parsed =
            parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml")).unwrap();
        let stdlib = parsed.entry("txplane_runtime").unwrap();
        assert_eq!(stdlib.kind, DependencyKind::Prelinked);
        let object = parsed.entry("object").unwrap();
        assert_eq!(object.kind, DependencyKind::Prelinked);
        assert!(parsed.published_object_ids().is_empty());
        assert_eq!(parsed.package_ids().len(), 2);
    }

    #[test]
    fn self_and_published() {
        let manifest = manifest_with(
            r#"
callee_lib = "self"
typed_dep = "0x11000000000000000000000000000000000000000000000000000000000000e0"
"#,
        );
        let parsed =
            parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml")).unwrap();
        assert_eq!(
            parsed.entry("callee_lib").unwrap().kind,
            DependencyKind::SelfModule
        );
        assert_eq!(
            parsed.entry("typed_dep").unwrap().kind,
            DependencyKind::Published
        );
        assert_eq!(parsed.published_object_ids().len(), 1);
    }

    #[test]
    fn sequential_package_id_uses_the_full_u64_range() {
        let manifest = manifest_with(
            r#"
ordinary = "0x10000"
largest = "0xffffffffffffffff"
padded = "0x00000000000000000000000000000000000000000000000000000000000000e0"
"#,
        );
        let parsed =
            parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml")).unwrap();
        assert!(parsed
            .entries
            .iter()
            .all(|entry| entry.kind == DependencyKind::Prelinked));
        assert_eq!(parsed.package_ids().len(), 3);
        assert_eq!(
            &parsed.entry("ordinary").unwrap().address[24..],
            &0x1_0000_u64.to_be_bytes()
        );
        assert_eq!(
            &parsed.entry("largest").unwrap().address[24..],
            &u64::MAX.to_be_bytes()
        );
    }

    #[test]
    fn package_id_zero_requires_an_explicit_self_dependency() {
        let manifest = manifest_with("invalid = \"0x0\"");
        let error =
            parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml")).unwrap_err();
        assert!(error.contains("PackageId 0"), "{error}");
    }

    #[test]
    fn legacy_address_map_is_rejected() {
        let content = r#"
[package]
name = "demo"
version = "0.1.0"

[package.metadata.txplane.dependencies]
txplane_runtime = "0x1"

[package.metadata.address_map]
object = "0x2"
"#;
        let manifest: toml::Table = content.parse().unwrap();
        let error =
            parse_dependency_manifest_from_toml(&manifest, Path::new("Cargo.toml")).unwrap_err();
        assert!(error.contains("address_map is no longer supported"));
        assert!(error.contains("txplane.dependencies"));
    }
}
