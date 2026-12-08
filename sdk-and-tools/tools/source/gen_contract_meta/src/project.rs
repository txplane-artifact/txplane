//! Resolve single-crate vs Cargo workspace (umbrella BPA projects).

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct MemberCrate {
    pub manifest_path: PathBuf,
    pub manifest_dir: PathBuf,
    pub package_name: String,
    /// Whether this member opted out of metadata collection. Missing metadata
    /// means enabled; a present table must declare an explicit collect flag.
    pub collect_enabled: bool,
}

#[derive(Debug)]
pub enum Project {
    Single(MemberCrate),
    Workspace {
        root_dir: PathBuf,
        members: Vec<MemberCrate>,
    },
}

pub fn resolve_project(root_dir: &Path, module_filter: &[PathBuf]) -> Result<Project> {
    let manifest_path = root_dir.join("Cargo.toml");
    if !manifest_path.is_file() {
        bail!("no Cargo.toml under {}", root_dir.display());
    }
    let content = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let toml: toml::Value = content
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;

    if toml.get("workspace").is_some() {
        let workspace_root = manifest_path.parent().context("workspace parent")?;
        let members =
            workspace_members_via_metadata(&manifest_path, workspace_root, module_filter, false)?;
        if members.is_empty() {
            bail!(
                "workspace at {} has no enabled TxPlane members to process (check --module filter or collect = false)",
                root_dir.display()
            );
        }
        return Ok(Project::Workspace {
            root_dir: root_dir.to_path_buf(),
            members,
        });
    }

    if toml.get("package").is_some() {
        let member = member_from_manifest(&manifest_path)?;
        return Ok(Project::Single(member));
    }

    bail!(
        "Cargo.toml at {} has neither [workspace] nor [package]",
        manifest_path.display()
    );
}

fn workspace_members_via_metadata(
    workspace_manifest: &Path,
    workspace_root: &Path,
    module_filter: &[PathBuf],
    include_disabled: bool,
) -> Result<Vec<MemberCrate>> {
    let mut command = Command::new("cargo");
    command
        .arg("metadata")
        .arg("--format-version=1")
        .arg("--no-deps")
        .arg("--manifest-path")
        .arg(workspace_manifest);
    if std::env::var_os("GEN_CONTRACT_META_LOCKED").is_some() {
        command.arg("--locked");
    }
    let output = command
        .output()
        .context("failed to run cargo metadata (is cargo installed?)")?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("parse cargo metadata JSON")?;

    let mut members = Vec::new();
    for pkg in json
        .get("packages")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let manifest_path = pkg
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .context("package missing manifest_path")?;
        let path = PathBuf::from(manifest_path);
        if !matches_member_filter(&path, workspace_root, module_filter) {
            continue;
        }
        let member = member_from_manifest(&path)?;
        // An unfiltered workspace scan is allowed to contain helper crates
        // that explicitly opt out.  A filtered `--module` selection is an
        // explicit request, so keep the member and let the collector explain
        // why it cannot be processed.
        if !include_disabled && module_filter.is_empty() && !member.collect_enabled {
            eprintln!(
                "gen_contract_meta: skipping {} (contract metadata collect = false)",
                member.package_name
            );
            continue;
        }
        members.push(member);
    }

    Ok(members)
}

fn matches_member_filter(
    manifest_path: &Path,
    workspace_root: &Path,
    module_filter: &[PathBuf],
) -> bool {
    if module_filter.is_empty() {
        return true;
    }
    let manifest_dir = manifest_path.parent().unwrap_or(Path::new(""));
    for filter in module_filter {
        let candidate = if filter.is_absolute() {
            filter.clone()
        } else {
            workspace_root.join(filter)
        };
        if manifest_dir == candidate.as_path() || manifest_dir.ends_with(filter.as_os_str()) {
            return true;
        }
        if let Some(name) = filter.file_name().and_then(|s| s.to_str()) {
            if manifest_dir.ends_with(name) {
                return true;
            }
        }
    }
    false
}

fn member_from_manifest(manifest_path: &Path) -> Result<MemberCrate> {
    let content = fs::read_to_string(manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let toml: toml::Value = content
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;
    let package = toml
        .get("package")
        .context("Cargo.toml missing [package]")?;
    let package_name = package
        .get("name")
        .and_then(|v| v.as_str())
        .context("[package].name missing")?
        .to_string();
    let collect_enabled = metadata_collect_enabled(&toml, manifest_path)?;
    let manifest_dir = manifest_path
        .parent()
        .context("manifest has no parent")?
        .to_path_buf();
    Ok(MemberCrate {
        manifest_path: manifest_path.to_path_buf(),
        manifest_dir,
        package_name,
        collect_enabled,
    })
}

fn metadata_collect_enabled(toml: &toml::Value, manifest_path: &Path) -> Result<bool> {
    let Some(metadata) = toml
        .get("package")
        .and_then(|value| value.get("metadata"))
        .and_then(toml::Value::as_table)
    else {
        return Ok(true);
    };
    if metadata.contains_key("address_map") {
        bail!(
            "package.metadata.address_map is no longer supported in {}; use [package.metadata.txplane.dependencies] instead",
            manifest_path.display()
        );
    }
    let Some(value) = metadata.get("txplane") else {
        return Ok(true);
    };
    let section = "txplane";
    let table = value.as_table().ok_or_else(|| {
        anyhow::anyhow!(
            "package.metadata.{section} must be a table in {}",
            manifest_path.display()
        )
    })?;
    let Some(value) = table.get("collect") else {
        bail!(
            "package.metadata.{section} must define `collect = true` or `collect = false` in {}; remove the table if no override is needed",
            manifest_path.display()
        );
    };
    value.as_bool().ok_or_else(|| {
        anyhow::anyhow!(
            "package.metadata.{section}.collect must be a boolean in {}",
            manifest_path.display()
        )
    })
}

/// Order workspace members: `metadata.*.dependencies` with value `self` must build first.
pub fn order_members_by_self_deps(members: &[MemberCrate]) -> Result<Vec<MemberCrate>> {
    let by_name: HashMap<String, MemberCrate> = members
        .iter()
        .cloned()
        .map(|m| (m.package_name.clone(), m))
        .collect();

    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    for member in members {
        let mut deps = Vec::new();
        for (key, value) in parse_self_dependency_table(&member.manifest_path)? {
            if value != "self" {
                continue;
            }
            let dep_key = key.replace('-', "_");
            if let Some(dep) = by_name.get(&key).or_else(|| by_name.get(&dep_key)) {
                deps.push(dep.package_name.clone());
            }
        }
        deps.sort();
        deps.dedup();
        graph.insert(member.package_name.clone(), deps);
    }

    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut ordered_names = Vec::new();

    fn visit(
        name: &str,
        graph: &HashMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
        visited: &mut HashSet<String>,
        stack: &mut Vec<String>,
        ordered: &mut Vec<String>,
    ) -> Result<()> {
        if visited.contains(name) {
            return Ok(());
        }
        if visiting.contains(name) {
            let cycle_start = stack.iter().position(|n| n == name).unwrap_or(0);
            let cycle: Vec<_> = stack[cycle_start..]
                .iter()
                .chain([&name.to_string()])
                .cloned()
                .collect();
            bail!(
                "cycle in internal module dependencies: {}",
                cycle.join(" -> ")
            );
        }
        visiting.insert(name.to_string());
        stack.push(name.to_string());
        for dep in graph.get(name).into_iter().flatten() {
            visit(dep, graph, visiting, visited, stack, ordered)?;
        }
        stack.pop();
        visiting.remove(name);
        visited.insert(name.to_string());
        ordered.push(name.to_string());
        Ok(())
    }

    for member in members {
        visit(
            &member.package_name,
            &graph,
            &mut visiting,
            &mut visited,
            &mut Vec::new(),
            &mut ordered_names,
        )?;
    }

    let mut out: Vec<MemberCrate> = Vec::new();
    for name in ordered_names {
        if let Some(member) = by_name.get(&name) {
            out.push(member.clone());
        }
    }
    for member in members {
        if !out.iter().any(|m| m.package_name == member.package_name) {
            out.push(member.clone());
        }
    }
    Ok(out)
}

/// Return a workspace member's deterministic index when collect is invoked
/// directly on that member instead of on the workspace root.
///
/// Module Makefiles commonly collect one member at a time, but the index is a
/// workspace-level property used by the T6 link table.  Preserve the same
/// dependency ordering as workspace collection so a direct member build does
/// not silently assign every member index zero.
pub fn workspace_member_index(member: &MemberCrate) -> Result<Option<u32>> {
    let Some(ordered) = ordered_workspace_members(&member.manifest_path)? else {
        return Ok(None);
    };
    ordered
        .iter()
        .position(|candidate| candidate.package_name == member.package_name)
        .map(|index| u32::try_from(index).context("too many workspace members"))
        .transpose()
}

/// Unfiltered order: both implicit domain identities and domain-local member
/// indices must be identical for umbrella, filtered and per-member builds.
pub fn ordered_workspace_members(manifest_path: &Path) -> Result<Option<Vec<MemberCrate>>> {
    let Some(workspace_manifest) = find_workspace_manifest(manifest_path)? else {
        return Ok(None);
    };
    let workspace_root = workspace_manifest
        .parent()
        .context("workspace manifest has no parent")?;
    // Include disabled members in the index calculation so toggling a helper
    // crate does not renumber the implicit domain claims of other members.
    let members = workspace_members_via_metadata(&workspace_manifest, workspace_root, &[], true)?;
    Ok(Some(order_members_by_self_deps(&members)?))
}

pub(crate) fn find_workspace_manifest(current: &Path) -> Result<Option<PathBuf>> {
    let mut directory = current.parent();
    while let Some(dir) = directory {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            let content = fs::read_to_string(&candidate)
                .with_context(|| format!("read {}", candidate.display()))?;
            let cargo: toml::Value = content
                .parse()
                .with_context(|| format!("parse {}", candidate.display()))?;
            if cargo.get("workspace").is_some() {
                return Ok(Some(candidate));
            }
        }
        directory = dir.parent();
    }
    Ok(None)
}

fn parse_self_dependency_table(manifest_path: &Path) -> Result<HashMap<String, String>> {
    let content = fs::read_to_string(manifest_path)?;
    let toml: toml::Value = content.parse()?;
    let mut out = HashMap::new();
    let metadata = toml.get("package").and_then(|p| p.get("metadata"));
    if let Some(table) = metadata
        .and_then(|m| m.get("txplane"))
        .and_then(|m| m.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        for (k, v) in table {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    Ok(out)
}

pub fn umbrella_out_dir(root_dir: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return if path.is_absolute() {
            path.to_path_buf()
        } else {
            root_dir.join(path)
        };
    }
    if let Ok(content) = fs::read_to_string(root_dir.join("Cargo.toml")) {
        if let Ok(toml) = content.parse::<toml::Value>() {
            let workspace_meta = toml.get("workspace").and_then(|w| w.get("metadata"));
            let out = workspace_meta
                .and_then(|m| m.get("txplane"))
                .and_then(|g| g.get("out"))
                .and_then(|v| v.as_str());
            if let Some(out) = out {
                let p = PathBuf::from(out);
                return if p.is_absolute() { p } else { root_dir.join(p) };
            }
        }
    }
    root_dir.join("out")
}

pub fn bundle_stem(root_dir: &Path) -> String {
    root_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::metadata_collect_enabled;
    use std::path::Path;

    fn package_with_txplane(value: Option<toml::Value>) -> toml::Value {
        let mut package = toml::map::Map::new();
        if let Some(value) = value {
            package.insert("metadata".to_owned(), value);
        }
        toml::Value::Table(toml::map::Map::from_iter([(
            "package".to_owned(),
            toml::Value::Table(package),
        )]))
    }

    #[test]
    fn missing_metadata_defaults_to_collection_enabled() {
        let cargo = package_with_txplane(None);
        assert!(metadata_collect_enabled(&cargo, Path::new("Cargo.toml")).unwrap());
    }

    #[test]
    fn missing_collect_key_requires_an_explicit_collect_choice() {
        let txplane = toml::Value::Table(toml::map::Map::new());
        let cargo = package_with_txplane(Some(toml::Value::Table(toml::map::Map::from_iter([(
            "txplane".to_owned(),
            txplane,
        )]))));
        let error = metadata_collect_enabled(&cargo, Path::new("Cargo.toml"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("must define `collect = true` or `collect = false`"));
    }

    #[test]
    fn address_map_metadata_is_rejected() {
        let address_map = toml::Value::Table(toml::map::Map::from_iter([(
            "txplane-runtime".to_owned(),
            toml::Value::String("0x1".to_owned()),
        )]));
        let cargo = package_with_txplane(Some(toml::Value::Table(toml::map::Map::from_iter([(
            "address_map".to_owned(),
            address_map,
        )]))));
        let error = metadata_collect_enabled(&cargo, Path::new("Cargo.toml"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("address_map is no longer supported"));
        assert!(error.contains("txplane.dependencies"));
    }

    #[test]
    fn collect_false_is_an_explicit_opt_out() {
        let txplane = toml::Value::Table(toml::map::Map::from_iter([(
            "collect".to_owned(),
            toml::Value::Boolean(false),
        )]));
        let cargo = package_with_txplane(Some(toml::Value::Table(toml::map::Map::from_iter([(
            "txplane".to_owned(),
            txplane,
        )]))));
        assert!(!metadata_collect_enabled(&cargo, Path::new("Cargo.toml")).unwrap());
    }
}
