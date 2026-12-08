//! Validate member outputs, deduplicate equal content and publish one owned file set.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use txplane_build::output::OutputTransaction;

use crate::artifacts::ModuleArtifacts;

const OWNERSHIP_FILE: &str = ".gen-contract-meta-merge.json";

pub fn merge_workspace_outputs(
    umbrella_out: &Path,
    bundle_stem: &str,
    members: &[ModuleArtifacts],
) -> Result<()> {
    let mut merged_abi: Vec<Value> = Vec::new();
    let mut seen_abi: HashMap<String, (usize, PathBuf)> = HashMap::new();
    let mut fragments: BTreeMap<String, (Vec<u8>, PathBuf)> = BTreeMap::new();
    let mut layout = serde_yaml::Mapping::new();
    let mut layout_sources = HashMap::new();

    // Validate the complete input set before touching any published file.
    for member in members {
        let abi_path = member.out_dir.join("package.abi");
        let bytes = fs::read(&abi_path).with_context(|| format!("read {}", abi_path.display()))?;
        let items: Vec<Value> = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse JSON module array {}", abi_path.display()))?;
        for item in items {
            let name = json_move_module_name(&item)
                .with_context(|| format!("invalid module identity in {}", abi_path.display()))?;
            if let Some((index, first)) = seen_abi.get(&name) {
                if merged_abi[*index] != item {
                    bail!(
                        "conflicting ABI module `{name}`: {} and {}",
                        first.display(),
                        abi_path.display()
                    );
                }
            } else {
                seen_abi.insert(name, (merged_abi.len(), abi_path.clone()));
                merged_abi.push(item);
            }
        }
        let modules_dir = member.out_dir.join("modules");
        if modules_dir.is_dir() {
            let mut entries = fs::read_dir(&modules_dir)?.collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().into_string().map_err(|_| {
                    anyhow::anyhow!("non-UTF-8 module filename in {}", modules_dir.display())
                })?;
                let path = entry.path();
                let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                if let Some((previous, first)) = fragments.get(&name) {
                    if previous != &bytes {
                        bail!(
                            "conflicting module fragment `{name}`: {} and {}",
                            first.display(),
                            path.display()
                        );
                    }
                } else {
                    fragments.insert(name, (bytes, path));
                }
            }
        }
        if let Some(path) = &member.layout_yaml {
            let value: serde_yaml::Value = serde_yaml::from_slice(&fs::read(path)?)
                .with_context(|| format!("parse {}", path.display()))?;
            let serde_yaml::Value::Mapping(map) = value else {
                bail!("layout must be a YAML mapping: {}", path.display());
            };
            for (key, value) in map {
                if let Some(previous) = layout.get(&key) {
                    if previous != &value {
                        let first: &PathBuf = &layout_sources[&key];
                        bail!(
                            "conflicting layout key {key:?}: {} and {}",
                            first.display(),
                            path.display()
                        );
                    }
                } else {
                    layout_sources.insert(key.clone(), path.clone());
                    layout.insert(key, value);
                }
            }
        }
    }
    if merged_abi.is_empty() {
        bail!("no JSON modules found in member out/package.abi files");
    }

    let layout_name = format!("{bundle_stem}_struct_layouts.yaml");
    let mut owned = BTreeSet::from([PathBuf::from("package.abi")]);
    owned.extend(fragments.keys().map(|name| Path::new("modules").join(name)));
    if !layout.is_empty() {
        owned.insert(PathBuf::from(&layout_name));
    }
    for path in &owned {
        validate_owned_name(path)?;
    }
    let previous = previous_owned_files(umbrella_out, &layout_name)?;
    let transaction = OutputTransaction::new(umbrella_out)?;
    {
        let mut writer = BufWriter::new(transaction.create(Path::new("package.abi"))?);
        serde_json::to_writer(&mut writer, &merged_abi).context("serialize merged package.abi")?;
        writer.flush()?;
    }
    for (name, (bytes, _)) in fragments {
        transaction
            .create(&Path::new("modules").join(name))?
            .write_all(&bytes)?;
    }
    if !layout.is_empty() {
        let mut writer = BufWriter::new(transaction.create(Path::new(&layout_name))?);
        serde_yaml::to_writer(&mut writer, &layout)?;
        writer.flush()?;
    }
    {
        let mut writer = BufWriter::new(transaction.create(Path::new(OWNERSHIP_FILE))?);
        serde_json::to_writer(&mut writer, &owned)?;
        writer.flush()?;
    }
    let mut changed = owned.union(&previous).cloned().collect::<Vec<_>>();
    changed.push(PathBuf::from(OWNERSHIP_FILE));
    transaction
        .publish(&changed)
        .context("publish merged metadata")?;
    println!(
        "gen_contract_meta: merged JSON package.abi ({} module(s)) → {}",
        merged_abi.len(),
        umbrella_out.join("package.abi").display()
    );
    Ok(())
}

fn validate_owned_name(path: &Path) -> Result<()> {
    let parts = path.components().collect::<Vec<_>>();
    let valid = match parts.as_slice() {
        [Component::Normal(name)] => {
            *name == "package.abi"
                || name
                    .to_str()
                    .is_some_and(|name| name.ends_with("_struct_layouts.yaml"))
        }
        [Component::Normal(directory), Component::Normal(_)] => *directory == "modules",
        _ => false,
    };
    if !valid {
        bail!("invalid owned metadata filename: {}", path.display());
    }
    Ok(())
}

fn previous_owned_files(out: &Path, layout_name: &str) -> Result<BTreeSet<PathBuf>> {
    let manifest = out.join(OWNERSHIP_FILE);
    let owned: BTreeSet<PathBuf> = match fs::read(&manifest) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).context("parse merged output ownership manifest")?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Adopt legacy outputs conservatively. Unknown files are never ours
            // to delete; old ABI identities identify legacy module fragments.
            let mut legacy = BTreeSet::new();
            if out.join("package.abi").is_file() {
                let modules: Vec<Value> =
                    serde_json::from_slice(&fs::read(out.join("package.abi"))?)
                        .context("read previous merged package.abi")?;
                legacy.insert(PathBuf::from("package.abi"));
                for name in modules.iter().filter_map(json_move_module_name) {
                    legacy.insert(Path::new("modules").join(name));
                }
            }
            if out.join(layout_name).is_file() {
                legacy.insert(PathBuf::from(layout_name));
            }
            legacy
        }
        Err(error) => return Err(error.into()),
    };
    for path in &owned {
        validate_owned_name(path)?;
    }
    Ok(owned)
}

/// Move module name from rustc JSON, without CompiledModule deserialization.
pub fn json_move_module_name(obj: &Value) -> Option<String> {
    let self_idx = usize::try_from(obj.get("self_module_handle_idx")?.as_u64()?).ok()?;
    let handles = obj.get("module_handles")?.as_array()?;
    let name_idx = usize::try_from(handles.get(self_idx)?.get("name")?.as_u64()?).ok()?;
    obj.get("identifiers")?
        .as_array()?
        .get(name_idx)?
        .as_str()
        .map(str::to_string)
}

pub fn list_module_names(out_dir: &Path) -> Result<Vec<String>> {
    let modules_dir = out_dir.join("modules");
    let mut names = Vec::new();
    if !modules_dir.is_dir() {
        return Ok(names);
    }
    for entry in fs::read_dir(&modules_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            names.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::ModuleArtifacts;
    use serde_json::json;

    fn test_root(label: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("meta_merge_{label}_{}_{nonce}", std::process::id()))
    }

    #[test]
    fn conflicting_abi_fragments_and_layouts_leave_previous_output_untouched() {
        for kind in ["ABI", "fragment", "layout"] {
            let root = test_root(kind);
            let mut a = write_member(&root, "a", &["shared"]);
            let mut b = write_member(&root, "b", &["shared"]);
            for member in [&mut a, &mut b] {
                let path = member.out_dir.join("layout.yaml");
                fs::write(&path, "shared: {size: 8}\n").unwrap();
                member.layout_yaml = Some(path);
            }
            let out = root.join("out");
            merge_workspace_outputs(&out, "bundle", &[a.clone()]).unwrap();
            let before = fs::read(out.join("package.abi")).unwrap();
            match kind {
                "ABI" => {
                    let mut value = fake_module("shared");
                    value["version"] = json!(2);
                    fs::write(
                        b.out_dir.join("package.abi"),
                        serde_json::to_vec(&vec![value]).unwrap(),
                    )
                    .unwrap();
                }
                "fragment" => fs::write(b.out_dir.join("modules/shared"), b"different").unwrap(),
                _ => fs::write(b.layout_yaml.as_ref().unwrap(), "shared: {size: 16}\n").unwrap(),
            }
            let error = merge_workspace_outputs(&out, "bundle", &[a, b]).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("conflict"), "{message}");
            assert!(
                message.contains("a/out") && message.contains("b/out"),
                "{message}"
            );
            assert_eq!(fs::read(out.join("package.abi")).unwrap(), before);
            assert_eq!(fs::read(out.join("modules/shared")).unwrap(), b"shared");
            assert_eq!(
                fs::read_to_string(out.join("bundle_struct_layouts.yaml")).unwrap(),
                "shared:\n  size: 8\n"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn recollection_removes_owned_files_and_preserves_unrelated_outputs() {
        let root = test_root("stale");
        let mut a = write_member(&root, "a", &["old"]);
        let layout = a.out_dir.join("layout.yaml");
        fs::write(&layout, "old: {size: 8}\n").unwrap();
        a.layout_yaml = Some(layout);
        let out = root.join("out");
        merge_workspace_outputs(&out, "first", &[a]).unwrap();
        fs::write(out.join("keep.so"), b"elf").unwrap();
        fs::write(out.join("modules/notes.txt"), b"notes").unwrap();
        let b = write_member(&root, "b", &["new"]);
        merge_workspace_outputs(&out, "second", &[b]).unwrap();
        assert!(!out.join("modules/old").exists());
        assert!(!out.join("first_struct_layouts.yaml").exists());
        assert_eq!(fs::read(out.join("keep.so")).unwrap(), b"elf");
        assert_eq!(fs::read(out.join("modules/notes.txt")).unwrap(), b"notes");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_input_does_not_publish_fragments_or_abi() {
        let root = test_root("failed");
        let out = root.join("out");
        let a = write_member(&root, "a", &["old"]);
        merge_workspace_outputs(&out, "bundle", &[a]).unwrap();
        let before = fs::read(out.join("package.abi")).unwrap();
        let mut b = write_member(&root, "b", &["new"]);
        let layout = b.out_dir.join("bad.yaml");
        fs::write(&layout, "[invalid yaml").unwrap();
        b.layout_yaml = Some(layout);
        assert!(merge_workspace_outputs(&out, "bundle", &[b.clone()]).is_err());
        assert_eq!(fs::read(out.join("package.abi")).unwrap(), before);
        assert!(!out.join("modules/new").exists());
        fs::write(b.out_dir.join("package.abi"), b"invalid json").unwrap();
        assert!(merge_workspace_outputs(&out, "bundle", &[b]).is_err());
        assert!(!out.join("modules/new").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn equal_layouts_merge_and_legacy_outputs_are_adopted_conservatively() {
        let root = test_root("legacy");
        let mut a = write_member(&root, "a", &["shared"]);
        let mut b = write_member(&root, "b", &["shared"]);
        for (member, text) in [
            (&mut a, "shared: {size: 8}\n"),
            (&mut b, "shared:\n  size: 8\n"),
        ] {
            let path = member.out_dir.join("layout.yaml");
            fs::write(&path, text).unwrap();
            member.layout_yaml = Some(path);
        }
        let legacy = write_member(&root, "legacy", &["old"]);
        fs::write(legacy.out_dir.join("modules/unrelated"), b"keep").unwrap();
        merge_workspace_outputs(&legacy.out_dir, "bundle", &[a, b]).unwrap();
        assert!(!legacy.out_dir.join("modules/old").exists());
        assert_eq!(
            fs::read(legacy.out_dir.join("modules/unrelated")).unwrap(),
            b"keep"
        );
        let abi: Vec<Value> =
            serde_json::from_slice(&fs::read(legacy.out_dir.join("package.abi")).unwrap()).unwrap();
        assert_eq!(abi, [fake_module("shared")]);
        let layout: serde_yaml::Mapping = serde_yaml::from_slice(
            &fs::read(legacy.out_dir.join("bundle_struct_layouts.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(layout.len(), 1);
        assert!(legacy.out_dir.join(OWNERSHIP_FILE).is_file());
        fs::remove_dir_all(root).unwrap();
    }

    fn fake_module(name: &str) -> Value {
        json!({
            "self_module_handle_idx": 0,
            "module_handles": [{ "address": 0, "name": 0 }],
            "identifiers": [name]
        })
    }

    fn write_member(root: &std::path::Path, pkg: &str, modules: &[&str]) -> ModuleArtifacts {
        let out_dir = root.join(pkg).join("out");
        let modules_dir = out_dir.join("modules");
        fs::create_dir_all(&modules_dir).unwrap();
        let abi: Vec<Value> = modules.iter().copied().map(fake_module).collect();
        fs::write(
            out_dir.join("package.abi"),
            serde_json::to_string_pretty(&abi).unwrap(),
        )
        .unwrap();
        for name in modules {
            fs::write(modules_dir.join(name), name.as_bytes()).unwrap();
        }
        ModuleArtifacts {
            package_name: pkg.to_string(),
            out_dir,
            module_names: modules.iter().map(|s| (*s).to_string()).collect(),
            layout_yaml: None,
        }
    }

    #[test]
    fn json_module_name_follows_handle_indices() {
        let obj = json!({
            "self_module_handle_idx": 0,
            "module_handles": [{ "address": 0, "name": 0 }],
            "identifiers": ["address", "bcs"]
        });
        assert_eq!(json_move_module_name(&obj).as_deref(), Some("address"));
    }

    #[test]
    fn merge_workspace_json_arrays_dedups_and_copies_modules() {
        let root =
            std::env::temp_dir().join(format!("gen_contract_meta_merge_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let a = write_member(&root, "crate_a", &["address", "coin"]);
        let b = write_member(&root, "crate_b", &["coin", "object"]);
        let umbrella = root.join("umbrella");

        merge_workspace_outputs(&umbrella, "bundle", &[a, b]).unwrap();

        let merged: Vec<Value> =
            serde_json::from_slice(&fs::read(umbrella.join("package.abi")).unwrap()).unwrap();
        assert_eq!(merged.len(), 3);
        let names: Vec<_> = merged.iter().filter_map(json_move_module_name).collect();
        assert_eq!(names, vec!["address", "coin", "object"]);

        let mut copied = list_module_names(&umbrella).unwrap();
        copied.sort();
        assert_eq!(copied, vec!["address", "coin", "object"]);
        assert_eq!(
            fs::read(umbrella.join("modules").join("coin")).unwrap(),
            b"coin"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
