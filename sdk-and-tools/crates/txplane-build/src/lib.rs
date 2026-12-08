mod abi;
mod dependencies;
pub mod entry;
pub mod value;
pub mod group;
pub mod output;

pub use abi::is_expanded_move_abi_crate;
pub use dependencies::{
    DependencyEntry, DependencyKind, DependencyManifest, parse_dependency_manifest,
    parse_dependency_manifest_from_toml,
};
pub use txplane_artifact;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Read supported `package.metadata.txplane.*` config from the current crate manifest and emit the
/// corresponding Cargo directives from a `build.rs`.
///
/// Missing optional config is treated as a no-op so one common `build.rs` template can be used by
/// all contract modules.
pub fn emit_build_script_from_manifest() -> Result<(), String> {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").map_err(|e| format!("read CARGO_MANIFEST_DIR: {e}"))?,
    );
    emit_build_script_from_manifest_dir(&manifest_dir)
}

/// Same as [`emit_build_script_from_manifest`], but allows callers to specify the manifest
/// directory explicitly.
pub fn emit_build_script_from_manifest_dir(manifest_dir: impl AsRef<Path>) -> Result<(), String> {
    let manifest_dir = manifest_dir.as_ref();
    let manifest_path = manifest_dir.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest_path.display());

    let manifest = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let parsed: toml::Table = manifest
        .parse()
        .map_err(|e| format!("parse {}: {e}", manifest_path.display()))?;
    let package_name = parsed
        .get("package")
        .and_then(|value| value.get("name"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("missing package.name in {}", manifest_path.display()))?;
    emit_stable_dylib_soname(&package_name.replace('-', "_"));

    if parsed
        .get("package")
        .and_then(|v| v.get("metadata"))
        .and_then(|v| v.get("txplane"))
        .and_then(|v| v.get("native_link"))
        .is_some()
    {
        return Err(format!(
            "[package.metadata.txplane.native_link] is no longer supported in {}; \
             Logical Modules must not contain DT_NEEDED entries; describe future package-local \
             calls with versioned ImportID/GroupExportID/LinkBinding metadata instead",
            manifest_path.display()
        ));
    }

    emit_group_import_map(manifest_dir)?;

    Ok(())
}

/// Discover named `group_call!` sites and expose their canonical ImportIDs to
/// the proc macro that lowers those calls during this crate's compilation.
///
/// ImportIDs are dense and ordered by `(target member, export name)`.  The ABI
/// metadata generator uses the same ordering, so the immediate embedded in the
/// caller ELF and the LinkBinding row derived from `package.abi` cannot drift.
fn emit_group_import_map(manifest_dir: &Path) -> Result<(), String> {
    let sources = group::scan_group_sources(&manifest_dir.join("Cargo.toml"))?;
    for path in &sources.inputs {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let value = group::group_calls(&sources.syntax)?
        .iter()
        .enumerate()
        .map(|(id, call)| format!("{}::{}={id}", call.target_member, call.export_name))
        .collect::<Vec<_>>()
        .join(";");
    println!("cargo:rustc-env=TXPLANE_GROUP_IMPORTS={value}");
    let cargo:toml::Value=toml::from_str(&fs::read_to_string(manifest_dir.join("Cargo.toml")).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    let name=cargo["package"]["name"].as_str().ok_or("package name missing")?;
    let own=group::exports(&sources.syntax,name)?;
    let mut specs=serde_json::Map::new();
    for (id,call) in group::group_calls(&sources.syntax)?.iter().enumerate(){
        let target=group::target_manifest(&manifest_dir.join("Cargo.toml"),&call.target_member)?;
        let target_sources=group::scan_group_sources(&target)?;
        for path in &target_sources.inputs{println!("cargo:rerun-if-changed={}",path.display());}
        let exports=group::exports(&target_sources.syntax,&call.target_member)?;
        let export=exports.into_iter().find(|e|e.name==call.export_name).ok_or_else(||format!("group export {}::{} missing",call.target_member,call.export_name))?;
        specs.insert(format!("{}::{}",call.target_member,call.export_name),serde_json::json!({"import_id":id,"export":export}));
    }
    println!("cargo:rustc-env=TXPLANE_GROUP_SPECS={}",serde_json::json!({"exports":own,"imports":specs}));

    if let Some(table) = entry::entry_table(&sources.syntax)?
        && table.mode == entry::EntryMode::Independent
    {
        let first = table
            .entries
            .iter()
            .find(|entry| entry.id == 0)
            .expect("validated EntryIDs");
        // ELF e_entry is only the member bootstrap identity. External calls
        // use each manifest entry's symbol, not this linker default.
        println!("cargo:rustc-link-arg=-Wl,-e,{}", table.symbol(first));
    }
    Ok(())
}

/// Emit linker args that give a PIC Logical Module a stable ELF `DT_SONAME`.
///
/// The BPA directory and chain loader use this identity to validate each member;
/// it is not permission to create a `DT_NEEDED` edge between members.
pub fn emit_stable_dylib_soname(lib_name: &str) {
    println!("cargo:rustc-link-arg=-Wl,-soname,lib{lib_name}.so");
}
