//! Fork-rustc Txplane collect backend (single-crate path).

use anyhow::{bail, Context, Result};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::artifacts::ModuleArtifacts;
use crate::contract_manifest::{embed_contract_manifest, TargetProfile};
use crate::merge::list_module_names;
use crate::project::MemberCrate;
use crate::CargoTarget;

pub struct ToolchainInstallOptions<'a> {
    pub scripts_dir: Option<&'a Path>,
    pub install_parent: &'a Path,
    pub force: bool,
}

pub fn run_collect(
    member: &MemberCrate,
    member_index: u32,
    toolchain: &str,
    install_options: &ToolchainInstallOptions<'_>,
    cargo_target: &CargoTarget,
    target_profile: Option<TargetProfile>,
    release: bool,
    target_dir: Option<PathBuf>,
    features: &[String],
    shared_target_dir: Option<&Path>,
) -> Result<ModuleArtifacts> {
    let (package_name, out_hint, _entry_source, use_default_collect_env) =
        validate_txplane_metadata(&member.manifest_path)?;

    ensure_toolchain(
        toolchain,
        install_options.scripts_dir,
        install_options.install_parent,
        install_options.force,
    )?;

    let rustc_path = resolve_toolchain_rustc(toolchain)?;
    let cargo_path = resolve_cargo_binary(toolchain)?;
    print_toolchain_rustc_version(&rustc_path)?;

    // The guard spans healing, clean, side-output removal, compilation and collection.
    let shared = shared_target_dir
        .map(|base| {
            crate::shared_target::SharedTarget::acquire(
                base,
                member,
                &rustc_path,
                &cargo_path,
                cargo_target,
                release,
                features,
            )
        })
        .transpose()?;
    let cargo_target_dir = shared
        .as_ref()
        .map(|cache| cache.target_dir.clone())
        .unwrap_or_else(|| {
            target_dir.unwrap_or_else(|| member.manifest_dir.join("target-gen-meta"))
        });
    let cleaned = heal_interrupted_host_build_scripts(&cargo_target_dir)?;

    // Collection emits side files that Cargo does not track. Invalidate only
    // this package's compiler outputs, never touch an input (which may be a
    // read-only source file reached through an output workspace symlink).
    let mut clean = Command::new(&cargo_path);
    clean
        .env("RUSTC", &rustc_path)
        .env("RUSTC_BOOTSTRAP", "1")
        .env("TXPLANE_RUSTC_COLLECT_ONLY", "1")
        .env("TXPLANE_RUSTC_LAYOUT_BIN", &package_name)
        .current_dir(&member.manifest_dir);
    if cargo_target.json_spec {
        clean.arg("-Zjson-target-spec");
    }
    clean
        .args(["clean", "--manifest-path"])
        .arg(&member.manifest_path)
        .arg("--target-dir")
        .arg(&cargo_target_dir)
        .arg("--target")
        .arg(&cargo_target.spec)
        .arg("-p")
        .arg(&package_name);
    if release {
        clean.arg("--release");
    }
    if env::var_os("GEN_CONTRACT_META_LOCKED").is_some() {
        clean.arg("--locked");
    }
    if let Some(cache) = &shared {
        cache.configure(&mut clean, member)?;
    }
    let status = clean
        .status()
        .context("failed to clean package metadata outputs")?;
    if !status.success() {
        bail!(
            "cargo clean failed with status {status} for {}",
            member.manifest_path.display()
        );
    }
    // Cargo clean cannot remove the compiler's side files. A previous ABI
    // must not satisfy the collect-only fallback if this invocation fails.
    clear_collect_outputs(&out_hint, &package_name)?;

    println!(
        "gen_contract_meta [txplane]: package={} collect_only=1 toolchain={}",
        package_name, toolchain
    );
    println!("  rustc={}", rustc_path.display());
    println!("  cargo={}", cargo_path.display());
    println!("  target={}", cargo_target.spec);
    if cargo_target.json_spec {
        println!("  json-target-spec=1");
    }
    if use_default_collect_env {
        println!("  metadata: omitted; default collect configuration enabled");
    }

    let mut cmd = Command::new(&cargo_path);
    // `-Zjson-target-spec` must precede the subcommand. `+toolchain` is omitted when RUSTC is
    // set so project `rust-toolchain.toml` cannot override the collect-enabled fork rustc.
    cmd.env("RUSTC", &rustc_path)
        .env("RUSTC_BOOTSTRAP", "1")
        .env("TXPLANE_RUSTC_COLLECT_ONLY", "1")
        .env("TXPLANE_RUSTC_LAYOUT_BIN", &package_name)
        .env("CARGO_TARGET_DIR", &cargo_target_dir)
        .current_dir(&member.manifest_dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // The fork rustc intentionally treats an absent metadata table as
    // "collect off" so normal builds remain zero-cost.  The CLI has already
    // established that this explicitly selected crate is a contract, so
    // provide the collection controls to request the same ABI/layout pipeline
    // without requiring boilerplate in Cargo.toml.
    if use_default_collect_env {
        cmd.env("TXPLANE_RUSTC_TARGET_CRATE", &package_name)
            .env("TXPLANE_RUSTC_ABI_COLLECT", "1")
            .env("TXPLANE_RUSTC_LAYOUT_COLLECT", "1")
            .env("TXPLANE_RUSTC_ABI_OUT", &out_hint)
            .env("TXPLANE_RUSTC_LAYOUT_OUT", &out_hint)
            .env("TXPLANE_RUSTC_ABI_COMPILE", "1")
            .env("TXPLANE_RUSTC_ABI_EMIT_PACKAGE", "1")
            .env("TXPLANE_RUSTC_LAYOUT_EMIT", "1");
    }

    if let Some(cache) = &shared {
        cache.configure(&mut cmd, member)?;
    } else {
        crate::shared_target::configure_collect_compiler(&mut cmd, member, &rustc_path)?;
    }

    if cargo_target.json_spec {
        cmd.arg("-Zjson-target-spec");
    }

    cmd.arg("build")
        .arg("--manifest-path")
        .arg(&member.manifest_path)
        .arg("-p")
        .arg(&package_name);
    if env::var_os("GEN_CONTRACT_META_LOCKED").is_some() {
        cmd.arg("--locked");
    }

    if cleaned > 0 && env::var_os("CARGO_BUILD_JOBS").is_none() {
        eprintln!("gen_contract_meta: using CARGO_BUILD_JOBS=1 after healing interrupted cache");
        cmd.env("CARGO_BUILD_JOBS", "1");
    }

    if release {
        cmd.arg("--release");
    }

    if !features.is_empty() {
        cmd.arg("--features").arg(features.join(","));
    }

    cmd.arg("--target").arg(&cargo_target.spec);
    if target_profile == Some(TargetProfile::StableV1) {
        // Metadata collection must type-check the same Stable handlers as the
        // linked Guest. Legacy BCS wrappers do not describe Stable byte values.
        stable_collect_flags(
            &mut cmd,
            cargo_target,
            env::var_os("CARGO_ENCODED_RUSTFLAGS").as_deref(),
            env::var_os("RUSTFLAGS").as_deref(),
        )?;
    }

    let output = cmd.output().context("failed to spawn cargo")?;
    let cargo_log = {
        let mut s = String::new();
        s.push_str(&String::from_utf8_lossy(&output.stdout));
        s.push_str(&String::from_utf8_lossy(&output.stderr));
        print!("{s}");
        s
    };
    let status = output.status;

    let collect_only_ok =
        print_collect_outputs(&out_hint, &cargo_target_dir, cargo_target, &package_name);

    if !status.success() {
        let build_script_fail =
            cargo_log.contains("build-script-build") && cargo_log.contains("never executed");
        let layout_fail = cargo_log.contains("txplane-layout-collect")
            || cargo_log.contains("layout registry incomplete");
        let compiler_crashed = cargo_log.contains("internal compiler error")
            || cargo_log.contains("the compiler unexpectedly panicked");

        if collect_only_ok && layout_fail && !build_script_fail && !compiler_crashed {
            eprintln!(
                "warning: cargo exited with {status} (layout deps); COLLECT_ONLY goals met: ABI present."
            );
        } else {
            bail!(
                "cargo build failed with status {status} for {}",
                member.manifest_path.display()
            );
        }
    }

    embed_contract_manifest(
        &member.manifest_path,
        &out_hint,
        member_index,
        target_profile,
    )?;
    collect_module_artifacts(&package_name, &out_hint)
}

fn stable_collect_flags(
    command: &mut Command,
    target: &CargoTarget,
    encoded: Option<&std::ffi::OsStr>,
    flags: Option<&std::ffi::OsStr>,
) -> Result<()> {
    const FLAGS: [&str; 2] = [
        "--cfg=txplane_stable_entry",
        "--check-cfg=cfg(txplane_stable_entry)",
    ];
    if let Some(existing) = encoded.or(flags) {
        let separator = if encoded.is_some() { "\x1f" } else { " " };
        let mut combined = existing.to_os_string();
        for flag in FLAGS {
            if !combined.is_empty() {
                combined.push(separator);
            }
            combined.push(flag);
        }
        command.env(
            if encoded.is_some() { "CARGO_ENCODED_RUSTFLAGS" } else { "RUSTFLAGS" },
            combined,
        );
    } else {
        let triple = if target.json_spec {
            Path::new(&target.spec).file_stem().and_then(|name| name.to_str())
                .context("custom collect target has no UTF-8 name")?
        } else {
            &target.spec
        };
        // Cargo merges config arrays; setting RUSTFLAGS here would instead
        // discard existing project target flags.
        command.arg("--config").arg(format!(
            "target.{}.rustflags={}",
            serde_json::to_string(triple)?,
            serde_json::to_string(&FLAGS)?,
        ));
    }
    Ok(())
}

fn clear_collect_outputs(out_dir: &Path, package_name: &str) -> Result<()> {
    for name in [
        "package.abi".to_string(),
        "package.layouts".to_string(),
        format!("{package_name}_struct_layouts.yaml"),
        "modules".to_string(),
    ] {
        let path = out_dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(&path)?,
            Ok(_) => fs::remove_file(&path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn collect_module_artifacts(package_name: &str, out_dir: &Path) -> Result<ModuleArtifacts> {
    let module_names = list_module_names(out_dir)?;
    let layout_yaml = out_dir.join(format!("{}_struct_layouts.yaml", package_name));
    let layout_yaml = if layout_yaml.is_file() {
        Some(layout_yaml)
    } else {
        None
    };
    Ok(ModuleArtifacts {
        package_name: package_name.to_string(),
        out_dir: out_dir.to_path_buf(),
        module_names,
        layout_yaml,
    })
}

fn print_collect_outputs(
    out_hint: &Path,
    cargo_target_dir: &Path,
    cargo_target: &CargoTarget,
    package_name: &str,
) -> bool {
    let abi = out_hint.join("package.abi");
    let ok = abi.is_file();
    if ok {
        println!("  ABI: {}", abi.display());
    }
    let layout = out_hint.join(format!("{}_struct_layouts.yaml", package_name));
    if layout.is_file() {
        println!("  layout: {}", layout.display());
    }
    let triple = if cargo_target.json_spec {
        Path::new(&cargo_target.spec)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("custom")
    } else {
        cargo_target.spec.as_str()
    };
    let bin = cargo_target_dir
        .join(triple)
        .join("release")
        .join(package_name);
    let no_binary = !bin.is_file();
    ok && no_binary
}

fn heal_interrupted_host_build_scripts(cargo_target_dir: &Path) -> Result<usize> {
    let build_root = cargo_target_dir.join("release").join("build");
    if !build_root.is_dir() {
        return Ok(0);
    }

    let mut broken = 0usize;
    for entry in fs::read_dir(&build_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join("build-script-build").is_file() {
            continue;
        }
        let has_dep_info = fs::read_dir(&path)?.any(|e| {
            e.ok()
                .map(|f| f.path().extension().is_some_and(|ext| ext == "d"))
                .unwrap_or(false)
        });
        if has_dep_info {
            broken += 1;
        }
    }
    if broken == 0 {
        return Ok(0);
    }

    eprintln!(
        "gen_contract_meta: detected {broken} incomplete host build-script dir(s); wiping host release/build"
    );
    fs::remove_dir_all(&build_root)?;
    let fp = cargo_target_dir.join("release").join(".fingerprint");
    if fp.is_dir() {
        fs::remove_dir_all(&fp)?;
    }
    let deps = cargo_target_dir.join("release").join("deps");
    if deps.is_dir() {
        fs::remove_dir_all(&deps)?;
    }
    Ok(broken)
}

/// Returns `(package_name, out dir, primary source path,
/// use_default_collect_env)`.
fn validate_txplane_metadata(manifest_path: &Path) -> Result<(String, PathBuf, String, bool)> {
    let content = fs::read_to_string(manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let toml: toml::Value = content
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;

    let package = toml
        .get("package")
        .ok_or_else(|| anyhow::anyhow!("Cargo.toml missing [package]"))?;
    let package_name = package
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Cargo.toml [package].name missing"))?
        .to_string();

    // The TxPlane metadata table is an optional convenience namespace. A
    // crate selected explicitly by the CLI is already known to be a contract,
    // so an absent table means the default configuration rather than an
    // error. An unrelated metadata table still counts as no collect
    // configuration.
    // When a collect table is present, require an explicit true/false value so
    // the Cargo.toml cannot silently mix deployment metadata with an unknown
    // collection policy.
    let metadata = package.get("metadata").and_then(|m| m.as_table());
    if metadata.is_some_and(|table| table.contains_key("address_map")) {
        bail!(
            "package.metadata.address_map is no longer supported in {}; use [package.metadata.txplane.dependencies] instead",
            manifest_path.display()
        );
    }
    let (metadata_section, collect_meta, use_default_collect_env) = match metadata {
        Some(metadata) if metadata.contains_key("txplane") => {
            let value = metadata.get("txplane").expect("checked above");
            let table = value.as_table().cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "package.metadata.txplane must be a table in {}",
                    manifest_path.display()
                )
            })?;
            ("txplane", table, false)
        }
        _ => ("txplane", toml::map::Map::new(), true),
    };

    if !use_default_collect_env && !collect_meta.contains_key("collect") {
        bail!(
            "package.metadata.{metadata_section} must define `collect = true` or `collect = false` in {}; remove the table if no override is needed",
            manifest_path.display()
        );
    }
    if let Some(v) = collect_meta.get("collect") {
        let on = v.as_bool().ok_or_else(|| {
            anyhow::anyhow!("package.metadata.{metadata_section}.collect must be a boolean")
        })?;
        if !on {
            bail!(
                "TxPlane metadata collection is disabled for {} ({metadata_section}); remove `collect = false` or select a different module",
                manifest_path.display()
            );
        }
    }

    let manifest_dir = manifest_path.parent().context("manifest has no parent")?;
    let out_dir = match collect_meta.get("out") {
        None => manifest_dir.join("out"),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                anyhow::anyhow!("package.metadata.{metadata_section}.out must be a string")
            })?;
            let p = PathBuf::from(s);
            if p.is_absolute() {
                p
            } else {
                manifest_dir.join(p)
            }
        }
    };

    let entry_source = primary_source_path(&toml, &package_name)?;
    Ok((package_name, out_dir, entry_source, use_default_collect_env))
}

pub(crate) fn primary_source_path(toml: &toml::Value, package_name: &str) -> Result<String> {
    if let Some(bins) = toml.get("bin").and_then(|v| v.as_array()) {
        for bin in bins {
            if bin.get("name").and_then(|v| v.as_str()) == Some(package_name) {
                if let Some(path) = bin.get("path").and_then(|v| v.as_str()) {
                    return Ok(path.to_string());
                }
            }
        }
        if let Some(path) = bins
            .first()
            .and_then(|b| b.get("path"))
            .and_then(|v| v.as_str())
        {
            return Ok(path.to_string());
        }
    }
    if let Some(lib) = toml.get("lib").and_then(|v| v.as_table()) {
        if let Some(path) = lib.get("path").and_then(|v| v.as_str()) {
            return Ok(path.to_string());
        }
    }
    Ok("src/lib.rs".to_string())
}

pub fn check_toolchain(
    name: &str,
    scripts_dir: Option<&Path>,
    install_parent: &Path,
    force: bool,
) -> Result<()> {
    ensure_toolchain(name, scripts_dir, install_parent, force)?;
    if env::var_os("GEN_CONTRACT_META_RUSTC").is_some() {
        probe_selected_program("rustc", &resolve_toolchain_rustc(name)?)?;
    } else {
        println!("gen_contract_meta: rustc +{name} check passed");
    }
    if env::var_os("GEN_CONTRACT_META_CARGO").is_some() {
        probe_selected_program("cargo", &resolve_cargo_binary(name)?)?;
    }
    Ok(())
}

fn probe_selected_program(program: &str, path: &Path) -> Result<()> {
    let output = Command::new(path)
        .arg("-vV")
        .output()
        .with_context(|| format!("probe {program} at {}", path.display()))?;
    let version = String::from_utf8_lossy(&output.stdout);
    let first_line = version.lines().next().unwrap_or("");
    if !output.status.success() || first_line.split_whitespace().next() != Some(program) {
        bail!(
            "{} -vV did not report a working {program}: {first_line} {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    println!("  {first_line} ({})", path.display());
    Ok(())
}

fn ensure_toolchain(
    name: &str,
    scripts_dir: Option<&Path>,
    install_parent: &Path,
    force: bool,
) -> Result<()> {
    if env::var_os("GEN_CONTRACT_META_RUSTC").is_some() {
        return Ok(());
    }

    match verify_toolchain(name)? {
        ToolchainCheck::Available => return Ok(()),
        ToolchainCheck::Unavailable(detail) => {
            if env::var_os("GEN_CONTRACT_META_NO_INSTALL").is_some() {
                bail!("automatic toolchain installation is disabled: {name}: {detail}; install the approved toolchain explicitly before acceptance");
            }
            eprintln!("gen_contract_meta: rustc +{name} is unavailable: {detail}");
        }
    }

    install_toolchain(name, scripts_dir, install_parent, force)?;
    match verify_toolchain(name)? {
        ToolchainCheck::Available => Ok(()),
        ToolchainCheck::Unavailable(detail) => {
            bail!("rustc +{name} is still unavailable after installation: {detail}")
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ToolchainCheck {
    Available,
    Unavailable(String),
}

fn verify_toolchain(name: &str) -> Result<ToolchainCheck> {
    let output = Command::new("rustup")
        .args(["run", name, "rustc", "-vV"])
        .output()
        .context("failed to run rustup; install rustup before using gen_contract_meta")?;
    if output.status.success() {
        return Ok(ToolchainCheck::Available);
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    Ok(ToolchainCheck::Unavailable(if detail.is_empty() {
        format!("rustup exited with {}", output.status)
    } else {
        detail.to_string()
    }))
}

fn install_toolchain(
    name: &str,
    scripts_dir: Option<&Path>,
    install_parent: &Path,
    force: bool,
) -> Result<()> {
    let installer = resolve_toolchain_installer(scripts_dir)?;

    println!(
        "gen_contract_meta: installing rustup toolchain `{name}` with {}",
        installer.display()
    );
    println!("  install parent={}", install_parent.display());

    let mut command = Command::new(&installer);
    command
        .arg("--channel")
        .arg(name)
        .arg("--install-parent")
        .arg(install_parent)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(tarball) = env::var_os("GEN_CONTRACT_META_TOOLCHAIN_TARBALL") {
        command.arg("--tarball").arg(tarball);
    }
    if force {
        command.arg("--force");
    }

    let status = command
        .status()
        .with_context(|| format!("failed to run toolchain installer {}", installer.display()))?;
    if !status.success() {
        bail!(
            "toolchain installer {} failed with status {status} (install parent: {})",
            installer.display(),
            install_parent.display()
        );
    }
    Ok(())
}

fn resolve_toolchain_installer(scripts_dir_override: Option<&Path>) -> Result<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest_path = manifest_dir.join("Cargo.toml");

    if let Some(scripts_dir) = scripts_dir_override {
        let scripts_dir = if scripts_dir.is_absolute() {
            scripts_dir.to_path_buf()
        } else {
            env::current_dir()
                .context("resolve current directory for --scripts-dir")?
                .join(scripts_dir)
        };
        return installer_from_configured_path(&scripts_dir, "--scripts-dir");
    }

    let manifest_text = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let manifest: toml::Value = manifest_text
        .parse()
        .with_context(|| format!("parse {}", manifest_path.display()))?;
    let configured = manifest
        .get("package")
        .and_then(|value| value.get("metadata"))
        .and_then(|value| value.get("gen_contract_meta"))
        .and_then(|value| value.get("scripts_dir"))
        .and_then(toml::Value::as_str)
        .with_context(|| {
            format!(
                "{} must configure `[package.metadata.gen_contract_meta] scripts_dir = \"...\"`",
                manifest_path.display()
            )
        })?;

    let configured = Path::new(configured);
    let configured = if configured.is_absolute() {
        configured.to_path_buf()
    } else {
        manifest_dir.join(configured)
    };
    installer_from_configured_path(
        &configured,
        &format!("{} scripts_dir", manifest_path.display()),
    )
}

fn installer_from_configured_path(configured_path: &Path, source: &str) -> Result<PathBuf> {
    let installer = if configured_path
        .file_name()
        .is_some_and(|name| name == std::ffi::OsStr::new("install_stage1_toolchain.sh"))
    {
        configured_path.to_path_buf()
    } else {
        configured_path.join("install_stage1_toolchain.sh")
    };
    if !installer.is_file() {
        bail!(
            "toolchain installer not found: {} (configured by {source})",
            installer.display()
        );
    }
    Ok(installer)
}

/// Cargo that supports `-Zjson-target-spec` (1.96+). Fork toolchains often ship only `rustc`;
/// use `GEN_CONTRACT_META_CARGO` to point at a matching bootstrap `cargo` when `rustup which` fails.
fn resolve_cargo_binary(toolchain: &str) -> Result<PathBuf> {
    if let Ok(path) = env::var("GEN_CONTRACT_META_CARGO") {
        let p = std::path::absolute(path)?;
        if p.is_file() {
            return Ok(p);
        }
        bail!("GEN_CONTRACT_META_CARGO not found: {}", p.display());
    }

    let output = Command::new("rustup")
        .args(["which", "cargo", "--toolchain", toolchain])
        .output()
        .context("failed to run rustup which cargo")?;
    if output.status.success() {
        let path_str = String::from_utf8_lossy(&output.stdout);
        let path = path_str.trim();
        if !path.is_empty() {
            return Ok(PathBuf::from(path));
        }
    }

    bail!(
        "no Cargo for toolchain `{toolchain}`; PATH fallback is disabled. \
         Set GEN_CONTRACT_META_CARGO to the approved matching Cargo binary"
    )
}

fn resolve_toolchain_rustc(toolchain: &str) -> Result<PathBuf> {
    if let Ok(path) = env::var("GEN_CONTRACT_META_RUSTC") {
        let p = std::path::absolute(path)?;
        if p.is_file() {
            return Ok(p);
        }
        bail!("GEN_CONTRACT_META_RUSTC not found: {}", p.display());
    }

    let output = Command::new("rustup")
        .args(["which", "rustc", "--toolchain", toolchain])
        .output()
        .context("failed to run rustup which rustc")?;
    if !output.status.success() {
        bail!(
            "rustup which rustc --toolchain {toolchain} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let path_str = String::from_utf8_lossy(&output.stdout);
    let path = path_str.trim();
    if path.is_empty() {
        bail!("rustup which rustc --toolchain {toolchain} returned empty path");
    }
    Ok(PathBuf::from(path))
}

fn print_toolchain_rustc_version(rustc: &Path) -> Result<()> {
    let output = Command::new(rustc)
        .arg("-vV")
        .output()
        .with_context(|| format!("failed to run {} -vV", rustc.display()))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text
        .lines()
        .find(|l| l.starts_with("rustc "))
        .unwrap_or("rustc (version unknown)");
    println!("  {version}");
    if !output.status.success() {
        bail!(
            "{} -vV failed: {}",
            rustc.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn stable_collection_preserves_flags_and_selects_the_actual_target() {
        for (spec, json_spec, triple) in [
            ("riscv32im-unknown-none-elf", false, "riscv32im-unknown-none-elf"),
            ("/tmp/custom-guest.json", true, "custom-guest"),
        ] {
            let target = CargoTarget { spec: spec.into(), json_spec };
            let mut cmd = Command::new("cargo");
            stable_collect_flags(&mut cmd, &target, None, None).unwrap();
            let args: Vec<_> = cmd.get_args().collect();
            assert_eq!(args[0], "--config");
            let config: toml::Value = args[1].to_str().unwrap().parse().unwrap();
            assert_eq!(config["target"][triple]["rustflags"][0].as_str(), Some("--cfg=txplane_stable_entry"));
            assert_eq!(cmd.get_envs().count(), 0);
            for encoded in [false, true] {
                let original = std::ffi::OsStr::new("-Copt-level=2");
                let mut cmd = Command::new("cargo");
                stable_collect_flags(&mut cmd, &target, encoded.then_some(original), Some(original)).unwrap();
                assert_eq!(cmd.get_args().count(), 0);
                let env: Vec<_> = cmd.get_envs().collect();
                assert_eq!(env.len(), 1);
                assert_eq!(env[0].0, if encoded { "CARGO_ENCODED_RUSTFLAGS" } else { "RUSTFLAGS" });
                let separator = if encoded { "\x1f" } else { " " };
                assert_eq!(env[0].1.unwrap().to_str().unwrap(), format!("-Copt-level=2{separator}--cfg=txplane_stable_entry{separator}--check-cfg=cfg(txplane_stable_entry)"));
            }
        }
    }

    fn test_manifest(name: &str, txplane: &str) -> (PathBuf, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "gen_contract_meta_collect_{}_{}_{nonce}",
            std::process::id(),
            name
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let manifest = root.join("Cargo.toml");
        fs::write(
            &manifest,
            format!("[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n{txplane}"),
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn boot() {}\n").unwrap();
        (root, manifest)
    }

    #[test]
    fn missing_txplane_table_uses_default_collect_configuration() {
        let (root, manifest) = test_manifest("missing", "");
        let (package, out, source, use_default_env) = validate_txplane_metadata(&manifest).unwrap();
        assert_eq!(package, "demo");
        assert_eq!(out, root.join("out"));
        assert_eq!(source, "src/lib.rs");
        assert!(use_default_env);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recollection_discards_old_metadata_and_preserves_the_linked_elf() {
        let (root, _) = test_manifest("stale-outputs", "");
        let out = root.join("out");
        fs::create_dir_all(out.join("modules")).unwrap();
        for name in [
            "package.abi",
            "package.layouts",
            "demo_struct_layouts.yaml",
            "modules/old",
            "demo.so",
        ] {
            fs::write(out.join(name), b"old artifact").unwrap();
        }
        clear_collect_outputs(&out, "demo").unwrap();
        clear_collect_outputs(&out, "demo").unwrap();
        assert_eq!(fs::read(out.join("demo.so")).unwrap(), b"old artifact");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_txplane_table_requires_an_explicit_collect_choice() {
        let (root, manifest) = test_manifest("empty", "[package.metadata.txplane]\n");
        let error = validate_txplane_metadata(&manifest)
            .unwrap_err()
            .to_string();
        assert!(error.contains("must define `collect = true` or `collect = false`"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn address_map_metadata_is_rejected() {
        let (root, manifest) = test_manifest(
            "address_map",
            "[package.metadata.address_map]\ntxplane-runtime = \"0x1\"\n",
        );
        let error = validate_txplane_metadata(&manifest)
            .unwrap_err()
            .to_string();
        assert!(error.contains("address_map is no longer supported"));
        assert!(error.contains("txplane.dependencies"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn collect_false_reports_an_explicit_opt_out() {
        let (root, manifest) =
            test_manifest("disabled", "[package.metadata.txplane]\ncollect = false\n");
        let error = validate_txplane_metadata(&manifest)
            .unwrap_err()
            .to_string();
        assert!(error.contains("metadata collection is disabled"));
        assert!(error.contains("collect = false"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn resolves_installer_from_package_metadata() {
        let installer = resolve_toolchain_installer(None).unwrap();
        assert_eq!(
            installer.file_name().unwrap(),
            "install_stage1_toolchain.sh"
        );
        assert!(installer.is_file());
    }
}
