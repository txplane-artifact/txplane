//! Optional dependency sharing. Cargo's per-command lock does not protect the
//! clean/side-output/collect transaction, so one namespace lease encloses it all.
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{project::MemberCrate, CargoTarget};

const WRAPPER: &str = "TXPLANE_META_INTERNAL_WRAPPER";
const PRIMARY_DIR: &str = "TXPLANE_META_INTERNAL_PRIMARY_DIR";
const COMPILER: &str = "TXPLANE_META_INTERNAL_COMPILER";

fn is_collect_env(name: &str) -> bool {
    name.starts_with("TXPLANE_RUSTC_")
}

pub(crate) struct SharedTarget {
    pub(crate) target_dir: PathBuf,
    compiler: PathBuf,
    executable: PathBuf,
    // Drop closes the descriptor. On Unix it is inherited by Cargo/compiler so
    // a terminated orchestrator cannot expose a still-running transaction.
    _lease: File,
    _output_lease: File,
}

impl SharedTarget {
    pub(crate) fn acquire(
        base: &Path,
        member: &MemberCrate,
        rustc: &Path,
        cargo: &Path,
        target: &CargoTarget,
        release: bool,
        features: &[String],
    ) -> Result<Self> {
        let preflight = env::var("TXPLANE_BUILD_TOOL_ID").context(
            "--shared-target-dir requires TXPLANE_BUILD_TOOL_ID from toolchain preflight",
        )?;
        if preflight.len() != 64
            || !preflight
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            bail!("TXPLANE_BUILD_TOOL_ID must be a lowercase SHA-256 digest");
        }
        for (key, _) in env::vars_os() {
            let name = key.to_string_lossy();
            if is_collect_env(&name) || name.starts_with("TXPLANE_META_INTERNAL_") {
                bail!("shared metadata collection rejects inherited {name}; collector owns these controls");
            }
        }
        for name in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
            if env::var_os(name).is_some_and(|v| !v.is_empty()) {
                bail!("--shared-target-dir cannot be combined with {name}");
            }
        }
        let compiler = rustc.canonicalize()?;
        let executable = env::current_exe()?.canonicalize()?;
        let workspace = crate::project::find_workspace_manifest(&member.manifest_path)?
            .unwrap_or_else(|| member.manifest_path.clone())
            .canonicalize()?;
        // All shared configurations of this source workspace write the same
        // member out directories. Serialize those writes even across distinct
        // cache roots/features, before taking the identity-specific lease.
        let output_lock_dir = workspace
            .parent()
            .context("workspace directory")?
            .join("target-gen-meta");
        reject_symlink(&output_lock_dir)?;
        fs::create_dir_all(&output_lock_dir)?;
        let output_lock = output_lock_dir.join(".shared-collect.lock");
        reject_symlink(&output_lock)?;
        let output_lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(output_lock)?;
        output_lease
            .lock()
            .context("lock workspace metadata outputs")?;
        inherit_lease(&output_lease)?;
        let mut inputs = BTreeMap::new();
        add_file(&mut inputs, &workspace)?;
        add_file(&mut inputs, &workspace.with_file_name("Cargo.lock"))?;
        // Cargo searches configuration from the invocation directory upwards,
        // then CARGO_HOME. A member-local config intentionally splits namespaces.
        for ancestor in member.manifest_dir.ancestors() {
            for name in [".cargo/config", ".cargo/config.toml"] {
                add_file(&mut inputs, &ancestor.join(name))?;
            }
        }
        if let Some(home) = env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo")))
        {
            for name in ["config", "config.toml"] {
                add_file(&mut inputs, &home.join(name))?;
            }
        }
        if target.json_spec {
            add_file(&mut inputs, Path::new(&target.spec))?;
        }
        let environment: BTreeMap<String, String> = env::vars_os()
            .filter_map(|(key, value)| {
                let key = key.into_string().ok()?;
                let relevant = [
                    "RUST",
                    "CARGO",
                    "GEN_CONTRACT_META_",
                    "TXPLANE_",
                    "CC",
                    "CXX",
                    "AR",
                    "LD",
                    "CFLAGS",
                    "CPPFLAGS",
                    "PKG_CONFIG",
                    "CLANG",
                    "LLVM",
                    "BINDGEN",
                ]
                .iter()
                .any(|prefix| key.starts_with(prefix))
                    || matches!(
                        key.as_str(),
                        "PATH" | "LIBRARY_PATH" | "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH"
                    );
                // Make's linker configuration does not apply to collection;
                // configure() removes it before Cargo and the compiler see it.
                if !relevant
                    || matches!(
                        key.as_str(),
                        "TXPLANE_CARGO_CONFIG" | "CARGO_TARGET_DIR" | "CARGO_MAKEFLAGS"
                    )
                {
                    return None;
                }
                Some((key, value.to_string_lossy().into_owned()))
            })
            .collect();
        let identity = json!({
            "schema": 1, "workspace_manifest": workspace, "inputs": inputs,
            "toolchain_preflight": preflight,
            "rustc": program_identity(&compiler)?, "cargo": program_identity(cargo)?,
            "collector": program_identity(&executable)?,
            "collector_compile_id": env!("TXPLANE_DEPEND_COMPILE_ID"),
            "target": target.spec, "json_target": target.json_spec,
            "release": release, "features": features, "environment": environment,
            "dependency_collect_only": "1", "member_collect_environment": "primary-only-v1",
        });
        let bytes = serde_json::to_vec_pretty(&identity)?;
        let key = digest(&bytes);
        fs::create_dir_all(base).with_context(|| format!("create {}", base.display()))?;
        let base = base.canonicalize()?;
        let lock_path = base.join(format!("{key}.lock"));
        reject_symlink(&lock_path)?;
        let lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        lease.lock().context("lock shared metadata transaction")?;
        inherit_lease(&lease)?;
        let namespace = base.join(&key);
        reject_symlink(&namespace)?;
        fs::create_dir_all(&namespace)?;
        let identity_path = namespace.join("identity.json");
        reject_symlink(&identity_path)?;
        if identity_path.exists() {
            if fs::read(&identity_path)? != bytes {
                bail!("shared metadata cache identity mismatch");
            }
        } else {
            // A crash before this rename leaves no usable identity. A subsequent
            // caller may finish initialization under the same namespace lock.
            let temporary = namespace.join(format!("identity.{}.tmp", std::process::id()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            std::io::Write::write_all(&mut file, &bytes)?;
            file.sync_all()?;
            fs::rename(temporary, &identity_path)?;
        }
        let target_dir = namespace.join("target");
        reject_symlink(&target_dir)?;
        println!("gen_contract_meta: shared-target={}", target_dir.display());
        Ok(Self {
            target_dir,
            compiler,
            executable,
            _lease: lease,
            _output_lease: output_lease,
        })
    }

    pub(crate) fn configure(&self, command: &mut Command, member: &MemberCrate) -> Result<()> {
        command
            .env("RUSTC_WRAPPER", &self.executable)
            .env(WRAPPER, "1")
            .env(PRIMARY_DIR, member.manifest_dir.canonicalize()?)
            .env(COMPILER, &self.compiler)
            .env_remove("TXPLANE_CARGO_CONFIG");
        Ok(())
    }
}

fn add_file(files: &mut BTreeMap<PathBuf, String>, path: &Path) -> Result<()> {
    if path.is_file() {
        files.insert(path.canonicalize()?, digest(&fs::read(path)?));
    }
    Ok(())
}

fn program_identity(path: &Path) -> Result<Value> {
    let path = path.canonicalize()?;
    Ok(json!({ "path": path, "sha256": digest(&fs::read(&path)?) }))
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn reject_symlink(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "shared metadata cache path must not be a symlink: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn inherit_lease(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    // Only the dedicated lease descriptor becomes inheritable; no global
    // subprocess or signal behavior changes.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn inherit_lease(_: &File) -> Result<()> {
    bail!("shared metadata collection currently requires Unix lease inheritance")
}

pub(crate) fn is_compiler_wrapper() -> bool {
    env::var_os(WRAPPER).is_some()
}

// Use Cargo's selected rustc slot and leave configured external compiler
// wrappers intact. Shared targets already have a wrapper which owns isolation.
pub(crate) fn configure_collect_compiler(
    command: &mut Command,
    member: &MemberCrate,
    rustc: &Path,
) -> Result<()> {
    command
        .env("RUSTC", env::current_exe()?)
        .env(WRAPPER, "rustc")
        .env(PRIMARY_DIR, member.manifest_dir.canonicalize()?)
        .env(COMPILER, rustc);
    Ok(())
}

pub(crate) fn run_compiler_wrapper() -> Result<()> {
    let mut arguments = env::args_os().skip(1);
    let expected =
        PathBuf::from(env::var_os(COMPILER).context("missing wrapped compiler identity")?);
    let shared = env::var_os(WRAPPER).as_deref() != Some(std::ffi::OsStr::new("rustc"));
    let compiler = if shared {
        let requested = PathBuf::from(arguments.next().context("missing wrapped compiler")?);
        if requested.canonicalize()? != expected {
            bail!("unexpected wrapped compiler");
        }
        requested
    } else {
        expected
    };
    let arguments: Vec<_> = arguments.collect();
    let selected_dir = PathBuf::from(env::var_os(PRIMARY_DIR).context("missing primary member")?);
    let primary = env::var_os("CARGO_PRIMARY_PACKAGE").is_some()
        && env::var_os("CARGO_MANIFEST_DIR")
            .and_then(|p| PathBuf::from(p).canonicalize().ok())
            .as_ref()
            == Some(&selected_dir)
        && arguments
            .windows(2)
            .any(|a| a[0] == "--crate-name" && !a[1].to_string_lossy().starts_with("build_script_"));
    let mut command = Command::new(&compiler);
    command
        .args(arguments)
        .env("RUSTC", &compiler)
        .env_remove(WRAPPER)
        .env_remove(PRIMARY_DIR)
        .env_remove(COMPILER);
    if primary {
        // ABI/layout prints type paths for metadata even when no diagnostic is
        // emitted. rustc's diagnostic-only shortened paths then trigger an ICE
        // on an otherwise clean build. Keep all Cargo-resolved flags intact.
        command.arg("-Ztrim-diagnostic-paths=no");
    }
    if shared {
        command.env_remove("TXPLANE_CARGO_CONFIG");
        if !primary {
            // Some controls are enabled by their presence, even when set to zero.
            for (key, _) in env::vars_os() {
                if is_collect_env(&key.to_string_lossy()) {
                    command.env_remove(key);
                }
            }
        }
        command.env("TXPLANE_RUSTC_COLLECT_ONLY", "1");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec()).context("execute wrapped compiler")
    }
    #[cfg(not(unix))]
    {
        let status = command.status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}
