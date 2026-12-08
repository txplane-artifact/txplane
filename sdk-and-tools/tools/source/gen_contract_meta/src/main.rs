//! `gen_contract_meta` — fork rustc ABI/layout collect (single crate or BPA workspace).

mod artifacts;
mod collect;
mod contract_manifest;
mod merge;
mod project;
mod shared_target;

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use std::path::{Path, PathBuf};

use artifacts::ModuleArtifacts;
use contract_manifest::TargetProfile;
use project::{
    bundle_stem, order_members_by_self_deps, resolve_project, umbrella_out_dir, Project,
};

const DEFAULT_TOOLCHAIN: &str = "rustc_contract_meta";
const DEFAULT_BUILD_TARGET: &str = "riscv32im-unknown-none-elf";
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (depend_compile_id: ",
    env!("TXPLANE_DEPEND_COMPILE_ID"),
    ")"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Des {
    Both,
    Abi,
    Layout,
}

#[derive(Parser, Debug)]
#[command(name = "gen_contract_meta")]
#[command(version = VERSION)]
#[command(disable_version_flag = false)]
#[command(
    about = "Generate contract ABI and layout via fork rustc collect (optional [package.metadata.txplane])",
    after_help = "Single crate: --dir <crate>; missing TxPlane metadata uses the default collect configuration.\n\
                  Umbrella BPA workspace: --dir <workspace root>; each enabled member runs collect, then JSON-merges package.abi.\n\
                  Ensures the Txplane collect toolchain is available (default: rustc_contract_meta)."
)]
struct Args {
    /// Project root: single crate or Cargo workspace (e.g. txplane_market_front).
    #[arg(long = "dir", value_name = "DIR", required_unless_present = "check")]
    dir: Option<PathBuf>,

    /// Check the toolchain, install it when unavailable, then verify it again.
    #[arg(long)]
    check: bool,

    /// Override the installer script directory or full script path.
    #[arg(long = "scripts-dir", value_name = "DIR")]
    scripts_dir: Option<PathBuf>,

    /// Parent directory for the installed stage1 toolchain.
    #[arg(
        long = "install-parent",
        value_name = "DIR",
        default_value_os_t = default_install_parent()
    )]
    install_parent: PathBuf,

    /// Replace an existing stage1 installation without prompting.
    #[arg(long)]
    force: bool,

    /// Workspace member filter (e.g. modules/market_front).
    #[arg(long = "module", value_name = "PATH")]
    modules: Vec<PathBuf>,

    /// Merged output directory (workspace mode default: <dir>/out).
    #[arg(long = "out", value_name = "DIR")]
    umbrella_out: Option<PathBuf>,

    /// What to emit: both (default), abi, or layout
    #[arg(long = "des", value_enum, default_value_t = Des::Both)]
    des: Des,

    /// rustup toolchain name that provides collect-enabled rustc (installed automatically if needed)
    #[arg(long = "toolchain", default_value = DEFAULT_TOOLCHAIN)]
    toolchain: String,

    /// rustc target: builtin triple (default) or path to a target JSON (`-Zjson-target-spec`).
    #[arg(long = "target", value_name = "TRIPLE_OR_JSON", default_value = DEFAULT_BUILD_TARGET)]
    target: String,

    /// Optional deployment ABI preflight; independent from the rustc --target.
    #[arg(long, value_enum)]
    target_profile: Option<TargetProfile>,

    /// Release profile (recommended for RISC-V contract builds)
    #[arg(long, default_value_t = true)]
    release: bool,

    /// Cargo target dir override (default: each member uses `<member>/target-gen-meta`)
    #[arg(
        long = "target-dir",
        value_name = "DIR",
        conflicts_with = "shared_target_dir"
    )]
    target_dir: Option<PathBuf>,

    /// Opt in to a locked, identity-scoped dependency cache shared by workspace members.
    #[arg(long = "shared-target-dir", value_name = "DIR")]
    shared_target_dir: Option<PathBuf>,

    /// Cargo features used to generate the published ABI and layout.
    #[arg(long, value_delimiter = ',')]
    features: Vec<String>,
}

fn default_install_parent() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("opt")
}

fn main() -> Result<()> {
    if shared_target::is_compiler_wrapper() {
        return shared_target::run_compiler_wrapper();
    }
    let args = Args::parse();

    if args.check {
        return collect::check_toolchain(
            &args.toolchain,
            args.scripts_dir.as_deref(),
            &args.install_parent,
            args.force,
        );
    }

    match args.des {
        Des::Both => {}
        Des::Abi | Des::Layout => {
            bail!("--des {:?} is not supported yet; use --des both", args.des);
        }
    }

    let project_dir = args.dir.as_ref().context("--dir is required")?;
    let root_dir = project_dir
        .canonicalize()
        .with_context(|| format!("--dir not found: {}", project_dir.display()))?;

    let project = resolve_project(&root_dir, &args.modules)?;
    let cargo_target = resolve_cargo_target(&root_dir, &args.target)?;

    match project {
        Project::Single(member) => {
            let member_index = project::workspace_member_index(&member)?.unwrap_or(0);
            let artifact = run_collect_member(&args, &member, &cargo_target, member_index)?;
            print_member_done(&artifact);
        }
        Project::Workspace { root_dir, members } => {
            let ordered = order_members_by_self_deps(&members)?;
            let mut artifacts = Vec::new();
            for (position, member) in ordered.iter().enumerate() {
                // Keep the index global to the complete workspace even when
                // `--module` filtered the collection set.  This is also the
                // input used for implicit per-member domain claims.
                let member_index = project::workspace_member_index(member)?
                    .unwrap_or(u32::try_from(position).context("too many workspace members")?);
                artifacts.push(run_collect_member(
                    &args,
                    member,
                    &cargo_target,
                    member_index,
                )?);
            }
            let umbrella = umbrella_out_dir(&root_dir, args.umbrella_out.as_deref());
            let stem = bundle_stem(&root_dir);
            merge::merge_workspace_outputs(&umbrella, &stem, &artifacts)?;
            print_workspace_summary(&umbrella, &artifacts);
        }
    }

    Ok(())
}

fn run_collect_member(
    args: &Args,
    member: &project::MemberCrate,
    cargo_target: &CargoTarget,
    member_index: u32,
) -> Result<ModuleArtifacts> {
    let target_dir = args
        .target_dir
        .as_ref()
        .map(|d| {
            if d.is_absolute() {
                d.join(&member.package_name)
            } else {
                member.manifest_dir.join(d)
            }
        })
        .or_else(|| Some(member.manifest_dir.join("target-gen-meta")));

    let install_options = collect::ToolchainInstallOptions {
        scripts_dir: args.scripts_dir.as_deref(),
        install_parent: &args.install_parent,
        force: args.force,
    };

    collect::run_collect(
        member,
        member_index,
        &args.toolchain,
        &install_options,
        cargo_target,
        args.target_profile,
        args.release,
        target_dir,
        &args.features,
        args.shared_target_dir.as_deref(),
    )
}

/// `cargo build --target`: builtin triple, or a JSON spec (requires `-Zjson-target-spec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CargoTarget {
    pub(crate) spec: String,
    pub(crate) json_spec: bool,
}

fn resolve_cargo_target(crate_dir: &Path, spec: &str) -> Result<CargoTarget> {
    let as_path = Path::new(spec);
    let candidates: Vec<PathBuf> = if as_path.is_absolute() {
        vec![as_path.to_path_buf()]
    } else {
        vec![PathBuf::from(spec), crate_dir.join(spec)]
    };
    for p in &candidates {
        if p.is_file() {
            let abs = p
                .canonicalize()
                .with_context(|| format!("canonicalize --target {}", p.display()))?;
            return Ok(CargoTarget {
                spec: abs.to_string_lossy().into_owned(),
                json_spec: true,
            });
        }
    }
    if spec.ends_with(".json") || spec.contains('/') || spec.contains('\\') {
        bail!("--target not found: {spec}");
    }
    Ok(CargoTarget {
        spec: spec.to_string(),
        json_spec: false,
    })
}

fn print_member_done(artifact: &ModuleArtifacts) {
    println!("gen_contract_meta: done");
    println!("  out: {}", artifact.out_dir.display());
    let abi = artifact.out_dir.join("package.abi");
    if abi.is_file() {
        println!("  ABI: {}", abi.display());
    }
    if let Some(layout) = &artifact.layout_yaml {
        println!("  layout: {}", layout.display());
    }
    for name in &artifact.module_names {
        println!("  module ABI fragment: out/modules/{}", name);
    }
}

fn print_workspace_summary(umbrella_out: &Path, modules: &[ModuleArtifacts]) {
    println!("gen_contract_meta: workspace merge complete");
    println!("  umbrella out: {}", umbrella_out.display());
    for m in modules {
        println!(
            "  member {} → {} ({} ABI fragment(s), package.abi={})",
            m.package_name,
            m.out_dir.display(),
            m.module_names.len(),
            m.out_dir.join("package.abi").is_file()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_triple_is_not_json_spec() {
        let t = resolve_cargo_target(Path::new("/tmp"), DEFAULT_BUILD_TARGET).unwrap();
        assert!(!t.json_spec);
        assert_eq!(t.spec, DEFAULT_BUILD_TARGET);
    }

    #[test]
    fn missing_json_path_errors() {
        let err = resolve_cargo_target(Path::new("/tmp"), "no-such-target.json").unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn existing_json_file_is_json_spec() {
        let dir = std::env::temp_dir().join(format!("gcm-target-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let json = dir.join("custom.json");
        std::fs::write(&json, "{}\n").unwrap();
        let t = resolve_cargo_target(&dir, json.to_str().unwrap()).unwrap();
        assert!(t.json_spec);
        let _ = std::fs::remove_file(&json);
        let _ = std::fs::remove_dir(&dir);
    }
}
