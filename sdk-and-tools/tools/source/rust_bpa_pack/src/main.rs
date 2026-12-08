#[path = "../reader/src/artifacts.rs"]
mod artifacts;
#[path = "../reader/src/bundle.rs"]
mod bundle;
#[path = "../reader/src/codec.rs"]
mod codec;
#[path = "../reader/src/format.rs"]
mod format;
mod packing;
#[path = "../reader/src/provenance.rs"]
mod provenance;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::artifacts::{check_module, check_module_abi_only};
use crate::bundle::{list_bundle, show_header, verify};
use crate::packing::pack;

#[derive(Parser, Debug)]
#[command(
    name = "rust_bpa_pack",
    version = concat!(env!("CARGO_PKG_VERSION"), " (depend_compile_id: ", env!("TXPLANE_DEPEND_COMPILE_ID"), ")")
)]
#[command(about = "Pack Rust contract modules into the BPA bundle format")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TargetProfile {
    StableV1,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify BPA integrity and user-entry target compatibility; no transaction runs.
    Preflight {
        #[arg(long, short = 'i')]
        input: PathBuf,
        #[arg(long, value_enum)]
        target_profile: TargetProfile,
    },
    /// Verify capacity fixture artifacts and handoff expectations; never runs a chain.
    VerifyCapacityHandoff {
        #[arg(long, short = 'i')]
        input: PathBuf,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Check a K24 artifact set and scenario inventory; does not execute a ledger.
    VerifyComposition {
        #[arg(long, short = 'i')]
        input: PathBuf,
        /// Deterministic artifact report. Chain execution remains NOT_RUN.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Create a .bpa bundle from one or more module roots.
    ///
    /// Each `--module` is fully validated (package.abi, layout YAML, ELF). Single-module ABIs must
    /// contain exactly one logical module; multi-module ABIs are accepted as-is.
    Pack {
        /// Module roots that contain Cargo.toml and out/ artifacts.
        #[arg(long = "module", short = 'm', required = true)]
        modules: Vec<PathBuf>,
        /// Output .bpa file.
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// First unit index (default: 0).
        #[arg(long, default_value_t = 0)]
        start_index: u32,
        /// Write BPA v2 with shared layout/ELF assets for repeated payload sections.
        #[arg(long)]
        dedup_assets: bool,
        /// Address treated as package-local while extracting layout types.
        /// Ordinary unpublished BPA uses 0; genesis packages may pin a reserved ID.
        #[arg(long, default_value = "0x0", value_parser = parse_package_id)]
        local_package_id: u64,
        /// Optional user-entry target check; transaction capacity needs the ledger closure.
        #[arg(long, value_enum)]
        target_profile: Option<TargetProfile>,
    },
    /// Verify a .bpa bundle.
    Verify {
        /// Input .bpa file.
        #[arg(long, short = 'i')]
        input: PathBuf,
        /// Optional user-entry target check; transaction capacity needs the ledger closure.
        #[arg(long, value_enum)]
        target_profile: Option<TargetProfile>,
    },
    /// Show only FileHeader of a .bpa.
    Header {
        /// Input .bpa file.
        #[arg(long, short = 'i')]
        input: PathBuf,
    },
    /// Show dependencies, local types, and module entries.
    List {
        /// Input .bpa file.
        #[arg(long, short = 'i')]
        input: PathBuf,
    },
    /// Validate one module root without writing a bundle (optional; `pack` always runs the same checks).
    CheckModule {
        /// Directory with Cargo.toml and `out/` (same as `--module` for `pack`).
        path: PathBuf,
        /// Only read `out/package.abi` (single logical module + decodable name). No layout YAML or ELF required.
        #[arg(long)]
        abi_only: bool,
        /// Unit index in the bundle (first `--module` → 0, second → 1, …). Ignored with `--abi-only`.
        #[arg(long, default_value_t = 0)]
        unit_index: u32,
        #[arg(long, value_enum)]
        target_profile: Option<TargetProfile>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Preflight {
            input,
            target_profile: TargetProfile::StableV1,
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&rust_bpa_pack::preflight::check_bundle(&input)?)?
            );
            Ok(())
        }
        Commands::VerifyCapacityHandoff { input, report } => {
            let result =
                rust_bpa_pack::capacity_handoff::verify_with_report(&input, report.as_deref())?;
            println!(
                "Capacity handoff artifacts: PASS; {} scenarios; chain admission / execution: NOT_RUN",
                result.scenarios.len()
            );
            Ok(())
        }
        Commands::VerifyComposition { input, report } => {
            let result = rust_bpa_pack::composition::verify_with_report(&input, report.as_deref())?;
            println!(
                "K24 artifact composition: PASS; {} scenarios validated; chain execution: NOT_RUN",
                result.scenarios.len()
            );
            Ok(())
        }
        Commands::Pack {
            modules,
            output,
            start_index,
            dedup_assets,
            local_package_id,
            target_profile,
        } => {
            let reports = if target_profile.is_some() {
                modules
                    .iter()
                    .map(|root| rust_bpa_pack::preflight::check_module(root))
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            pack(modules, output, start_index, dedup_assets, local_package_id)?;
            if !reports.is_empty() {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            }
            Ok(())
        }
        Commands::Verify {
            input,
            target_profile,
        } => {
            if target_profile.is_some() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rust_bpa_pack::preflight::check_bundle(&input)?)?
                );
                Ok(())
            } else {
                verify(input)
            }
        }
        Commands::Header { input } => show_header(input),
        Commands::List { input } => list_bundle(input),
        Commands::CheckModule {
            path,
            abi_only,
            unit_index,
            target_profile,
        } => {
            let report = target_profile
                .map(|_| rust_bpa_pack::preflight::check_module(&path))
                .transpose()?;
            if abi_only {
                check_module_abi_only(path)?;
            } else {
                check_module(path, unit_index)?;
            }
            if let Some(report) = report {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(())
        }
    }
}

fn parse_package_id(value: &str) -> std::result::Result<u64, String> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u64::from_str_radix(digits, 16)
        .map_err(|error| format!("invalid hexadecimal PackageId {value}: {error}"))
}
