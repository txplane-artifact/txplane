//! Small deterministic pack/verify command used by the T7/T8 module fixtures.

use std::fs;
use std::io::Read;
use std::path::PathBuf;

use txplane_artifact::{
    FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, HCallRequirementV1, KernelModuleKindV1,
    ModuleAbiRequirementV1, ModuleConfigEntryV1, SecurityModuleArtifactManifestV1,
};
use txplane_kernel_module::artifact::{
    decode_function_artifact, decode_suite4_security_artifact, encode_function_artifact,
    encode_suite4_security_artifact, validate_rv32_elf, SECURITY_HOOK_MASK_V1,
    TRACE_REQUIREMENT_EFFECT_V1,
};
use txplane_kernel_module::entry_metadata::validate_entry_metadata_bundle;
use txplane_kernel_module::validate_suite4_module_elf;

// Current demo release resource limit, matching chain's module_admission.rs.
// Not a wire-format limit: historical/future artifacts remain format-verifiable.
const DEMO_SUITE4_MODULE_STACK_BYTES: u32 = 1024;

#[derive(Clone, Copy)]
enum TargetProfile {
    StableV1,
}

impl TargetProfile {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "stable-v1" => Ok(Self::StableV1),
            _ => Err(format!(
                "unknown target profile `{value}`; expected stable-v1"
            )),
        }
    }
}

fn validate_target_stack(target: Option<TargetProfile>, stack: u32) -> Result<(), String> {
    if target.is_some() && !(1..=DEMO_SUITE4_MODULE_STACK_BYTES).contains(&stack) {
        return Err(format!(
            "stable-v1 resource preflight failed: stack_budget={stack}; supported range is 1..={DEMO_SUITE4_MODULE_STACK_BYTES} bytes (release limit, not TXAR format limit)"
        ));
    }
    Ok(())
}

fn report_target_stack(target: Option<TargetProfile>, stack: u32) {
    if target.is_some() {
        println!(
            "resource preflight: passed target=stable-v1 stack_budget={stack}; runtime HCALL capabilities and governance admission not checked"
        );
    }
}

fn report_config_candidates(
    target: Option<TargetProfile>,
    module_id: u32,
    configs: &[ModuleConfigEntryV1],
) {
    if target.is_none() {
        return;
    }
    let limit = txplane_abi::suite::stable_v1::execution_profile::PROFILE_MAX_MODULE_CONFIG_BYTES;
    for (index, config) in configs.iter().enumerate() {
        // The selected runtime config area has a length word and is aligned to
        // four bytes. Candidate configs are alternatives, not all active rows.
        let needed = u64::from(config.length).div_ceil(4) * 4 + 4;
        println!(
            "module={module_id} config[{index}] runtime_bytes={needed} limit={limit} fits={}; selected configuration union requires transaction simulation",
            needed <= u64::from(limit)
        );
    }
}

fn verify_input(
    args: &mut impl Iterator<Item = String>,
    allow_kernel: bool,
) -> Result<(PathBuf, Option<TargetProfile>, Option<PathBuf>), String> {
    let input = PathBuf::from(args.next().ok_or_else(usage)?);
    let mut target = None;
    let mut kernel = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--target-profile" if target.is_none() => {
                target = Some(TargetProfile::parse(&args.next().ok_or_else(usage)?)?)
            }
            "--kernel" if allow_kernel && kernel.is_none() => {
                kernel = Some(PathBuf::from(args.next().ok_or_else(usage)?))
            }
            _ => return Err(usage()),
        }
    }
    Ok((input, target, kernel))
}

fn security_preflight(
    bytes: &[u8],
    target: Option<TargetProfile>,
    kernel: Option<&PathBuf>,
) -> Result<(), String> {
    use txplane_kernel_module::module_analysis::{
        analyze_security_artifact_for_kernel, analyze_security_artifact_with_helper,
    };
    if target.is_none() {
        return if kernel.is_some() {
            Err("--kernel requires --target-profile stable-v1".into())
        } else {
            Ok(())
        };
    }
    let result = if let Some(path) = kernel {
        let limit = txplane_abi::support::rv32_verify::MAX_EXECUTABLE_BYTES as u64;
        let mut image = Vec::new();
        fs::File::open(path)
            .map_err(|error| format!("read {}: {error}", path.display()))?
            .take(limit + 1)
            .read_to_end(&mut image)
            .map_err(|error| error.to_string())?;
        if image.len() as u64 > limit {
            return Err("Kernel ELF exceeds analysis input limit".into());
        }
        analyze_security_artifact_for_kernel(bytes, &image)
    } else {
        analyze_security_artifact_with_helper(bytes, None)
    };
    result.map(|_| ()).map_err(|error| format!(
        "stable-v1 SECURITY static preflight: {error}; helper dependencies require --kernel FILE for the selected final ELF"))
}

fn hcall_requirements(
    mut ids: Vec<u32>,
    abi: Option<u32>,
) -> Result<Vec<HCallRequirementV1>, String> {
    if abi.is_some() && ids.is_empty() {
        return Err("--hcall-abi requires at least one --hcall-id".into());
    }
    ids.sort_unstable();
    // The shared encoder validates namespace, ABI and uniqueness. This is a
    // declaration, not an inference about the executing VM's capabilities.
    Ok(ids
        .into_iter()
        .map(|hcall_id| HCallRequirementV1 {
            hcall_id,
            hcall_abi: abi.unwrap_or_else(|| {
                suite4_abi_version(txplane_abi::suite::stable_v1::HCALL_VERSION)
            }),
        })
        .collect())
}

fn stable_requirement(security: bool) -> ModuleAbiRequirementV1 {
    let wire = txplane_abi::suite::stable_v1::MODULE_REQUIREMENT;
    ModuleAbiRequirementV1 {
        txplane_abi: wire.txplane_abi,
        kcall_abi: wire.kcall_abi,
        hcall_abi: wire.hcall_abi,
        hook_abi: if security { wire.hook_abi } else { 0 },
        kernel_module_abi: wire.kernel_module_abi,
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("txplane-security-pack: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or_else(usage)?;
    match command.as_str() {
        "pack" => {
            let mut input = None;
            let mut output = None;
            let mut module_id = None;
            let mut hook_mask = SECURITY_HOOK_MASK_V1;
            let mut stack_budget = DEMO_SUITE4_MODULE_STACK_BYTES;
            let mut target_profile = None;
            let mut target_kernel = None;
            let mut trace_requirement = TRACE_REQUIREMENT_EFFECT_V1;
            let mut abi_version = None;
            let mut error_codes = Vec::new();
            let mut config_bytes = Vec::new();
            let mut hcall_ids = Vec::new();
            let mut hcall_abi = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--input" => input = Some(PathBuf::from(args.next().ok_or_else(usage)?)),
                    "--output" => output = Some(PathBuf::from(args.next().ok_or_else(usage)?)),
                    "--kernel" if target_kernel.is_none() => {
                        target_kernel = Some(PathBuf::from(args.next().ok_or_else(usage)?))
                    }
                    "--module-id" => module_id = Some(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--hook-mask" => hook_mask = parse_u32(&args.next().ok_or_else(usage)?)?,
                    "--stack-budget" => stack_budget = parse_u32(&args.next().ok_or_else(usage)?)?,
                    "--target-profile" => {
                        target_profile =
                            Some(TargetProfile::parse(&args.next().ok_or_else(usage)?)?)
                    }
                    "--trace-requirement" => {
                        trace_requirement = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--abi-version" => {
                        abi_version = Some(parse_u32(&args.next().ok_or_else(usage)?)?)
                    }
                    "--error-code" => error_codes.push(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--hcall-id" => hcall_ids.push(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--hcall-abi" => hcall_abi = Some(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--config-hex" => {
                        if !config_bytes.is_empty() {
                            return Err("--config-hex may be supplied only once".into());
                        }
                        config_bytes = parse_hex(&args.next().ok_or_else(usage)?)?;
                    }
                    unknown => return Err(format!("unknown option `{unknown}`\n{}", usage())),
                }
            }
            let input = input.ok_or_else(usage)?;
            let output = output.ok_or_else(usage)?;
            let module_id = module_id.ok_or_else(usage)?;
            validate_target_stack(target_profile, stack_budget)?;
            let required_hcalls = hcall_requirements(hcall_ids, hcall_abi)?;
            let elf =
                fs::read(&input).map_err(|error| format!("read {}: {error}", input.display()))?;
            let entry_offset =
                validate_suite4_module_elf(&elf, &[]).map_err(|error| error.to_string())?;
            error_codes.sort_unstable();
            let hook_abi =
                abi_version.unwrap_or(txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI);
            if !matches!(hook_abi, 3 | 4) {
                return Err("SECURITY supports explicit historical ABI3 or borrowed ABI4; --abi-version must be 3 or 4".into());
            }
            txplane_kernel_module::security_exports::parse_module_fact_needs(
                &elf,
                hook_mask,
                hook_abi == 4,
            )?;
            let mut abi_requirement = stable_requirement(true);
            if hook_abi == 4 {
                abi_requirement.hook_abi = (1 << 16) | 9;
            }
            let manifest = SecurityModuleArtifactManifestV1 {
                metadata_version: 2,
                module_id,
                module_kind: KernelModuleKindV1::Security,
                primary_export_id: 0,
                abi_requirement,
                security_hook_mask: hook_mask,
                stack_budget,
                trace_requirement,
                flags: 0,
                exports: vec![txplane_artifact::ModuleExportArtifactV1 {
                    export_id: 0,
                    entry_offset,
                    abi_ref: 0,
                    flags: 0,
                }],
                required_hcalls,
                config_table: if config_bytes.is_empty() {
                    Vec::new()
                } else {
                    vec![ModuleConfigEntryV1 {
                        offset: 0,
                        length: u32::try_from(config_bytes.len())
                            .map_err(|_| "security configuration is too large")?,
                    }]
                },
                config_bytes,
            };
            let artifact = encode_suite4_security_artifact(&manifest, &error_codes, &elf)
                .map_err(|error| error.to_string())?;
            security_preflight(&artifact, target_profile, target_kernel.as_ref())?;
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("create {}: {error}", parent.display()))?;
            }
            fs::write(&output, artifact)
                .map_err(|error| format!("write {}: {error}", output.display()))?;
            println!(
                "Stable ABI V1 (Suite 7) security artifact written: {}",
                output.display()
            );
            report_config_candidates(target_profile, manifest.module_id, &manifest.config_table);
            report_target_stack(target_profile, stack_budget);
            Ok(())
        }
        "pack-function" => {
            let mut input = None;
            let mut output = None;
            let mut module_id = None;
            let mut stack_budget = DEMO_SUITE4_MODULE_STACK_BYTES;
            let mut target_profile = None;
            let mut trace_requirement = TRACE_REQUIREMENT_EFFECT_V1;
            let mut abi_version = None;
            let mut request_layout_ref = 1;
            let mut result_layout_ref = 2;
            let mut max_request_bytes = 64;
            let mut max_result_bytes = 1;
            let mut error_codes = Vec::new();
            let mut hcall_ids = Vec::new();
            let mut hcall_abi = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--input" => input = Some(PathBuf::from(args.next().ok_or_else(usage)?)),
                    "--output" => output = Some(PathBuf::from(args.next().ok_or_else(usage)?)),
                    "--module-id" => module_id = Some(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--stack-budget" => stack_budget = parse_u32(&args.next().ok_or_else(usage)?)?,
                    "--target-profile" => {
                        target_profile =
                            Some(TargetProfile::parse(&args.next().ok_or_else(usage)?)?)
                    }
                    "--trace-requirement" => {
                        trace_requirement = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--abi-version" => {
                        abi_version = Some(parse_u32(&args.next().ok_or_else(usage)?)?)
                    }
                    "--request-layout-ref" => {
                        request_layout_ref = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--result-layout-ref" => {
                        result_layout_ref = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--max-request-bytes" => {
                        max_request_bytes = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--max-result-bytes" => {
                        max_result_bytes = parse_u32(&args.next().ok_or_else(usage)?)?;
                    }
                    "--error-code" => error_codes.push(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--hcall-id" => hcall_ids.push(parse_u32(&args.next().ok_or_else(usage)?)?),
                    "--hcall-abi" => hcall_abi = Some(parse_u32(&args.next().ok_or_else(usage)?)?),
                    unknown => return Err(format!("unknown option `{unknown}`\n{}", usage())),
                }
            }
            if abi_version.is_some() {
                return Err(
                    "Stable V1 requires descriptor versions; --abi-version is not allowed".into(),
                );
            }
            let input = input.ok_or_else(usage)?;
            let output = output.ok_or_else(usage)?;
            let module_id = module_id.ok_or_else(usage)?;
            validate_target_stack(target_profile, stack_budget)?;
            let required_hcalls = hcall_requirements(hcall_ids, hcall_abi)?;
            let elf =
                fs::read(&input).map_err(|error| format!("read {}: {error}", input.display()))?;
            let entry_offset = validate_rv32_elf(&elf).map_err(|error| error.to_string())?;
            validate_suite4_module_elf(&elf, &[entry_offset]).map_err(|e| e.to_string())?;
            error_codes.sort_unstable();
            let manifest = FunctionModuleArtifactManifestV1 {
                metadata_version: 2,
                module_id,
                module_kind: KernelModuleKindV1::Function,
                primary_export_id: 0,
                abi_requirement: stable_requirement(false),
                stack_budget,
                trace_requirement,
                flags: 0,
                exports: vec![txplane_artifact::ModuleExportArtifactV1 {
                    export_id: 0,
                    entry_offset,
                    abi_ref: 1,
                    flags: 0,
                }],
                function_kcall_abis: vec![FunctionKCallAbiV1 {
                    request_layout_ref,
                    result_layout_ref,
                    max_request_bytes,
                    max_result_bytes,
                    error_list_first: 0,
                    error_list_count: u32::try_from(error_codes.len())
                        .map_err(|_| "too many error codes".to_owned())?,
                }],
                required_hcalls,
                required_services: Vec::new(),
                error_codes,
                config_table: Vec::new(),
                config_bytes: Vec::new(),
            };
            let artifact =
                encode_function_artifact(&manifest, &elf).map_err(|error| error.to_string())?;
            if target_profile.is_some() {
                txplane_kernel_module::module_analysis::analyze_function_artifact(&artifact)
                    .map_err(|error| format!("stable-v1 FUNCTION static preflight: {error}"))?;
            }
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("create {}: {error}", parent.display()))?;
            }
            fs::write(&output, artifact)
                .map_err(|error| format!("write {}: {error}", output.display()))?;
            println!("function artifact written: {}", output.display());
            report_config_candidates(target_profile, manifest.module_id, &manifest.config_table);
            report_target_stack(target_profile, stack_budget);
            Ok(())
        }
        "verify-function" => {
            let (input, target_profile, _) = verify_input(&mut args, false)?;
            let bytes =
                fs::read(&input).map_err(|error| format!("read {}: {error}", input.display()))?;
            let (manifest, payload) =
                decode_function_artifact(&bytes).map_err(|error| error.to_string())?;
            validate_suite4_module_elf(
                payload,
                &manifest
                    .exports
                    .iter()
                    .map(|e| e.entry_offset)
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| e.to_string())?;
            validate_target_stack(target_profile, manifest.stack_budget)?;
            if target_profile.is_some() {
                txplane_kernel_module::module_analysis::analyze_function_artifact(&bytes)
                    .map_err(|error| format!("stable-v1 FUNCTION static preflight: {error}"))?;
            }
            println!(
                "function artifact ok: {} module_id={} exports={} kcall_abis={} hcalls={} payload={} bytes",
                input.display(),
                manifest.module_id,
                manifest.exports.len(),
                manifest.function_kcall_abis.len(),
                manifest.required_hcalls.len(),
                payload.len()
            );
            report_config_candidates(target_profile, manifest.module_id, &manifest.config_table);
            report_target_stack(target_profile, manifest.stack_budget);
            Ok(())
        }
        "verify" => {
            let (input, target_profile, kernel) = verify_input(&mut args, true)?;
            let bytes =
                fs::read(&input).map_err(|error| format!("read {}: {error}", input.display()))?;
            let (metadata, errors, payload) =
                decode_suite4_security_artifact(&bytes).map_err(|e| e.to_string())?;
            validate_suite4_module_elf(
                payload,
                &metadata
                    .exports
                    .iter()
                    .map(|e| e.entry_offset)
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| e.to_string())?;
            if encode_suite4_security_artifact(&metadata, &errors, payload)
                .map_err(|e| e.to_string())?
                != bytes
            {
                return Err("security artifact is not canonical on SDK round trip".into());
            }
            validate_target_stack(target_profile, metadata.stack_budget)?;
            security_preflight(&bytes, target_profile, kernel.as_ref())?;
            println!(
                "security artifact ok: {} module_id={} hook_mask=0x{:x}",
                input.display(),
                metadata.module_id,
                metadata.security_hook_mask,
            );
            report_config_candidates(target_profile, metadata.module_id, &metadata.config_table);
            report_target_stack(target_profile, metadata.stack_budget);
            Ok(())
        }
        "verify-entry-metadata" => {
            let input = args.next().ok_or_else(usage)?;
            if args.next().is_some() {
                return Err(usage());
            }
            let input = PathBuf::from(input);
            let bytes =
                fs::read(&input).map_err(|error| format!("read {}: {error}", input.display()))?;
            let header =
                validate_entry_metadata_bundle(&bytes).map_err(|error| error.to_string())?;
            println!(
                "entry metadata bundle ok: {} entries={} bindings={} caller_handles={} bytes={}",
                input.display(),
                header.entry_record_count,
                header.binding_count,
                header.caller_handle_count,
                bytes.len()
            );
            Ok(())
        }
        _ => Err(format!("unknown command `{command}`\n{}", usage())),
    }
}

fn parse_u32(value: &str) -> Result<u32, String> {
    let (digits, radix) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| (value, 10), |digits| (digits, 16));
    u32::from_str_radix(digits, radix).map_err(|error| format!("invalid u32 `{value}`: {error}"))
}

fn parse_hex(value: &str) -> Result<Vec<u8>, String> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err("configuration hex must contain a non-empty even number of digits".into());
    }
    (0..digits.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&digits[offset..offset + 2], 16)
                .map_err(|error| format!("invalid configuration hex `{value}`: {error}"))
        })
        .collect()
}

const fn suite4_abi_version(minor: u16) -> u32 {
    (1 << 16) | minor as u32
}

fn usage() -> String {
    concat!(
        "usage: txplane-security-pack pack --input FILE --output FILE --module-id N [--hook-mask N] [--abi-version 3|4] [--stack-budget N] [--target-profile stable-v1] [--kernel FILE] [--trace-requirement N] [--error-code N ...] [--config-hex HEX] [--hcall-id N ...] [--hcall-abi N]\n",
        "       txplane-security-pack pack-function --input FILE --output FILE --module-id N [--stack-budget N] [--target-profile stable-v1] [--max-request-bytes N] [--max-result-bytes N] [--request-layout-ref N] [--result-layout-ref N] [--error-code N ...] [--hcall-id N ...] [--hcall-abi N]\n",
        "       txplane-security-pack verify FILE [--target-profile stable-v1] [--kernel FILE]\n",
        "       txplane-security-pack verify-function FILE [--target-profile stable-v1]\n",
        "       txplane-security-pack verify-entry-metadata FILE\n",
        "\n",
        "Packaging requirements derive from the Stable ABI V1 descriptor.\n",
        "SECURITY --abi-version 4 must match the borrowed-facts declaration exported by the SDK.\n",
        "V3 remains the default.\n",
        "The default declared stack size is 1024 bytes.\n",
        "Selecting stable-v1 checks the stack declaration, static call graph and stack usage.\n",
        "For SECURITY modules that depend on helpers, supply the final kernel ELF with --kernel.\n",
        "Only SECURITY target preflight accepts --kernel.\n",
        "Target preflight checks are separate from on-chain kernel selection, configuration admission and runtime acceptance.\n",
        "Running verify without a target checks the artifact format only.",
    )
    .into()
}
