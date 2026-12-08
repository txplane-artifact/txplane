//! Package R05's generic FUNCTION with only WRITE and read-only BORROW_GRANT.
use std::{error::Error, fs};
use txplane_abi::suite::stable_v1::{self as abi, context::object_services};
use txplane_artifact::{
    FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, KernelModuleKindV1,
    ModuleAbiRequirementV1, ModuleExportArtifactV1,
};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: synthetic-function ELF OUTPUT.txar".into());
    }
    let elf = fs::read(&args[1])?;
    txplane_kernel_module::validate_suite4_module_elf(&elf, &[])?;
    let entry = u32::from_le_bytes(elf.get(24..28).ok_or("ELF entry absent")?.try_into()?);
    let requirement = abi::MODULE_REQUIREMENT;
    let manifest = FunctionModuleArtifactManifestV1 {
        metadata_version: 2,
        module_id: 0x53464e31,
        module_kind: KernelModuleKindV1::Function,
        primary_export_id: 0,
        abi_requirement: ModuleAbiRequirementV1 {
            txplane_abi: requirement.txplane_abi,
            kcall_abi: requirement.kcall_abi,
            hcall_abi: requirement.hcall_abi,
            hook_abi: 0,
            kernel_module_abi: requirement.kernel_module_abi,
        },
        // The public FUNCTION stack is 1 KiB, shared with Coin. The machine
        // proof must fit this budget; never enlarge it for this placement.
        stack_budget: 1024,
        trace_requirement: 1,
        flags: 0,
        exports: vec![ModuleExportArtifactV1 {
            export_id: 0,
            entry_offset: entry,
            abi_ref: 1,
            flags: 0,
        }],
        function_kcall_abis: vec![FunctionKCallAbiV1 {
            request_layout_ref: 0x53464e31,
            result_layout_ref: 0x53464e31,
            max_request_bytes: 48,
            max_result_bytes: 0,
            error_list_first: 0,
            error_list_count: 3,
        }],
        required_hcalls: vec![],
        // Canonical ascending service order determines import IDs 1 and 2.
        required_services: vec![object_services::WRITE, object_services::BORROW_GRANT],
        // Borrowed Grant permission failures remain the same semantic error
        // on builtin/module/Host; the common dispatcher must admit this code.
        error_codes: vec![90, 91, 0x434f1002],
        config_table: vec![],
        config_bytes: vec![],
    };
    let bytes = txplane_kernel_module::encode_function_artifact(&manifest, &elf)?;
    let analysis = txplane_kernel_module::module_analysis::analyze_function_artifact(&bytes)?;
    if !analysis.required_hcalls.is_empty() {
        return Err("SyntheticFunction cannot import Host business calls".into());
    }
    fs::write(&args[2], bytes)?;
    Ok(())
}
