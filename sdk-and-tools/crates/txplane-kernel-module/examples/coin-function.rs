//! Package the ten exported, same-source Coin operations as one FUNCTION.
use std::{error::Error, fs};
use txplane_abi::suite::stable_v1::{self as abi, coin::basic::SERVICES, context::object_services};
use txplane_artifact::{
    FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, KernelModuleKindV1,
    ModuleAbiRequirementV1, ModuleExportArtifactV1,
};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: coin-function ELF OUTPUT.txar".into());
    }
    let elf = fs::read(&args[1])?;
    txplane_kernel_module::validate_suite4_module_elf(&elf, &[])?;
    let word = |at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap()) as usize;
    let short = |at: usize| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()) as usize;
    let mut symbols = std::collections::BTreeMap::new();
    let shoff = word(32);
    let size = short(46);
    if size != 40
        || shoff
            .checked_add(size * short(48))
            .is_none_or(|end| end > elf.len())
    {
        return Err("invalid ELF section table".into());
    }
    for i in 0..short(48) {
        let at = shoff + i * size;
        if word(at + 4) != 11 {
            continue;
        }
        let strings = shoff + word(at + 24) * size;
        let names = elf
            .get(word(strings + 16)..word(strings + 16) + word(strings + 20))
            .ok_or("invalid dynstr")?;
        if word(at + 36) != 16 {
            return Err("invalid dynsym width".into());
        }
        let table = elf
            .get(word(at + 16)..word(at + 16) + word(at + 20))
            .ok_or("invalid dynsym range")?;
        for row in table.chunks_exact(16) {
            let index = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
            let name = names
                .get(index..)
                .and_then(|s| s.split(|b| *b == 0).next())
                .ok_or("invalid symbol name")?;
            if row[14..16] != [0, 0] {
                symbols.insert(
                    String::from_utf8(name.to_vec())?,
                    u32::from_le_bytes(row[4..8].try_into().unwrap()),
                );
            }
        }
    }
    let names = [
        "bind",
        "register",
        "mint",
        "split",
        "join",
        "burn",
        "transfer",
        "destroy_zero",
        "zero",
        "amount",
    ];
    let mut exports = Vec::new();
    let mut abis = Vec::new();
    for (i, service) in SERVICES.into_iter().enumerate() {
        let entry = *symbols
            .get(&format!("tx_coin_{}", names[i]))
            .ok_or("missing Coin export")?;
        exports.push(ModuleExportArtifactV1 {
            export_id: i as u32,
            entry_offset: entry,
            abi_ref: i as u32 + 1,
            flags: 0,
        });
        let n = service.max_request_bytes() as u32;
        abis.push(FunctionKCallAbiV1 {
            request_layout_ref: service as u32,
            result_layout_ref: service as u32,
            max_request_bytes: n,
            max_result_bytes: service.result_bytes() as u32,
            error_list_first: 0,
            error_list_count: 6,
        });
    }
    let requirement = ModuleAbiRequirementV1 {
        txplane_abi: abi::MODULE_REQUIREMENT.txplane_abi,
        kcall_abi: abi::MODULE_REQUIREMENT.kcall_abi,
        hcall_abi: abi::MODULE_REQUIREMENT.hcall_abi,
        hook_abi: 0,
        kernel_module_abi: abi::MODULE_REQUIREMENT.kernel_module_abi,
    };
    let manifest = FunctionModuleArtifactManifestV1 {
        metadata_version: 2,
        module_id: 0x434f494e,
        module_kind: KernelModuleKindV1::Function,
        primary_export_id: 0,
        abi_requirement: requirement,
        stack_budget: 1024,
        trace_requirement: 1,
        flags: 0,
        exports,
        function_kcall_abis: abis,
        required_hcalls: vec![],
        // Coin's nine imports stay frozen; generic read-only borrowing is an
        // optional FUNCTION capability, not an additional Coin dependency.
        required_services: object_services::SERVICES[..9].to_vec(),
        error_codes: (0x434f1001..=0x434f1006).collect(),
        config_table: vec![],
        config_bytes: vec![],
    };
    let bytes = txplane_kernel_module::encode_function_artifact(&manifest, &elf)?;
    let analysis = txplane_kernel_module::module_analysis::analyze_function_artifact(&bytes)?;
    if !analysis.required_hcalls.is_empty() {
        return Err("Coin FUNCTION must not use a direct Host business service".into());
    }
    fs::write(&args[2], bytes)?;
    println!(
        "Coin FUNCTION: exports=10 imports=9 stack={} output={}",
        analysis
            .functions
            .iter()
            .map(|f| f.peak_stack)
            .max()
            .unwrap_or(0),
        args[2]
    );
    Ok(())
}
