//! Explicit probe of a rebuilt final ELF; does not pack, deploy or modify it.
use txplane_kernel_module::module_analysis::{
    analyze_function_module_elf, analyze_policy_module_elf, analyze_security_artifact_for_kernel,
    analyze_security_artifact_with_helper, analyze_security_module_elf,
};

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: module-analysis <policy|security|function> <final.elf> <stack-budget>\n\
             or: module-analysis security-artifact <final.txar> <selected-kernel.elf|->"
                .into(),
        );
    }
    let bytes = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    // Deployment diagnostics must parse every TXAR export and its declared budget. The main ELF entry alone is
    // insufficient.
    if args[0] == "security-artifact" {
        let result = if args[2] == "-" {
            analyze_security_artifact_with_helper(&bytes, None)
        } else {
            let kernel = std::fs::read(&args[2]).map_err(|error| error.to_string())?;
            analyze_security_artifact_for_kernel(&bytes, &kernel)
        }
        .map_err(|error| format!("analysis rejected: {error:?}"))?;
        println!("{result:#?}");
        return Ok(());
    }
    let budget = args[2]
        .parse()
        .map_err(|error| format!("stack budget: {error}"))?;
    let result = match args[0].as_str() {
        "policy" => analyze_policy_module_elf(&bytes, budget),
        "security" => analyze_security_module_elf(&bytes, budget),
        "function" => analyze_function_module_elf(&bytes, budget),
        _ => return Err("unknown module kind".into()),
    }
    .map_err(|error| format!("analysis rejected: {error:?}"))?;
    println!("{result:#?}");
    Ok(())
}
