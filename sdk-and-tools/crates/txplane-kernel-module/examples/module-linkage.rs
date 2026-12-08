//! Inspect the real module ELF's link metadata and complete RX contents read-only. This check grants no admission.
fn main() -> Result<(), String> {
    let mut count = 0;
    let mut controls = false;
    for path in std::env::args().skip(1) {
        if path == "--negative-controls" {
            controls = true;
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
        let summary = txplane_abi::support::elf::module_linkage::verify_module_linkage(&bytes)
            .map_err(|error| format!("{path}: {error:?}"))?;
        txplane_kernel_module::validate_suite4_module_elf(&bytes, &[])
            .map_err(|error| format!("{path}: {error}"))?;
        println!("{path}: {summary:?}");
        if controls {
            negative_controls(&path, &bytes)?;
        }
        count += 1;
    }
    if count == 0 {
        return Err("Provide at least one final module ELF path".into());
    }
    println!("Modules passed: {count}");
    Ok(())
}

// Inject undeclared symbols or dynamic dependencies into an in-memory copy, preserving the input ELF.
fn negative_controls(path: &str, bytes: &[u8]) -> Result<(), String> {
    use txplane_abi::support::elf::module_linkage::{verify_module_linkage, LinkageError};
    let word = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let half = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let mut count = 0;
    for index in 0..half(48) {
        let sh = word(32) + index * 40;
        if matches!(word(sh + 4), 2 | 11) && word(sh + 20) >= 32 {
            let mut bad = bytes.to_vec();
            let at = word(sh + 16) + 16 + 14;
            bad[at..at + 2].fill(0);
            if verify_module_linkage(&bad)
                != Err(LinkageError::UndefinedSymbol {
                    table: index as u32,
                    index: 1,
                })
                || txplane_kernel_module::validate_suite4_module_elf(&bad, &[]).is_ok()
            {
                return Err(format!("{path}: undefined-symbol negative control was not rejected as expected"));
            }
            count += 1;
            break;
        }
    }
    for index in 0..half(44) {
        let ph = word(28) + index * 32;
        if word(ph) == 2 {
            let mut bad = bytes.to_vec();
            let at = word(ph + 4);
            bad[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            if verify_module_linkage(&bad) != Err(LinkageError::DynamicDependency { tag: 1 })
                || txplane_kernel_module::validate_suite4_module_elf(&bad, &[]).is_ok()
            {
                return Err(format!("{path}: dynamic-dependency negative control was not rejected as expected"));
            }
            count += 1;
            break;
        }
    }
    if count == 0 {
        return Err(format!("{path}: no negative controls ran"));
    }
    println!("{path}: verified {count} negative controls on in-memory copies");
    Ok(())
}
