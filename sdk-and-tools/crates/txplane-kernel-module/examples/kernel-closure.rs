//! Read-only diagnostic of a selected final Kernel ELF, not a helper
//! certificate issuer. No guessed global invariants or helper stack constants.
use txplane_abi::suite::stable_v1::{
    hcall::HCALL_EFFECT_OBSERVE,
    hook::{
        SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
        SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2, SECURITY_HELPER_REF_LEN_OFFSET_V2,
        SECURITY_HELPER_REF_READ_OFFSET_V2,
    },
    layout::KERNEL_BASE,
};
use txplane_abi::support::{
    rv32_module::{
        analyze_kernel_closure, prove_security_helper, prove_security_helpers, EntryContract,
        EntryLength, EntryRegion, KernelHostProfile, KernelWritableRegion, ModuleInput,
        ReadOnlyRegion,
    },
    rv32_verify::{ExecutableRegion, MAX_EXECUTABLE_REGIONS},
};

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 && args.len() != 4 {
        return Err(
            "usage: kernel-closure <selected-kernel.elf> <hex-entry|all> [security.elf stack-budget]"
                .into(),
        );
    }
    let elf = std::fs::read(&args[0]).map_err(|e| e.to_string())?;
    let all_helpers = args[1] == "all";
    if all_helpers && args.len() != 4 {
        return Err("all mode requires a caller ELF and a stack budget".into());
    }
    let entry = if all_helpers {
        KERNEL_BASE + SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2
    } else {
        u32::from_str_radix(args[1].trim_start_matches("0x"), 16).map_err(|e| e.to_string())?
    };
    if elf.len() < 52 || &elf[..7] != b"\x7fELF\x01\x01\x01" || elf[18..20] != [243, 0] {
        return Err("expected ELF32 little-endian RISC-V".into());
    }
    let word = |at: usize| -> Result<u32, String> {
        let bytes = elf
            .get(at..at.checked_add(4).ok_or("range overflow")?)
            .ok_or("truncated ELF")?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    };
    let phoff = word(28)? as usize;
    let phsize = u16::from_le_bytes([elf[42], elf[43]]) as usize;
    let count = u16::from_le_bytes([elf[44], elf[45]]) as usize;
    if phsize != 32 || count > MAX_EXECUTABLE_REGIONS {
        return Err("invalid program header bounds".into());
    }
    let mut executable = Vec::new();
    let mut readonly = Vec::new();
    let mut writable = Vec::new();
    for index in 0..count {
        let at = phoff.checked_add(index * phsize).ok_or("header overflow")?;
        if word(at)? != 1 {
            continue;
        }
        let flags = word(at + 24)?;
        let offset = word(at + 4)? as usize;
        let size = word(at + 16)? as usize;
        let memory_size = word(at + 20)?;
        let address = word(at + 8)?;
        if size > memory_size as usize
            || address.checked_add(memory_size).is_none()
            || flags & 3 == 3
        {
            return Err("invalid load segment".into());
        }
        let bytes = elf
            .get(offset..offset.checked_add(size).ok_or("file range overflow")?)
            .ok_or("truncated segment")?;
        if memory_size == 0 {
            continue;
        }
        if flags & 1 != 0 {
            executable.push(ExecutableRegion {
                address,
                bytes,
                memory_size,
            });
        } else if flags & 2 != 0 {
            writable.push(KernelWritableRegion {
                address,
                memory_size,
            });
        } else {
            // BSS is deliberately not invented as immutable known bytes.
            readonly.push(ReadOnlyRegion { address, bytes });
        }
    }
    // Canonical helper ABI output capabilities, NOT code/peak whitelists.
    // Callers must separately prove capacities and invalidate overwritten
    // saved stack facts. This read-only probe publishes no certificate.
    let helper_offset = entry.checked_sub(KERNEL_BASE);
    let output = match helper_offset {
        Some(SECURITY_HELPER_REF_LEN_OFFSET_V2) => Some((12, 4)),
        Some(SECURITY_HELPER_REF_READ_OFFSET_V2) => Some((13, 16)),
        Some(SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2) => Some((12, 32)),
        Some(SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2) => Some((10, 0)),
        _ => None,
    };
    let regions: Vec<_> = output
        .into_iter()
        .map(|(register, bytes)| EntryRegion {
            register,
            bytes,
            writable: true,
        })
        .collect();
    let lengths: Vec<_> = if helper_offset == Some(SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2)
    {
        vec![EntryLength {
            register: 11,
            region: 0,
        }]
    } else {
        vec![]
    };
    if args.len() == 4 {
        if all_helpers {
            let entries = [
                KERNEL_BASE + SECURITY_HELPER_REF_LEN_OFFSET_V2,
                KERNEL_BASE + SECURITY_HELPER_REF_READ_OFFSET_V2,
                KERNEL_BASE + SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
                KERNEL_BASE + SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
            ];
            let proofs = prove_security_helpers(
                ModuleInput {
                    executable: &executable,
                    readonly: &readonly,
                    entries: &entries,
                    declared_stack: 1024,
                },
                &writable,
                &entries,
                KernelHostProfile::StableV1Production,
            )
            .map_err(|error| format!("helper set rejected: {error:?}"))?;
            let caller = std::fs::read(&args[2]).map_err(|e| e.to_string())?;
            let budget = args[3].parse().map_err(|_| "invalid stack budget")?;
            let result =
                txplane_kernel_module::module_analysis::analyze_security_module_elf_with_helpers(
                    &caller, budget, &proofs,
                )
                .map_err(|error| error.to_string())?;
            println!(
                "Same-image helpers={:?} caller={result:#?}",
                proofs.entries().collect::<Vec<_>>()
            );
            return Ok(());
        }
        let entries = [entry];
        let proof = prove_security_helper(
            ModuleInput {
                executable: &executable,
                readonly: &readonly,
                entries: &entries,
                declared_stack: 1024,
            },
            &writable,
            entry,
            KernelHostProfile::StableV1Production,
        )
        .map_err(|e| format!("helper proof rejected: {e:?}"))?;
        let caller = std::fs::read(&args[2]).map_err(|e| e.to_string())?;
        let budget = args[3].parse().map_err(|_| "invalid stack budget")?;
        let result =
            txplane_kernel_module::module_analysis::analyze_security_module_elf_with_helper(
                &caller,
                budget,
                Some(&proof),
            )
            .map_err(|e| e.to_string())?;
        println!(
            "Conditional selected helper peak={} caller={result:#?}",
            proof.peak_stack()
        );
        return Ok(());
    }
    let result = analyze_kernel_closure(
        ModuleInput {
            executable: &executable,
            readonly: &readonly,
            entries: &[entry],
            declared_stack: 1024,
        },
        &writable,
        Some(EntryContract {
            entry,
            regions: &regions,
            host_hcalls: &[HCALL_EFFECT_OBSERVE],
            lengths: &lengths,
            stable_v1_host: true,
            function_user_buffers: false,
            constants: &[],
        }),
        KernelHostProfile::StableV1Production,
    )
    .map_err(|e| format!("Kernel closure rejected: {e:?}"))?;
    println!("{result:#?}");
    Ok(())
}
