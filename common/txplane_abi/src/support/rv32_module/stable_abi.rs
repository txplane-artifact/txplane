//! Conditional analysis of production Stable V1 entries. Installation must authenticate the role, final mapping,
//! selected kernel and host. The analysis cannot issue admission rights or accept guest claims of entry
//! capabilities.
use super::*;
use crate::suite::stable_v1::{
    hook::{SecurityHookInputHeaderV1, SecurityHookOutputV1, SecurityModuleHelperTableV2},
    kernel_module::{GrantPolicyInputV1, GrantPolicyOutputV1},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StableModuleRole {
    Policy,
    Security,
    Function,
    FunctionServices,
}

/// Borrow the analyzed image. Stack declarations and target lists cannot substitute for a closure proof.
#[derive(Clone, Copy)]
pub enum StableHelperBinding<'a> {
    Single(&'a ConditionalHelperProof<'a>),
    Set(&'a ConditionalHelperSet<'a>),
}

/// Analyze all supplied entries under one total work budget. Results assume production entry initialization,
/// nonaliasing context, decision and stack layouts, and an ABI-compliant host. The kernel supplies the canonical
/// SECURITY helper table. FUNCTION mutable buffer capacity needs path-specific proof, independent of its declared
/// maximum.
pub fn analyze_stable_module(
    input: ModuleInput<'_>,
    role: StableModuleRole,
    helper: Option<StableHelperBinding<'_>>,
) -> Result<ModuleAnalysis, ModuleError> {
    if input.entries.len() > MAX_FUNCTIONS {
        return Err(ModuleError::Limit);
    }
    if role != StableModuleRole::Security && helper.is_some() {
        return Err(ModuleError::Layout);
    }
    let table = SecurityModuleHelperTableV2::canonical().to_le_bytes();
    let (regions, lengths, constants) = match role {
        StableModuleRole::Policy => (
            vec![
                EntryRegion {
                    register: 10,
                    bytes: core::mem::size_of::<GrantPolicyInputV1>() as u32,
                    writable: false,
                },
                EntryRegion {
                    register: 11,
                    bytes: core::mem::size_of::<GrantPolicyOutputV1>() as u32,
                    writable: true,
                },
            ],
            vec![],
            vec![],
        ),
        StableModuleRole::Security => (
            vec![
                EntryRegion {
                    register: 10,
                    bytes: core::mem::size_of::<SecurityHookInputHeaderV1>() as u32,
                    writable: false,
                },
                EntryRegion {
                    register: 11,
                    bytes: core::mem::size_of::<SecurityHookOutputV1>() as u32,
                    writable: true,
                },
                EntryRegion {
                    register: 12,
                    bytes: core::mem::size_of::<SecurityModuleHelperTableV2>() as u32,
                    writable: false,
                },
            ],
            vec![],
            vec![EntryBytes {
                region: 2,
                offset: 0,
                bytes: &table,
            }],
        ),
        StableModuleRole::Function | StableModuleRole::FunctionServices => (
            vec![
                EntryRegion {
                    register: 10,
                    bytes: 0,
                    writable: false,
                },
                EntryRegion {
                    register: 12,
                    bytes: 0,
                    writable: true,
                },
            ],
            vec![
                EntryLength {
                    register: 11,
                    region: 0,
                },
                EntryLength {
                    register: 13,
                    region: 1,
                },
            ],
            vec![],
        ),
    };
    let contracts: Vec<_> = input
        .entries
        .iter()
        .map(|&entry| EntryContract {
            entry,
            regions: &regions,
            host_hcalls: if matches!(
                role,
                StableModuleRole::Function | StableModuleRole::FunctionServices
            ) {
                &[HOST_SHA256]
            } else {
                &[]
            },
            lengths: &lengths,
            stable_v1_host: matches!(
                role,
                StableModuleRole::Function | StableModuleRole::FunctionServices
            ),
            function_user_buffers: matches!(
                role,
                StableModuleRole::Function | StableModuleRole::FunctionServices
            ),
            constants: &constants,
        })
        .collect();
    match helper {
        Some(StableHelperBinding::Single(proof)) => {
            proof.analyze_caller_with_entry_contracts(input, &contracts)
        }
        Some(StableHelperBinding::Set(proofs)) => {
            proofs.analyze_caller_with_entry_contracts(input, &contracts)
        }
        None if role == StableModuleRole::FunctionServices => {
            // This gate switches to the Kernel's suspended stack. Its checked
            // ABI writes only the explicit output, never caller-owned globals.
            // Installation binds the same Kernel ABI and frozen import table.
            let helpers: Vec<_> = [
                crate::suite::stable_v1::context::object_services::GATE_OFFSET,
                crate::suite::stable_v1::context::object_services::TYPED_GATE_OFFSET,
            ]
            .into_iter()
            .map(|offset| HelperSummary {
                entry: crate::suite::stable_v1::layout::POOL_KERNEL_BASE + offset,
                output: 13,
                bytes: 80,
                capacity: Some(14),
                peak: 0,
                hcalls: vec![],
            })
            .collect();
            analyze_image(
                input,
                &contracts,
                None,
                KernelHostProfile::Unbound,
                &helpers,
            )
        }
        None => analyze_with_entry_contracts(input, &contracts),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(
        words: &[u32],
        entries: &[u32],
        role: StableModuleRole,
    ) -> Result<ModuleAnalysis, ModuleError> {
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        analyze_stable_module(
            ModuleInput {
                executable: &[ExecutableRegion {
                    address: 0,
                    bytes: &bytes,
                    memory_size: bytes.len() as u32,
                }],
                readonly: &[],
                entries,
                declared_stack: 16,
            },
            role,
            None,
        )
    }

    #[test]
    fn function_core_gate_requires_declared_role_and_checked_output() {
        // 48B frame; saved RA at +44; result32 cannot overwrite RA.
        let words = [
            0xfd010113, 0x02112623, 0x00100513, 0x00000593, 0x00000613, 0x00010693, 0x02000713,
            0xfc0407b7, 0x0e078793, 0x000780e7, 0x02c12083, 0x03010113, 0x00008067,
        ];
        let run = |words: &[u32], role| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            analyze_stable_module(
                ModuleInput {
                    executable: &[ExecutableRegion {
                        address: 0,
                        bytes: &bytes,
                        memory_size: bytes.len() as u32,
                    }],
                    readonly: &[],
                    entries: &[0],
                    declared_stack: 48,
                },
                role,
                None,
            )
        };
        for gate_addi in [0x0e078793, 0x0e478793] {
            let mut words = words;
            words[8] = gate_addi;
            let proof = run(&words, StableModuleRole::FunctionServices).unwrap();
            assert_eq!(proof.required_services, vec![1]);
            assert!(proof.required_hcalls.is_empty());
            assert!(run(&words, StableModuleRole::Function).is_err());
            let mut bad = words;
            bad[2] = 0x00000513;
            assert!(run(&bad, StableModuleRole::FunctionServices).is_err());
            bad = words;
            bad[6] = 0x05000713;
            assert!(run(&bad, StableModuleRole::FunctionServices).is_err());
            // A valid capacity must also stay within the actual caller frame.
            bad = words;
            bad[5] = 0x02010693;
            assert!(run(&bad, StableModuleRole::FunctionServices).is_err());
        }
    }

    #[test]
    fn shared_roles_check_every_entry_without_inheriting_capabilities() {
        // A return from the main entry does not prove a second entry. Only the decision ABI makes a1 writable.
        let code = [0x00008067, 0x0005a023, 0x00008067];
        for role in [StableModuleRole::Policy, StableModuleRole::Security] {
            let proof = analyze(&code, &[0, 4], role).unwrap();
            assert!(proof.functions.iter().any(|function| function.entry == 4));
        }
        assert!(analyze(&code, &[0], StableModuleRole::Function).is_ok());
        assert!(analyze(&code, &[0, 4], StableModuleRole::Function).is_err());
        for role in [
            StableModuleRole::Policy,
            StableModuleRole::Security,
            StableModuleRole::Function,
        ] {
            assert!(analyze(&[0x00052023, 0x00008067], &[0], role).is_err());
            assert!(analyze(&[0x00008067, 0x00068067], &[0, 4], role).is_err());
        }
    }

    #[test]
    fn shared_function_capacity_and_host_surface_remain_conditional() {
        let code = [
            0x00d036b3, 0x00c037b3, 0x00d7f6b3, 0x00068663, 0x00060023, 0x00008067, 0x00008067,
        ];
        assert!(analyze(&code, &[0], StableModuleRole::Function).is_ok());
        assert!(analyze(&[0x00060023, 0x00008067], &[0], StableModuleRole::Function).is_err());
        let sha256 = [0x850008b7, 0xffe88893, 0x73, 0];
        assert!(analyze(&sha256, &[0], StableModuleRole::Function).is_ok());
        for role in [StableModuleRole::Policy, StableModuleRole::Security] {
            assert!(analyze(&sha256, &[0], role).is_err());
        }
    }

    #[test]
    fn shared_entry_contract_allocation_is_bounded() {
        assert_eq!(
            analyze(
                &[0x00008067],
                &vec![0; MAX_FUNCTIONS + 1],
                StableModuleRole::Policy
            ),
            Err(ModuleError::Limit)
        );
    }
}
