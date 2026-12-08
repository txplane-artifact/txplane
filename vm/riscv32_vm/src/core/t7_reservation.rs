//! Standalone Stable V1 SECURITY module test executor.
//! Production hooks are invoked by the real Kernel; no legacy reservation codec lives here.

#![allow(unsafe_code)]

use txplane_abi::suite::stable_v1::{
    core::FRAME_ID_NONE, frame_history::FRAME_HISTORY_CAPACITY, hook as hook_v4,
    hook::CallAncestorViewV1, layout::KERNEL_BASE,
};

use crate::core::base_vm::BaseVMImpl;
use crate::core::elf_loader::{ElfParser, materialize_position_independent_module};
use crate::core::instruction_executor::ExecutionStrategy;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use crate::core::memory_backend::MemoryBackendKind;
use crate::core::prelink::rv32::{REG_A0, REG_A1, REG_A2, REG_RA, REG_SP};
use crate::core::vm_state::VMState;

/// GK `CALL_ENTER_DENY` when a mandatory SECURITY module returns DENY at boot.
pub const CALL_ENTER_DENY_EXIT: u32 = 34;
pub const KCALL_REQUEST_DENY_EXIT: u32 = 35;
pub const TX_EFFECT_CHECK_DENY_EXIT: u32 = 36;

const HOOK_MEMORY_SIZE: usize = 1usize << 32;
const HOOK_RETURN_ADDRESS: u32 = super::module_runtime::MODULE_IMAGE_POOL_SIZE;
const HOOK_EBREAK: u32 = 0x0010_0073;
// Private scratch layout for the standalone module test executor, not wire ABI.
const HOOK_STACK_BOTTOM: u32 = 0x0001_1500;
const HOOK_STACK_TOP: u32 = HOOK_STACK_BOTTOM + 0x400;
// Host-only addresses used to emulate the Suite 4 typed hook call frame.  They
// are deliberately separate from the historical HookContext reservation and
// compatibility effect-row buffer.
const HOOK_V4_ENVELOPE_ADDRESS: u32 = 0xFD0E_0000;
const HOOK_V4_OUTPUT_ADDRESS: u32 = 0xFD0E_1000;
const HOOK_V4_HELPER_TABLE_ADDRESS: u32 = 0xFD0E_1020;
const HOOK_V4_METADATA_SENTINEL: u32 = 0xFD0E_2000;

/// Host configuration for one Profile-bound SECURITY module ELF (T8 demo).
#[derive(Debug, Clone)]
pub struct SecurityHookStamp {
    pub profile_id: u32,
    /// Paper `ModuleID` referenced by MandatoryHook / KernelModuleTable (≥ 16).
    pub module_id: u32,
    /// Explicit calling convention; only SECURITY V3 is executable.
    pub abi_version: u32,
    /// Origin-zero RV32 ELF containing the security module.
    pub module_elf: std::sync::Arc<[u8]>,
    module_image: std::sync::Arc<std::sync::OnceLock<Result<HookModuleImage, String>>>,
    /// Demo payload currently used by the fib fixture; carried alongside
    /// authority fields in `CallEnterContext.grant_set_ref`.
    pub grant_set_ref: u32,
    pub domain_id: u32,
    /// Paper `SubjectID` of the candidate entry (`ContractHandle`).
    pub subject_id: u32,
    pub entry_id: u32,
    /// Deployment-frozen entry visibility projected into CALL_ENTER V4.
    pub entry_visibility: u32,
    pub child_frame_id: u32,
    pub parent_frame_id: u32,
    pub ancestor_count: u32,
    pub grant_count: u32,
    pub ancestors: [CallAncestorViewV1; FRAME_HISTORY_CAPACITY],
    /// Explicit, test-owned canonical staged-effect projection.
    pub tx_effect: Option<TxEffectHookStamp>,
    pub kcall_request: Option<KCallRequestHookStamp>,
}

#[derive(Debug)]
struct HookModuleImage {
    source: std::sync::Arc<[u8]>,
    image: Vec<u8>,
    entry: u32,
}

#[derive(Debug, Clone, Default)]
pub struct TxEffectHookStamp {
    /// Explicit synthetic projection used only by the standalone test executor.
    pub frame_history: Vec<hook_v4::FrameHistoryViewV1>,
    /// Canonical Suite 4 Effect V2 bytes projected through the existing
    /// `TxEffectCheckPayloadV1.effect_material_*` fields.
    pub effect_material: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct KCallRequestHookStamp {
    pub kcall_id: u32,
    pub caller_domain_id: u32,
    pub caller_contract_handle: u32,
}

/// Host-owned runtime binding for one Suite 4 KCALL_REQUEST hook.
///
/// `None` applies to every real KCALL (a system hook); `Some(id)` is the
/// frozen per-KCallID binding.  The actual ID is stamped only at the call-gate
/// boundary, never guessed before guest execution.
#[derive(Debug, Clone)]
pub struct RuntimeKCallRequestHook {
    pub kcall_id: Option<u32>,
    pub stamp: SecurityHookStamp,
}

impl RuntimeKCallRequestHook {
    pub fn execute(&self, actual_kcall_id: u32) -> Result<CallEnterHookDecision, String> {
        if self.kcall_id.is_some_and(|id| id != actual_kcall_id) {
            return Ok(CallEnterHookDecision::Allow);
        }
        let mut stamp = self.stamp.clone();
        let context = stamp.kcall_request.unwrap_or_default();
        stamp.set_kcall_request_context(
            actual_kcall_id,
            context.caller_domain_id,
            context.caller_contract_handle,
        );
        execute_kcall_request_hook(&stamp)
    }
}

impl SecurityHookStamp {
    pub fn new(
        profile_id: u32,
        module_id: u32,
        module_elf: Vec<u8>,
        grant_set_ref: u32,
    ) -> Self {
        Self {
            profile_id,
            module_id,
            abi_version: hook_v4::SECURITY_HOOK_ABI_V3,
            module_elf: module_elf.into(),
            module_image: Default::default(),
            grant_set_ref,
            domain_id: 0,
            subject_id: 0,
            entry_id: 0,
            entry_visibility: hook_v4::ENTRY_VISIBILITY_PUBLIC,
            child_frame_id: 1,
            parent_frame_id: 0,
            ancestor_count: 0,
            grant_count: 0,
            ancestors: [CallAncestorViewV1::default(); FRAME_HISTORY_CAPACITY],
            tx_effect: None,
            kcall_request: None,
        }
    }

    fn prepared_module(&self) -> Result<&HookModuleImage, String> {
        let module = self
            .module_image
            .get_or_init(|| {
                let (image, entry) = load_security_module_elf(&self.module_elf)?;
                Ok(HookModuleImage {
                    source: self.module_elf.clone(),
                    image,
                    entry,
                })
            })
            .as_ref()
            .map_err(Clone::clone)?;
        if !std::sync::Arc::ptr_eq(&module.source, &self.module_elf) {
            return Err("security hook cached image belongs to another immutable ELF".into());
        }
        Ok(module)
    }

    #[must_use]
    pub fn with_abi_version(mut self, abi_version: u32) -> Self {
        self.abi_version = abi_version;
        self
    }

    #[must_use]
    pub fn with_entry_visibility(mut self, entry_visibility: u32) -> Self {
        self.entry_visibility = entry_visibility;
        self
    }

    #[must_use]
    pub fn with_kcall_request_context(
        mut self,
        kcall_id: u32,
        caller_domain_id: u32,
        caller_contract_handle: u32,
    ) -> Self {
        self.kcall_request = Some(KCallRequestHookStamp {
            kcall_id,
            caller_domain_id,
            caller_contract_handle,
        });
        self
    }

    pub fn set_kcall_request_context(
        &mut self,
        kcall_id: u32,
        caller_domain_id: u32,
        caller_contract_handle: u32,
    ) {
        self.kcall_request = Some(KCallRequestHookStamp {
            kcall_id,
            caller_domain_id,
            caller_contract_handle,
        });
    }

    #[must_use]
    pub fn with_call_enter_context(
        mut self,
        domain_id: u32,
        subject_id: u32,
        entry_id: u32,
        child_frame_id: u32,
        parent_frame_id: u32,
        grant_count: u32,
    ) -> Self {
        self.domain_id = domain_id;
        self.subject_id = subject_id;
        self.entry_id = entry_id;
        self.child_frame_id = child_frame_id;
        self.parent_frame_id = parent_frame_id;
        self.grant_count = grant_count;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEnterHookDecision {
    Allow,
    Deny { module_status: u32 },
}

pub trait CallEnterHookExecutor {
    fn execute_call_enter(
        &self,
        stamp: &SecurityHookStamp,
    ) -> Result<CallEnterHookDecision, String>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Rv32CallEnterHookExecutor;

impl CallEnterHookExecutor for Rv32CallEnterHookExecutor {
    fn execute_call_enter(
        &self,
        stamp: &SecurityHookStamp,
    ) -> Result<CallEnterHookDecision, String> {
        execute_call_enter_hook(stamp)
    }
}

pub fn execute_call_enter_hook(stamp: &SecurityHookStamp) -> Result<CallEnterHookDecision, String> {
    execute_security_module_hook(stamp, hook_v4::SECURITY_EVENT_CALL_ENTER)
}

pub fn execute_kcall_request_hook(
    stamp: &SecurityHookStamp,
) -> Result<CallEnterHookDecision, String> {
    execute_security_module_hook(stamp, hook_v4::SECURITY_EVENT_KCALL_REQUEST)
}

pub fn execute_tx_effect_check_hook(
    stamp: &SecurityHookStamp,
) -> Result<CallEnterHookDecision, String> {
    execute_security_module_hook(stamp, hook_v4::SECURITY_EVENT_TX_EFFECT_CHECK)
}

/// Stamp T7 tables + CALL_ENTER context + minimal Tx execution input for GK boot.

fn load_security_module_elf(bytes: &[u8]) -> Result<(Vec<u8>, u32), String> {
    let elf = ElfParser::parse_data(bytes)
        .map_err(|error| format!("parse security module ELF: {error}"))?;
    materialize_position_independent_module(
        &elf,
        super::module_runtime::MODULE_IMAGE_POOL_SIZE,
    )
    .map_err(|error| format!("load security module ELF: {error}"))
}

fn execute_security_module_hook(
    stamp: &SecurityHookStamp,
    event_kind: u32,
) -> Result<CallEnterHookDecision, String> {
    if stamp.abi_version == hook_v4::SECURITY_HOOK_ABI_V3 {
        return run_typed_security_module_hook(stamp, event_kind);
    }
    Err(format!(
        "unsupported security hook ABI version {}",
        stamp.abi_version
    ))
}

fn run_typed_security_module_hook(
    stamp: &SecurityHookStamp,
    event_kind: u32,
) -> Result<CallEnterHookDecision, String> {
    if stamp.module_elf.is_empty() {
        return Err("security module ELF is empty".into());
    }
    let prepared_module = stamp.prepared_module()?;
    let module_image = &prepared_module.image;
    let entry_off = prepared_module.entry;
    let envelope = build_typed_hook_envelope(stamp, event_kind)?;
    let helper_table = hook_v4::SecurityModuleHelperTableV2::canonical();

    let mut vm = new_security_hook_vm();
    vm.state
        .memory
        .write_bytes(0, &module_image)
        .map_err(|error| format!("write security module image: {error}"))?;
    vm.state
        .memory
        .write_bytes(HOOK_V4_ENVELOPE_ADDRESS, &envelope)
        .map_err(|error| format!("write hook envelope: {error}"))?;
    vm.state
        .memory
        .write_bytes(
            HOOK_V4_OUTPUT_ADDRESS,
            &hook_v4::SecurityHookOutputV1::default().to_le_bytes(),
        )
        .map_err(|error| format!("clear hook output: {error}"))?;
    vm.state
        .memory
        .write_bytes(HOOK_V4_HELPER_TABLE_ADDRESS, &helper_table.to_le_bytes())
        .map_err(|error| format!("write helper table: {error}"))?;
    vm.state
        .memory
        .store_word(HOOK_RETURN_ADDRESS, HOOK_EBREAK)
        .map_err(|error| format!("write security hook return sentinel: {error}"))?;

    vm.state.pc = entry_off;
    vm.state
        .set_register(REG_A0 as usize, HOOK_V4_ENVELOPE_ADDRESS);
    vm.state
        .set_register(REG_A1 as usize, HOOK_V4_OUTPUT_ADDRESS);
    vm.state
        .set_register(REG_A2 as usize, HOOK_V4_HELPER_TABLE_ADDRESS);
    vm.state.set_register(REG_RA as usize, HOOK_RETURN_ADDRESS);
    vm.state.set_register(REG_SP as usize, HOOK_STACK_TOP);
    vm.state.preserve_guest_sp = true;

    let mut steps = 0u32;
    // Test-runner watchdog only, never artifact metadata or transaction Gas.
    // Production module execution runs in the real Kernel's shared Gas domain.
    const MAX_TEST_STEPS: u32 = 10_000_000;
    let max_steps = MAX_TEST_STEPS;
    while steps < max_steps {
        if vm.state.exit_code.is_some() {
            return decode_typed_hook_result(&vm.state);
        }
        let pc = vm.state.pc;
        if pc >= KERNEL_BASE {
            emulate_typed_helper_or_reject(&mut vm.state, pc)?;
            validate_hook_stack(&vm.state)?;
            steps += 1;
            continue;
        }
        let (instruction, is_compressed) = vm
            .state
            .fetch_instruction()
            .map_err(|error| format!("security hook fetch @0x{pc:08X}: {error}"))?;
        if instruction == 0 {
            return Err(format!(
                "security hook stopped on zero instruction @0x{pc:08X}"
            ));
        }
        vm.instruction_executor
            .execute_security_hook_instruction(
                instruction,
                &mut vm.state,
                &mut vm.metrics,
                is_compressed,
            )
            .map_err(|error| format!("security hook execute @0x{pc:08X}: {error}"))?;
        validate_hook_stack(&vm.state)?;
        steps += 1;
    }
    Err(format!(
        "standalone SECURITY test watchdog exhausted ({max_steps} steps)"
    ))
}

fn new_security_hook_vm() -> BaseVMImpl {
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    {
        return BaseVMImpl::try_new_with_memory_backend(
            "security-hook-v4".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "host-side RV32 typed SECURITY hook execution engine".to_string(),
            ExecutionStrategy::ComplianceFocused,
            HOOK_MEMORY_SIZE,
            MemoryBackendKind::HostMmu,
        )
        .expect("Host-MMU security hook VM must be constructible");
    }

    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    {
        BaseVMImpl::new(
            "security-hook-v4".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "host-side RV32 typed SECURITY hook execution engine".to_string(),
            ExecutionStrategy::PerformanceOptimized,
            HOOK_MEMORY_SIZE,
        )
    }
}

/// Host-only execution mirrors the real VM's SECURITY control-flow boundary:
/// a module may return to its sentinel or enter one of the four current V2
/// helper trampolines, but it may not jump to arbitrary Kernel text. This
/// compatibility executor has no Kernel-owned snapshot, so an admitted helper
/// deterministically returns BAD_REFERENCE instead of fabricating data.
fn emulate_typed_helper_or_reject(state: &mut VMState, pc: u32) -> Result<(), String> {
    let table = hook_v4::SecurityModuleHelperTableV2::canonical();
    let offsets = [
        table.ref_len_offset,
        table.ref_read_offset,
        table.authority_lookup_offset,
        table.observe_effect_writes_offset,
    ];
    let offset = pc
        .checked_sub(KERNEL_BASE)
        .ok_or_else(|| format!("security hook invalid Kernel target 0x{pc:08X}"))?;
    let Some(helper_index) = offsets.iter().position(|candidate| *candidate == offset) else {
        return Err(format!(
            "security hook rejected non-helper Kernel target 0x{pc:08X}"
        ));
    };
    state.set_register(
        REG_A0 as usize,
        hook_v4::SECURITY_HELPER_STATUS_BAD_REFERENCE_V2,
    );
    if helper_index == 3 {
        state.set_register(REG_A1 as usize, 0);
    }
    state.pc = state.get_register(REG_RA as usize);
    Ok(())
}

fn decode_typed_hook_result(state: &VMState) -> Result<CallEnterHookDecision, String> {
    let abi_status = state.get_register(REG_A0 as usize);
    if abi_status != 0 {
        return Err(format!(
            "security hook returned ABI fault {abi_status}"
        ));
    }
    let bytes = state
        .memory
        .read_bytes(
            HOOK_V4_OUTPUT_ADDRESS,
            hook_v4::SecurityHookOutputV1::BYTE_LEN,
        )
        .map_err(|error| format!("read hook output: {error}"))?;
    let output = hook_v4::SecurityHookOutputV1::from_le_bytes(&bytes)
        .ok_or_else(|| "decode hook output".to_string())?;
    if !hook_v4::validate_security_hook_output(output.decision, output.error_code) {
        return Err(format!(
            "security hook returned invalid output decision={} error_code={}",
            output.decision, output.error_code
        ));
    }
    match output.decision {
        hook_v4::SECURITY_DECISION_ALLOW => Ok(CallEnterHookDecision::Allow),
        hook_v4::SECURITY_DECISION_DENY => Ok(CallEnterHookDecision::Deny {
            module_status: output.error_code,
        }),
        _ => unreachable!("validated decision"),
    }
}

fn append_aligned(envelope: &mut Vec<u8>, bytes: &[u8]) -> Result<u32, String> {
    while envelope.len() % 4 != 0 {
        envelope.push(0);
    }
    let offset = u32::try_from(envelope.len())
        .map_err(|_| "hook envelope exceeds u32".to_string())?;
    envelope.extend_from_slice(bytes);
    Ok(offset)
}

fn build_typed_hook_envelope(
    stamp: &SecurityHookStamp,
    event_kind: u32,
) -> Result<Vec<u8>, String> {
    let header_len = hook_v4::SecurityHookInputHeaderV1::BYTE_LEN;
    let mut envelope = vec![0; header_len];
    let (event_kind, payload_offset, payload_length, scope_root_frame_id) = if event_kind
        == hook_v4::SECURITY_EVENT_KCALL_REQUEST
    {
        let request = stamp.kcall_request.unwrap_or_default();
        let payload_offset = append_aligned(
            &mut envelope,
            &hook_v4::KCallRequestPayloadV1::default().to_le_bytes(),
        )?;
        let input_offset = append_aligned(&mut envelope, &request.kcall_id.to_le_bytes())?;
        envelope[payload_offset as usize
            ..payload_offset as usize + hook_v4::KCallRequestPayloadV1::BYTE_LEN]
            .copy_from_slice(
                &hook_v4::KCallRequestPayloadV1 {
                    caller_domain_id: request.caller_domain_id,
                    caller_contract_handle: request.caller_contract_handle,
                    kcall_id: request.kcall_id,
                    input_offset,
                    input_length: 4,
                    ..hook_v4::KCallRequestPayloadV1::default()
                }
                .to_le_bytes(),
            );
        (
            hook_v4::SECURITY_EVENT_KCALL_REQUEST,
            payload_offset,
            hook_v4::KCallRequestPayloadV1::BYTE_LEN as u32,
            FRAME_ID_NONE,
        )
    } else if event_kind == hook_v4::SECURITY_EVENT_TX_EFFECT_CHECK {
        let effect = stamp.tx_effect.as_ref().cloned().unwrap_or_default();
        let payload_offset = append_aligned(
            &mut envelope,
            &hook_v4::TxEffectCheckPayloadV1::default().to_le_bytes(),
        )?;
        let effect_material_offset = if effect.effect_material.is_empty() {
            0
        } else {
            append_aligned(&mut envelope, &effect.effect_material)?
        };
        let effect_material_length = u32::try_from(effect.effect_material.len())
            .map_err(|_| "effect material exceeds u32".to_string())?;
        let frame_history_offset = if effect.frame_history.is_empty() {
            0
        } else {
            let offset = envelope.len() as u32;
            for row in &effect.frame_history {
                append_aligned(&mut envelope, &row.to_le_bytes())?;
            }
            offset
        };
        let payload = hook_v4::TxEffectCheckPayloadV1 {
            effect_material_offset,
            effect_material_length,
            frame_history_offset,
            frame_history_count: effect.frame_history.len() as u32,
            flags: 0,
            ..hook_v4::TxEffectCheckPayloadV1::default()
        };
        envelope[payload_offset as usize
            ..payload_offset as usize + hook_v4::TxEffectCheckPayloadV1::BYTE_LEN]
            .copy_from_slice(&payload.to_le_bytes());
        (
            hook_v4::SECURITY_EVENT_TX_EFFECT_CHECK,
            payload_offset,
            hook_v4::TxEffectCheckPayloadV1::BYTE_LEN as u32,
            stamp.child_frame_id.max(1),
        )
    } else {
        let payload_offset = append_aligned(
            &mut envelope,
            &hook_v4::CallEnterPayloadV2::new(hook_v4::CallEnterPayloadV1::default()).to_le_bytes(),
        )?;
        let argument_offset = append_aligned(&mut envelope, &stamp.grant_set_ref.to_le_bytes())?;
        let ancestor_count = usize::try_from(stamp.ancestor_count)
            .unwrap_or(usize::MAX)
            .min(stamp.ancestors.len());
        let ancestors_offset = if ancestor_count == 0 {
            0
        } else {
            let offset = u32::try_from(envelope.len())
                .map_err(|_| "ancestor offset exceeds u32".to_string())?;
            for ancestor in &stamp.ancestors[..ancestor_count] {
                envelope.extend_from_slice(&ancestor.to_le_bytes());
            }
            offset
        };
        let proposed_grants_offset = if stamp.grant_count == 0 {
            0
        } else {
            let offset = u32::try_from(envelope.len())
                .map_err(|_| "grant offset exceeds u32".to_string())?;
            for index in 0..stamp.grant_count {
                envelope.extend_from_slice(
                    &hook_v4::ProposedGrantViewV2 {
                        // Standalone fixture input, not production authority.
                        object_type_id: 1,
                        grant: hook_v4::ProposedGrantViewV1 {
                            source_kind: hook_v4::PROPOSED_GRANT_ROOT_ARGUMENT,
                            effective_grant_id: index.saturating_add(1),
                            object_id: index.saturating_add(1),
                            ..hook_v4::ProposedGrantViewV1::default()
                        },
                    }
                    .to_le_bytes(),
                );
            }
            offset
        };
        let caller_contract_handle = ancestor_count
            .checked_sub(1)
            .map_or(0, |index| stamp.ancestors[index].entry_contract_handle);
        let payload = hook_v4::CallEnterPayloadV1 {
            source_domain_id: 0,
            destination_domain_id: stamp.domain_id,
            caller_contract_handle,
            callee_contract_handle: stamp.subject_id,
            entry_id: stamp.entry_id,
            entry_visibility: stamp.entry_visibility,
            argument_offset,
            argument_length: 4,
            ancestors_offset,
            ancestor_count: ancestor_count as u32,
            proposed_grants_offset,
            proposed_grant_count: stamp.grant_count,
            ..hook_v4::CallEnterPayloadV1::default()
        };
        envelope[payload_offset as usize
            ..payload_offset as usize + hook_v4::CallEnterPayloadV2::BYTE_LEN]
            .copy_from_slice(&hook_v4::CallEnterPayloadV2::new(payload).to_le_bytes());
        (
            hook_v4::SECURITY_EVENT_CALL_ENTER,
            payload_offset,
            hook_v4::CallEnterPayloadV2::BYTE_LEN as u32,
            FRAME_ID_NONE,
        )
    };

    let total_length = u32::try_from(envelope.len())
        .map_err(|_| "hook envelope exceeds u32".to_string())?;
    let typed_header = hook_v4::SecurityHookInputHeaderV1 {
        event_kind,
        binding_id: stamp.module_id,
        current_frame_id: stamp.child_frame_id,
        scope_root_frame_id,
        payload_offset,
        payload_length,
        metadata_base: HOOK_V4_METADATA_SENTINEL,
        total_length,
        ..hook_v4::SecurityHookInputHeaderV1::default()
    };
    hook_v4::validate_security_hook_input(typed_header)
        .map_err(|error| format!("invalid generated hook envelope: {error:?}"))?;
    envelope[..header_len].copy_from_slice(&typed_header.to_le_bytes());
    Ok(envelope)
}

fn validate_hook_stack(state: &VMState) -> Result<(), String> {
    let sp = state.get_register(REG_SP as usize);
    if (HOOK_STACK_BOTTOM..=HOOK_STACK_TOP).contains(&sp) {
        Ok(())
    } else {
        Err(format!(
            "security hook stack overflow: sp=0x{sp:08X}, allowed=0x{HOOK_STACK_BOTTOM:08X}..=0x{HOOK_STACK_TOP:08X}"
        ))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn immutable_hook_clone_reuses_final_image_and_rejects_source_rebinding() {
        use crate::core::prelink::test_elf::ElfBuilder;
        let mut elf = ElfBuilder::new(0).with_code(&[0x00008067]).build();
        elf[76..80].copy_from_slice(&5u32.to_le_bytes());
        let stamp = super::SecurityHookStamp::new(1, 16, elf.clone(), 0);
        let image = stamp.prepared_module().unwrap();
        let clone = stamp.clone();
        assert!(std::ptr::eq(image, clone.prepared_module().unwrap()));
        let mut rebound = clone;
        rebound.module_elf = elf.into();
        assert!(
            rebound
                .prepared_module()
                .unwrap_err()
                .contains("another immutable ELF")
        );
        let mut bad = ElfBuilder::new(0).with_code(&[0x13]).build();
        bad[76..80].copy_from_slice(&5u32.to_le_bytes());
        assert!(
            super::SecurityHookStamp::new(1, 16, bad, 0)
                .prepared_module()
                .unwrap_err()
                .contains("Continuation")
        );
    }
    use super::*;

    #[test]
    fn rejects_retired_security_versions_on_every_entry() {
        for version in [1, 2, 4] {
            let stamp = SecurityHookStamp::new(7, 20, vec![0x7f], 0).with_abi_version(version);
            for result in [
                execute_call_enter_hook(&stamp),
                execute_kcall_request_hook(&stamp),
                execute_tx_effect_check_hook(&stamp),
                Rv32CallEnterHookExecutor.execute_call_enter(&stamp),
            ] {
                assert!(
                    result
                        .unwrap_err()
                        .contains("unsupported security hook ABI version")
                );
            }
        }
    }

    #[test]
    fn rejects_raw_security_module_bytes() {
        let raw = [0x13, 0x05, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00];
        let error = load_security_module_elf(&raw).expect_err("raw module must fail");
        assert!(error.contains("parse security module ELF"));
    }

    #[test]
    fn typed_call_enter_envelope_uses_relative_bounded_regions() {
        let mut stamp = SecurityHookStamp::new(7, 20, vec![0x7F], 21)
            .with_abi_version(hook_v4::SECURITY_HOOK_ABI_V3)
            .with_call_enter_context(3, 100, 9, 11, 5, 1);
        stamp.ancestor_count = 1;
        stamp.ancestors[0] = CallAncestorViewV1 {
            frame_id: 5,
            entry_contract_handle: 77,
            entry_id: 8,
            domain_id: 0,
        };

        let envelope = build_typed_hook_envelope(&stamp, hook_v4::SECURITY_EVENT_CALL_ENTER)
            .expect("typed CALL_ENTER envelope");
        let input = hook_v4::SecurityHookInputHeaderV1::from_le_bytes(
            &envelope[..hook_v4::SecurityHookInputHeaderV1::BYTE_LEN],
        )
        .expect("typed input header");
        assert_eq!(input.event_kind, hook_v4::SECURITY_EVENT_CALL_ENTER);
        assert_eq!(input.current_frame_id, 11);
        assert_eq!(input.total_length as usize, envelope.len());
        let start = input.payload_offset as usize;
        let payload = hook_v4::TypedCallEnterView::decode(&envelope)
            .expect("typed CALL_ENTER payload")
            .payload
            .call;
        assert_eq!(payload.destination_domain_id, 3);
        assert_eq!(payload.callee_contract_handle, 100);
        assert_eq!(payload.entry_id, 9);
        assert_eq!(payload.caller_contract_handle, 77);
        assert_eq!(payload.proposed_grant_count, 1);
        assert_eq!(payload.caller_contract_handle, 77);
        assert_eq!(payload.callee_contract_handle, 100);
        assert_eq!(payload.argument_length, 4);
        assert_eq!(payload.ancestor_count, 1);
        assert_eq!(payload.proposed_grant_count, 1);
        assert_eq!(
            &envelope[payload.argument_offset as usize..payload.argument_offset as usize + 4],
            &21u32.to_le_bytes()
        );
    }

    #[test]
    fn typed_kcall_envelope_carries_authoritative_caller_and_input() {
        let stamp = SecurityHookStamp::new(7, 20, vec![0x7F], 0)
            .with_abi_version(hook_v4::SECURITY_HOOK_ABI_V3)
            .with_kcall_request_context(9, 3, 77);
        let envelope = build_typed_hook_envelope(&stamp, hook_v4::SECURITY_EVENT_KCALL_REQUEST)
            .expect("typed KCALL_REQUEST envelope");
        let input = hook_v4::SecurityHookInputHeaderV1::from_le_bytes(
            &envelope[..hook_v4::SecurityHookInputHeaderV1::BYTE_LEN],
        )
        .expect("typed input header");
        let start = input.payload_offset as usize;
        let payload = hook_v4::KCallRequestPayloadV1::from_le_bytes(
            &envelope[start..start + hook_v4::KCallRequestPayloadV1::BYTE_LEN],
        )
        .expect("typed KCALL_REQUEST payload");
        assert_eq!(payload.kcall_id, 9);
        assert_eq!(payload.caller_domain_id, 3);
        assert_eq!(payload.caller_contract_handle, 77);
        assert_eq!(payload.input_length, 4);
    }

    #[test]
    fn typed_effect_envelope_carries_existing_suite4_material_bytes() {
        let material = vec![0x53, 0x34, 0x45, 0x46, 1, 2, 3, 4];
        let mut stamp = SecurityHookStamp::new(7, 20, vec![0x7F], 0)
            .with_abi_version(hook_v4::SECURITY_HOOK_ABI_V3);
        stamp.tx_effect = Some(TxEffectHookStamp {
            effect_material: material.clone(),
            ..Default::default()
        });

        let envelope = build_typed_hook_envelope(&stamp, hook_v4::SECURITY_EVENT_TX_EFFECT_CHECK)
            .expect("typed TX_EFFECT_CHECK envelope");
        let input = hook_v4::SecurityHookInputHeaderV1::from_le_bytes(
            &envelope[..hook_v4::SecurityHookInputHeaderV1::BYTE_LEN],
        )
        .expect("typed input header");
        let start = input.payload_offset as usize;
        let payload = hook_v4::TxEffectCheckPayloadV1::from_le_bytes(
            &envelope[start..start + hook_v4::TxEffectCheckPayloadV1::BYTE_LEN],
        )
        .expect("typed effect payload");
        assert_eq!(payload.effect_material_length as usize, material.len());
        let material_start = payload.effect_material_offset as usize;
        assert_eq!(
            &envelope[material_start..material_start + material.len()],
            material
        );
    }

    #[test]
    fn typed_return_status_is_not_the_policy_decision() {
        let mut state = VMState::new(HOOK_MEMORY_SIZE);
        state.set_register(REG_A0 as usize, 1);
        let error = decode_typed_hook_result(&state).expect_err("nonzero a0 is an ABI fault");
        assert!(error.contains("ABI fault 1"));

        state.set_register(REG_A0 as usize, 0);
        state
            .memory
            .write_bytes(
                HOOK_V4_OUTPUT_ADDRESS,
                &hook_v4::SecurityHookOutputV1 {
                    decision: hook_v4::SECURITY_DECISION_DENY,
                    error_code: 7,
                }
                .to_le_bytes(),
            )
            .expect("write typed DENY output");
        assert_eq!(
            decode_typed_hook_result(&state).expect("decode typed DENY"),
            CallEnterHookDecision::Deny { module_status: 7 }
        );
    }

    #[test]
    fn typed_helper_cfi_allows_only_the_current_four_trampolines() {
        let table = hook_v4::SecurityModuleHelperTableV2::canonical();
        for offset in [
            table.ref_len_offset,
            table.ref_read_offset,
            table.authority_lookup_offset,
            table.observe_effect_writes_offset,
        ] {
            let mut state = VMState::new(HOOK_MEMORY_SIZE);
            state.set_register(REG_RA as usize, 0x80);
            emulate_typed_helper_or_reject(&mut state, KERNEL_BASE + offset)
                .expect("canonical helper target");
            assert_eq!(state.pc, 0x80);
            assert_eq!(
                state.get_register(REG_A0 as usize),
                hook_v4::SECURITY_HELPER_STATUS_BAD_REFERENCE_V2
            );
        }

        let mut state = VMState::new(HOOK_MEMORY_SIZE);
        assert!(
            emulate_typed_helper_or_reject(&mut state, KERNEL_BASE + 0x2000)
                .expect_err("arbitrary Kernel text must be rejected")
                .contains("non-helper Kernel target")
        );
    }
}
