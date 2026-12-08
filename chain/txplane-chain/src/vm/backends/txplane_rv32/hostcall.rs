//! Register convention for the three ledger HCALLs.
//!
//! Guest-memory translation belongs to the backend. This module only checks the
//! frozen `a0..a3, a7` calling convention and
//! forwards to [`LedgerHcallRuntime`].

use txplane_abi::suite::stable_v1::effect::{
    RECIPIENT_ADDRESS, RECIPIENT_CONTRACT,
};

use crate::{
    abi::{
        EventMaterial, ExecutionOutcome, FailureKind, FailureMaterial, FeeSettlement,
        LedgerOperation, ObjectMaterial, OwnershipMaterial, OwnershipRecipient,
        RootObjectProjection, RootResult, StagedExecutionResult, WriteEpochMaterial,
    },
    error::{ChainError, ErrorCode},
    ledger_abi::{
        FAILURE_MATERIAL_V1_SIZE, FAILURE_USER_PANIC, FAILURE_USER_TRAP, HCALL_EFFECT_ABORT,
        HCALL_EFFECT_STAGE, HCALL_STATE_IMPORT_TX,
    },
    ledger_runtime::{
        EffectHcallOutcome, HcallStatus, LedgerHcallRuntime,
        MaterializeError, ReclaimPermit, StagedFailureResult,
    },
};

const HCALL_COST: u64 = 1;

/// Guest pages are 4 KiB, matching the granularity a page-span handle would
/// describe once a real kernel owns this address space.
pub const GUEST_PAGE: usize = 0x1000;

/// Page-aligned guest address space for one transaction: a guard page, then the
/// imported transaction, the effect request, and the borrowed material payloads.
///
/// Sizing it per transaction is what keeps a large import or a large staged
/// payload from silently running into the next region. Page zero is never
/// mapped, so a null address stays an out-of-bounds address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestLayout {
    pub import: u32,
    pub request: u32,
    pub payload: u32,
    size: usize,
}

impl GuestLayout {
    pub fn new(
        import_bytes: usize,
        request_bytes: usize,
        payload_bytes: usize,
    ) -> Result<Self, ChainError> {
        let import = GUEST_PAGE;
        let request = import
            .checked_add(region(import_bytes))
            .ok_or_else(guest_too_large)?;
        let payload = request
            .checked_add(region(request_bytes))
            .ok_or_else(guest_too_large)?;
        let size = payload
            .checked_add(region(payload_bytes))
            .ok_or_else(guest_too_large)?;
        Ok(Self {
            import: u32::try_from(import).map_err(|_| guest_too_large())?,
            request: u32::try_from(request).map_err(|_| guest_too_large())?,
            payload: u32::try_from(payload).map_err(|_| guest_too_large())?,
            size,
        })
    }

    #[must_use]
    pub const fn size(self) -> usize {
        self.size
    }
}

/// Rounds a region up to whole pages, and never to nothing: an empty region
/// still gets a page so the following region keeps a distinct address.
fn region(bytes: usize) -> usize {
    bytes.div_ceil(GUEST_PAGE).max(1).saturating_mul(GUEST_PAGE)
}

fn guest_too_large() -> ChainError {
    ChainError::new(
        ErrorCode::ResourceLimitExceeded,
        "transaction does not fit in a guest address space",
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestRegs {
    pub a0: u32,
    pub a1: u32,
    pub a2: u32,
    pub a3: u32,
    pub a7: u32,
}

#[derive(Debug)]
pub enum HcallDispatch {
    Returned {
        a0: u32,
        #[allow(dead_code)]
        a1: u32,
    },
    Terminated {
        permit: Option<ReclaimPermit>,
    },
}

pub fn dispatch(
    regs: GuestRegs,
    memory: &mut [u8],
    runtime: &mut LedgerHcallRuntime,
    transaction_id: u64,
    gas_object_id: u64,
) -> Result<HcallDispatch, ChainError> {
    runtime.record_hcall();
    match regs.a7 {
        HCALL_STATE_IMPORT_TX => import(regs, memory, runtime),
        HCALL_EFFECT_STAGE => stage(regs, memory, runtime, transaction_id, gas_object_id),
        HCALL_EFFECT_ABORT => abort(regs, memory, runtime, gas_object_id),
        _ => Ok(HcallDispatch::Returned {
            a0: HcallStatus::InvalidArgument as u32,
            a1: 0,
        }),
    }
}

fn import(
    regs: GuestRegs,
    memory: &mut [u8],
    runtime: &mut LedgerHcallRuntime,
) -> Result<HcallDispatch, ChainError> {
    if regs.a0 != 0 || regs.a1 != 0 {
        return Ok(HcallDispatch::Returned {
            a0: HcallStatus::InvalidArgument as u32,
            a1: 0,
        });
    }
    // The runtime spends the single import opportunity as soon as it hands the
    // bytes over, so an unwritable destination has to be refused before that.
    let required = runtime.tx_input_len();
    if runtime.can_import() && regs.a3 >= required && !guest_range_fits(memory, regs.a2, required) {
        return Ok(HcallDispatch::Returned {
            a0: HcallStatus::OutOfBounds as u32,
            a1: required,
        });
    }
    let result = runtime.import_tx(regs.a3);
    if result.status == HcallStatus::Ok {
        write_slice(memory, regs.a2, &result.bytes)?;
    }
    Ok(HcallDispatch::Returned {
        a0: result.status as u32,
        a1: result.value,
    })
}

fn stage(
    regs: GuestRegs,
    memory: &[u8],
    runtime: &mut LedgerHcallRuntime,
    transaction_id: u64,
    gas_object_id: u64,
) -> Result<HcallDispatch, ChainError> {
    if regs.a2 != 0 || regs.a3 != 0 {
        return Ok(HcallDispatch::Returned {
            a0: HcallStatus::InvalidArgument as u32,
            a1: 0,
        });
    }
    // The scripted engine has no interpreter behind it, so there is no second balance to
    // price against: the runtime's own budget is the only waterline there is.
    let waterline = runtime.gas_left();
    match runtime.stage_request(
        HCALL_COST,
        waterline,
        || copy_request(memory, regs.a0, regs.a1),
        |decoded, gas_used| {
            materialize_stage(decoded, memory, transaction_id, gas_object_id, gas_used)
        },
    )? {
        EffectHcallOutcome::OutOfGas => Ok(HcallDispatch::Terminated { permit: None }),
        EffectHcallOutcome::Status(status) => Ok(HcallDispatch::Returned {
            a0: status as u32,
            a1: 0,
        }),
        EffectHcallOutcome::Terminated(permit) => Ok(HcallDispatch::Terminated { permit }),
    }
}

fn abort(
    regs: GuestRegs,
    memory: &[u8],
    runtime: &mut LedgerHcallRuntime,
    gas_object_id: u64,
) -> Result<HcallDispatch, ChainError> {
    if regs.a1 != u32::try_from(FAILURE_MATERIAL_V1_SIZE).expect("32 fits")
        || regs.a2 != 0
        || regs.a3 != 0
    {
        return Ok(HcallDispatch::Returned {
            a0: HcallStatus::InvalidArgument as u32,
            a1: 0,
        });
    }
    let waterline = runtime.gas_left();
    match runtime.abort_request(
        HCALL_COST,
        waterline,
        || copy_request(memory, regs.a0, regs.a1),
        |decoded, gas_used| materialize_abort(decoded, memory, gas_object_id, gas_used),
    )? {
        EffectHcallOutcome::OutOfGas => Ok(HcallDispatch::Terminated { permit: None }),
        EffectHcallOutcome::Status(status) => Ok(HcallDispatch::Returned {
            a0: status as u32,
            a1: 0,
        }),
        EffectHcallOutcome::Terminated(permit) => Ok(HcallDispatch::Terminated { permit }),
    }
}

fn materialize_stage(
    request: txplane_abi::suite::stable_v1::effect::EffectStageRequestV1<'_>,
    memory: &[u8],
    transaction_id: u64,
    gas_object_id: u64,
    gas_used: u64,
) -> Result<StagedExecutionResult, MaterializeError> {
    let events = request
        .event_materials()
        .map(|event| {
            Ok(EventMaterial {
                emitter_artifact_id: None,
                source_frame_id: event.source_frame_id,
                emitter_contract_handle: event.emitter_contract_handle,
                event_type: event.event_type,
                topics: borrow(memory, event.topics_address, event.topics_length)?,
                payload: borrow(memory, event.payload_address, event.payload_length)?,
            })
        })
        .collect::<Result<Vec<_>, MaterializeError>>()?;
    let returned = borrow(
        memory,
        request.root_result.result_address,
        request.root_result.result_length,
    )?;
    let object_materials = request
        .object_materials()
        .map(|material| {
            let operation = match material.operation {
                txplane_abi::suite::stable_v1::effect::LEDGER_CREATE => LedgerOperation::Create,
                txplane_abi::suite::stable_v1::effect::LEDGER_UPDATE => LedgerOperation::Update,
                txplane_abi::suite::stable_v1::effect::LEDGER_DELETE => LedgerOperation::Delete,
                _ => return Err(MaterializeError::Status(HcallStatus::InvalidArgument)),
            };
            let ownership = request.ownership_of(&material).map(|ownership| {
                let recipient_bytes = request.recipient_of(&ownership);
                let recipient = match ownership.recipient_form {
                    RECIPIENT_ADDRESS => OwnershipRecipient::Encoded(recipient_bytes.to_vec()),
                    RECIPIENT_CONTRACT => OwnershipRecipient::Contract(u32::from_le_bytes(
                        recipient_bytes
                            .try_into()
                            .map_err(|_| MaterializeError::Status(HcallStatus::InvalidArgument))?,
                    )),
                    txplane_abi::suite::stable_v1::effect::RECIPIENT_OBJECT => {
                        OwnershipRecipient::Object(u32::from_le_bytes(
                            recipient_bytes.try_into().map_err(|_| {
                                MaterializeError::Status(HcallStatus::InvalidArgument)
                            })?,
                        ))
                    }
                    txplane_abi::suite::stable_v1::effect::RECIPIENT_SHARED
                        if recipient_bytes == [0; 8] =>
                    {
                        OwnershipRecipient::Shared(0)
                    }
                    txplane_abi::suite::stable_v1::effect::RECIPIENT_IMMUTABLE
                        if recipient_bytes == [0; 4] =>
                    {
                        OwnershipRecipient::Immutable
                    }
                    _ => return Err(MaterializeError::Status(HcallStatus::InvalidArgument)),
                };
                Ok(OwnershipMaterial {
                    source_grant_id: ownership.source_grant_id,
                    source_frame_id: ownership.source_frame_id,
                    source_contract_handle: None,
                    source_grant_status: None,
                    bound_state_key: ownership.bound_state_key,
                    recipient,
                })
            });
            Ok(ObjectMaterial {
                object_id: material.object_id,
                operation,
                object_type_id: Some(material.object_type_id),
                logical_length: material.logical_length,
                // This scripted backend has no PageSpan registry. Real Suite 4
                // object effects run through `LedgerBridge`, which synchronously
                // resolves exactly `logical_length` bytes from the span.
                data: Vec::new(),
                ownership: ownership.transpose()?,
                write_epochs: request
                    .epochs_of(&material)
                    .map(|epoch| WriteEpochMaterial {
                        grant_id: epoch.grant_id,
                        source_frame_id: epoch.source_frame_id,
                    })
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, MaterializeError>>()?;
    Ok(StagedExecutionResult {
        transaction_id,
        outcome: ExecutionOutcome::Return(RootResult {
            bytes: returned,
            object_projections: request
                .object_projections()
                .map(|projection| RootObjectProjection {
                    value_path_id: projection.value_path_id,
                    object_id: projection.object_id,
                    range_offset: 0,
                    range_length: 0,
                })
                .collect(),
        }),
        object_materials,
        events,
        fee_settlement: FeeSettlement {
            gas_object_id,
            gas_used,
            fee_amount: gas_used,
        },
    })
}

fn materialize_abort(
    raw: crate::ledger_abi::FailureMaterialV1,
    memory: &[u8],
    gas_object_id: u64,
    gas_used: u64,
) -> Result<StagedFailureResult, MaterializeError> {
    let kind = match raw.kind {
        FAILURE_USER_PANIC => FailureKind::UserPanic,
        FAILURE_USER_TRAP => FailureKind::UserTrap,
        _ => FailureKind::SemanticError,
    };
    let message = borrow(memory, raw.message_address, raw.message_length)?;
    Ok(StagedFailureResult {
        failure: FailureMaterial {
            kind,
            error_code: raw.error_code,
            source_frame_id: raw.source_frame_id,
            source_contract_handle: raw.source_contract_handle,
            message,
        },
        fee_settlement: FeeSettlement {
            gas_object_id,
            gas_used,
            fee_amount: gas_used,
        },
    })
}

/// Copies a guest range into host memory, rejecting anything the guest could
/// not legally hand over.
fn borrow(memory: &[u8], address: u32, length: u32) -> Result<Vec<u8>, MaterializeError> {
    read_slice(memory, address, length)
        .map(<[u8]>::to_vec)
        .map_err(|_| MaterializeError::Status(HcallStatus::OutOfBounds))
}

/// Reads the HCALL request itself. Called only after the HCALL has been paid
/// for, so an unreadable descriptor is a plain structure failure.
fn copy_request(memory: &[u8], address: u32, length: u32) -> Result<Vec<u8>, HcallStatus> {
    read_slice(memory, address, length)
        .map(<[u8]>::to_vec)
        .map_err(|_| HcallStatus::OutOfBounds)
}

fn guest_range_fits(memory: &[u8], address: u32, length: u32) -> bool {
    read_slice(memory, address, length).is_ok()
}

fn read_slice(memory: &[u8], address: u32, length: u32) -> Result<&[u8], ChainError> {
    if length == 0 {
        return Ok(&[]);
    }
    let start = usize::try_from(address).map_err(|_| out_of_bounds())?;
    let len = usize::try_from(length).map_err(|_| out_of_bounds())?;
    let end = start.checked_add(len).ok_or_else(out_of_bounds)?;
    memory.get(start..end).ok_or_else(out_of_bounds)
}

fn write_slice(memory: &mut [u8], address: u32, bytes: &[u8]) -> Result<(), ChainError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let start = usize::try_from(address).map_err(|_| out_of_bounds())?;
    let end = start.checked_add(bytes.len()).ok_or_else(out_of_bounds)?;
    let slot = memory.get_mut(start..end).ok_or_else(out_of_bounds)?;
    slot.copy_from_slice(bytes);
    Ok(())
}

fn out_of_bounds() -> ChainError {
    ChainError::new(ErrorCode::InvalidAbi, "guest buffer is outside VM memory")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger_abi::{
        EffectStageRequestV1, EventMaterialV1, FailureMaterialV1, encode_effect_stage_request,
        encode_failure_material,
    };
    use crate::ledger_runtime::TerminalResult;

    /// A roomy fixed layout: these tests exercise the register convention, not
    /// the sizing logic, so one page per region is plenty.
    fn test_layout() -> GuestLayout {
        GuestLayout::new(GUEST_PAGE, GUEST_PAGE, GUEST_PAGE).expect("test layout")
    }

    fn test_memory() -> (GuestLayout, Vec<u8>) {
        let layout = test_layout();
        let memory = vec![0; layout.size()];
        (layout, memory)
    }

    fn empty_stage() -> Vec<u8> {
        encode_effect_stage_request(&EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: Vec::new(),
            root_memory_view_id: 1,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        })
        .expect("empty stage request")
    }

    fn import_ok(runtime: &mut LedgerHcallRuntime, memory: &mut [u8], layout: GuestLayout) {
        let imported = dispatch(
            GuestRegs {
                a0: 0,
                a1: 0,
                a2: layout.import,
                a3: u32::try_from(memory.len() - layout.import as usize).unwrap(),
                a7: HCALL_STATE_IMPORT_TX,
            },
            memory,
            runtime,
            1,
            90,
        )
        .expect("import");
        assert!(matches!(imported, HcallDispatch::Returned { a0: 0, .. }));
    }

    #[test]
    fn import_rejects_nonzero_a0_without_consuming_the_slot() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        let rejected = dispatch(
            GuestRegs {
                a0: 1,
                a1: 0,
                a2: layout.import,
                a3: 64,
                a7: HCALL_STATE_IMPORT_TX,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("convention check");
        assert!(matches!(
            rejected,
            HcallDispatch::Returned {
                a0: status,
                ..
            } if status == HcallStatus::InvalidArgument as u32
        ));
        import_ok(&mut runtime, &mut memory, layout);
    }

    #[test]
    fn stage_register_mismatch_returns_status_and_does_not_terminate() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        import_ok(&mut runtime, &mut memory, layout);
        let rejected = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: 4,
                a2: 1,
                a3: 0,
                a7: HCALL_EFFECT_STAGE,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("convention check");
        assert!(matches!(
            rejected,
            HcallDispatch::Returned {
                a0: status,
                ..
            } if status == HcallStatus::InvalidArgument as u32
        ));
        assert!(runtime.terminal_result().is_none());
    }

    #[test]
    fn malformed_stage_body_returns_status_and_stays_running() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        import_ok(&mut runtime, &mut memory, layout);
        memory[layout.request as usize..layout.request as usize + 4].copy_from_slice(&[0; 4]);
        let rejected = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: 4,
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_STAGE,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("malformed stage");
        assert!(matches!(
            rejected,
            HcallDispatch::Returned {
                a0: status,
                ..
            } if status == HcallStatus::InvalidArgument as u32
        ));
        assert!(runtime.terminal_result().is_none());

        let request = empty_stage();
        memory[layout.request as usize..layout.request as usize + request.len()]
            .copy_from_slice(&request);
        let terminated = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: u32::try_from(request.len()).unwrap(),
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_STAGE,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("valid stage");
        assert!(matches!(terminated, HcallDispatch::Terminated { .. }));
        let Some(TerminalResult::Success(staged)) = runtime.terminal_result() else {
            panic!("successful stage must terminate with host-owned materials");
        };
        assert!(staged.object_materials.is_empty());
        assert!(staged.events.is_empty());
    }

    #[test]
    fn abort_requires_32_byte_a1_and_successful_abort_does_not_return() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        import_ok(&mut runtime, &mut memory, layout);
        let rejected = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: 16,
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_ABORT,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("convention check");
        assert!(matches!(
            rejected,
            HcallDispatch::Returned {
                a0: status,
                ..
            } if status == HcallStatus::InvalidArgument as u32
        ));
        assert!(runtime.terminal_result().is_none());

        let request = encode_failure_material(&FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 7,
            source_frame_id: 0,
            source_contract_handle: 0,
            message_memory_view_id: 0,
            message_address: 0,
            message_length: 0,
            reserved: 0,
        })
        .expect("failure encoding");
        memory[layout.request as usize..layout.request as usize + request.len()]
            .copy_from_slice(&request);
        let terminated = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: 32,
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_ABORT,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("valid abort");
        assert!(matches!(
            terminated,
            HcallDispatch::Terminated { permit: Some(_) }
        ));
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::Failure(_))
        ));
    }

    #[test]
    fn import_that_cannot_be_written_keeps_the_import_opportunity() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        let unwritable = dispatch(
            GuestRegs {
                a0: 0,
                a1: 0,
                a2: u32::try_from(layout.size()).unwrap() - 2,
                a3: 64,
                a7: HCALL_STATE_IMPORT_TX,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("unwritable destination");
        assert!(matches!(
            unwritable,
            HcallDispatch::Returned { a0: status, a1: required }
                if status == HcallStatus::OutOfBounds as u32 && required as usize == crate::ledger_abi::test_input(Vec::new()).len()
        ));
        assert!(memory.iter().all(|byte| *byte == 0));
        import_ok(&mut runtime, &mut memory, layout);
        assert_eq!(
            &memory[layout.import as usize
                ..layout.import as usize + crate::ledger_abi::test_input(Vec::new()).len()],
            &crate::ledger_abi::test_input(Vec::new())
        );
    }

    #[test]
    fn stage_without_gas_goes_out_of_gas_before_reading_the_request() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 0);
        let (layout, mut memory) = test_memory();
        let terminated = dispatch(
            GuestRegs {
                a0: u32::try_from(layout.size()).unwrap() + 4096,
                a1: 40,
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_STAGE,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("out of gas stage");
        assert!(matches!(
            terminated,
            HcallDispatch::Terminated { permit: None }
        ));
        assert!(matches!(
            runtime.terminal_result(),
            Some(TerminalResult::OutOfGas)
        ));
    }

    #[test]
    fn event_material_outside_guest_memory_is_a_structure_failure() {
        let mut runtime = LedgerHcallRuntime::new(crate::ledger_abi::test_input(Vec::new()), 100);
        let (layout, mut memory) = test_memory();
        import_ok(&mut runtime, &mut memory, layout);
        let request = encode_effect_stage_request(&EffectStageRequestV1 {
            object_materials: Vec::new(),
            write_epochs: Vec::new(),
            ownership_materials: Vec::new(),
            recipient_bytes: Vec::new(),
            event_materials: vec![EventMaterialV1 {
                source_frame_id: 1,
                emitter_contract_handle: 0,
                event_type: 5,
                topics_address: 0,
                topics_length: 0,
                payload_address: u32::try_from(layout.size()).unwrap() + 4096,
                payload_length: 8,
            }],
            root_memory_view_id: 1,
            result_address: 0,
            result_length: 0,
            object_projections: Vec::new(),
        })
        .expect("stage request with a borrowed event payload");
        memory[layout.request as usize..layout.request as usize + request.len()]
            .copy_from_slice(&request);
        let rejected = dispatch(
            GuestRegs {
                a0: layout.request,
                a1: u32::try_from(request.len()).unwrap(),
                a2: 0,
                a3: 0,
                a7: HCALL_EFFECT_STAGE,
            },
            &mut memory,
            &mut runtime,
            1,
            90,
        )
        .expect("unreadable event payload");
        assert!(
            matches!(
                rejected,
                HcallDispatch::Returned { a0: status, .. }
                    if status == HcallStatus::OutOfBounds as u32
            ),
            "an unreachable borrow must not stage as an empty payload"
        );
        assert!(runtime.terminal_result().is_none());
    }
}
