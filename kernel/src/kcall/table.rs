//! Stable V1 KCallTable dispatch fixed by the active ExecutionProfile.

use kernel_abi::gate::{
    KCALL_CALL, KCALL_EVENT, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE, KCALL_OBJECT_LOOKUP, KCALL_OBJECT_TRANSFER,
    KCALL_PANIC, KCALL_RETURN, STATUS_EINVAL, STATUS_EPERM, STATUS_OK, STATUS_UNKNOWN_KCALL,
};

use crate::{
    execution_profile::AdmittedKCallRequest, kcall::wire::InputBuf, softtrap::SoftTrapView, syscall::orch_trap,
};

// Control and unchanged handlers return only the external status. Incremental
// handlers own their proof and enter the return boundary without exporting it.
type Handler = fn(&SoftTrapView, &AdmittedKCallRequest) -> i32;

/// One frozen KCALL handler entry.
#[derive(Clone, Copy)]
pub struct KCallEntry {
    pub id: u32,
    handler: Handler,
}

/// ExecutionProfile-frozen KCALL map for this guest build.
#[derive(Clone, Copy)]
pub struct KCallTable {
    pub entries: &'static [KCallEntry],
}

impl KCallTable {
    /// Looks up a handler for `call_id`.
    #[inline]
    fn lookup(self, call_id: u32) -> Option<Handler> {
        self.entries
            .iter()
            .find(|entry| entry.id == call_id)
            .map(|entry| entry.handler)
    }

    /// Dispatches one Stable V1 built-in or Profile-owned function KCALL.
    #[inline]
    pub(crate) fn dispatch(self, view: &SoftTrapView, call_id: u32) -> i32 {
        use crate::execution_profile::AdmittedKCallV1;
        #[cfg(any(feature = "e07-static", feature = "e07-nr-static"))]
        if call_id == 0x707 {
            match crate::hook::dispatch_kcall_request(view) {
                crate::policy::system::FilterResult::Allow => {
                    return crate::e07_security::query(view);
                }
                crate::policy::system::FilterResult::Deny(status) => return status,
            }
        }

        #[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
        if call_id == 0x708 {
            return match crate::hook::dispatch_kcall_request(view) {
                crate::policy::system::FilterResult::Allow => crate::e07_grant_shape::query(view),
                crate::policy::system::FilterResult::Deny(status) => status,
            };
        }

        #[cfg(feature = "e07-synth-static")]
        if call_id == 0x709 {
            return match crate::hook::dispatch_kcall_request(view) {
                crate::policy::system::FilterResult::Allow => crate::e07_synthetic::query(view),
                crate::policy::system::FilterResult::Deny(status) => status,
            };
        }
        #[cfg(feature = "e07-mixed-static")]
        if call_id == 0x70a {
            return match crate::hook::dispatch_kcall_request(view) {
                crate::policy::system::FilterResult::Allow => crate::e07_mixed::query(view),
                crate::policy::system::FilterResult::Deny(status) => status,
            };
        }
        let Some((admitted, request)) = crate::execution_profile::admitted_kcall_for_dispatch(call_id) else {
            return STATUS_UNKNOWN_KCALL;
        };
        match admitted {
            AdmittedKCallV1::CoreService => match crate::hook::dispatch_admitted_kcall_request(view, &request) {
                crate::policy::system::FilterResult::Allow => {
                    crate::security_evidence::handler_enter();
                    crate::coin::dispatch(view, call_id)
                }
                crate::policy::system::FilterResult::Deny(status) if status == STATUS_EPERM => {
                    crate::gate_error::terminate_kcall_policy_deny(view.trap_pc, "txplane: Core service denied\n")
                }
                crate::policy::system::FilterResult::Deny(status) => status,
            },
            AdmittedKCallV1::Builtin => {
                let Some(handler) = self.lookup(call_id) else {
                    crate::gate_error::terminate_internal(
                        crate::gate_error::exit::EXECUTION_PROFILE,
                        "txplane: Profile built-in has no GK handler\n",
                    );
                };
                match crate::hook::dispatch_admitted_kcall_request(view, &request) {
                    crate::policy::system::FilterResult::Allow => {
                        crate::security_evidence::handler_enter();
                        handler(view, &request)
                    }
                    crate::policy::system::FilterResult::Deny(status) if status == STATUS_EPERM => {
                        crate::gate_error::terminate_kcall_policy_deny(
                            view.trap_pc,
                            "txplane: KCALL_REQUEST denied by Profile hook\n",
                        )
                    }
                    crate::policy::system::FilterResult::Deny(status) => status,
                }
            }
            AdmittedKCallV1::Function {
                handler_entry_offset,
                abi,
            } => dispatch_function_kcall(view, call_id, handler_entry_offset, abi, &request),
        }
    }
}

fn call(view: &SoftTrapView, _: &AdmittedKCallRequest) -> i32 {
    orch_trap::kcall_call(view)
}
fn return_call(view: &SoftTrapView, _: &AdmittedKCallRequest) -> i32 {
    orch_trap::kcall_return(view)
}
fn panic_call(view: &SoftTrapView, _: &AdmittedKCallRequest) -> i32 {
    orch_trap::kcall_panic(view)
}

// These operations keep the original single return-time convergence check.
// They do not acquire an incremental proof that has no old maintenance to replace.
fn event(view: &SoftTrapView, _: &AdmittedKCallRequest) -> i32 {
    orch_trap::kcall_event(view, None)
}
fn lookup(view: &SoftTrapView, _: &AdmittedKCallRequest) -> i32 {
    orch_trap::kcall_object_lookup(view, None)
}

#[inline]
fn finish_incremental(view: &SoftTrapView, status: i32, proof: Option<&mut crate::grant::CurrentKcall>) -> ! {
    super::check_status(status, view.trap_pc);
    if let Some(completed) = proof.and_then(|p| super::CompletedKcall::new(status, p)) {
        crate::hcall::resume_completed_kcall(completed);
    }
    crate::hcall::resume_kcall_return(status)
}

fn create(view: &SoftTrapView, request: &AdmittedKCallRequest) -> i32 {
    let mut proof = crate::grant::CurrentKcall::begin(request, view.a7);
    let status = orch_trap::kcall_object_create(view, proof.as_ref());
    finish_incremental(view, status, proof.as_mut())
}

fn delete(view: &SoftTrapView, request: &AdmittedKCallRequest) -> i32 {
    let mut proof = crate::grant::CurrentKcall::begin(request, view.a7);
    let status = orch_trap::kcall_object_delete(view, proof.as_ref());
    finish_incremental(view, status, proof.as_mut())
}

fn transfer(view: &SoftTrapView, request: &AdmittedKCallRequest) -> i32 {
    let mut proof = crate::grant::CurrentKcall::begin(request, view.a7);
    let status = orch_trap::kcall_object_transfer(view, proof.as_ref());
    finish_incremental(view, status, proof.as_mut())
}

fn dispatch_function_kcall(
    view: &SoftTrapView,
    call_id: u32,
    handler_entry_offset: u32,
    abi: kernel_abi::wire::execution_profile::FunctionKCallAbiV1,
    request: &crate::execution_profile::AdmittedKCallRequest,
) -> i32 {
    use kernel_abi::wire::kernel_module::{FUNCTION_MODULE_ERROR, FUNCTION_MODULE_OK};

    if view.a1 > abi.max_request_bytes
        || (view.a1 == 0) != (view.a0 == 0)
        || (view.a1 != 0 && InputBuf::open(view.a0, view.a1).is_err())
        || (view.a2 == 0) != (view.a3 == 0)
        || (abi.max_result_bytes == 0 && (view.a2 != 0 || view.a3 != 0))
        || (view.a3 != 0 && InputBuf::open(view.a2, view.a3).is_err())
    {
        return STATUS_EINVAL;
    }

    match crate::hook::dispatch_function_request(view, request, &abi) {
        crate::policy::system::FilterResult::Allow => {}
        crate::policy::system::FilterResult::Deny(status) if status == STATUS_EPERM => {
            crate::gate_error::terminate_kcall_policy_deny(
                view.trap_pc,
                "txplane: FUNCTION KCALL_REQUEST denied by Profile hook\n",
            )
        }
        crate::policy::system::FilterResult::Deny(status) => return status,
    }

    let Some((handler_va, module)) = crate::execution_profile::function_handler_entry(handler_entry_offset) else {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::EXECUTION_PROFILE,
            "txplane: FUNCTION handler is not owned by an admitted module\n",
        );
    };
    crate::security_evidence::handler_enter();
    crate::coin::services::enter(view, call_id, module);
    let Some((status, detail)) =
        crate::policy::module::invoke_function_export(handler_va, module, view.a0, view.a1, view.a2, view.a3)
    else {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::EXECUTION_PROFILE,
            "txplane: FUNCTION module ABI mismatch\n",
        );
    };

    crate::coin::services::leave();
    match status {
        FUNCTION_MODULE_OK if detail <= view.a3 && detail <= abi.max_result_bytes && (view.a2 != 0 || detail == 0) => {
            crate::softtrap::set_output_len(detail);
            STATUS_OK
        }
        FUNCTION_MODULE_ERROR if crate::execution_profile::function_error_is_allowed(abi, detail) => {
            crate::gate_error::terminate_function_semantic_error(detail, view.trap_pc)
        }
        _ => crate::gate_error::terminate_internal(
            crate::gate_error::exit::MODULE_BAD_RETURN,
            "txplane: FUNCTION module returned invalid status/detail\n",
        ),
    }
}

/// Stable V1's eight built-in KCALL handlers.
pub static STABLE_V1_KCALL_TABLE: KCallTable = KCallTable {
    entries: &[
        KCallEntry {
            id: KCALL_CALL,
            handler: call,
        },
        KCallEntry {
            id: KCALL_RETURN,
            handler: return_call,
        },
        KCallEntry {
            id: KCALL_PANIC,
            handler: panic_call,
        },
        KCallEntry {
            id: KCALL_EVENT,
            handler: event,
        },
        KCallEntry {
            id: KCALL_OBJECT_CREATE,
            handler: create,
        },
        KCallEntry {
            id: KCALL_OBJECT_DELETE,
            handler: delete,
        },
        KCallEntry {
            id: KCALL_OBJECT_TRANSFER,
            handler: transfer,
        },
        KCallEntry {
            id: KCALL_OBJECT_LOOKUP,
            handler: lookup,
        },
        #[cfg(any(feature = "e07-function-builtin", feature = "e07-function-host"))]
        KCallEntry {
            id: crate::e07_function::KCALL_ID,
            handler: crate::e07_function::dispatch,
        },
    ],
};

#[inline]
pub fn active_table() -> KCallTable {
    STABLE_V1_KCALL_TABLE
}

const _: () = assert!(
    STABLE_V1_KCALL_TABLE.entries.len()
        == 8 + cfg!(any(feature = "e07-function-builtin", feature = "e07-function-host")) as usize
);
const _: () = assert!(KCALL_CALL == 1);
const _: () = assert!(KCALL_RETURN == 2);
const _: () = assert!(KCALL_PANIC == 3);
const _: () = assert!(KCALL_EVENT == 4);
const _: () = assert!(KCALL_OBJECT_CREATE == 5);
const _: () = assert!(KCALL_OBJECT_DELETE == 6);
const _: () = assert!(KCALL_OBJECT_TRANSFER == 7);
const _: () = assert!(KCALL_OBJECT_LOOKUP == 8);

#[cfg(test)]
mod tests {
    use kernel_abi::{
        contract_table::CONTRACT_HANDLE_INVALID,
        gate::{CallRequestV1, KCALL_ALLOC, KCALL_SERVICE, STATUS_EINVAL},
    };

    use super::*;

    #[test]
    fn stable_v1_registers_only_selected_builtins() {
        for id in 1..=8 {
            assert!(STABLE_V1_KCALL_TABLE.lookup(id).is_some());
        }
        assert!(STABLE_V1_KCALL_TABLE.lookup(KCALL_ALLOC).is_none());
        assert!(STABLE_V1_KCALL_TABLE.lookup(KCALL_SERVICE).is_none());
        assert!(STABLE_V1_KCALL_TABLE.lookup(0x105).is_none());
        assert!(STABLE_V1_KCALL_TABLE.lookup(0x106).is_none());
    }

    #[test]
    fn call_req_without_live_caller_binding_is_rejected() {
        crate::frame_table::reset_for_test();
        crate::kernel_state::set_current_slot(0);
        let mut buf = [0u8; CallRequestV1::BYTE_LEN as usize];
        let req = CallRequestV1::new(CONTRACT_HANDLE_INVALID);
        buf[0..4].copy_from_slice(&req.call_import_id.to_le_bytes());
        let mut view = SoftTrapView::test_empty();
        view.a0 = buf.as_ptr() as u32;
        view.a1 = CallRequestV1::BYTE_LEN;
        assert_eq!(orch_trap::kcall_call(&view), STATUS_EINVAL);
    }

    #[test]
    fn active_table_is_stable_v1() {
        assert_eq!(active_table().entries.as_ptr(), STABLE_V1_KCALL_TABLE.entries.as_ptr());
        assert_eq!(active_table().entries.len(), STABLE_V1_KCALL_TABLE.entries.len());
    }
}
