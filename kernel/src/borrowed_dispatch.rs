//! Invocation-scoped V4 descriptor. Only descriptor words are stored here;
//! referenced immutable data is borrowed until the synchronous chain returns.
use kernel_abi::{
    gate::{FRAME_ID_NONE, FRAME_ID_ROOT},
    wire::hook::borrowed::*,
};
const HEADER: usize = BorrowedHookHeaderV4::BYTE_LEN;
#[repr(C, align(4))]
struct AlignedDescriptor([u8; HEADER + CallObjectFactsV1::BYTE_LEN]);
static DESCRIPTOR: gkostd::cell::PinnedBuffer<AlignedDescriptor> =
    gkostd::cell::PinnedBuffer::new(AlignedDescriptor([0; HEADER + CallObjectFactsV1::BYTE_LEN]));
fn address() -> u32 {
    DESCRIPTOR.address() as u32
}
pub(crate) fn owns(pointer: u32) -> bool {
    pointer == address()
}
// V4 descriptor services share the existing private RX window with Coin and
// optional adapters; the main text must stop before the frozen helper PCs.
#[gkostd::link_section_fn(".text.borrowed_hook_facts")]
pub(crate) fn publish(event: u32, frame: u32, mask: u32, facts: &[u8]) -> Result<u32, ()> {
    if facts.len() > CallObjectFactsV1::BYTE_LEN {
        return Err(());
    }
    let header = BorrowedHookHeaderV4 {
        abi_version: SECURITY_HOOK_ABI_V4,
        descriptor_size: HEADER as u32,
        event_kind: event,
        binding_id: 0,
        current_frame_id: frame,
        scope_root_frame_id: FRAME_ID_NONE,
        fact_mask: mask,
        facts: ByteSpanV4 {
            guest_va: address().checked_add(HEADER as u32).ok_or(())?,
            byte_len: facts.len() as u32,
        },
        config: ByteSpanV4::default(),
        reserved: 0,
    };
    if !header.valid_geometry() {
        return Err(());
    }
    DESCRIPTOR.with_mut(|storage| {
        let b = &mut storage.0;
        b[..HEADER].copy_from_slice(&header.to_le_bytes());
        b[HEADER..HEADER + facts.len()].copy_from_slice(facts);
    });
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<1>((HEADER + facts.len()) as u32);
    Ok(address())
}
/// Resolve live object-plane ranges once from the already validated candidates.
/// No payload read/copy is needed, and no other objects are made visible.
#[cfg_attr(feature = "e07-stage-trace", gkostd::link_section_fn(".text.g3_trace_facts"))]
// V4 object facts are also available without an experiment feature. Keep that
// producer in the same private service RX window for ordinary Kernel builds.
#[cfg_attr(
    not(feature = "e07-stage-trace"),
    gkostd::link_section_fn(".text.borrowed_hook_facts")
)]
pub(crate) fn publish_call(frame: u32, mask: u32, call: CallFactsV4) -> Result<u32, ()> {
    if mask & FACT_OBJECT_BODIES == 0 {
        return publish(
            kernel_abi::gate::SECURITY_EVENT_CALL_ENTER,
            frame,
            mask,
            &call.to_le_bytes(),
        );
    }
    const MAX: usize = kernel_abi::shared::suite::stable_v1::resource_budget::TYPED_CANDIDATE_GRANTS as usize;
    #[gkostd::link_section(".capacity_state")]
    static OBJECTS: gkostd::cell::PinnedBuffer<[ObjectBodyViewV1; MAX]> = gkostd::cell::PinnedBuffer::new(
        [ObjectBodyViewV1 {
            object_id: 0,
            object_type_id: 0,
            body: ByteSpanV4 {
                guest_va: 0,
                byte_len: 0,
            },
        }; MAX],
    );
    let count = call.proposed_grants.count as usize;
    if count > MAX {
        return Err(());
    }
    OBJECTS.with_mut(|rows| {
        for (i, row) in rows[..count].iter_mut().enumerate() {
            let id = gkostd::mm::guest::read_u32(call.proposed_grants.guest_va + i as u32 * 36 + 12);
            let object = crate::object_table::get(id).ok_or(())?;
            if object.logical_length > object.arena.len {
                return Err(());
            }
            *row = ObjectBodyViewV1 {
                object_id: id,
                object_type_id: object.object_type_id,
                body: ByteSpanV4 {
                    guest_va: if object.logical_length == 0 {
                        0
                    } else {
                        object.arena.base
                    },
                    byte_len: object.logical_length,
                },
            };
        }
        Ok::<(), ()>(())
    })?;
    let facts = CallObjectFactsV1 {
        call,
        objects: RecordSpanV4 {
            guest_va: if count == 0 { 0 } else { OBJECTS.address() as u32 },
            count: count as u32,
            stride: ObjectBodyViewV1::BYTE_LEN as u32,
            record_version: 1,
        },
    };
    #[cfg(feature = "e07-stage-trace")]
    {
        gkostd::measurement::count::<2>(count as u32);
        gkostd::measurement::count::<3>(count as u32 * 16);
    }
    publish(
        kernel_abi::gate::SECURITY_EVENT_CALL_ENTER,
        frame,
        mask,
        &facts.to_le_bytes(),
    )
}
pub(crate) fn header(pointer: u32) -> Option<BorrowedHookHeaderV4> {
    if !owns(pointer) {
        return None;
    }
    DESCRIPTOR.with(|b| BorrowedHookHeaderV4::from_le_bytes(&b.0[..HEADER]))
}
pub(crate) fn call(pointer: u32) -> Option<CallFactsV4> {
    let h = header(pointer)?;
    if h.event_kind != kernel_abi::gate::SECURITY_EVENT_CALL_ENTER {
        return None;
    }
    DESCRIPTOR.with(|b| CallFactsV4::from_le_bytes(&b.0[HEADER..HEADER + CallFactsV4::BYTE_LEN]))
}
pub(crate) fn select(
    pointer: u32,
    event: u32,
    binding: u32,
    scope: u32,
    reference: u32,
    length: u32,
) -> Result<(), ()> {
    let mut h = header(pointer).ok_or(())?;
    if h.event_kind != event || !crate::entry_abi::entry_security_metadata_ref_is_valid(reference, length) {
        return Err(());
    }
    h.binding_id = binding;
    h.scope_root_frame_id = scope;
    h.config = if length == 0 {
        ByteSpanV4::default()
    } else {
        ByteSpanV4 {
            guest_va: crate::entry_abi::entry_security_metadata_base()
                .checked_add(reference)
                .ok_or(())?,
            byte_len: length,
        }
    };
    if !h.valid_geometry() {
        return Err(());
    }
    DESCRIPTOR.with_mut(|b| b.0[..HEADER].copy_from_slice(&h.to_le_bytes()));
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<1>(HEADER as u32);
    Ok(())
}
/// Demand union is over the frozen bindings for this event, never a user hint.
// Preserve the V5 fast path outside the V6 binding traversal's stack frame.
#[inline(always)]
pub(crate) fn call_demand(contract: u32, entry: u32) -> Option<u32> {
    if crate::execution_profile::has_security_providers() {
        Some(call_demand_v6(contract, entry))
    } else {
        None
    }
}
#[inline(never)]
fn call_demand_v6(contract: u32, entry: u32) -> u32 {
    // Dispatch phase includes frozen binding/demand resolution, not fact writes.
    let _stage = gkostd::measurement::StageGuard::<3>::enter();
    let mut mask = system_demand(kernel_abi::gate::SECURITY_EVENT_CALL_ENTER);
    for b in crate::entry_abi::resolved_entry_security_bindings(contract, entry) {
        if b.hook_mask & kernel_abi::gate::SECURITY_HOOK_CALL_ENTER != 0 {
            mask |= crate::security_provider::fact_mask(b.module_row).unwrap_or_else(missing_provider);
        }
    }
    mask & CALL_FACTS
}
fn provider_mask(module: u32) -> u32 {
    crate::security_provider::provider_index(module)
        .and_then(crate::security_provider::fact_mask)
        .unwrap_or_else(missing_provider)
}
fn missing_provider() -> u32 {
    crate::gate_error::terminate_internal(
        crate::gate_error::exit::MODULE_BAD_REFERENCE,
        "txplane: provider demand missing\n",
    )
}

fn system_demand(event: u32) -> u32 {
    let mut mask = 0;
    for i in 0..kernel_abi::security_profile::SYSTEM_HOOK_MAX_BINDINGS_V1 as u32 {
        let Some(b) = crate::execution_profile::system_hook_binding(i) else {
            break;
        };
        if b.event_kind == event {
            mask |= provider_mask(b.module_id)
        }
    }
    mask
}
// Preserve the V5 fast path outside the V6 binding traversal's stack frame.
#[inline(always)]
pub(crate) fn kcall_demand(call: u32) -> Option<u32> {
    if crate::execution_profile::has_security_providers() {
        Some(kcall_demand_v6(call))
    } else {
        None
    }
}
#[inline(never)]
fn kcall_demand_v6(call: u32) -> u32 {
    // Dispatch phase includes frozen binding/demand resolution, not fact writes.
    let _stage = gkostd::measurement::StageGuard::<3>::enter();
    let mut mask = 0;
    for i in 0..kernel_abi::security_profile::KCALL_HOOK_MAX_BINDINGS_V1 as u32 {
        let Some(b) = crate::execution_profile::kcall_hook_binding(i) else {
            break;
        };
        if b.kcall_id == call {
            mask |= provider_mask(b.module_id)
        }
    }
    mask & KCALL_FACTS
}
// Preserve the V5 fast path outside the V6 binding traversal's stack frame.
#[inline(always)]
pub(crate) fn effect_demand() -> Option<u32> {
    if crate::execution_profile::has_security_providers() {
        Some(effect_demand_v6())
    } else {
        None
    }
}
#[inline(never)]
fn effect_demand_v6() -> u32 {
    // Dispatch phase includes frozen binding/demand resolution, not fact writes.
    let _stage = gkostd::measurement::StageGuard::<3>::enter();
    let mut mask = system_demand(kernel_abi::gate::SECURITY_EVENT_TX_EFFECT_CHECK);
    for i in 0..crate::active_tx_policy::count() {
        if let Some(p) = crate::active_tx_policy::get(i) {
            mask |= provider_mask(p.module_id)
        }
    }
    mask & EFFECT_FACTS
}
pub(crate) fn effect_frame() -> u32 {
    FRAME_ID_ROOT
}
/// Isolate native invocation tests without leaking a corrupt global descriptor.
#[cfg(test)]
pub(crate) fn with_saved_descriptor_for_test<R>(run: impl FnOnce() -> R) -> R {
    struct Restore([u8; HEADER + CallObjectFactsV1::BYTE_LEN]);
    impl Drop for Restore {
        fn drop(&mut self) {
            DESCRIPTOR.with_mut(|b| b.0 = self.0);
        }
    }
    let _restore = Restore(DESCRIPTOR.with(|b| b.0));
    run()
}
