//! G3 MixedStateScanV2 adapters. Absent from clean builds. The producer owns
//! provenance; trusted modules synchronously borrow bodies, with no snapshots.
use kernel_abi::wire::hook::borrowed::*;

#[cfg(any(feature = "e07-mixed-builtin", feature = "e07-mixed-host"))]
use crate::policy::module::{SecurityModuleError as Error, TypedSecurityDecision as Decision};
#[cfg(feature = "e07-mixed-builtin")]
mod rule {
    include!("../../experiments/workloads/w-mixed-state-guard-v2/rule.rs");
}
#[cfg(feature = "e07-mixed-host")]
mod rule {
    // Host placement only encodes the shared input model; it does not also
    // compile an unused Kernel rule evaluator.
    include!("../../experiments/workloads/w-mixed-state-guard-v2/material.rs");
}
#[cfg(feature = "e07-mixed-host")]
mod wire {
    include!("../../experiments/workloads/w-mixed-state-guard-v2/wire.rs");
}

// Capacity is an ELF BSS reservation, not an initialized 1 MiB packet. The
// loader shares zero templates and materializes only written pages. Each hook
// overwrites and exposes exactly the encoded prefix, never clears the tail.
// Keep this in the existing mutable window, not on the Kernel stack.
#[cfg(feature = "e07-mixed-host")]
static HOST_PACKET: gkostd::cell::PinnedBuffer<[u8; wire::MAX_PACKET]> =
    gkostd::cell::PinnedBuffer::new([0; wire::MAX_PACKET]);

#[cfg(any(feature = "e07-mixed-builtin", feature = "e07-mixed-host"))]
fn borrow(memory: &gkostd::mm::guest::SynchronousReadOnlyInvocation, span: ByteSpanV4) -> Result<&[u8], Error> {
    memory.bytes(span.guest_va, span.byte_len).ok_or(Error::BadReference)
}
#[cfg(any(feature = "e07-mixed-builtin", feature = "e07-mixed-host"))]
fn table(memory: &gkostd::mm::guest::SynchronousReadOnlyInvocation, span: RecordSpanV4) -> Result<&[u8], Error> {
    borrow(
        memory,
        ByteSpanV4 {
            guest_va: span.guest_va,
            byte_len: span.count * span.stride,
        },
    )
}
#[cfg(any(feature = "e07-mixed-builtin", feature = "e07-mixed-host"))]
fn identity(h: BorrowedHookHeaderV4, f: CallFactsV4) -> [u32; 7] {
    [
        h.current_frame_id,
        f.source_domain_id,
        f.destination_domain_id,
        f.caller_contract_handle,
        f.callee_contract_handle,
        f.entry_id,
        f.entry_visibility,
    ]
}
#[cfg(any(feature = "e07-mixed-builtin", feature = "e07-mixed-host"))]
fn control(f: CallFactsV4) -> Result<ByteSpanV4, Error> {
    if f.arguments.raw.byte_len != 148 || f.arguments.object_ranges.count != 5 {
        return Err(Error::BadReference);
    }
    Ok(ByteSpanV4 {
        guest_va: f.arguments.raw.guest_va + 120,
        byte_len: 28,
    })
}
#[cfg(feature = "e07-mixed-builtin")]
#[inline(never)]
pub(crate) fn builtin(h: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    gkostd::mm::guest::with_synchronous_read_only_invocation(|memory| {
        let extended = CallObjectFactsV1::from_le_bytes(borrow(memory, h.facts)?).ok_or(Error::BadReference)?;
        let rows = table(memory, extended.objects)?;
        let m = rule::Material {
            identity: identity(h, f),
            arguments: borrow(memory, control(f)?)?,
            ancestors: table(memory, f.ancestors)?,
            grants: table(memory, f.proposed_grants)?,
        };
        let mut valid = true;
        let allow = gkostd::measurement::StageGuard::<5>::measure(|| {
            rule::check_with_scan(
                m,
                rows.chunks_exact(16).filter_map(|bytes| {
                    let row = ObjectBodyViewV1::from_le_bytes(bytes)?;
                    match borrow(memory, row.body) {
                        Ok(bytes) => Some(rule::Object {
                            id: row.object_id,
                            type_id: row.object_type_id,
                            bytes,
                        }),
                        Err(_) => {
                            valid = false;
                            None
                        }
                    }
                }),
                |bytes| gkostd::mm::guest::aligned_words(bytes).map(rule::sum_words),
            )
        });
        Ok(if allow && valid {
            Decision::Allow
        } else {
            Decision::Deny(77)
        })
    })
}
#[cfg(feature = "e07-mixed-host")]
#[inline(never)]
pub(crate) fn host(h: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    let prepare = gkostd::measurement::StageGuard::<7>::enter();
    gkostd::mm::guest::with_synchronous_read_only_invocation(|memory| {
        let extended = CallObjectFactsV1::from_le_bytes(borrow(memory, h.facts)?).ok_or(Error::BadReference)?;
        let rows = table(memory, extended.objects)?;
        let material = rule::Material {
            identity: identity(h, f),
            arguments: borrow(memory, control(f)?)?,
            ancestors: table(memory, f.ancestors)?,
            grants: table(memory, f.proposed_grants)?,
        };
        HOST_PACKET.with_mut(|packet| {
            // Marshal actual current KernelState facts and live object bytes
            // BEFORE HCALL. No guest address survives in the shared schema;
            // the Host cannot gather state or bypass this boundary work.
            let length = wire::encode_with_copy(
                packet,
                95,
                material,
                extended.objects.count as usize,
                rows.chunks_exact(16).filter_map(|bytes| {
                    let row = ObjectBodyViewV1::from_le_bytes(bytes)?;
                    Some(rule::Object {
                        id: row.object_id,
                        type_id: row.object_type_id,
                        bytes: borrow(memory, row.body).ok()?,
                    })
                }),
                gkostd::mm::guest::copy_byte_slice,
            )
            .ok_or(Error::BadReference)?;
            drop(prepare);
            let _transfer = gkostd::measurement::StageGuard::<8>::enter();
            match gkostd::hcall::invoke_borrowed_input(gkostd::hcall::Operation::E07_MIXED, &packet[..length]) {
                (0, 0) => Ok(Decision::Allow),
                (1, 77) => Ok(Decision::Deny(77)),
                _ => Err(Error::BadReturn),
            }
        })
    })
}

// Static USER code cannot read private candidate tables. Preserve only the
// small selected facts across candidate commit, not arguments or object bodies.
#[cfg(feature = "e07-mixed-static")]
static PRIVATE: gkostd::cell::PinnedBuffer<[u8; 224]> = gkostd::cell::PinnedBuffer::new([0; 224]);
#[cfg(feature = "e07-mixed-static")]
static OWNER: gkostd::cell::SingleHartCell<u32> = gkostd::cell::SingleHartCell::new(u32::MAX);
#[cfg(feature = "e07-mixed-static")]
pub(crate) fn freeze(parent: u32, child: u32, plan: &crate::entry_abi::RuntimeEntryPlan) -> Result<(), ()> {
    crate::call_enter_facts::with_borrowed_call(
        parent,
        child,
        plan,
        FACT_ANCESTORS | FACT_PROPOSED_GRANTS,
        |frame, f| {
            if f.ancestors.count != 1 || f.proposed_grants.count != 5 {
                return Err(());
            }
            PRIVATE.with_mut(|b| {
                let values = [
                    frame,
                    f.source_domain_id,
                    f.destination_domain_id,
                    f.caller_contract_handle,
                    f.callee_contract_handle,
                    f.entry_id,
                    f.entry_visibility,
                ];
                for (bytes, value) in b[..28].chunks_exact_mut(4).zip(values) {
                    bytes.copy_from_slice(&value.to_le_bytes());
                }
                gkostd::mm::guest::copy_in(f.ancestors.guest_va, &mut b[28..44]).map_err(|_| ())?;
                gkostd::mm::guest::copy_in(f.proposed_grants.guest_va, &mut b[44..]).map_err(|_| ())
            })?;
            OWNER.set(frame);
            Ok(())
        },
    )?
}
#[cfg(feature = "e07-mixed-static")]
pub(crate) fn query(view: &crate::softtrap::SoftTrapView) -> i32 {
    let _stage = gkostd::measurement::StageGuard::<10>::enter();
    let frame = crate::frame_table::slot_frame(crate::pmp::current_active_pid());
    if view.a0 != 0 || view.a1 != 0 || view.a3 < 224 || OWNER.get() != frame {
        return kernel_abi::gate::STATUS_EINVAL;
    }
    PRIVATE.with(|b| crate::kcall::wire::write_out_slice(view.a2, view.a3, b))
}
