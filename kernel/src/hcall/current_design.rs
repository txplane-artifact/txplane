//! Wrappers for the shared Stable V1 HCALL V2 directory.
//!
//! The wire records and call numbers come from `common/txplane_abi`; this module
//! keeps only Kernel-owned state and validation around each invocation.

use kernel_abi::{
    gate::{HCALL_INVALID_ARGUMENT, HCALL_OK, HCALL_OUT_OF_BOUNDS},
    wire::{
        effect::{LEDGER_UPDATE, ObjectMaterialV1},
        hcall::{EffectObserveRegsV1, HCALL_EFFECT_OBSERVE},
        ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1,
    },
};

use super::observe_copy::copy_observe_prefix;

const MAX_EFFECT_CANDIDATES: usize = EFFECT_OBSERVE_MAX_CANDIDATES_V1 as usize;
const MAX_OBSERVED_WRITE_BYTES: usize = MAX_EFFECT_CANDIDATES.div_ceil(8);
// The explicit store inventory must grow with any future shared ABI budget.
const _: () = assert!(MAX_OBSERVED_WRITE_BYTES <= 32);

const OBSERVE_OBJECT_IDS_BYTES: usize = MAX_EFFECT_CANDIDATES * size_of::<u32>();

// The frozen EffectObserve register ABI requires both non-empty pointers to be
// four-byte aligned. Keep the address-only storage word-aligned without
// exposing a Rust reference to bytes that the Host reads or writes.
static OBSERVE_OBJECT_IDS: gkostd::cell::PinnedStorage<[u32; MAX_EFFECT_CANDIDATES]> =
    gkostd::cell::PinnedStorage::new([0; MAX_EFFECT_CANDIDATES]);
const OBSERVED_WRITE_WORDS: usize = MAX_OBSERVED_WRITE_BYTES.div_ceil(size_of::<u32>());
static OBSERVED_WRITE_BYTES: gkostd::cell::PinnedStorage<[u32; OBSERVED_WRITE_WORDS]> =
    gkostd::cell::PinnedStorage::new([0; OBSERVED_WRITE_WORDS]);
const _: () = assert!(OBSERVED_WRITE_WORDS * size_of::<u32>() >= MAX_OBSERVED_WRITE_BYTES);

#[derive(Clone, Copy)]
struct ObserveState {
    object_count: u32,
    output_len: u32,
    active: bool,
    cached: bool,
}

static OBSERVE_STATE: gkostd::cell::SingleHartCell<ObserveState> = gkostd::cell::SingleHartCell::new(ObserveState {
    object_count: 0,
    output_len: 0,
    active: false,
    cached: false,
});

/// Bind one transaction-final candidate generation before `TX_EFFECT_CHECK`.
///
/// Only ordinary UPDATE objects participate. The canonical effect encoder has
/// already sorted all object materials by ObjectID; rechecking here prevents a
/// future producer change from silently weakening the Observe contract.
pub(crate) fn begin_effect_observe(objects: &[ObjectMaterialV1]) -> Result<(), ()> {
    let mut count = 0usize;
    let mut previous = None;
    gkostd::mm::guest::zero(OBSERVE_OBJECT_IDS.address() as u32, OBSERVE_OBJECT_IDS_BYTES as u32)?;
    gkostd::mm::guest::zero(OBSERVED_WRITE_BYTES.address() as u32, MAX_OBSERVED_WRITE_BYTES as u32)?;
    for object in objects {
        if object.operation != LEDGER_UPDATE {
            continue;
        }
        if count == MAX_EFFECT_CANDIDATES || previous.is_some_and(|value| value >= object.object_id) {
            end_effect_observe();
            return Err(());
        }
        gkostd::mm::guest::write_u32(
            (OBSERVE_OBJECT_IDS.address() as u32).wrapping_add((count * 4) as u32),
            object.object_id,
        );
        previous = Some(object.object_id);
        count += 1;
    }
    OBSERVE_STATE.set(ObserveState {
        object_count: count as u32,
        output_len: 0,
        active: true,
        cached: false,
    });
    Ok(())
}

pub(crate) fn end_effect_observe() {
    OBSERVE_STATE.set(ObserveState {
        object_count: 0,
        output_len: 0,
        active: false,
        cached: false,
    });
}

// Keep the nonempty HCALL in its own compiler boundary. With explicit
// nonzero lengths the storage wrapper passes the two fixed buffer addresses,
// instead of lowering zero-range normalization to masks of unknown lengths.
// The conditional helper proof can then validate the actual writable region.
#[inline(never)]
fn invoke_nonempty_effect_observe(object_count: u32, required: u32) -> (u32, u32) {
    if object_count == 0 || required == 0 {
        return (HCALL_INVALID_ARGUMENT, 0);
    }
    gkostd::hcall::invoke_storage_buffers(
        gkostd::hcall::Operation::from_abi(HCALL_EFFECT_OBSERVE).expect("frozen EFFECT_OBSERVE HCALL"),
        &OBSERVE_OBJECT_IDS,
        object_count,
        &OBSERVED_WRITE_BYTES,
        required,
    )
}

/// Resolve the helper's invocation-local cached dirty set.
///
/// A real HCALL occurs at most once for the active candidate generation. The
/// module supplies only its output buffer; ObjectIDs remain GK-owned.
pub(crate) fn observe_effect_writes_candidate(output_ptr: u32, output_capacity: u32) -> Result<u32, u32> {
    let mut state = OBSERVE_STATE.get();
    if !state.active {
        return Err(HCALL_INVALID_ARGUMENT);
    }
    let object_count = state.object_count;
    let required = EffectObserveRegsV1::output_len(object_count).ok_or(HCALL_INVALID_ARGUMENT)?;
    if output_capacity < required {
        return Err(HCALL_OUT_OF_BOUNDS);
    }
    // begin/end/observe maintain this invariant. Keep it explicit in the
    // final helper code so its stack/copy proof does not trust mutable globals
    // as constants. Existing inactive/capacity error precedence stays above.
    if required > MAX_OBSERVED_WRITE_BYTES as u32 {
        return Err(HCALL_INVALID_ARGUMENT);
    }
    if !state.cached {
        let (status, output_len) = if object_count == 0 {
            // Empty Observe still performs the physical query, with both
            // canonical zero pointers and lengths. Never expose reservations.
            gkostd::hcall::invoke_storage_buffers(
                gkostd::hcall::Operation::from_abi(HCALL_EFFECT_OBSERVE).expect("frozen EFFECT_OBSERVE HCALL"),
                &OBSERVE_OBJECT_IDS,
                0,
                &OBSERVED_WRITE_BYTES,
                0,
            )
        } else {
            invoke_nonempty_effect_observe(object_count, required)
        };
        if status != HCALL_OK || output_len != required {
            return Err(if status == HCALL_OK {
                HCALL_INVALID_ARGUMENT
            } else {
                status
            });
        }
        let mut bytes = [0; MAX_OBSERVED_WRITE_BYTES];
        // The whole initialized private cache is allocated even for short
        // results. A fixed-size read gives the proof concrete stack writes;
        // only the required prefix is interpreted or copied to the caller.
        gkostd::mm::guest::copy_in(OBSERVED_WRITE_BYTES.address() as u32, &mut bytes)
            .map_err(|_| HCALL_INVALID_ARGUMENT)?;
        if !effect_observe_output_is_canonical(object_count, &bytes[..required as usize]) {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        state.output_len = required;
        state.cached = true;
        OBSERVE_STATE.set(state);
    }
    let cached_len = copy_observe_prefix(
        state.output_len,
        required,
        output_capacity,
        MAX_OBSERVED_WRITE_BYTES as u32,
        |index| {
            let byte = gkostd::mm::guest::read_u8((OBSERVED_WRITE_BYTES.address() as u32).wrapping_add(index));
            gkostd::mm::guest::write_u8(output_ptr.wrapping_add(index), byte);
        },
    )
    .ok_or(HCALL_INVALID_ARGUMENT)?;
    Ok(cached_len)
}

fn effect_observe_output_is_canonical(object_count: u32, bytes: &[u8]) -> bool {
    let Some(expected_len) = EffectObserveRegsV1::output_len(object_count) else {
        return false;
    };
    if bytes.len() != expected_len as usize {
        return false;
    }
    let used_bits = object_count % 8;
    used_bits == 0 || bytes.last().is_some_and(|byte| byte & !((1u8 << used_bits) - 1) == 0)
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn nonempty_observe_rejects_zero_ranges_before_the_hcall() {
        for (count, length) in [(0, 0), (0, 1), (1, 0), (MAX_EFFECT_CANDIDATES as u32, 0)] {
            assert_eq!(
                invoke_nonempty_effect_observe(count, length),
                (HCALL_INVALID_ARGUMENT, 0)
            );
        }
    }

    #[test]
    fn observe_bitmap_covers_full_candidate_budget_and_partial_tail() {
        let required = EffectObserveRegsV1::output_len(MAX_EFFECT_CANDIDATES as u32).unwrap();
        assert_eq!(required as usize, MAX_OBSERVED_WRITE_BYTES);
        assert!(size_of::<[u32; OBSERVED_WRITE_WORDS]>() >= required as usize);
        assert!(effect_observe_output_is_canonical(
            MAX_EFFECT_CANDIDATES as u32,
            &[0xff; MAX_OBSERVED_WRITE_BYTES]
        ));
        let mut partial = [0xff; MAX_OBSERVED_WRITE_BYTES];
        assert!(!effect_observe_output_is_canonical(
            MAX_EFFECT_CANDIDATES as u32 - 1,
            &partial
        ));
        partial[MAX_OBSERVED_WRITE_BYTES - 1] = 0x7f;
        assert!(effect_observe_output_is_canonical(
            MAX_EFFECT_CANDIDATES as u32 - 1,
            &partial
        ));
    }
}
