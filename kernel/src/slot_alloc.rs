// SPDX-License-Identifier: MPL-2.0

//! D3 free-slot allocator: catalog `deploy_pid` is an image anchor only.
//!
//! CrossDomain CALL rents a FREE paper [`SlotID`] via T3 §3.5 [`select_slot`]
//! (`LastDomainID` on FREE), binds a new [`crate::frame_table`] frame, and
//! activates the Host-sealed target domain load. Same-domain KCALL is rejected
//! (T3-policy P-B).
//!
//! Boot uses host-stamped [`SlotFreeBitmapV1`] (`SFB0`) or [`txplane_demo_root_only`].
//! TxPlane demo: MaxSlots=31, pin Slot0 only.

#[cfg(any(test, feature = "capacity-observation"))]
use kernel_abi::slot_allocator::SlotOccupancyLogV1;
#[cfg(all(not(test), feature = "capacity-observation"))]
use kernel_abi::slot_allocator::{SLOT_OCCUPANCY_LOG_CAP, SLOT_OCCUPANCY_LOG_MAGIC, SLOT_OCCUPANCY_LOG_VERSION};
use kernel_abi::{
    gate::{MemoryBackingModeV1, STATUS_ENOSPC},
    pool_process::POOL_PID_MAX,
    slot_allocator::{
        LAST_DOMAIN_SLOT_CAP, ROOT_SLOT_ID, SlotFreeBitmapV1, SlotIdAllocator, TXPLANE_DEMO_MAX_SLOTS, pid_to_slot_id,
        slot_id_to_pid,
    },
};

const ANCHOR_CAP: usize = (POOL_PID_MAX as usize) + 1;

struct AllocState {
    alloc: SlotIdAllocator,
    image_anchor: [u32; ANCHOR_CAP],
    last_domain: [u32; LAST_DOMAIN_SLOT_CAP],
    template_pin: u32,
    ready: bool,
}

static STATE: gkostd::cell::SingleHartCell<AllocState> = gkostd::cell::SingleHartCell::new(AllocState {
    alloc: SlotIdAllocator::txplane_demo_default(),
    image_anchor: [0; ANCHOR_CAP],
    last_domain: [0; LAST_DOMAIN_SLOT_CAP],
    template_pin: 0,
    ready: false,
});

#[inline]
fn load_alloc() -> SlotIdAllocator {
    STATE.with(|state| state.alloc.clone())
}

#[inline]
fn store_alloc(a: SlotIdAllocator) {
    STATE.with_mut(|state| state.alloc = a);
}

#[cfg(test)]
static TEST_OCCUPANCY: gkostd::cell::SingleHartCell<SlotOccupancyLogV1> =
    gkostd::cell::SingleHartCell::new(SlotOccupancyLogV1::empty());

#[cfg(test)]
fn record_occupancy() {
    let bits = load_alloc().occupied_bits();
    TEST_OCCUPANCY.with_mut(|log| {
        let _ = log.push(bits);
    });
}

#[cfg(all(not(test), feature = "capacity-observation"))]
fn record_occupancy() {
    let bits = load_alloc().occupied_bits();
    let addr = SlotOccupancyLogV1::reservation_address();
    let magic = gkostd::mm::guest::read_u32(addr);
    let version = gkostd::mm::guest::read_u32(addr + 4);
    let mut count = gkostd::mm::guest::read_u32(addr + 8);
    if magic != SLOT_OCCUPANCY_LOG_MAGIC
        || version != SLOT_OCCUPANCY_LOG_VERSION
        || count as usize > SLOT_OCCUPANCY_LOG_CAP
    {
        count = 0;
        gkostd::mm::guest::write_words(addr, &[SLOT_OCCUPANCY_LOG_MAGIC, SLOT_OCCUPANCY_LOG_VERSION, 0, 0])
            .expect("slot occupancy header");
    }
    if (count as usize) < SLOT_OCCUPANCY_LOG_CAP {
        // Append one row, then publish its count. Increasing the observation
        // capacity must not copy the entire maximum log on every CALL/RETURN.
        gkostd::mm::guest::write_u32(addr + 16 + count * 4, bits);
        gkostd::mm::guest::write_u32(addr + 8, count + 1);
    }
}

#[cfg(all(not(test), not(feature = "capacity-observation")))]
#[inline(always)]
fn record_occupancy() {}

#[inline]
fn read_stamped_free_bitmap() -> SlotFreeBitmapV1 {
    let base = SlotFreeBitmapV1::reservation_address();
    SlotFreeBitmapV1 {
        magic: gkostd::mm::guest::read_u32(base),
        version: gkostd::mm::guest::read_u32(base.wrapping_add(4)),
        max_slots: gkostd::mm::guest::read_u32(base.wrapping_add(8)),
        free_bits: gkostd::mm::guest::read_u32(base.wrapping_add(12)),
        template_bits: gkostd::mm::guest::read_u32(base.wrapping_add(16)),
    }
}

/// TxPlane root: occupy paper [`ROOT_SLOT_ID`], MaxSlots=31, pin Slot0 only.
///
/// A present malformed SFB0 is rejected; only an absent legacy stamp may use
/// the canonical root-only initialization.
pub fn init_for_paper_root() {
    let fallback = SlotFreeBitmapV1::txplane_demo_root_only();
    let stamped = read_stamped_free_bitmap();
    let chosen = if stamped.is_txplane_demo_root_only() {
        stamped
    } else if stamped == SlotFreeBitmapV1::default() {
        fallback
    } else {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::ENTRY_CONFIG,
            "slot allocator: invalid admission bitmap\n",
        )
    };
    let alloc = chosen
        .to_allocator()
        .unwrap_or_else(SlotIdAllocator::txplane_demo_default);
    debug_assert_eq!(alloc.max_slots(), TXPLANE_DEMO_MAX_SLOTS);
    let root_pid = slot_id_to_pid(ROOT_SLOT_ID);
    store_alloc(alloc);
    STATE.with_mut(|state| {
        // Fresh Kernel data already has the canonical zero baseline. Keep
        // explicit reinitialization safe without clearing all 31 entries on
        // the normal one-root-per-transaction path.
        if state.ready {
            state.image_anchor.fill(0);
            state.last_domain.fill(0);
        }
        state.last_domain[ROOT_SLOT_ID as usize] = root_pid;
        state.template_pin = chosen.template_bits | (1u32 << ROOT_SLOT_ID);
        if (root_pid as usize) < ANCHOR_CAP {
            state.image_anchor[root_pid as usize] = root_pid;
        }
        state.ready = true;
    });
    record_occupancy();
}

#[inline]
fn is_template_slot(slot_id: u32) -> bool {
    slot_id < 32 && STATE.with(|state| state.template_pin & (1u32 << slot_id) != 0)
}

/// Translate `SelectSlot` affinity into the single MEMORY backing lifecycle
/// intent. Template pinning is a logical allocation constraint, not evidence
/// that a Host backing exists or remains resident.
pub fn backing_intent_for_activation(pid: u32) -> MemoryBackingModeV1 {
    if pid_to_slot_id(pid) == Some(ROOT_SLOT_ID) {
        return MemoryBackingModeV1::Cold;
    }
    let Some(slot_id) = pid_to_slot_id(pid) else {
        return MemoryBackingModeV1::Cold;
    };
    let target_domain = image_anchor_pid(pid).unwrap_or(0);
    let last_domain = if (slot_id as usize) < LAST_DOMAIN_SLOT_CAP {
        STATE.with(|state| state.last_domain[slot_id as usize])
    } else {
        0
    };
    if last_domain == 0 {
        MemoryBackingModeV1::Cold
    } else if target_domain != 0 && last_domain == target_domain {
        MemoryBackingModeV1::Restore
    } else {
        MemoryBackingModeV1::Replace
    }
}

/// Image-anchor deploy_pid for an active / rented slot (`None` if unset).
#[inline]
pub fn image_anchor_pid(pid: u32) -> Option<u32> {
    if pid == 0 || (pid as usize) >= ANCHOR_CAP {
        return None;
    }
    let a = STATE.with(|state| state.image_anchor[pid as usize]);
    if a == 0 { None } else { Some(a) }
}

/// Rent a FREE SlotID for CrossDomain activation of `image_pid` (domain id).
///
/// Uses [`select_slot`]; does **not** commit `LastDomainID` (caller
/// [`note_activation_domain`] after a successful sealed-domain load).
pub fn rent(image_pid: u32) -> Result<u32, i32> {
    if !STATE.with(|state| state.ready) {
        init_for_paper_root();
    }
    let child = STATE.with_mut(|state| {
        let slot_id = state
            .alloc
            .alloc_select(&state.last_domain, image_pid)
            .ok_or(STATUS_ENOSPC)?;
        let child = slot_id_to_pid(slot_id);
        if (child as usize) >= ANCHOR_CAP {
            let _ = state.alloc.free(slot_id);
            return Err(STATUS_ENOSPC);
        }
        state.image_anchor[child as usize] = image_pid;
        Ok(child)
    })?;
    record_occupancy();
    Ok(child)
}

/// Record `image_pid` as this slot's `LastDomainID` (paper activate). Kept on FREE.
pub fn note_activation_domain(pid: u32, image_pid: u32) {
    let Some(slot_id) = pid_to_slot_id(pid) else {
        return;
    };
    if (slot_id as usize) >= LAST_DOMAIN_SLOT_CAP || image_pid == 0 {
        return;
    }
    STATE.with_mut(|state| state.last_domain[slot_id as usize] = image_pid);
}

/// `LastDomainID` for a paper slot (`0` = never loaded / invalid).
#[cfg(test)]
#[inline]
pub fn last_domain_id(slot_id: u32) -> u32 {
    if (slot_id as usize) >= LAST_DOMAIN_SLOT_CAP {
        return 0;
    }
    STATE.with(|state| state.last_domain[slot_id as usize])
}

/// Release a rented activation slot on CrossDomain EXIT (not root).
///
/// Clears the live image anchor; **keeps** `LastDomainID` for the next [`select_slot`].
pub fn release(pid: u32) {
    let Some(slot_id) = pid_to_slot_id(pid) else {
        return;
    };
    if slot_id == ROOT_SLOT_ID || is_template_slot(slot_id) {
        return;
    }
    if (pid as usize) < ANCHOR_CAP {
        STATE.with_mut(|state| state.image_anchor[pid as usize] = 0);
    }
    let mut a = load_alloc();
    let _ = a.free(slot_id);
    store_alloc(a);
    record_occupancy();
}

/// Host unit tests: paper SelectSlot without reading SFB0 guest VA.
#[cfg(test)]
pub fn reset_for_test() {
    TEST_OCCUPANCY.set(SlotOccupancyLogV1::empty());
    let alloc = SlotIdAllocator::txplane_demo_default();
    let root_pid = slot_id_to_pid(ROOT_SLOT_ID);
    store_alloc(alloc);
    STATE.with_mut(|state| {
        state.image_anchor = [0; ANCHOR_CAP];
        let mut last = [0u32; LAST_DOMAIN_SLOT_CAP];
        last[ROOT_SLOT_ID as usize] = root_pid;
        state.last_domain = last;
        state.template_pin = 1u32 << ROOT_SLOT_ID;
        if (root_pid as usize) < ANCHOR_CAP {
            state.image_anchor[root_pid as usize] = root_pid;
        }
        state.ready = true;
    });
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::STATUS_ENOSPC;

    use super::*;

    #[test]
    fn select_slot_b_return_c_then_b() {
        reset_for_test();
        let b = rent(2).expect("B");
        assert_eq!(b, 2);
        note_activation_domain(b, 2);
        release(b);
        assert_eq!(last_domain_id(1), 2);
        assert_eq!(image_anchor_pid(b), None);

        let c = rent(3).expect("C virgin S2");
        assert_eq!(c, 3);
        note_activation_domain(c, 3);
        release(c);
        assert_eq!(last_domain_id(2), 3);

        let b2 = rent(2).expect("B affinity S1");
        assert_eq!(b2, 2);
        assert_eq!(last_domain_id(1), 2);
    }

    #[test]
    fn select_slot_abort_keeps_virgin() {
        reset_for_test();
        let b = rent(2).expect("rent");
        assert_eq!(b, 2);
        release(b);
        assert_eq!(last_domain_id(1), 0);
        let c = rent(3).expect("still virgin S1");
        assert_eq!(c, 2);
    }

    #[test]
    fn select_slot_exhaust_enospc() {
        reset_for_test();
        for pid in 2..=TXPLANE_DEMO_MAX_SLOTS {
            assert_eq!(rent(pid).unwrap(), pid);
        }
        assert_eq!(rent(32), Err(STATUS_ENOSPC));
        assert_eq!(load_alloc().occupied_bits(), 0x7fff_ffff);
        release(31);
        assert_eq!(rent(64).unwrap(), 31);
        assert_eq!(image_anchor_pid(31), Some(64));
    }

    #[test]
    fn select_slot_foreign_min_after_all_retired() {
        reset_for_test();
        for dom in 2..=TXPLANE_DEMO_MAX_SLOTS {
            let pid = dom;
            let p = rent(dom).expect("seq");
            assert_eq!(p, pid);
            note_activation_domain(p, dom);
            release(p);
        }
        let f = rent(64).expect("foreign min S1");
        assert_eq!(f, 2);
        assert_eq!(last_domain_id(1), 2);
        note_activation_domain(f, 64);
        assert_eq!(last_domain_id(1), 64);
    }

    #[test]
    fn backing_intent_uses_affinity_not_template_pin() {
        reset_for_test();
        assert_eq!(
            backing_intent_for_activation(slot_id_to_pid(ROOT_SLOT_ID)),
            MemoryBackingModeV1::Cold
        );

        let b = rent(2).expect("first B activation");
        assert_eq!(backing_intent_for_activation(b), MemoryBackingModeV1::Cold);
        note_activation_domain(b, 2);
        release(b);

        let b_again = rent(2).expect("affinity B activation");
        assert_eq!(b_again, b);
        assert_eq!(backing_intent_for_activation(b_again), MemoryBackingModeV1::Restore);
        release(b_again);

        for domain in 3..=TXPLANE_DEMO_MAX_SLOTS {
            let pid = rent(domain).expect("fill remaining affinity slots");
            note_activation_domain(pid, domain);
            release(pid);
        }
        let foreign = rent(64).expect("reuse foreign slot");
        assert_eq!(foreign, b);
        assert_eq!(backing_intent_for_activation(foreign), MemoryBackingModeV1::Replace);
    }
}
