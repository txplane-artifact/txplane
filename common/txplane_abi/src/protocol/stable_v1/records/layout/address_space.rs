//! Frozen Layout V1 [`AddressSpaceProfileV1`] rules (T2 / T2-ASP).
//!
//! Active TxPlane kernel profile is the **paper** high-kernel layout:
//! `user_arena < object_arena < kernel`, power-of-two `slot_span`,
//! `user_arena_base` aligned to `slot_span`.
//!
//! Legacy and candidate geometries are test-only formula fixtures. Host seal and
//! guest boot accept only [`KERNEL_SPAWN_ADDRESS_SPACE_V1`].

use crate::protocol::stable_v1::records::layout::gk::{
    GK_PROCESS_SLOT_BASE, GK_PROCESS_SLOT_END_EXCLUSIVE,
};
use crate::protocol::stable_v1::records::layout::shared::{
    POOL_KERNEL_BASE, POOL_KERNEL_RESERVE, POOL_PROCESS_SLOT_COUNT, POOL_PROCESS_SLOT_STRIDE,
    POOL_USER_PAGE_SIZE,
};

/// The V1 address-space skeleton (20 bytes).
///
/// Defined in [`super::gate`] and re-exported here. This module used to carry
/// a second, field-identical `struct` of the same name; the two were distinct Rust
/// types, so a profile built for one could not even be compared with the other. The
/// free functions below and the methods on the type are two views of the same data,
/// kept because both call styles are in use.
pub use super::gate::AddressSpaceProfileV1;

/// Structure-local version for [`AddressSpaceProfileV1`]
/// (not [`crate::protocol::stable_v1::records::core::TXPLANE_ABI_V1`]).
pub const ADDRESS_SPACE_PROFILE_V1_VERSION: u32 = AddressSpaceProfileV1::VERSION;

/// Paper shared-object VA capacity used when deriving `object_arena_base`
/// (`ObjectArenaReserve = kernel_base - object_arena_base`).
pub const TXPLANE_OBJECT_ARENA_RESERVE_PAPER: u32 = crate::configuration::OBJECT_RESERVE; // 64 MiB

/// §11.1 matrix fixture: KernelReserve = 32 MiB (`kernel_base = 0xFE00_0000`).
#[cfg(test)]
pub const PAPER_KERNEL_RESERVE_32MIB: u32 = 0x0200_0000;
/// §11.1 matrix fixture: KernelReserve = 1 GiB (`kernel_base = 0xC000_0000`).
#[cfg(test)]
pub const PAPER_KERNEL_RESERVE_1GIB: u32 = 0x4000_0000;

/// **The** address-space profile. One skeleton, one version, all three repositories.
///
/// | Field | Value | Notes |
/// |-------|-------|-------|
/// | `user_arena_base` | `0` | [`GK_PROCESS_SLOT_BASE`] |
/// | `slot_span` | `0x0100_0000` | 16 MiB, power of two |
/// | `object_arena_base` | `0xF800_0000` | `kernel_base - 64MiB` |
/// | `kernel_base` | `0xFC00_0000` | [`POOL_KERNEL_BASE`], KernelReserve=64MiB |
///
/// These are the values the interpreter's call gate enforces (`pool_gate.rs` compares
/// `entry_pc`, `stack_top` and `control_page_va` for equality, and `hrac/mod.rs`
/// derives the U-mode CFI window from the same slot geometry), so they are the only
/// geometry on which the kernel, the host and the interpreter currently agree.
///
/// T2 §2.1 requires a new `version` for any change to a global region boundary.
/// Alternative geometries remain test-only formula inputs; they are not ABI profiles.
pub const ADDRESS_SPACE_PROFILE_V1: AddressSpaceProfileV1 = AddressSpaceProfileV1 {
    version: ADDRESS_SPACE_PROFILE_V1_VERSION,
    user_arena_base: crate::configuration::USER_ARENA_BASE,
    slot_span: POOL_PROCESS_SLOT_STRIDE,
    object_arena_base: POOL_KERNEL_BASE - TXPLANE_OBJECT_ARENA_RESERVE_PAPER,
    kernel_base: POOL_KERNEL_BASE,
};

/// Historical name for [`ADDRESS_SPACE_PROFILE_V1`], kept for call sites that predate
/// the merge of the two profiles.
pub const KERNEL_SPAWN_ADDRESS_SPACE_V1: AddressSpaceProfileV1 = ADDRESS_SPACE_PROFILE_V1;

/// Candidate successor profile — **not active**, carried for design continuity.
///
/// The paper geometry T2 §5.4/§5.5 describes: slots shrink to 4 MiB (a slot only
/// needs its own code, data, heap, guard and stack). Compared with the historical
/// 128 MiB profile this lifts `MaxSlots` from 31 to 704; the user arena starts at
/// 256 MiB so a null dereference no longer lands in
/// slot 0, and the object arena grows from 64 MiB to nearly 1 GiB.
///
/// Adopting it is a coordinated change across all three repositories, because the slot
/// geometry and the kernel base each exist in several independent copies: the kernel's
/// linker script and runtime geometry, the host's deploy path, and — in the interpreter
/// — the gate entry constants, the CFI slot window and the object-arena window. Landing
/// it piecemeal produces a kernel the call gate refuses to start.
#[cfg(test)]
const TXPLANE_PAPER_ADDRESS_SPACE_V2: AddressSpaceProfileV1 = AddressSpaceProfileV1 {
    version: 2,
    user_arena_base: 0x1000_0000,
    slot_span: 0x0040_0000,
    object_arena_base: 0xC000_0000,
    kernel_base: 0xFE00_0000,
};

/// Historical T2-E low-kernel geometry (not sealed / not boot-accepted).
#[cfg(test)]
const TXPLANE_LEGACY_LOW_KERNEL_ADDRESS_SPACE_V1: AddressSpaceProfileV1 = AddressSpaceProfileV1 {
    version: ADDRESS_SPACE_PROFILE_V1_VERSION,
    user_arena_base: 0x4000_0000,
    slot_span: 0x0600_0000,
    object_arena_base: 0x7C00_0000,
    kernel_base: 0,
};

/// `MaxSlots = floor((object_arena_base - user_arena_base) / slot_span)`.
#[inline]
pub const fn max_slots(profile: &AddressSpaceProfileV1) -> u32 {
    if profile.slot_span == 0 {
        return 0;
    }
    profile
        .object_arena_base
        .saturating_sub(profile.user_arena_base)
        / profile.slot_span
}

/// `KernelReserve = 2^32 - kernel_base` (as `u32` distance).
#[inline]
pub const fn kernel_reserve(profile: &AddressSpaceProfileV1) -> u32 {
    0u32.wrapping_sub(profile.kernel_base)
}

/// `ObjectArenaReserve = kernel_base - object_arena_base` when paper-ordered.
#[inline]
pub const fn object_arena_reserve_paper(profile: &AddressSpaceProfileV1) -> u32 {
    profile
        .kernel_base
        .saturating_sub(profile.object_arena_base)
}

/// Slot base for 0-based index under `profile` (`SlotBase(s) = user + s * span`).
#[inline]
pub const fn slot_base(profile: &AddressSpaceProfileV1, slot_index: u32) -> u32 {
    profile
        .user_arena_base
        .saturating_add(slot_index.saturating_mul(profile.slot_span))
}

/// Exclusive end of slot `slot_index` when `slot_index < MaxSlots`.
#[inline]
pub const fn slot_end_exclusive(profile: &AddressSpaceProfileV1, slot_index: u32) -> Option<u32> {
    if slot_index >= max_slots(profile) {
        return None;
    }
    Some(slot_base(profile, slot_index).wrapping_add(profile.slot_span))
}

/// Whether `[SlotBase, SlotEnd)` intersects KernelReserve `[kernel_base, 2^32)`.
#[inline]
pub const fn slot_overlaps_kernel_reserve(
    profile: &AddressSpaceProfileV1,
    slot_index: u32,
) -> bool {
    let Some(end) = slot_end_exclusive(profile, slot_index) else {
        return true;
    };
    let lo = slot_base(profile, slot_index) as u64;
    let hi = end as u64;
    if hi <= lo {
        return true;
    }
    let k = profile.kernel_base as u64;
    let k_end = 1u64 << 32;
    lo < k_end && k < hi
}

/// Every legal slot sits entirely below `object_arena_base` and misses KernelReserve.
#[inline]
pub const fn legal_slots_disjoint_from_kernel_reserve(profile: &AddressSpaceProfileV1) -> bool {
    let n = max_slots(profile);
    let mut i = 0u32;
    while i < n {
        if slot_overlaps_kernel_reserve(profile, i) {
            return false;
        }
        match slot_end_exclusive(profile, i) {
            Some(end) if end <= profile.object_arena_base => {}
            _ => return false,
        }
        i += 1;
    }
    n > 0
}

/// Whether `n` is a non-zero power of two.
#[inline]
pub const fn is_power_of_two_u32(n: u32) -> bool {
    n != 0 && (n & (n - 1)) == 0
}

/// Build a paper ASP with fixed `slot_span` / object reserve, varying `KernelReserve`.
///
/// ```text
/// kernel_base        = 2^32 - kernel_reserve
/// object_arena_base  = kernel_base - object_reserve
/// user_arena_base    = user_base   (must be slot_span-aligned)
/// ```
///
/// Used by §11.1 MaxSlots × KernelReserve matrix tests.
pub const fn paper_profile_for_kernel_reserve(
    kernel_reserve: u32,
    slot_span: u32,
    object_reserve: u32,
    user_base: u32,
) -> Option<AddressSpaceProfileV1> {
    if !is_power_of_two_u32(slot_span) || slot_span < POOL_USER_PAGE_SIZE {
        return None;
    }
    if kernel_reserve == 0 || !is_power_of_two_u32(kernel_reserve) {
        return None;
    }
    if object_reserve == 0 || object_reserve % POOL_USER_PAGE_SIZE != 0 {
        return None;
    }
    if user_base % slot_span != 0 {
        return None;
    }
    let kernel_base = 0u32.wrapping_sub(kernel_reserve);
    if object_reserve >= kernel_base.saturating_sub(user_base) && kernel_base != 0 {
        // object_reserve must leave room for at least one slot when kernel_base > user
    }
    let Some(object_arena_base) = kernel_base.checked_sub(object_reserve) else {
        return None;
    };
    if object_arena_base <= user_base {
        return None;
    }
    let p = AddressSpaceProfileV1 {
        version: ADDRESS_SPACE_PROFILE_V1_VERSION,
        user_arena_base: user_base,
        slot_span,
        object_arena_base,
        kernel_base,
    };
    if !profile_paper_ok(&p) {
        return None;
    }
    Some(p)
}

/// TxPlane kernel seal/boot check: profile must equal the frozen active ASP constant.
#[inline]
pub const fn is_kernel_spawn_profile(profile: &AddressSpaceProfileV1) -> bool {
    profile.version == KERNEL_SPAWN_ADDRESS_SPACE_V1.version
        && profile.user_arena_base == KERNEL_SPAWN_ADDRESS_SPACE_V1.user_arena_base
        && profile.slot_span == KERNEL_SPAWN_ADDRESS_SPACE_V1.slot_span
        && profile.object_arena_base == KERNEL_SPAWN_ADDRESS_SPACE_V1.object_arena_base
        && profile.kernel_base == KERNEL_SPAWN_ADDRESS_SPACE_V1.kernel_base
}

/// Structural checks shared by legacy and paper profiles (page align, non-empty arena).
pub const fn profile_struct_ok(profile: &AddressSpaceProfileV1) -> bool {
    if profile.version != ADDRESS_SPACE_PROFILE_V1_VERSION {
        return false;
    }
    if profile.slot_span < POOL_USER_PAGE_SIZE {
        return false;
    }
    if profile.slot_span % POOL_USER_PAGE_SIZE != 0 {
        return false;
    }
    if profile.user_arena_base % POOL_USER_PAGE_SIZE != 0 {
        return false;
    }
    if profile.object_arena_base % POOL_USER_PAGE_SIZE != 0 {
        return false;
    }
    if profile.object_arena_base <= profile.user_arena_base {
        return false;
    }
    if max_slots(profile) == 0 {
        return false;
    }
    true
}

/// Paper ASP invariants (T2 §2.1): pow2 span, user%span==0, user < object < kernel.
pub const fn profile_paper_ok(profile: &AddressSpaceProfileV1) -> bool {
    if !profile_struct_ok(profile) {
        return false;
    }
    if !is_power_of_two_u32(profile.slot_span) {
        return false;
    }
    if profile.user_arena_base % profile.slot_span != 0 {
        return false;
    }
    if profile.kernel_base % POOL_USER_PAGE_SIZE != 0 {
        return false;
    }
    if !(profile.user_arena_base < profile.object_arena_base
        && profile.object_arena_base < profile.kernel_base)
    {
        return false;
    }
    true
}

const _: () = assert!(core::mem::size_of::<AddressSpaceProfileV1>() == 20);
const _: () = assert!(profile_paper_ok(&KERNEL_SPAWN_ADDRESS_SPACE_V1));
const _: () = assert!(is_kernel_spawn_profile(
    &KERNEL_SPAWN_ADDRESS_SPACE_V1
));
const _: () = assert!(kernel_reserve(&KERNEL_SPAWN_ADDRESS_SPACE_V1) == POOL_KERNEL_RESERVE);
const _: () = assert!(
    object_arena_reserve_paper(&KERNEL_SPAWN_ADDRESS_SPACE_V1)
        == TXPLANE_OBJECT_ARENA_RESERVE_PAPER
);
const _: () = assert!(max_slots(&KERNEL_SPAWN_ADDRESS_SPACE_V1) >= POOL_PROCESS_SLOT_COUNT);
// Published pid table depth fits inside the first MaxSlots window.
const _: () =
    assert!(GK_PROCESS_SLOT_END_EXCLUSIVE <= KERNEL_SPAWN_ADDRESS_SPACE_V1.object_arena_base);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::object_arena::{
        TXPLANE_OBJECT_ARENA_RESERVE, object_arena_reserve,
    };

    #[test]
    fn txplane_profile_matches_paper_geometry() {
        let p = KERNEL_SPAWN_ADDRESS_SPACE_V1;
        assert!(profile_paper_ok(&p));
        assert_eq!(p.user_arena_base, 0);
        assert_eq!(p.slot_span, 0x0100_0000);
        assert_eq!(p.object_arena_base, 0xF800_0000);
        assert_eq!(p.kernel_base, 0xFC00_0000);
        assert_eq!(kernel_reserve(&p), 0x0400_0000);
        assert_eq!(max_slots(&p), 248);
        assert_eq!(object_arena_reserve(&p), TXPLANE_OBJECT_ARENA_RESERVE);
        assert_eq!(slot_base(&p, 0), 0x0000_0000);
        assert_eq!(slot_base(&p, 1), 0x0100_0000);
        assert_eq!(slot_base(&p, 9), 0x0900_0000);
    }

    #[test]
    fn kernel_reserve_matrix_only_changes_max_slots() {
        // 16 MiB span so 32/64/1GiB KernelReserve floors all differ (larger
        // spans can collide on floor((2^32-KR-OR)/span)).
        let span = 0x0100_0000u32;
        let obj = TXPLANE_OBJECT_ARENA_RESERVE_PAPER;
        let user = 0u32;
        let r32 = paper_profile_for_kernel_reserve(0x0200_0000, span, obj, user).unwrap();
        let r64 = paper_profile_for_kernel_reserve(0x0400_0000, span, obj, user).unwrap();
        let r1g = paper_profile_for_kernel_reserve(0x4000_0000, span, obj, user).unwrap();

        assert_eq!(r32.slot_span, span);
        assert_eq!(r64.slot_span, span);
        assert_eq!(r1g.slot_span, span);
        assert_eq!(r32.user_arena_base, user);
        assert_eq!(r64.user_arena_base, user);
        assert_eq!(r1g.user_arena_base, user);
        assert_eq!(object_arena_reserve_paper(&r32), obj);
        assert_eq!(object_arena_reserve_paper(&r64), obj);
        assert_eq!(object_arena_reserve_paper(&r1g), obj);

        let m32 = max_slots(&r32);
        let m64 = max_slots(&r64);
        let m1g = max_slots(&r1g);
        assert!(m32 > m64, "m32={m32} m64={m64}");
        assert!(m64 > m1g, "m64={m64} m1g={m1g}");
        // Intra-slot layout is independent of KernelReserve (same span).
        assert_eq!(slot_base(&r32, 3), slot_base(&r64, 3));
        assert_eq!(slot_base(&r64, 3), slot_base(&r1g, 3));
    }

    #[test]
    fn kernel_reserve_32mib_1gib_paper_span_slots_miss_kernel() {
        let span = KERNEL_SPAWN_ADDRESS_SPACE_V1.slot_span;
        let obj = TXPLANE_OBJECT_ARENA_RESERVE_PAPER;
        let p32 = paper_profile_for_kernel_reserve(PAPER_KERNEL_RESERVE_32MIB, span, obj, 0)
            .expect("32MiB KR");
        let p1g = paper_profile_for_kernel_reserve(PAPER_KERNEL_RESERVE_1GIB, span, obj, 0)
            .expect("1GiB KR");

        assert_eq!(p32.slot_span, span);
        assert_eq!(p1g.slot_span, span);
        assert_eq!(kernel_reserve(&p32), PAPER_KERNEL_RESERVE_32MIB);
        assert_eq!(kernel_reserve(&p1g), PAPER_KERNEL_RESERVE_1GIB);
        assert_eq!(p32.kernel_base, 0xFE00_0000);
        assert_eq!(p1g.kernel_base, 0xC000_0000);
        assert!(max_slots(&p32) > max_slots(&p1g));
        assert!(legal_slots_disjoint_from_kernel_reserve(&p32));
        assert!(legal_slots_disjoint_from_kernel_reserve(&p1g));
        assert_eq!(slot_base(&p32, 0), slot_base(&p1g, 0));
        let last32 = max_slots(&p32) - 1;
        let last1g = max_slots(&p1g) - 1;
        assert_ne!(slot_base(&p32, last32), slot_base(&p1g, last1g));
        assert!(!slot_overlaps_kernel_reserve(&p32, last32));
        assert!(!slot_overlaps_kernel_reserve(&p1g, last1g));
        assert!(slot_end_exclusive(&p32, last32).unwrap() <= p32.object_arena_base);
        assert!(slot_end_exclusive(&p1g, last1g).unwrap() <= p1g.object_arena_base);
    }

    #[test]
    fn rejects_version_drift() {
        let mut p = KERNEL_SPAWN_ADDRESS_SPACE_V1;
        p.version = ADDRESS_SPACE_PROFILE_V1_VERSION + 1;
        assert!(!is_kernel_spawn_profile(&p));
        assert!(!profile_struct_ok(&p));
        assert!(!profile_paper_ok(&p));
    }

    #[test]
    fn candidate_geometry_is_test_only_and_not_active() {
        assert_eq!(TXPLANE_PAPER_ADDRESS_SPACE_V2.kernel_base, 0xFE00_0000);
        assert_ne!(
            TXPLANE_PAPER_ADDRESS_SPACE_V2,
            KERNEL_SPAWN_ADDRESS_SPACE_V1
        );
        assert!(!is_kernel_spawn_profile(&TXPLANE_PAPER_ADDRESS_SPACE_V2));
    }

    #[test]
    fn legacy_low_kernel_is_not_active_seal_profile() {
        assert!(!is_kernel_spawn_profile(
            &TXPLANE_LEGACY_LOW_KERNEL_ADDRESS_SPACE_V1
        ));
        assert!(!profile_paper_ok(
            &TXPLANE_LEGACY_LOW_KERNEL_ADDRESS_SPACE_V1
        ));
    }
}
