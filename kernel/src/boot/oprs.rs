// SPDX-License-Identifier: MPL-2.0

//! OPRS nest-depth header helpers (boot init + copy-spawn pop / depth).
//!
//! Copy-spawn **push** is inlined in child `HCALL_CONTEXT` handoff;
//! this module only initializes depth and pops handoff guards.

#[cfg(not(test))]
use kernel_abi::pool_user_return::user_return_frame_address;
use kernel_abi::pool_user_return::{
    POOL_USER_RETURN_MAX_DEPTH, POOL_USER_RETURN_STACK_MAGIC, PoolUserReturnStackHeader,
};

/// Boot first enter: OPRS header `depth = 0` (nest/spawn guards bump from here).
///
/// Root no longer stamps a host-`0xF0A` return frame; nest depth is independent.
pub fn init_boot() {
    write_header(PoolUserReturnStackHeader {
        magic: POOL_USER_RETURN_STACK_MAGIC,
        depth: 0,
    });
    crate::kernel_state::refresh_authorities();
}

/// Root halt: drop nest depth / clear handoff actives (no host `0xF0A` pop).
pub fn reset_for_halt() {
    let mut header = read_header();
    if header.magic == POOL_USER_RETURN_STACK_MAGIC {
        let depth = header.depth.min(POOL_USER_RETURN_MAX_DEPTH);
        for i in 0..depth {
            write_active(i, 0);
        }
        header.depth = 0;
        write_header(header);
    }
    crate::kernel_state::refresh_authorities();
}

/// Pops the copy-spawn handoff guard stamped by [`crate::hcall::resume_user_child`].
#[inline]
pub fn pop_handoff() {
    let mut header = read_header();
    header.depth = header.depth.saturating_sub(1);
    write_active(header.depth, 0);
    write_header(header);
    crate::kernel_state::refresh_authorities();
}

/// Current OPRS depth (`0` when header magic missing).
#[inline]
pub fn depth() -> u32 {
    let header = read_header();
    if header.magic == POOL_USER_RETURN_STACK_MAGIC {
        header.depth
    } else {
        0
    }
}

#[inline]
#[cfg(not(test))]
fn read_header() -> PoolUserReturnStackHeader {
    let base = PoolUserReturnStackHeader::header_address();
    PoolUserReturnStackHeader {
        magic: gkostd::mm::guest::read_u32(base),
        depth: gkostd::mm::guest::read_u32(base.wrapping_add(4)),
    }
}

#[inline]
#[cfg(not(test))]
fn write_header(header: PoolUserReturnStackHeader) {
    let base = PoolUserReturnStackHeader::header_address();
    gkostd::mm::guest::write_u32(base, header.magic);
    gkostd::mm::guest::write_u32(base.wrapping_add(4), header.depth);
}

#[inline]
#[cfg(not(test))]
fn write_active(index: u32, active: u32) {
    gkostd::mm::guest::write_u32(user_return_frame_address(index).wrapping_add(4), active);
}

// Host unit tests have no RV32 address space. Only this OPRS memory fixture is
// substituted; real Kernel/VM tests cover the actual mapped loads and stores.
#[cfg(test)]
static TEST_OPRS: gkostd::cell::SingleHartCell<(
    PoolUserReturnStackHeader,
    [u32; POOL_USER_RETURN_MAX_DEPTH as usize],
)> = gkostd::cell::SingleHartCell::new((
    PoolUserReturnStackHeader { magic: 0, depth: 0 },
    [0; POOL_USER_RETURN_MAX_DEPTH as usize],
));

#[cfg(test)]
fn read_header() -> PoolUserReturnStackHeader {
    TEST_OPRS.with(|memory| memory.0)
}

#[cfg(test)]
fn write_header(header: PoolUserReturnStackHeader) {
    TEST_OPRS.with_mut(|memory| memory.0 = header);
}

#[cfg(test)]
fn write_active(index: u32, active: u32) {
    TEST_OPRS.with_mut(|memory| memory.1[index as usize] = active);
}

#[cfg(test)]
mod tests {
    use kernel_abi::pool_user_return::POOL_USER_RETURN_MAX_DEPTH;

    use super::*;

    #[test]
    fn depth_limit_matches_abi() {
        assert_eq!(POOL_USER_RETURN_MAX_DEPTH, 31);
    }

    #[test]
    fn handoff_pop_clears_active_after_manual_bump() {
        // Mirror production: copy-spawn bump is asm-only; simulate here for pop.
        write_header(PoolUserReturnStackHeader {
            magic: POOL_USER_RETURN_STACK_MAGIC,
            depth: 1,
        });
        let mut header = read_header();
        let slot = header.depth;
        header.depth = header.depth.saturating_add(1);
        write_header(header);
        write_active(slot, 1);
        assert_eq!(depth(), 2);
        pop_handoff();
        assert_eq!(depth(), 1);
        assert_eq!(TEST_OPRS.with(|memory| memory.1[slot as usize]), 0);
    }
}
