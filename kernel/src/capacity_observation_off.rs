//! CAP1 is a diagnostic snapshot, separate from mandatory resource accounting.
//! Leave its reserved range untouched when no observer is compiled in.
#[inline(always)]
pub fn init() {}
#[inline(always)]
pub fn stamp(_terminal_boundary: u32) {}
