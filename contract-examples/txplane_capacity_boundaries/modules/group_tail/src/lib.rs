//! Capacity handoff fixture member. Entry counts are declarations, not runtime guesses.
#![no_std]
#![no_main]

mod group_tail {
    // No #[entry] and no external entry table are needed for a group-only member.
    #[txplane_runtime::group_export(module = group_tail)]
    pub fn add_one(value: u32) -> u32 {
        value + 1
    }
}
