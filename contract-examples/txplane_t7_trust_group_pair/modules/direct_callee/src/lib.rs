//! Same-domain callee in the independent T7 direct/IPC comparison fixture.

#![no_std]
#![no_main]

pub mod direct_callee {
    const CALLEE_BIAS: u32 = 0x76;

    #[txplane_runtime::group_export(module = direct_callee)]
    pub fn direct_ping(value: u32) -> u32 {
        value.wrapping_add(CALLEE_BIAS)
    }

    // Keep an ordinary entry so this member remains independently inspectable;
    // the comparison's direct path targets the separate group export above.
    #[txplane_runtime::entry(module = direct_callee)]
    pub fn inspect_ping(value: u32) -> u32 {
        direct_ping(value)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "direct_callee",
        entries {
            0 => inspect_ping(u32),
        }
    );
}
