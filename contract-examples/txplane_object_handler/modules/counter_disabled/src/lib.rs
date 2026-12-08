//! Negative configuration fixture for the object-handler workspace.
//!
//! The code is valid guest code, but its package metadata opts out of ABI
//! collection. It exists so users can see the difference between a member
//! that is absent from a workspace and one that is present but disabled.

#![no_std]
#![no_main]

mod counter_disabled {
    use txplane_runtime::println;

    #[txplane_runtime::entry(module = counter_disabled)]
    pub fn disabled_probe(value: u32) {
        println!("disabled probe value={}", value);
    }

    txplane_runtime::txplane_domain_entry!(
        module = "counter_disabled",
        entries {
            0 => disabled_probe(u32),
        }
    );
}
