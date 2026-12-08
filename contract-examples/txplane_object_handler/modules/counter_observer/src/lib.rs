//! Independent member for the object-handler multi-member BPA example.
//!
//! No `domain_id` is declared in this package.  With the deterministic
//! workspace member ordering, the generator assigns this member a distinct
//! local claim from the object `counter` member.

#![no_std]
#![no_main]

mod counter_observer {
    use txplane_runtime::println;

    #[txplane_runtime::entry(module = counter_observer)]
    pub fn boot(value: u32) {
        println!("independent observer value={}", value);
    }

    txplane_runtime::txplane_domain_entry!(
        module = "counter_observer",
        entries {
            0 => boot(u32),
        }
    );
}
