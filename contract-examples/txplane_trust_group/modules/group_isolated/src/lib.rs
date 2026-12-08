//! Unreachable third member for the closed trust-group fixture.
//!
//! It shares DomainID 70 with the caller and callee but is outside the caller's
//! link closure, proving that minimal loading preserves its address-space hole.

#![no_std]
#![no_main]

pub mod group_isolated {
    use txplane_runtime::{call, fail};

    #[txplane_runtime::entry(module = group_isolated)]
    pub fn boot(value: u32) {
        txplane_runtime::println!("isolated member value={}", value);
    }

    #[txplane_runtime::entry(module = group_isolated)]
    pub fn performance_full(calls: u32) -> u32 {
        let _ = unsafe { core::ptr::read_volatile(&calls) };
        fail(0x7620, b"performance view missing")
    }

    fn performance_full_view(calls: u32, grant_id: u32, address: u32, length: u32) -> ! {
        if grant_id == u32::MAX || !matches!(calls, 1 | 8) {
            fail(0x7620, b"invalid performance input");
        }
        let descriptor = [address, length];
        let descriptor_ptr = descriptor.as_ptr() as u32;
        let mut result = 0;
        for index in 0..calls {
            result = if index & 1 == 0 {
                txplane_runtime::group_call!(group_callee::performance(descriptor_ptr))
            } else {
                txplane_runtime::group_call!(group_caller::performance_scan(descriptor_ptr))
            };
            if result != 7 {
                fail(0x7620, b"invalid performance result");
            }
        }
        call::return_entry(result)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "group_isolated",
        entries {
            0 => boot(u32),
            1 => performance_full(txplane_runtime::object_view!(u32 => performance_full_view)),
        }
    );
}
