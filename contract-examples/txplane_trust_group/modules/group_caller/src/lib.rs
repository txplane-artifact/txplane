//! Minimal T6 group caller.

#![no_std]
#![no_main]

pub mod group_caller {
    use txplane_runtime::{call, fail};

    #[txplane_runtime::entry(module = group_caller)]
    pub fn invoke(value: u32) {
        // Group members share one MemoryView. Passing a pointer into this
        // member's stack proves that the direct call preserves that T6 rule.
        let pointer = &value as *const u32 as u32;
        let result = txplane_runtime::group_call!(group_callee::add_one(pointer));
        txplane_runtime::gr_assert!(result == value.saturating_add(1), 0x7001);
        txplane_runtime::println!(
            "t6_group_call caller=group_caller callee=group_callee argument={} result={} cross_member_pointer_supported=1",
            value,
            result
        );
    }

    #[txplane_runtime::entry(module = group_caller)]
    pub fn member_attribution_success(value: u32) -> u32 {
        txplane_runtime::group_call!(group_callee::attribute_success(value))
    }

    #[txplane_runtime::entry(module = group_caller)]
    pub fn member_attribution_error(value: u32) -> u32 {
        txplane_runtime::group_call!(group_callee::attribute_error(value))
    }

    #[txplane_runtime::group_export(module = group_caller)]
    pub fn performance_scan(descriptor_ptr: u32) -> u32 {
        if descriptor_ptr == 0 {
            fail(0x7610, b"null performance descriptor");
        }
        let descriptor = unsafe { core::slice::from_raw_parts(descriptor_ptr as *const u32, 2) };
        let address = unsafe { core::ptr::read_volatile(&descriptor[0]) };
        let length = unsafe { core::ptr::read_volatile(&descriptor[1]) };
        if address == 0 || !matches!(length, 4 | 4096) {
            fail(0x7610, b"invalid performance descriptor");
        }
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
        let mut sum = 0_u32;
        for byte in bytes {
            sum = sum.wrapping_add(unsafe { core::ptr::read_volatile(byte) } as u32);
        }
        if sum != 7 {
            fail(0x7610, b"invalid performance object");
        }
        sum
    }

    #[txplane_runtime::entry(module = group_caller)]
    pub fn performance(calls: u32) -> u32 {
        let _ = unsafe { core::ptr::read_volatile(&calls) };
        fail(0x7611, b"performance view missing")
    }

    fn performance_view(calls: u32, grant_id: u32, address: u32, length: u32) -> ! {
        if grant_id == u32::MAX || !matches!(calls, 1 | 8) {
            fail(0x7611, b"invalid performance input");
        }
        let descriptor = [address, length];
        let descriptor_ptr = descriptor.as_ptr() as u32;
        let mut result = 0;
        for _ in 0..calls {
            result = txplane_runtime::group_call!(group_callee::performance(descriptor_ptr));
            if result != 7 {
                fail(0x7611, b"invalid performance result");
            }
        }
        call::return_entry(result)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "group_caller",
        entries {
            0 => invoke(u32),
            1 => member_attribution_success(u32),
            2 => member_attribution_error(u32),
            3 => performance(txplane_runtime::object_view!(u32 => performance_view)),
        }
    );
}
