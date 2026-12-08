//! Minimal T6 group callee.

#![no_std]
#![no_main]

pub mod group_callee {
    txplane_runtime::declare_object_type!(object_type, 7);
    use txplane_runtime::{call, fail, object};

    /// Ordinary RV32 C-ABI group export. The derive macro emits the separate
    /// `group_group_callee_add_one` loader target and retains MemberRuntimeV1.
    #[txplane_runtime::group_export(module = group_callee)]
    pub fn add_one(pointer: u32) -> u32 {
        if pointer == 0 {
            txplane_runtime::fail(0x7002, b"null group pointer");
        }
        // SAFETY: both members share one trusted MemoryView during this direct
        // call, and the caller keeps this stack value alive until return.
        let value = unsafe { (pointer as *const u32).read_volatile() };
        value.saturating_add(1)
    }

    /// Keep one normal transaction entry so the member remains independently
    /// inspectable independently of the direct group-call exercise.
    #[txplane_runtime::entry(module = group_callee)]
    pub fn boot(value: u32) {
        let result = value.saturating_add(1);
        txplane_runtime::println!("group callee value={} result={}", value, result);
    }

    /// Exercise the member-sensitive KCALL, EventLog, and CREATE paths from
    /// callee code rather than from the domain's externally entered member.
    #[txplane_runtime::group_export(module = group_callee)]
    pub fn attribute_success(value: u32) -> u32 {
        if call::emit_event(6, b"t6.member", &value.to_le_bytes()).is_err() {
            fail(0x7601, b"member event");
        }
        let object = object::create_with_bytes(object_type(), &value.to_le_bytes());
        if object.length() != 4 {
            fail(0x7602, b"member create");
        }
        value.saturating_add(1)
    }

    /// Deliberately terminate from callee code so the sealed failure material
    /// can be checked against the same trap-PC-derived member identity.
    #[txplane_runtime::group_export(module = group_callee)]
    pub fn attribute_error(value: u32) -> u32 {
        let _ = unsafe { core::ptr::read_volatile(&value) };
        fail(0x7603, b"member attribution error")
    }

    /// Scan a caller-owned object view without copying it across a protection
    /// boundary. The descriptor contains the shared VIEW address and length.
    #[txplane_runtime::group_export(module = group_callee)]
    pub fn performance(descriptor_ptr: u32) -> u32 {
        scan_performance_object(descriptor_ptr)
    }

    fn scan_performance_object(descriptor_ptr: u32) -> u32 {
        if descriptor_ptr == 0 {
            fail(0x7604, b"null performance descriptor");
        }
        let descriptor = unsafe { core::slice::from_raw_parts(descriptor_ptr as *const u32, 2) };
        let address = unsafe { core::ptr::read_volatile(&descriptor[0]) };
        let length = unsafe { core::ptr::read_volatile(&descriptor[1]) };
        if address == 0 || !matches!(length, 4 | 4096) {
            fail(0x7604, b"invalid performance descriptor");
        }
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
        let mut sum = 0_u32;
        for byte in bytes {
            sum = sum.wrapping_add(unsafe { core::ptr::read_volatile(byte) } as u32);
        }
        if sum != 7 {
            fail(0x7604, b"invalid performance object");
        }
        sum
    }

    #[txplane_runtime::entry(module = group_callee)]
    pub fn performance_static(calls: u32) -> u32 {
        let _ = unsafe { core::ptr::read_volatile(&calls) };
        fail(0x7605, b"performance view missing")
    }

    fn performance_static_view(calls: u32, grant_id: u32, address: u32, length: u32) -> ! {
        if grant_id == u32::MAX || !matches!(calls, 1 | 8) {
            fail(0x7605, b"invalid performance input");
        }
        let descriptor = [address, length];
        let mut result = 0;
        for _ in 0..calls {
            result = scan_performance_object(descriptor.as_ptr() as u32);
        }
        call::return_entry(result)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "group_callee",
        entries {
            0 => boot(u32),
            1 => performance_static(txplane_runtime::object_view!(u32 => performance_static_view)),
        }
    );
}
