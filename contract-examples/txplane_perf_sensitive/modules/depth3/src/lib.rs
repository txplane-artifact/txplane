//! Separate-domain depth fixture. The leaf burn is a diagnostic failure PC.
#![no_std]
#![no_main]

pub mod depth3 {
    use txplane_runtime::{call, fail};

    #[no_mangle]
    #[inline(never)]
    pub extern "C" fn perf_leaf_burn(mut value: u32) -> ! {
        loop {
            // Volatile stack work cannot be folded to a bare infinite branch.
            unsafe {
                let old = core::ptr::read_volatile(&value);
                core::ptr::write_volatile(
                    &mut value,
                    old.wrapping_mul(1664525).wrapping_add(1013904223),
                );
            }
        }
    }

    // Named ELF work region for independent retired-access diagnostics.
    #[no_mangle]
    #[inline(never)]
    pub extern "C" fn perf_prefix(mut prefix: u32) -> u32 {
        for _ in 0..256 {
            unsafe {
                let old = core::ptr::read_volatile(&prefix);
                core::ptr::write_volatile(
                    &mut prefix,
                    old.wrapping_mul(1664525).wrapping_add(1013904223),
                );
            }
        }
        prefix
    }

    #[txplane_runtime::entry(module = depth3)]
    pub fn walk(remaining: u32, burn: u32) -> u32 {
        if remaining > 0 || burn > 1 {
            fail(0x9420, b"depth parameters");
        }
        let prefix = perf_prefix(4);
        if remaining != 0 {
            fail(0x9420, b"depth exceeds fixture");
        }
        if burn == 1 {
            perf_leaf_burn(prefix);
        }
        prefix
    }

    /// E06 uses this small independent member instead of importing the full
    /// bench entry table into state's bounded dependency closure.
    #[inline(never)]
    #[no_mangle]
    pub unsafe extern "C" fn perf_ipc_receive(address: u32, words: u32, mode: u32) -> u32 {
        let mut sum = 0u32;
        for index in 0..words {
            let ptr = (address as *mut u32).add(index as usize);
            let old = ptr.read_volatile();
            if mode != 1 {
                ptr.write_volatile(old.wrapping_add(1));
            }
            sum = sum.wrapping_add(old);
        }
        sum
    }

    #[txplane_runtime::entry(module = depth3)]
    pub fn ipc_receive(_mode: u32) -> u32 {
        fail(0x9440, b"ipc receiver requires view")
    }

    fn ipc_receive_view(mode: u32, _grant: u32, address: u32, length: u32) -> ! {
        if mode > 3 || address == 0 || address % 4 != 0 || length != 4096 {
            fail(0x9441, b"ipc receiver parameters");
        }
        // SAFETY: Kernel-projected RW grant, never a pointer from the payload.
        let result = unsafe { perf_ipc_receive(address, length / 4, mode) };
        if mode == 1 {
            fail(77, b"ipc read rejection");
        }
        // No ECALL after the writes: OOG must discard an unflushed receiver.
        if mode == 3 {
            perf_leaf_burn(result);
        }
        if call::emit_event(1, &[], b"ipc-written").is_err() {
            fail(0x9442, b"ipc event");
        }
        if mode == 2 {
            fail(77, b"ipc write rejection");
        }
        call::return_entry(result)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "depth3", entries {
            0 => walk(u32, u32),
            1 => ipc_receive(txplane_runtime::object_view!(u32 => ipc_receive_view)),
        }
    );
}
