//! Separate-domain depth fixture. The leaf burn is a diagnostic failure PC.
#![no_std]
#![no_main]

pub mod depth0 {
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

    // A named, non-inlined work region. The diagnostic counts executed
    // volatile accesses inside its frozen ELF range, never source iterations.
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

    #[txplane_runtime::entry(module = depth0)]
    pub fn walk(remaining: u32, burn: u32) -> u32 {
        if remaining > 3 || burn > 1 {
            fail(0x9420, b"depth parameters");
        }
        let prefix = perf_prefix(1);
        if remaining != 0 {
            let mut arguments = [0_u8; 8];
            arguments[..4].copy_from_slice(&(remaining - 1).to_le_bytes());
            arguments[4..].copy_from_slice(&burn.to_le_bytes());
            let mut output = [0_u8; 4];
            // Caller-local import 0 is declared next to this module's manifest.
            match call::invoke(0, &arguments, &mut output) {
                Ok(4) => return u32::from_le_bytes(output).wrapping_add(prefix),
                _ => fail(0x9421, b"depth child failed"),
            }
        }
        if burn == 1 {
            perf_leaf_burn(prefix);
        }
        prefix
    }

    /// Sequential A -> B -> return calls, unlike one deeper nested chain.
    #[txplane_runtime::entry(module = depth0)]
    pub fn serial(calls: u32) -> u32 {
        if !matches!(calls, 1 | 4 | 8) {
            fail(0x9433, b"serial call count");
        }
        let mut sum = 0u32;
        for _ in 0..calls {
            let mut output = [0u8; 4];
            match call::invoke(0, &[0u8; 8], &mut output) {
                Ok(4) => sum = sum.wrapping_add(u32::from_le_bytes(output)),
                _ => fail(0x9434, b"serial child failed"),
            }
        }
        sum
    }

    #[txplane_runtime::entry(module = depth0)]
    pub fn callback(remaining: u32) -> u32 {
        if remaining > 4 {
            fail(0x9437, b"callback depth");
        }
        if remaining == 0 {
            return 1;
        }
        let mut output = [0u8; 4];
        match call::invoke(1, &(remaining - 1).to_le_bytes(), &mut output) {
            Ok(4) => u32::from_le_bytes(output) + 1,
            _ => fail(0x9438, b"callback child failed"),
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "depth0", entries { 0 => walk(u32, u32), 1 => serial(u32), 2 => callback(u32) }
    );
}
