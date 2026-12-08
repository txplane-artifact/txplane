//! OPT-004 runtime-dependent work. No per-iteration events or Host shortcuts.
#![no_std]
#![no_main]

pub mod bench {
    use txplane_runtime::{call, fail};

    // Slot-private memory, not an imported object. Active size is 1/4/16/64
    // 4 KiB pages. Initialization is deliberately INSIDE the measured entry.
    #[repr(C, align(4096))]
    struct PageMemory([u32; 65536]);
    // Export the data symbol so the independent diagnostic can bind retired
    // accesses to this ELF's buffer, not infer a buffer from a checksum.
    #[no_mangle]
    static mut PERF_MEMORY: PageMemory = PageMemory([0; 65536]);

    #[txplane_runtime::entry(module = bench)]
    pub fn minimal() {}

    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_compute(iterations: u32, seed: u32) -> u32 {
        let mut value = seed;
        for i in 0..iterations {
            value = value.wrapping_mul(1664525).wrapping_add(1013904223);
            if value & 1 == 0 {
                value ^= value / ((i & 31) + 1);
            } else {
                value = value.rotate_left(7) ^ i;
            }
        }
        value
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn compute(iterations: u32, seed: u32) -> u32 {
        if iterations == 0 || iterations > 1_000_000 {
            fail(0x9401, b"compute iterations");
        }
        perf_compute(iterations, seed)
    }

    /// Separate runtime-dependent instruction mixes for OPT-003. Mode 3
    /// expands eight dependent integer steps, increasing the hot code footprint.
    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_compute_shape(iterations: u32, mode: u32, seed: u32) -> u32 {
        let mut value = seed;
        macro_rules! step {
            () => {{
                value ^= value << 13;
                value ^= value >> 17;
                value ^= value << 5;
            }};
        }
        for i in 0..iterations {
            match mode {
                0 => {
                    step!();
                }
                1 => {
                    value = value.wrapping_mul(1664525).wrapping_add(i);
                    value ^= value / ((i & 31) + 1);
                }
                2 => {
                    step!();
                    if value & 1 == 0 {
                        value = value.wrapping_add(i);
                    } else {
                        value = value.rotate_left(7) ^ i;
                    }
                }
                _ => {
                    step!();
                    step!();
                    step!();
                    step!();
                    step!();
                    step!();
                    step!();
                    step!();
                }
            }
        }
        value
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn compute_shape(iterations: u32, mode: u32, seed: u32) -> u32 {
        if iterations == 0 || iterations > 100_000 || mode > 3 {
            fail(0x9405, b"compute shape");
        }
        perf_compute_shape(iterations, mode, seed)
    }

    /// mode: 0 sequential read, 1 permuted read, 2 permuted increment,
    /// 3 permuted same-value store, 4 one increment per page.
    #[txplane_runtime::entry(module = bench)]
    pub fn memory(pages: u32, mode: u32, seed: u32) -> u32 {
        if !matches!(pages, 1 | 4 | 16 | 64) || mode > 4 {
            fail(0x9402, b"memory parameters");
        }
        let words = pages * 1024;
        let base = core::ptr::addr_of_mut!(PERF_MEMORY).cast::<u32>();
        for i in 0..words {
            // SAFETY: a checked prefix of the frame-private static buffer.
            unsafe { base.add(i as usize).write_volatile(seed ^ i) };
        }
        let accesses = if mode == 4 { pages } else { words };
        let mut index = seed & (words - 1);
        let mut sum = 0_u32;
        for i in 0..accesses {
            index = match mode {
                0 => i,
                4 => i * 1024,
                // Full-period LCG modulo a power of two: each word visited
                // exactly once. Address generation is part of guest work.
                _ => index.wrapping_mul(1664525).wrapping_add(1013904223) & (words - 1),
            };
            unsafe {
                let ptr = base.add(index as usize);
                let old = ptr.read_volatile();
                let value = if mode == 2 || mode == 4 {
                    old.wrapping_add(1)
                } else {
                    old
                };
                if mode >= 2 {
                    ptr.write_volatile(value);
                }
                sum = sum.wrapping_add(value);
            }
        }
        sum
    }

    /// Vary event count and payload independently within the current Kernel's
    /// 8-event / 128-byte payload / 512-byte arena limits. No println overhead.
    #[txplane_runtime::entry(module = bench)]
    pub fn events(count: u32, length: u32) -> u32 {
        if count > 8 || length > 128 || count * length > 512 {
            fail(0x9403, b"event capacity");
        }
        let mut payload = [0_u8; 128];
        for event in 0..count {
            for index in 0..length {
                payload[index as usize] = (event + index) as u8;
            }
            if call::emit_event(1, &[], &payload[..length as usize]).is_err() {
                fail(0x9404, b"event emit");
            }
        }
        count * length
    }

    /// The activated FUNCTION hashes the actual request and returns its digest.
    /// Length and repetitions are independent axes, not transaction counts.
    #[txplane_runtime::entry(module = bench)]
    pub fn function_scale(length: u32, calls: u32) -> u32 {
        if !matches!(length, 64 | 256 | 1024) || !matches!(calls, 1 | 4 | 8) {
            fail(0x9430, b"function scale bounds");
        }
        let mut request = [0u8; 1024];
        let mut digest = [0u8; 32];
        let mut checksum = 0u32;
        for call in 0..calls {
            for (i, byte) in request[..length as usize].iter_mut().enumerate() {
                *byte = (i as u32).wrapping_add(call) as u8;
            }
            match call::invoke_function::<0x830>(&request[..length as usize], &mut digest) {
                Ok(32) => {
                    checksum = checksum.wrapping_add(u32::from_le_bytes([
                        digest[0], digest[1], digest[2], digest[3],
                    ]))
                }
                _ => fail(0x9431, b"function scale result"),
            }
        }
        checksum
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn return_one(seed: u32) -> u32 {
        seed
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn return_two(seed: u32) -> (u32, u32) {
        (seed, seed.wrapping_add(1))
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn return_four(seed: u32) -> (u32, u32, u32, u32) {
        (
            seed,
            seed.wrapping_add(1),
            seed.wrapping_add(2),
            seed.wrapping_add(3),
        )
    }

    txplane_runtime::txplane_domain_entry!(
        module = "bench",
        entries {
            0 => minimal(),
            1 => compute(u32, u32),
            2 => memory(u32, u32, u32),
            3 => events(u32, u32),
            4 => compute_shape(u32, u32, u32),
            5 => function_scale(u32, u32),
            6 => return_one(u32),
            7 => return_two(u32),
            8 => return_four(u32),
        }
    );
}
