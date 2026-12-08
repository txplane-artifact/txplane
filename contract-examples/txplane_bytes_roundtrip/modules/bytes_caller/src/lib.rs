#![no_std]
#![no_main]
mod bytes_caller {
    extern crate alloc;
    use alloc::vec;
    #[txplane_runtime::entry(module = bytes_caller)]
    fn run(mode: u32) {
        // This member is reached only through a direct group entry, so its arena
        // must initialize from its own loader-provided bounds on the first call.
        let first = txplane_runtime::group_call!(bytes_group::allocate_pattern(49));
        let second = txplane_runtime::group_call!(bytes_group::allocate_pattern(50));
        txplane_runtime::gr_assert!(first == 49 && second == 50, "group arena lifetime");
        let (import, size) = if mode == 0 { (0, 256) } else { (1, 16384) };
        let mut input = vec![0u8; size];
        for (i, byte) in input.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let mut output = vec![0u8; size];
        // Enter the same callee twice: each activation must restore its heap bounds.
        for _ in 0..2 {
            let count = txplane_runtime::call::invoke(import, &input, &mut output).unwrap();
            txplane_runtime::gr_assert!(count == size, "byte return length");
            for i in 0..size {
                txplane_runtime::gr_assert!(output[i] == input[i] ^ 0xa5, "byte return contents");
            }
        }
        txplane_runtime::call::emit_event(7, &[], b"bytes-roundtrip-ok").unwrap();
    }
    #[txplane_runtime::entry(module = bytes_caller)]
    fn heap_probe(size: u32) {
        // Raw allocation checks OOM without invoking the infallible Vec OOM handler.
        let layout = core::alloc::Layout::from_size_align(size as usize, 16).unwrap();
        let pointer = core::hint::black_box(unsafe { alloc::alloc::alloc(layout) });
        if pointer.is_null() {
            // OOM reports through the stack-only panic path. Diagnostic print
            // events would require separate event authority and hide this limit.
            txplane_runtime::call::panic(1, b"declared heap exhausted");
        }
        unsafe {
            // Observable writes keep LLVM from eliding a dead allocation or
            // assuming its success when testing the allocator's actual limit.
            for offset in 0..size as usize {
                core::ptr::write_volatile(pointer.add(offset), 0x5a);
            }
            txplane_runtime::gr_assert!(
                core::ptr::read_volatile(pointer) == 0x5a,
                "heap probe storage"
            );
        }
        txplane_runtime::call::emit_event(7, &[], b"heap-probe-ok").unwrap();
    }

    fn transfer_rounds(rounds: u32) {
        const SIZE: usize = 16384;
        // Keep the request allocation bounded across 32/33 calls. The fixture
        // must reach the copy budget rather than its bump-allocated USER heap.
        let mut input = vec![0x39; SIZE + 1];
        let mut output = vec![0u8; SIZE];
        let mut scratch = vec![0u8; SIZE + 5];
        txplane_runtime::call::emit_event(7, &[], b"copy-budget-started").unwrap();
        match rounds {
            101 => {
                let _ = txplane_runtime::call::invoke_with_scratch(
                    1,
                    &input,
                    &mut scratch,
                    &mut output,
                );
                txplane_runtime::call::panic(0xB101, b"oversized CALL accepted");
            }
            102 => {
                let _ = txplane_runtime::call::invoke_with_scratch(
                    1,
                    &input[..SIZE],
                    &mut scratch,
                    &mut output[..SIZE - 1],
                );
                txplane_runtime::call::panic(0xB102, b"short return window accepted");
            }
            103 => {
                let _ = txplane_runtime::call::invoke_with_scratch(
                    2,
                    &2u32.to_le_bytes(),
                    &mut scratch,
                    &mut output,
                );
                txplane_runtime::call::panic(0xB103, b"oversized child RETURN accepted");
            }
            _ => {}
        }
        for (i, byte) in input[..SIZE].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for _ in 0..rounds {
            let count = txplane_runtime::call::invoke_with_scratch(
                1,
                &input[..SIZE],
                &mut scratch,
                &mut output,
            )
            .unwrap();
            txplane_runtime::gr_assert!(count == SIZE, "copy budget return length");
            for i in 0..SIZE {
                txplane_runtime::gr_assert!(
                    output[i] == input[i] ^ 0xa5,
                    "copy budget return bytes"
                );
            }
        }
        txplane_runtime::call::emit_event(7, &[], b"copy-budget-complete").unwrap();
    }

    #[txplane_runtime::entry(module = bytes_caller)]
    fn copy_budget(rounds: u32) {
        transfer_rounds(rounds);
    }

    #[txplane_runtime::entry(module = bytes_caller)]
    fn copy_budget_return(rounds: u32) -> [[u8; 256]; 64] {
        transfer_rounds(rounds);
        [[0x6b; 256]; 64]
    }

    // Acceptance probe: one byte per event keeps the arena and per-item limits
    // out of the way. The Kernel, rather than a copied Guest limit, rejects 5/65.
    #[txplane_runtime::entry(module = bytes_caller)]
    fn event_budget(count: u32) -> u32 {
        txplane_runtime::gr_assert!(count <= 65, "event probe request");
        for index in 0..count {
            if txplane_runtime::call::emit_event(7, &[], &[index as u8]).is_err() {
                txplane_runtime::call::panic(0xB107, b"eng003 event count");
            }
        }
        count
    }

    txplane_runtime::txplane_domain_entry!(module = "bytes_caller", entries {
        0 => run(u32),
        1 => heap_probe(u32),
        2 => copy_budget(u32),
        3 => copy_budget_return(u32),
        4 => event_budget(u32),
    });
}
