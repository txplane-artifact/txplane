// W-SMOKE registered-writer v2: A defines/writes; B borrows read-only and returns a value.
use txplane_runtime::call;

#[cfg(feature = "root")]
mod e01_root {
    #[txplane_runtime::entry(module = e01_root)]
    pub fn run(_scenario: u32) {
        super::call::panic(0xE100, b"missing entry envelope")
    }
}
#[cfg(not(feature = "root"))]
mod e01_worker {
    #[txplane_runtime::entry(module = e01_worker)]
    pub fn run(_scenario: u32) -> u32 {
        super::call::panic(0xE100, b"missing entry envelope")
    }
}

fn event(label: &[u8]) {
    if call::emit_event(1, b"w-smoke-v1", label).is_err() {
        call::panic(0xE101, b"event rejected")
    }
}

fn read_event(label: &[u8], value: u8) {
    let mut payload = [0u8; 16];
    payload[..label.len()].copy_from_slice(label);
    payload[label.len()] = value;
    event(&payload[..label.len() + 1]);
}

#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    if ptr == 0 || len < 4 || entry != 0 {
        call::panic(0xE102, b"bad envelope")
    }
    // The production Kernel owns this synchronous envelope and injected view.
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(b"e01_root\0run\0") {
        args = &args[13..];
    }
    let n = call::ObjectValueSlotV1::BYTE_LEN as usize;
    if args.len() != n + 4 {
        call::panic(0xE103, b"bad arguments")
    }
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..n].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != 16 {
        call::panic(0xE104, b"bad object")
    }
    let scenario = u32::from_le_bytes(args[n..].try_into().unwrap());
    // Make stale private/cache bytes observable before overwriting them. A
    // same-final-state comparison alone cannot prove cross-transaction reset.
    let previous = unsafe { core::ptr::read_volatile(view.word2 as *const u8) };
    if cfg!(feature = "root") {
        // Only the defining contract writes this object. The candidate value
        // must be discarded if the child terminates; B may read the current value.
        unsafe {
            core::ptr::write_volatile(view.word2 as *mut u8, 17);
        }
        read_event(b"root-before", previous);
        if scenario == 1 {
            call::panic(0xE111, b"root panic")
        }
        let slot = call::ObjectValueSlotV1::request(view.word0, call::GRANT_READ);
        let mut child = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
        child[..n].copy_from_slice(&slot.to_le_bytes());
        child[n..].copy_from_slice(&scenario.to_le_bytes());
        let mut returned = [0u8; 4];
        if !matches!(call::invoke(0, &child, &mut returned), Ok(4))
            || u32::from_le_bytes(returned) != 34
        {
            call::panic(0xE105, b"child returned error")
        }
        // Consume B's result in USER and publish through A's original authority.
        unsafe {
            core::ptr::write_volatile(view.word2 as *mut u8, returned[0]);
        }
        event(b"root-after");
    } else {
        read_event(b"worker-before", previous);
        match scenario {
            2 => call::panic(0xE112, b"worker panic"),
            // Illegal opcodes are rejected at deployment. The runtime illegal
            // instruction probe injects a fetched word under test-support.
            3 => core::hint::spin_loop(),
            4 => unsafe {
                core::ptr::read_volatile((ptr.wrapping_sub(ptr) | 0xF0000000) as *const u8);
            },
            5 | 6 => {
                // Runtime-derived targets avoid a static relocation rejection:
                // data is NX; slot zero is another protection domain.
                let value = unsafe { core::ptr::read_volatile(&scenario) };
                let target = if value == 5 {
                    // Same-domain stack data is readable/writable but NX. An
                    // object-window address would fail CFI first and duplicate
                    // the cross-domain test instead of exercising NX.
                    (&scenario as *const u32) as u32
                } else {
                    0x1000 + value - 6
                };
                unsafe {
                    core::arch::asm!("jalr zero, 0({target})", target=in(reg) target, options(nostack));
                }
            }
            7 => unsafe {
                core::arch::asm!("ecall", in("a0") 0xF0000000u32, in("a1") 64u32, in("a2") 0u32, in("a3") 0u32,
                    in("a7") txplane_runtime::call::KCALL_EVENT, options(nostack));
            },
            8 => loop {
                core::hint::spin_loop();
            },
            _ => (),
        }
        event(b"worker-after");
        call::return_value(&34u32.to_le_bytes())
    }
    call::return_value(&[])
}
