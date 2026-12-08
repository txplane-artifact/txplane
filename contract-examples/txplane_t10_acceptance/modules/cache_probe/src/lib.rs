//! Suite 5 acceptance workloads; all writes use real guest memory operations.
#![no_std]
#![no_main]

mod cache_probe {
    txplane_runtime::declare_object_type!(object_type, 1);
    use txplane_runtime::{call, object};

    #[repr(C, align(4096))]
    struct ResultPages([u8; 8192]);
    static mut RESULT: ResultPages = ResultPages([0; 8192]);

    #[txplane_runtime::entry(module = cache_probe)]
    pub fn direct_work(mode: u32) -> u32 {
        let bytes = unsafe { &mut (*core::ptr::addr_of_mut!(RESULT)).0 };
        if mode == 10 {
            if bytes.iter().any(|byte| *byte != 0) { call::panic(0xa015, b"stale result pages"); }
            return 10;
        }
        if mode != 8 { bytes.fill(0xa5); }
        let request = [mode as u8, b'a', b'b', b'c'];
        let length = match call::invoke_function::<100>(&request, &mut bytes[4080..4112]) {
            Ok(length) => length,
            Err(_) => call::panic(0xa016, b"function failed"),
        };
        if mode == 0 || mode == 8 {
            const SHA_ABC: [u8; 32] = [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
                0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,
                0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad];
            if length != 32 || bytes[4080..4112] != SHA_ABC { call::panic(0xa017, b"digest"); }
        } else if length != 0 || bytes.iter().any(|byte| *byte != 0xa5) {
            call::panic(0xa018, b"failed HCALL wrote output");
        }
        let sentinel = if mode == 8 { 0 } else { 0xa5 };
        if bytes[..4080].iter().chain(bytes[4112..].iter()).any(|byte| *byte != sentinel) {
            call::panic(0xa019, b"output exceeded exact range");
        }
        length as u32
    }

    #[txplane_runtime::entry(module = cache_probe)]
    pub fn object_work(mode: u32) -> u32 {
        let view = object::lookup_by_bound_state_key(1);
        let mut bytes = [0u8; 4];
        view.read_at(0, &mut bytes);
        let before = u32::from_le_bytes(bytes);
        match mode {
            0 => {}
            1 | 2 | 3 | 5 | 6 => {
                view.write(&before.wrapping_add(1).to_le_bytes());
                // Capacity simulation probes: consume the same event budget
                // on success and on rollback. Existing acceptance modes retain
                // their original behavior.
                if mode == 5 || mode == 6 {
                    if call::emit_event(1, b"cap", b"usage").is_err() {
                        call::panic(0xA01A, b"capacity event");
                    }
                }
                if mode == 2 {
                    view.write(&before.to_le_bytes());
                }
                if mode == 3 || mode == 6 {
                    call::panic(0xA012, b"rollback after write");
                }
            }
            4 => {
                view.transfer_to_account(77);
            }
            _ => call::panic(0xA014, b"mode"),
        }
        before
    }

    txplane_runtime::txplane_domain_entry!(module = "cache_probe", entries {
        0 => object_work { transaction: u32, external: txplane_runtime::object_view!(u32), },
        1 => direct_work(u32),
    });
}
