//! Cross-domain caller used to give T7 hooks an authoritative caller frame.

#![no_std]
#![no_main]

mod call_router {
    use txplane_runtime::{call, fail};

    const PUBLIC: u32 = 0;
    const ROOT_ONLY: u32 = 1;
    const CALLER_SET: u32 = 2;
    const GUARDED: u32 = 3;
    const EFFECT: u32 = 4;
    const CAPABILITY: u32 = 5;
    const ADD_ONE: u32 = 7;
    const INVOKE_FAILED: u32 = 0x7101;
    const BAD_RETURN: u32 = 0x7102;
    const CACHE_PROBE_FAILED: u32 = 0x7103;
    const PERFORMANCE_PROBE_FAILED: u32 = 0x7104;

    fn invoke_u32(import_id: u32, arguments: &[u8]) -> u32 {
        let mut output = [0u8; 16];
        let length = match call::invoke(import_id, arguments, &mut output) {
            Ok(length) => length,
            Err(_) => fail(INVOKE_FAILED, b"call_router invoke"),
        };
        // Suite 4 entry returns use the tagged six-byte envelope. The call gate
        // may resume typed callers with the already-unwrapped four-byte value.
        match length {
            4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            6 if output[0] == 1 && output[1] == 4 => {
                u32::from_le_bytes([output[2], output[3], output[4], output[5]])
            }
            _ => fail(BAD_RETURN, b"call_router u32 return"),
        }
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_public() -> u32 {
        invoke_u32(PUBLIC, &[])
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_root_only() -> u32 {
        invoke_u32(ROOT_ONLY, &[])
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_caller_set(claimed_caller: u32) -> u32 {
        // Deliberately keep the untrusted claim outside the target arguments.
        // Visibility must use this contract's kernel-owned current frame.
        let _ = unsafe { core::ptr::read_volatile(&claimed_caller) };
        invoke_u32(CALLER_SET, &[])
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_guarded(value: u32) -> u32 {
        invoke_u32(GUARDED, &value.to_le_bytes())
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_effect(recipient_id: u32, amount: u32) -> u32 {
        let mut arguments = [0u8; 8];
        arguments[..4].copy_from_slice(&recipient_id.to_le_bytes());
        arguments[4..].copy_from_slice(&amount.to_le_bytes());
        invoke_u32(EFFECT, &arguments)
    }

    /// Forward the root transaction's first authoritative Grant.  The target
    /// receives a kernel-created object VIEW; no ObjectID is copied into the
    /// ordinary payload.
    #[txplane_runtime::entry(module = call_router)]
    pub fn call_capability(marker: u32) -> u32 {
        // Shared Suite 4 reserves `u32::MAX` for GRANT_ID_NONE, so the first
        // authoritative root-argument Grant is numbered zero.
        let request =
            txplane_runtime::call::ObjectValueSlotV1::request(0, txplane_runtime::call::GRANT_READ);
        let mut arguments = [0u8; txplane_runtime::call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
        let slot_len = txplane_runtime::call::ObjectValueSlotV1::BYTE_LEN as usize;
        arguments[..slot_len].copy_from_slice(&request.to_le_bytes());
        arguments[slot_len..].copy_from_slice(&marker.to_le_bytes());
        if matches!(marker, 1 | 8) {
            let mut result = 0;
            for _ in 0..marker {
                result = invoke_u32(CAPABILITY, &arguments);
                if result != 7 {
                    fail(PERFORMANCE_PROBE_FAILED, b"invalid performance result");
                }
            }
            result
        } else {
            let result = invoke_u32(CAPABILITY, &arguments);
            // Reserved acceptance marker: the second CALL must not consume
            // the first CALL's nonempty pin or object-normalization recipe.
            // Keep existing entry IDs, ABI and ordinary performance markers.
            #[cfg(feature = "call-args-acceptance")]
            if marker == 0x212 {
                let _ = invoke_u32(PUBLIC, &[]);
            }
            result
        }
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_public_twice() -> u32 {
        let _ = invoke_u32(PUBLIC, &[]);
        invoke_u32(PUBLIC, &[])
    }

    #[txplane_runtime::entry(module = call_router)]
    pub fn call_add_one(value: u32) -> u32 {
        // Reserve one input for the acceptance runner's failed-transaction
        // cache probe without consuming another scarce EntryMetadata slot.
        if value == u32::MAX {
            fail(CACHE_PROBE_FAILED, b"cache probe failure");
        }
        invoke_u32(ADD_ONE, &value.to_le_bytes())
    }

    txplane_runtime::txplane_domain_entry!(
        module = "call_router",
        entries {
            0 => call_public(),
            1 => call_root_only(),
            2 => call_caller_set(u32),
            3 => call_guarded(u32),
            4 => call_effect(u32, u32),
            5 => call_capability {
                transaction: u32,
                external: txplane_runtime::object_view!(u32),
            },
            6 => call_public_twice(),
            7 => call_add_one(u32),
        }
    );
}
