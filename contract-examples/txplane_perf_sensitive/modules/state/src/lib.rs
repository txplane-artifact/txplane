//! Persistent updates require a chain-owned sequence driver. Never recreate
//! a genesis object per invoke or infer ObjectID from a transaction-local Grant.
#![no_std]
#![no_main]
extern crate alloc;

pub mod state {
    use txplane_runtime::{call, fail, object};
    txplane_runtime::declare_object_type!(state_type, 7);
    const OWNER: u64 = 42; // Frozen fixture account, not a fabricated TxContext.

    /// All objects together contain exactly one page. Scan the number of
    /// objects without changing total logical bytes (1/4/8 objects).
    #[txplane_runtime::entry(module = state)]
    pub fn create(count: u32) -> u32 {
        if !matches!(count, 1 | 4 | 8) {
            fail(0x9410, b"object count");
        }
        let bytes = [0_u8; 4096];
        for _ in 0..count {
            let handle = object::create_with_bytes(state_type(), &bytes[..4096 / count as usize]);
            handle.transfer_to_account(OWNER);
        }
        count
    }

    #[txplane_runtime::entry(module = state)]
    pub fn update(_delta: u32) -> u32 {
        fail(0x9411, b"update requires imported RW object")
    }

    include!("object_update.rs");

    /// The pointer is supplied by the Kernel, not by transaction arguments.
    /// Keep this leaf visible in ELF for independent retired-access checking.
    #[inline(never)]
    #[no_mangle]
    pub unsafe extern "C" fn perf_object_scan(address: u32, words: u32, mode: u32) -> u32 {
        let mut sum = 0u32;
        let mut index = 7 & (words - 1);
        let accesses = if mode == 4 { words / 1024 } else { words };
        for i in 0..accesses {
            index = match mode {
                0 => i,
                4 => i * 1024,
                _ => index.wrapping_mul(1664525).wrapping_add(1013904223) & (words - 1),
            };
            let ptr = (address as *mut u32).add(index as usize);
            let old = ptr.read_volatile();
            let value = old.wrapping_add(u32::from(mode == 2 || mode == 4));
            if mode >= 2 {
                ptr.write_volatile(value);
            }
            sum = sum.wrapping_add(value);
        }
        sum
    }

    #[txplane_runtime::entry(module = state)]
    pub fn scan(_mode: u32) -> u32 {
        fail(0x9414, b"scan requires imported RW object")
    }

    fn scan_view(mode: u32, _grant: u32, address: u32, length: u32) -> ! {
        if address == 0
            || !address.is_multiple_of(4096)
            || !matches!(length, 4096 | 16384 | 65536 | 262144)
            || mode > 4
        {
            fail(0x9415, b"scan parameters");
        }
        // SAFETY: only the checked Kernel projection enters this adapter.
        call::return_entry(unsafe { perf_object_scan(address, length / 4, mode) })
    }

    /// A real writable object and a candidate event are built before the
    /// TX_EFFECT_CHECK DENY module runs. Without that binding this commits.
    #[txplane_runtime::entry(module = state)]
    pub fn late_write(count: u32) -> u32 {
        if !matches!(count, 1 | 4 | 8) {
            fail(0x9410, b"object count");
        }
        let bytes = [0x5a_u8; 4096];
        for _ in 0..count {
            let _handle = object::create_with_bytes(state_type(), &bytes);
        }
        if call::emit_event(1, &[], b"late-write-candidate").is_err() {
            fail(0x9413, b"late candidate event");
        }
        count
    }

    /// Isolated volatile leaf for a complete retired-access oracle. The address
    /// comes only from a Kernel-created ObjectHandle, never transaction bytes.
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn perf_batch_access(address: u32, length: u32, value: u32) -> u32 {
        for offset in 0..length {
            ((address + offset) as *mut u8).write_volatile(value as u8);
        }
        let mut sum = 0u32;
        for offset in 0..length {
            sum += ((address + offset) as *const u8).read_volatile() as u32;
        }
        sum
    }

    /// A single transaction keeps 1/4/8 objects live, writes and reads EACH
    /// object, then transfers them. Total logical bytes remain one page.
    #[txplane_runtime::entry(module = state)]
    pub fn object_batch(count: u32) -> u32 {
        if !matches!(count, 1 | 4 | 8) {
            fail(0x9432, b"batch object count");
        }
        let length = 4096 / count as usize;
        let mut handles = alloc::vec::Vec::new();
        for _ in 0..count {
            handles.push(object::create_with_bytes(
                state_type(),
                &[0u8; 4096][..length],
            ));
        }
        let mut checksum = 0u32;
        for (index, handle) in handles.into_iter().enumerate() {
            // SAFETY: the freshly created handle owns a writable length-byte VIEW.
            checksum +=
                unsafe { perf_batch_access(handle.address(), length as u32, index as u32 + 1) };
            handle.transfer_to_account(OWNER);
        }
        checksum
    }

    /// Bounded application fixture: issue a fixed supply and distribute assets
    /// to distinct recipients through the actual ownership-transfer operation.
    /// This is issuance/distribution, not a swap or an existing-asset transfer.
    #[txplane_runtime::entry(module = state)]
    pub fn distribute(count: u32) -> u32 {
        if !matches!(count, 1 | 4 | 8) {
            fail(0x9433, b"distribution count");
        }
        let quantity = 1024_u64 / u64::from(count);
        for index in 0..count {
            let recipient = OWNER + u64::from(index);
            let mut asset = [0u8; 16];
            asset[..8].copy_from_slice(&quantity.to_le_bytes());
            asset[8..].copy_from_slice(&recipient.to_le_bytes());
            object::create_with_bytes(state_type(), &asset).transfer_to_account(recipient);
        }
        1024
    }

    /// Transfer existing imported assets; creation is deliberately absent.
    /// mode=1 aborts AFTER all candidate transfers/events, mode=0 commits.
    fn transfer_existing(count: u32, mode: u32) -> u32 {
        if mode > 1 {
            fail(0x9434, b"transfer mode");
        }
        let mut total = 0u32;
        for index in 0..count {
            let asset = txplane_runtime::entry_adapter::object_input(index as usize);
            if asset.length() != 16 {
                fail(0x9435, b"asset layout");
            }
            let mut data = [0u8; 16];
            asset.read_at(0, &mut data);
            let quantity = u64::from_le_bytes(data[..8].try_into().unwrap());
            let serial = u64::from_le_bytes(data[8..].try_into().unwrap());
            if serial != u64::from(index) || quantity != 1200 / u64::from(count) {
                fail(0x9436, b"asset identity or quantity");
            }
            let recipient = 1000 + serial;
            asset.transfer_to_account(recipient);
            let mut event = [0u8; 24];
            event[..8].copy_from_slice(&serial.to_le_bytes());
            event[8..16].copy_from_slice(&quantity.to_le_bytes());
            event[16..].copy_from_slice(&recipient.to_le_bytes());
            if call::emit_event(1, &[], &event).is_err() {
                fail(0x9437, b"asset event");
            }
            total += quantity as u32;
        }
        if mode == 1 {
            fail(77, b"existing asset batch rollback");
        }
        total
    }

    #[txplane_runtime::entry(module = state)]
    pub fn transfer_one(mode: u32) -> u32 {
        transfer_existing(1, mode)
    }
    #[txplane_runtime::entry(module = state)]
    pub fn transfer_two(mode: u32) -> u32 {
        transfer_existing(2, mode)
    }
    #[txplane_runtime::entry(module = state)]
    pub fn transfer_three(mode: u32) -> u32 {
        transfer_existing(3, mode)
    }

    /// Pass the Kernel-issued grant to a DIFFERENT protection domain. This
    /// path is used by E06 transport tests, not by the local update baseline.
    #[txplane_runtime::entry(module = state)]
    pub fn ipc_forward(_mode: u32) -> u32 {
        fail(0x9413, b"ipc requires object view")
    }

    fn ipc_forward_view(mode: u32, grant: u32, _address: u32, _length: u32) -> ! {
        let slot = call::ObjectValueSlotV1::request(grant, call::GRANT_READ | call::GRANT_WRITE);
        let mut payload = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
        let offset = call::ObjectValueSlotV1::BYTE_LEN as usize;
        payload[..offset].copy_from_slice(&slot.to_le_bytes());
        payload[offset..].copy_from_slice(&mode.to_le_bytes());
        let mut result = [0u8; 4];
        match call::invoke(0, &payload, &mut result) {
            Ok(4) => call::return_entry(u32::from_le_bytes(result)),
            _ => fail(0x9414, b"ipc receiver result"),
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "state",
        entries {
            0 => create(u32),
            1 => update(txplane_runtime::object_view!(u32 => update_view)),
            2 => late_write(u32),
            3 => scan(txplane_runtime::object_view!(u32 => scan_view)),
            4 => object_batch(u32),
            5 => distribute(u32),
            6 => transfer_one { with: txplane_runtime::entry_adapter::with_object_inputs_u32, parameters: (u32) },
            7 => transfer_two { with: txplane_runtime::entry_adapter::with_object_inputs_u32, parameters: (u32) },
            8 => transfer_three { with: txplane_runtime::entry_adapter::with_object_inputs_u32, parameters: (u32) },
            9 => ipc_forward(txplane_runtime::object_view!(u32 => ipc_forward_view)),
        }
    );
}
