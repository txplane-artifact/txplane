//! Object-lifecycle effects for T7 `TX_EFFECT_CHECK` tests.

#![no_std]
#![no_main]

mod object_effect_probe {
    use txplane_runtime::object::{self, ObjectHandle};

    txplane_runtime::declare_object_type!(object_type, 7);
    const CREATE_OK: u32 = 0x7401;
    const UPDATE_OK: u32 = 0x7402;
    const DELETE_OK: u32 = 0x7403;
    const TRANSFER_OK: u32 = 0x7404;
    const MIXED_OK: u32 = 0x7405;

    fn create_value(value: u32) -> ObjectHandle {
        object::create_with_bytes(object_type(), &value.to_le_bytes())
    }

    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn create_object(value: u32) -> u32 {
        let object = create_value(value);
        txplane_runtime::println!("object create grant={} value={}", object.grant_id(), value);
        CREATE_OK
    }

    /// Creates a transaction-private object, then overwrites the same VIEW.
    /// The resulting CREATE material must contain `after`, never `before`.
    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn update_object(before: u32, after: u32) -> u32 {
        let object = create_value(before);
        object.write_exact(&after.to_le_bytes());
        txplane_runtime::println!(
            "object update grant={} before={} after={}",
            object.grant_id(),
            before,
            after
        );
        UPDATE_OK
    }

    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn delete_object(value: u32) -> u32 {
        let object = create_value(value);
        object.delete();
        txplane_runtime::println!("object create-delete value={}", value);
        DELETE_OK
    }

    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn transfer_object(value: u32, recipient_id: u32) -> u32 {
        let object = create_value(value);
        object.transfer_to_account(u64::from(recipient_id));
        txplane_runtime::println!("object transfer value={} recipient={}", value, recipient_id);
        TRANSFER_OK
    }

    /// Produces retained CREATE, create-then-DELETE and TRANSFER candidates in
    /// one transaction so an effect-check DENY can prove all-or-nothing discard.
    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn mixed_effects(value: u32, recipient_id: u32) -> u32 {
        let retained = create_value(value);
        let deleted = create_value(value.wrapping_add(1));
        deleted.delete();
        let transferred = create_value(value.wrapping_add(2));
        transferred.transfer_to_account(u64::from(recipient_id));
        txplane_runtime::println!(
            "mixed effects retained_grant={} recipient={}",
            retained.grant_id(),
            recipient_id
        );
        MIXED_OK
    }

    /// OPT-003 cross-page object workload. Preserve inputs and effects of existing T7 entries.
    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn bulk_update(rounds: u32) -> u32 {
        if rounds == 0 || rounds > 16 {
            txplane_runtime::fail(0x7410, b"bulk rounds must be 1..16");
        }
        let mut bytes = [0xa5u8; 256];
        // Production kernel CREATE limits each object to one page. Use two page-sized objects within that limit.
        let objects = [object::create(object_type(), 4096), object::create(object_type(), 4096)];
        for block in 0..32 {
            objects[block / 16].write_at(((block % 16) * 256) as u32, &bytes);
        }
        let mut readback = [0u8; 256];
        let mut checksum = 2_166_136_261u32;
        for round in 0..rounds {
            for block in 0..32 {
                for (offset, byte) in bytes.iter_mut().enumerate() {
                    let index = block * 256 + offset;
                    *byte = ((index as u32).wrapping_mul(17) ^ round.wrapping_mul(29)) as u8;
                }
                objects[block / 16].write_at(((block % 16) * 256) as u32, &bytes);
                objects[block / 16].read_at(((block % 16) * 256) as u32, &mut readback);
                for (offset, byte) in readback.iter().copied().enumerate() {
                    if byte != bytes[offset] {
                        txplane_runtime::fail(0x7411, b"bulk object readback mismatch");
                    }
                    checksum = (checksum ^ u32::from(byte)).wrapping_mul(16_777_619);
                }
            }
        }
        txplane_runtime::println!("object bulk objects=2 bytes=8192 rounds={} checksum={}", rounds, checksum);
        checksum
    }

    /// ENG-002 verifies failed allocation candidates do not consume global IDs.
    #[txplane_runtime::entry(module = object_effect_probe)]
    pub fn create_then_fail(value: u32) -> u32 {
        let _candidate = create_value(value);
        txplane_runtime::fail(0x7412, b"create candidate rolled back")
    }

    txplane_runtime::txplane_domain_entry!(
        module = "object_effect_probe",
        entries {
            0 => create_object(u32),
            1 => update_object(u32, u32),
            2 => delete_object(u32),
            3 => transfer_object(u32, u32),
            4 => mixed_effects(u32, u32),
            5 => bulk_update(u32),
            6 => create_then_fail(u32),
        }
    );
}
