//! One-entry-per-KCallID fixture for T7 `KCALL_REQUEST` binding tests.

#![no_std]
#![no_main]

mod kcall_probe {
    use txplane_runtime::{call, fail, object};

    txplane_runtime::declare_object_type!(object_type, 7);
    const EVENT_TYPE: u32 = 3;
    const EVENT_TOPICS: &[u8] = b"t7.kcall-probe";
    const EVENT_FAILED: u32 = 0x7501;
    const LOOKUP_FAILED: u32 = 0x7502;
    const EVENT_OK: u32 = 0x7511;
    const CREATE_OK: u32 = 0x7512;
    const DELETE_OK: u32 = 0x7513;
    const TRANSFER_OK: u32 = 0x7514;
    const LOOKUP_OK: u32 = 0x7515;

    #[txplane_runtime::entry(module = kcall_probe)]
    pub fn emit_event(value: u32) -> u32 {
        if call::emit_event(EVENT_TYPE, EVENT_TOPICS, &value.to_le_bytes()).is_err() {
            fail(EVENT_FAILED, b"kcall probe event");
        }
        EVENT_OK
    }

    #[txplane_runtime::entry(module = kcall_probe)]
    pub fn create_object(value: u32) -> u32 {
        let _object = object::create_with_bytes(object_type(), &value.to_le_bytes());
        CREATE_OK
    }

    #[txplane_runtime::entry(module = kcall_probe)]
    pub fn delete_object(value: u32) -> u32 {
        let object = object::create_with_bytes(object_type(), &value.to_le_bytes());
        object.delete();
        DELETE_OK
    }

    #[txplane_runtime::entry(module = kcall_probe)]
    pub fn transfer_object(value: u32, recipient_id: u32) -> u32 {
        let object = object::create_with_bytes(object_type(), &value.to_le_bytes());
        object.transfer_to_account(u64::from(recipient_id));
        TRANSFER_OK
    }

    #[txplane_runtime::entry(module = kcall_probe)]
    pub fn lookup_object(value: u32) -> u32 {
        let created = match call::object_create(object_type(), 4) {
            Ok(created) if created.is_well_formed_view() => created,
            _ => fail(LOOKUP_FAILED, b"kcall probe create for lookup"),
        };
        let bytes = value.to_le_bytes();
        for (offset, byte) in bytes.iter().copied().enumerate() {
            // SAFETY: CREATE returned a writable four-byte VIEW owned by this
            // frame, and the loop stays within that exact logical length.
            unsafe {
                core::ptr::write_volatile(
                    created.word2.wrapping_add(offset as u32) as *mut u8,
                    byte,
                );
            }
        }
        let found = match call::object_lookup_by_object_id(created.word1) {
            Ok(found)
                if found.is_well_formed_view()
                    && found.word1 == created.word1
                    && found.word2 == created.word2
                    && found.word3 == created.word3 =>
            {
                found
            }
            _ => fail(LOOKUP_FAILED, b"kcall probe object lookup"),
        };
        txplane_runtime::println!(
            "kcall lookup value={} object_id={} grant_id={}",
            value,
            found.word1,
            found.word0
        );
        LOOKUP_OK
    }

    txplane_runtime::txplane_domain_entry!(
        module = "kcall_probe",
        entries {
            0 => emit_event(u32),
            1 => create_object(u32),
            2 => delete_object(u32),
            3 => transfer_object(u32, u32),
            4 => lookup_object(u32),
        }
    );
}
