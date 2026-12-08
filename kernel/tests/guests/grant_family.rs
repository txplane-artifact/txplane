// Adversarial RV32 guests for family revocation; raw stale reads are intentional.
use txplane_runtime::{call, object};
txplane_runtime::declare_object_type!(object_type, 7);
fn fail() -> ! {
    call::panic(0xF501, b"grant family fixture")
}
fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn invoke(id: u32, args: &[u8]) {
    let mut out = [0; 28];
    if call::invoke(id, args, &mut out).unwrap_or_else(|_| fail()) != 4 || word(&out, 0) != 1 {
        fail()
    }
}
fn request(grant: u32, rights: u32, mode: u32) -> [u8; 28] {
    let mut out = [0; 28];
    out[..24].copy_from_slice(&call::ObjectValueSlotV1::request(grant, rights).to_le_bytes());
    out[24..].copy_from_slice(&mode.to_le_bytes());
    out
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    if ROLE == 0 && entry == 0 {
        let args = txplane_runtime::entry_adapter::arguments(packet, b"family_owner", b"run");
        let mode = word(args, 0);
        if mode >= 20 {
            let mut result = [0; 52];
            let mut old = None;
            let count = if matches!(mode, 21 | 22 | 26 | 27) {
                let owned = object::create(object_type(), 4);
                owned.write_at(0, &55u32.to_le_bytes());
                old = Some(owned);
                let import = if mode == 21 {
                    6
                } else if mode == 22 {
                    7
                } else {
                    10
                };
                call::invoke(
                    import,
                    &request(owned.grant_id(), if mode == 21 { 3 } else { 1 }, mode),
                    &mut result,
                )
            } else {
                let import = if mode == 23 {
                    8
                } else if mode == 24 {
                    9
                } else {
                    5
                };
                call::invoke(import, &mode.to_le_bytes(), &mut result)
            }
            .unwrap_or_else(|_| fail());
            if count != if mode == 23 { 52 } else { 28 } {
                fail()
            }
            let view = call::ObjectValueSlotV1::from_le_bytes(result[..24].try_into().unwrap());
            let received = object::ObjectHandle::from_returned_view(view).unwrap_or_else(|_| fail());
            if mode == 23 && result[..24] != result[24..48] {
                fail()
            }
            if let Some(previous) = old {
                if previous.grant_id() == received.grant_id() || previous.object_id() != received.object_id() {
                    fail()
                }
            }
            let mut bytes = [0; 4];
            received.read_at(0, &mut bytes);
            if word(&bytes, 0) != 55 {
                fail()
            }
            if object::lookup_by_object_id(received.object_id()).grant_id() != received.grant_id() {
                fail()
            }
            received.write_at(0, &88u32.to_le_bytes());
            if mode != 25 {
                received.transfer_to_address(&[7; 32]);
            }
            call::return_value(&1u32.to_le_bytes())
        }
        if mode == 8 || mode == 9 {
            let mut legacy = [0; 12];
            legacy[..4].copy_from_slice(&7u32.to_le_bytes());
            legacy[4..8].copy_from_slice(&4u32.to_le_bytes());
            legacy[8..].copy_from_slice(&(if mode == 8 { 0u32 } else { 42 }).to_le_bytes());
            let _ = call::invoke_function::<{ call::KCALL_OBJECT_CREATE }>(&legacy, &mut [0; 24]);
            fail(); // Kernel must reject before publishing any object or Grant.
        }
        let mut owned = object::create(object_type(), 4);
        if mode == 10 {
            let retired = owned.object_id();
            call::object_delete(owned.grant_id()).unwrap_or_else(|_| fail());
            owned = object::create(object_type(), 4);
            if owned.object_id() != retired + 1
                || !matches!(object::find_by_object_id(retired), object::ObjectLookup::Missing)
            {
                fail()
            }
        }
        if object::lookup_by_object_id(owned.object_id()).grant_id() != owned.grant_id() {
            fail()
        }
        owned.write_at(0, &55u32.to_le_bytes());
        if (12..=14).contains(&mode) {
            let mut aliases = [0; 52];
            let request = call::ObjectValueSlotV1::request(owned.grant_id(), 1).to_le_bytes();
            aliases[..24].copy_from_slice(&request);
            aliases[24..48].copy_from_slice(&request);
            aliases[48..].copy_from_slice(&mode.to_le_bytes());
            invoke(4, &aliases);
            if !matches!(
                object::find_by_object_id(owned.object_id()),
                object::ObjectLookup::Missing
            ) {
                fail()
            }
            call::return_value(&1u32.to_le_bytes())
        }
        let rights = if mode == 5 { 3 } else { 1 };
        let import = if mode == 5 {
            1
        } else if mode == 7 {
            3
        } else {
            0
        };
        let args = request(owned.grant_id(), rights, mode);
        invoke(import, &args);
        if !matches!(
            object::find_by_object_id(owned.object_id()),
            object::ObjectLookup::Missing
        ) {
            fail()
        }
        call::return_value(&1u32.to_le_bytes())
    }
    if ROLE == 0 && entry == 4 {
        let args = &packet[packet.len() - 28..];
        let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        let owned = object::ObjectHandle::from_returned_view(view).unwrap_or_else(|_| fail());
        owned.write_at(0, &word(args, 24).to_le_bytes());
        call::return_value(&1u32.to_le_bytes())
    }
    if ROLE == 0 && entry == 5 {
        let owned = object::create(object_type(), 4);
        owned.write_at(0, &55u32.to_le_bytes());
        let mut result = [0; 28];
        result[..24].copy_from_slice(&owned.return_ref().to_le_bytes());
        result[24..].copy_from_slice(&1u32.to_le_bytes());
        call::return_value(&result)
    }
    if ROLE == 0 && entry == 3 {
        let oid = word(&packet[packet.len() - 4..], 0);
        let owned = object::lookup_by_object_id(oid);
        let mut result = [0; 28];
        result[..24].copy_from_slice(&owned.return_ref().to_le_bytes());
        result[24..].copy_from_slice(&1u32.to_le_bytes());
        call::return_value(&result)
    }
    if ROLE == 1 && entry >= 5 {
        let mut result = [0; 52];
        let (reference, mode) = if matches!(entry, 6 | 7 | 10) {
            let args = &packet[packet.len() - 28..];
            let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
            let mode = word(args, 24);
            if entry == 10 {
                let mut returned = [0; 28];
                if call::invoke(2, &view.word1.to_le_bytes(), &mut returned).unwrap_or_else(|_| fail()) != 28 {
                    fail()
                }
                if mode == 27 {
                    // Closing the family must invalidate this old loan even
                    // though this same domain has received a new owner grant.
                    let _ = call::object_transfer(view.word0, call::RECIPIENT_ADDRESS, &[7; 32]);
                    fail()
                }
                let new_view = call::ObjectValueSlotV1::from_le_bytes(returned[..24].try_into().unwrap());
                if new_view.word0 == view.word0 {
                    fail()
                }
                (call::ObjectValueSlotV1::return_ref(new_view.word0), mode)
            } else {
                (call::ObjectValueSlotV1::return_ref(view.word0), mode)
            }
        } else {
            let mode = word(&packet[packet.len() - 4..], 0);
            // Only A defines this type. B requests creation in A's nested
            // frame, receives ownership, and returns it through the same ABI.
            let mut returned = [0; 28];
            if call::invoke(4, &mode.to_le_bytes(), &mut returned).unwrap_or_else(|_| fail()) != 28 {
                fail()
            }
            let view = call::ObjectValueSlotV1::from_le_bytes(returned[..24].try_into().unwrap());
            let owned = object::ObjectHandle::from_returned_view(view).unwrap_or_else(|_| fail());
            (owned.return_ref(), mode)
        };
        result[..24].copy_from_slice(&reference.to_le_bytes());
        let end = if entry == 8 || entry == 9 {
            let second = if entry == 9 {
                call::ObjectValueSlotV1::return_ref(u32::MAX)
            } else {
                reference
            };
            result[24..48].copy_from_slice(&second.to_le_bytes());
            48
        } else {
            24
        };
        let _ = mode;
        result[end..end + 4].copy_from_slice(&1u32.to_le_bytes());
        call::return_value(&result[..end + 4])
    }
    if ROLE == 0 && entry == 1 {
        let args = &packet[packet.len() - 8..];
        let mode = word(args, 4);
        let owned = object::lookup_by_object_id(word(args, 0));
        if mode == 3 || mode == 4 || mode == 11 {
            invoke(2, &request(owned.grant_id(), 3, mode));
        } else {
            owned.transfer_to_address(&[7; 32]);
        }
        call::return_value(&1u32.to_le_bytes())
    }
    if ROLE == 0 && entry == 2 {
        let args = &packet[packet.len() - 28..];
        let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        if !view.is_well_formed_view() || unsafe { core::ptr::read_volatile(view.word2 as *const u32) } != 55 {
            fail()
        }
        call::return_value(&1u32.to_le_bytes())
    }
    if ROLE == 1 && entry == 4 {
        let args = &packet[packet.len() - 52..];
        let a = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        let b = call::ObjectValueSlotV1::from_le_bytes(args[24..48].try_into().unwrap());
        let mode = word(args, 48);
        if !a.is_well_formed_view()
            || !b.is_well_formed_view()
            || a.word0 == b.word0
            || a.word1 != b.word1
            || a.word2 != b.word2
        {
            fail()
        }
        // The nonrepresentative handle can be delegated through a real typed
        // CALL. Its authority stays separate despite sharing the R-only PTE.
        invoke(1, &request(b.word0, 1, mode));
        let mut callback = [0; 8];
        callback[..4].copy_from_slice(&a.word1.to_le_bytes());
        callback[4..].copy_from_slice(&mode.to_le_bytes());
        invoke(0, &callback);
        if mode == 13 {
            let _stale = unsafe { core::ptr::read_volatile(b.word2 as *const u32) };
            fail()
        }
        if mode == 14 {
            invoke(1, &request(b.word0, 1, mode));
            fail()
        }
        call::return_value(&1u32.to_le_bytes())
    }
    if ROLE == 1 {
        let args = &packet[packet.len() - 28..];
        let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        if !view.is_well_formed_view() {
            fail()
        }
        let mode = word(args, 24);
        if entry == 2 {
            // The successor owner is usable immediately within the nested CALL.
            let owned = object::lookup_by_object_id(view.word1);
            if owned.grant_id() != view.word0 {
                fail()
            }
            // The receiver's entry binds key 42 independently of CREATE.
            if object::lookup_by_bound_state_key(42).object_id() != view.word1 {
                fail()
            }
            invoke(3, &request(owned.grant_id(), 3, 66));
            call::return_value(&1u32.to_le_bytes())
        }
        // Knowing the ObjectID through a frame loan does not grant natural
        // domain ownership or make a domain-level LOOKUP succeed.
        if !matches!(object::find_by_object_id(view.word1), object::ObjectLookup::Missing) {
            fail()
        }
        let mut callback = [0; 8];
        callback[..4].copy_from_slice(&view.word1.to_le_bytes());
        callback[4..].copy_from_slice(&mode.to_le_bytes());
        invoke(0, &callback);
        if mode == 1 {
            // Must fault in the actual selected MMU, not merely fail an SDK check.
            let _stale = unsafe { core::ptr::read_volatile(view.word2 as *const u32) };
            fail()
        }
        if mode == 2 || mode == 4 {
            // Even a newly reauthorized domain cannot reuse this old loan handle.
            call::object_transfer(view.word0, call::RECIPIENT_ADDRESS, &[7; 32]).unwrap_or_else(|_| fail());
            fail()
        }
        if mode == 7 {
            let mut result = [0; 28];
            result[..24].copy_from_slice(&call::ObjectValueSlotV1::return_ref(view.word0).to_le_bytes());
            result[24..].copy_from_slice(&1u32.to_le_bytes());
            call::return_value(&result)
        }
        if mode == 3 || mode == 11 {
            let owned = object::lookup_by_object_id(view.word1);
            if owned.grant_id() == view.word0 {
                fail()
            }
            let mut bytes = [0; 4];
            owned.read_at(0, &mut bytes);
            if word(&bytes, 0) != 66 {
                fail()
            }
            invoke(3, &request(owned.grant_id(), 3, 77));
            if mode == 3 {
                owned.transfer_to_address(&[7; 32]);
            }
        }
        call::return_value(&1u32.to_le_bytes())
    }
    fail()
}
