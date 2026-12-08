//! K23 adversarial entry points. Each terminal negative needs a separate tx.
#![no_std]
#![no_main]

mod owner_probe {
    txplane_runtime::declare_object_type!(type_seven, 7);
    txplane_runtime::declare_object_type!(type_eight, 8);
    fn deployed_type(local: u32) -> u32 {
        match local { 7 => type_seven(), 8 => type_eight(), other => other }
    }
    // Explicit shared fixture helpers; no extra logical module is packaged.
    include!("../../../probes.rs");

    // Caller-local CallImportID, explicitly declared in this member's manifest.
    const RECIPIENT_IMPORT: u32 = 0;

    /// Local CREATE/LOOKUP/read/write/delete and malformed request cases.
    #[txplane_runtime::entry(module = owner_probe)]
    fn local(object_type: u32, operation: u32) -> u32 {
        let view = create(deployed_type(object_type));
        match operation {
            0 => lookup("owner", view.object_id()),
            1 => {
                store("owner", "first_write", &view);
                store("owner", "second_write", &view)
            }
            2 => status!("owner", "delete", call::object_delete(view.grant_id())),
            3 => {
                status!("owner", "delete", call::object_delete(view.grant_id()));
                status!(
                    "owner",
                    "second_delete",
                    call::object_delete(view.grant_id())
                )
            }
            4 => {
                status!("owner", "delete", call::object_delete(view.grant_id()));
                store("owner", "write_after_delete", &view)
            }
            // Raw KCALL is intentional: let Kernel validate the malformed
            // recipient instead of rejecting it in ObjectHandle on the SDK side.
            // TRANSFER must reject this short AddressV1 before changing ownership.
            5 => status!(
                "owner",
                "short_recipient",
                call::object_transfer(view.grant_id(), call::RECIPIENT_ADDRESS, &[1, 2, 3])
            ),
            6 => status!(
                "owner",
                "bad_recipient_form",
                call::object_transfer(view.grant_id(), u32::MAX, &[])
            ),
            7 => {
                status!("owner", "delete", call::object_delete(view.grant_id()));
                status!(
                    "owner",
                    "transfer_after_delete",
                    call::object_transfer(view.grant_id(), call::RECIPIENT_ADDRESS, &[1; 32])
                )
            }
            8 => {
                let mut bytes = [0; 4];
                view.read_at(0, &mut bytes);
                let value = u32::from_le_bytes(bytes);
                println!("K23 role=owner op=read value={}", value);
                value
            }
            // A distinct short ContractHandle request is rejected immediately
            // by the current Kernel, before any ownership change.
            9 => status!(
                "owner",
                "short_contract_recipient",
                call::object_transfer(view.grant_id(), call::RECIPIENT_CONTRACT, &[1, 2, 3])
            ),
            _ => txplane_runtime::fail(0x2304, b"K23 unknown local operation"),
        }
    }

    /// target_handle must come from this run's actual ContractImports.
    /// Current checkout consumes a ContractHandle in TRANSFER; the design's
    /// CallImportID recipient is a separate interface transition, not guessed here.
    #[txplane_runtime::entry(module = owner_probe)]
    fn cross(object_type: u32, target_handle: u32, operation: u32) -> u32 {
        let view = create(deployed_type(object_type));
        let object_id = view.object_id();
        if operation == 0 {
            // Knowing ObjectID alone must grant no access. Exercise two child
            // activations and B -> A callbacks while A still owns the object.
            let first = invoke(RECIPIENT_IMPORT, object_id, 0);
            let second = invoke(RECIPIENT_IMPORT, object_id, 0);
            if first != 0 || second != 0 {
                txplane_runtime::fail(0x2305, b"K23 nonowner obtained view");
            }
            return lookup("owner", object_id);
        }
        status!(
            "owner",
            "transfer",
            call::object_transfer(
                view.grant_id(),
                call::RECIPIENT_CONTRACT,
                &target_handle.to_le_bytes()
            )
        );
        // No cached rights are used for this ownership check.
        if lookup("owner", object_id) != 0 {
            txplane_runtime::fail(0x2306, b"K23 old owner still has lookup access");
        }
        match operation {
            1 => {
                let first = invoke(RECIPIENT_IMPORT, object_id, 0);
                let second = invoke(RECIPIENT_IMPORT, object_id, 0);
                if first != second || first == 0 {
                    txplane_runtime::fail(0x2307, b"K23 recipient rights changed across calls");
                }
                second
            }
            2 => status!(
                "owner",
                "old_owner_delete",
                call::object_delete(view.grant_id())
            ),
            3 => store("owner", "old_owner_write", &view),
            4 => invoke(RECIPIENT_IMPORT, object_id, 1),
            5 => invoke(RECIPIENT_IMPORT, object_id, 2),
            6 => invoke(RECIPIENT_IMPORT, object_id, 3),
            7 => status!(
                "owner",
                "old_owner_transfer",
                call::object_transfer(view.grant_id(), call::RECIPIENT_ADDRESS, &[1; 32])
            ),
            _ => txplane_runtime::fail(0x2308, b"K23 unknown cross operation"),
        }
    }

    /// B -> A callback reads the current Grant set after frame reactivation.
    #[txplane_runtime::entry(module = owner_probe)]
    fn observe(object_id: u32, _operation: u32) -> u32 {
        lookup("callback", object_id)
    }

    /// No SDK payload/length policy: test the actual CREATE request validation.
    #[txplane_runtime::entry(module = owner_probe)]
    fn create_request(object_type: u32, length: u32) -> u32 {
        match call::object_create(deployed_type(object_type), length) {
            Ok(view) => {
                println!(
                    "K23 role=owner op=create_request rights={} length={}",
                    view.word4, view.word3
                );
                0
            }
            Err(error) => {
                println!("K23 role=owner op=create_request status={}", error.status);
                error.status as u32
            }
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "owner_probe",
        entries {
            0 => local(u32, u32),
            1 => cross(u32, u32, u32),
            2 => observe(u32, u32),
            3 => create_request(u32, u32),
        }
    );
}
