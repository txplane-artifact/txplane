//! Separate protection domain: observe ownership on repeated calls and callbacks.
#![no_std]
#![no_main]

mod recipient_probe {
    // Explicit shared fixture helpers; no extra logical module is packaged.
    include!("../../../probes.rs");

    // CallImportID 0 resolves to owner_probe::observe in this member.
    const OWNER_CALLBACK_IMPORT: u32 = 0;

    #[txplane_runtime::entry(module = recipient_probe)]
    fn operate(object_id: u32, operation: u32) -> u32 {
        let rights = lookup("recipient", object_id);
        let callback_rights = invoke(OWNER_CALLBACK_IMPORT, object_id, 0);
        println!(
            "K23 role=recipient op=callback_return rights={}",
            callback_rights
        );
        if rights == 0 {
            return 0;
        }
        let view = object::lookup_by_object_id(object_id);
        // Callback reactivation must not revive the former owner's Grant.
        if callback_rights != 0 {
            txplane_runtime::fail(0x2309, b"K23 callback revived old ownership");
        }
        show("recipient", "after_callback", &view);
        match operation {
            0 => view.rights(),
            1 => {
                store("recipient", "first_write", &view);
                store("recipient", "second_write", &view)
            }
            2 => status!("recipient", "delete", call::object_delete(view.grant_id())),
            3 => {
                status!("recipient", "delete", call::object_delete(view.grant_id()));
                status!(
                    "recipient",
                    "second_delete",
                    call::object_delete(view.grant_id())
                )
            }
            _ => txplane_runtime::fail(0x230A, b"K23 unknown recipient operation"),
        }
    }
    txplane_runtime::txplane_domain_entry!(
        module = "recipient_probe",
        entries { 0 => operate(u32, u32), }
    );
}
