//! Stable SECURITY V3 acceptance policy. Read only shared Effect V2 and reject the old ECR1 projection.
#![no_std]

use txplane_security_sdk::{typed::{self, effect::*}, TypedHookContext};

fn evaluate(context: &TypedHookContext) -> bool {
    let Some(effect) = context.effect_stage() else { return false; };
    if cfg!(feature = "event-obligation") {
        return effect.header.event_material_count != 0;
    }
    if cfg!(feature = "asset-recipient") {
        for event in effect.event_materials().filter(|event| event.event_type == 3) {
            if event.payload_length != 8 || event.payload_address == 0 { return false; }
            // EventMaterial contains a virtual address in the kernel's read-only event region after copying. Read
            // bytewise because the payload may be unaligned. A user-supplied host address is invalid here.
            let mut recipient = [0u8; 4];
            for (index, byte) in recipient.iter_mut().enumerate() {
                *byte = unsafe { ((event.payload_address as usize + index) as *const u8).read_volatile() };
            }
            if u32::from_le_bytes(recipient) != 7 { return false; }
        }
        return true;
    }
    let mut creates = 0u32;
    let mut updates = 0u32;
    let mut deletes = 0u32;
    let mut transfers = 0;
    for object in effect.object_materials() {
        // The shared validator checks operation enums. Use independent scalar counters for the same quotas without
        // turning runtime enum values into stack write addresses or relying on old compatibility rows. Still reject
        // invalid enums locally.
        match object.operation {
            LEDGER_CREATE => creates += 1,
            LEDGER_UPDATE => updates += 1,
            LEDGER_DELETE => deletes += 1,
            _ => return false,
        }
        let owner = effect.ownership_of(&object);
        if cfg!(feature = "grant-lineage") {
            let protected = effect.epochs_of(&object).any(|row| row.grant_id == 1)
                || (object.operation == LEDGER_DELETE && object.lifecycle_grant_id == 1)
                || owner.is_some_and(|row| row.source_grant_id == 1);
            if protected && (object.operation == LEDGER_DELETE || owner.is_some()) { return false; }
        }
        if let Some(owner) = owner {
            // CREATE into the current Frame/Domain initializes ownership. Only account recipients count toward the
            // account allowlist and transfer limits in these fixtures.
            if owner.recipient_form == RECIPIENT_ADDRESS {
                transfers += 1;
                if cfg!(feature = "recipient") || cfg!(feature = "global-transfer") {
                    let bytes = effect.recipient_of(&owner);
                    let mut allowed = [0u8; 32];
                    allowed[..4].copy_from_slice(&77u32.to_le_bytes());
                    if bytes != allowed { return false; }
                }
                // This fixture deploys object_effect_probe as the first USER
                // type definition. Local 7 is not its registered identity.
                if cfg!(feature = "global-transfer") && object.object_type_id != 0x8000_0000 { return false; }
            } else if (cfg!(feature = "recipient") || cfg!(feature = "global-transfer"))
                && object.operation != LEDGER_CREATE {
                return false;
            }
        }
    }
    if cfg!(feature = "effect-quota") {
        return effect.header.object_material_count <= 4
            && effect.header.write_epoch_count <= 4
            && effect.header.event_material_count <= 1
            && creates <= 2 && updates <= 1 && deletes <= 1
            && transfers <= 1;
    }
    if cfg!(feature = "global-transfer") && transfers > 1 { return false; }
    cfg!(feature = "recipient") || cfg!(feature = "global-transfer") || cfg!(feature = "grant-lineage")
}

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if evaluate(context) { typed::allow() } else { typed::deny(1) }
}

txplane_security_sdk::typed_security_module!(check);
