//! Transfer restricted vouchers at face value. The issuer registers recipients and all transfers share one epoch
//! allowance.
#![no_std]
#![no_main]
mod app_policy_transfer {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    #[txplane_runtime::entry(module = app_policy_transfer)]
    pub fn allowlist(mask: u32) -> u32 {
        if tx_context::sender() != account(42) || mask > 3 {
            fail(1140, b"issuer or recipient mask");
        }
        let policy = object_input(0);
        let [_, cap, epoch, used, serial] = words(policy);
        store(policy, &[mask.into(), cap, epoch, used, serial]);
        event(1, mask.into(), serial);
        mask
    }

    #[txplane_runtime::entry(module = app_policy_transfer)]
    pub fn transfer(recipient: u32) -> u32 {
        let voucher = object_input(0);
        let [face_value] = words(voucher);
        let policy = object_input(1);
        let [mask, cap, last_epoch, spent, serial] = words(policy);
        let bit = match recipient {
            42 => 1,
            43 => 2,
            _ => fail(1141, b"unknown recipient"),
        };
        let to = account(recipient.into());
        if mask & bit == 0 || tx_context::sender() == to || face_value == 0 {
            fail(1141, b"recipient or voucher");
        }
        let epoch = tx_context::epoch();
        if epoch < last_epoch {
            fail(1142, b"policy clock");
        }
        let used = add(if epoch == last_epoch { spent } else { 0 }, face_value);
        store(policy, &[mask, cap, epoch, used, add(serial, 1)]);
        voucher.transfer_to_address(&to.0);
        event(2, face_value, recipient.into());
        if used > cap {
            fail(1142, b"epoch transfer limit");
        }
        recipient
    }

    txplane_runtime::txplane_domain_entry!(module = "app_policy_transfer", entries {
        0 => transfer { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        1 => allowlist { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
