use crate::{abilities, address::Address, option::Option as GOption, vector::Vec};

/// Transaction hash length.
pub const TX_HASH_LENGTH: u64 = 32;
pub const E_BAD_TX_HASH_LENGTH: u64 = 0;

#[abilities(drop)]
pub struct TxContext {
    sender: Address,
    tx_hash: Vec<u8>,
    epoch: u64,
    epoch_timestamp_ms: u64,
    ids_created: u64,
}

/// Build a snapshot of the Kernel-authenticated transaction environment.
pub fn context_with_valid_sender() -> TxContext {
    let environment = crate::coin_service::environment();
    let transaction = crate::coin_service::transaction_context();
    TxContext {
        sender: crate::address::from_bytes(environment.sender),
        tx_hash: transaction.digest.to_vec(),
        epoch: environment.epoch,
        epoch_timestamp_ms: transaction.epoch_start_ms,
        ids_created: environment.ids_created,
    }
}

impl TxContext {
    pub fn sender(&self) -> Address {
        let _ = self;
        sender()
    }

    pub fn digest(&self) -> &Vec<u8> {
        &self.tx_hash
    }

    pub fn epoch(&self) -> u64 {
        let _ = self;
        epoch()
    }

    pub fn epoch_timestamp_ms(&self) -> u64 {
        let _ = self;
        epoch_timestamp_ms()
    }

    pub fn sponsor(&self) -> GOption<Address> {
        let _ = self;
        crate::coin_service::sponsor()
    }

    pub fn fresh_object_address(&self) -> Address {
        let _ = self;
        fresh_id()
    }
}

pub fn sender() -> Address {
    crate::coin_service::sender()
}

pub fn epoch() -> u64 {
    crate::coin_service::epoch()
}

pub fn epoch_timestamp_ms() -> u64 {
    crate::coin_service::epoch_start_ms()
}

pub fn ids_created() -> u64 {
    crate::coin_service::ids_created()
}

pub fn fresh_id() -> Address {
    crate::address::from_bytes(crate::coin_service::fresh_uid())
}

pub fn derive_id(tx_identity: Vec<u8>, ordinal: u64) -> Address {
    crate::coin_service::derive_id(&tx_identity, ordinal)
}
