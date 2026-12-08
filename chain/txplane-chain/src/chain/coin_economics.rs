//! Funded native TXCoin system operations. No guest amount creates authority.
use super::*;
use txplane_abi::suite::stable_v1::coin::*;

pub const TX_GAS_TYPE: u32 = 0x434f_1000;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
pub struct NativeCoinGenesis {
    pub decimals: u8,
    pub symbol: Vec<u8>,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub allocations: Vec<(u64, u64)>,
    pub storage_price_per_byte: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeCoinEconomy {
    pub initial_supply: u64,
    pub fee_pool: u64,
    pub gas_objects: BTreeSet<ObjectId>,
    pub stakes: BTreeMap<u64, u64>,
    pub last_reward_epoch: u64,
    pub storage_price_per_byte: u64,
    pub storage_deposits: BTreeMap<ObjectId, (ObjectId, u64)>,
    pub system_transactions: BTreeSet<u64>,
}

fn invalid(detail: &str) -> ChainError {
    ChainError::new(ErrorCode::InvalidTransaction, detail)
}
fn checked_add(left: u64, right: u64) -> Result<u64, ChainError> {
    left.checked_add(right)
        .ok_or_else(|| invalid("native asset overflow"))
}
fn owned_by(object: &LedgerObject, actor: u64) -> bool {
    object.owner == OwnerIdentity::Account(actor)
        || object.owner == OwnerIdentity::Address(crate::abi::account_address_v1(actor))
}
fn metadata(genesis: &NativeCoinGenesis) -> Result<Vec<u8>, ChainError> {
    let mut bytes = vec![genesis.decimals];
    for field in [&genesis.name, &genesis.symbol, &genesis.description] {
        let mut length = field.len();
        loop {
            let byte = (length & 127) as u8;
            length >>= 7;
            bytes.push(byte | if length != 0 { 128 } else { 0 });
            if length == 0 {
                break;
            }
        }
        bytes.extend_from_slice(field);
    }
    bytes.push(0);
    if !valid_metadata_body(&bytes) {
        return Err(invalid("invalid native coin metadata"));
    }
    Ok(bytes)
}

impl MemoryLedger {
    /// Publish prevalidated rewards after the height activation barrier. Keep
    /// scheduled Profile/kernel changes made by that barrier in the live ledger.
    pub(crate) fn publish_native_rewards_candidate(&mut self, candidate: Self) {
        self.objects = candidate.objects;
        self.coin_uids = candidate.coin_uids;
        self.next_object_id = candidate.next_object_id;
        self.native_coin = candidate.native_coin;
    }
    pub(crate) fn ensure_concrete_coin_types(&mut self) -> Result<(), ChainError> {
        let mut parents: Vec<_> = self.object_types.keys().copied().collect();
        parents.extend([
            TX_COIN_TYPE,
            TREASURY_TYPE,
            METADATA_TYPE,
            CURRENCY_REGISTRY_TYPE,
            DYNAMIC_FIELD_TYPE,
        ]);
        parents.sort_unstable();
        parents.dedup();
        for (kind, max) in [
            (TX_COIN_TYPE, 41),
            (TREASURY_TYPE, 41),
            (METADATA_TYPE, 1056),
            (CURRENCY_REGISTRY_TYPE, 178),
            (DYNAMIC_FIELD_TYPE, 104),
        ] {
            if self.object_types.contains_key(&kind) {
                continue;
            }
            let child = matches!(kind, TX_COIN_TYPE | TREASURY_TYPE | DYNAMIC_FIELD_TYPE);
            let mut recipients = vec![
                crate::abi::OwnerKind::Contract,
                crate::abi::OwnerKind::Address,
                crate::abi::OwnerKind::Shared,
                crate::abi::OwnerKind::Immutable,
            ];
            if child {
                recipients.push(crate::abi::OwnerKind::Object);
            }
            recipients.sort_unstable();
            self.register_object_type(ObjectType {
                id: kind,
                layout_ref: 1,
                max_logical_length: max,
                transfer_policy: crate::abi::ObjectTransferPolicy {
                    transferable: true,
                    allowed_recipient_kinds: recipients,
                    allowed_recipient_object_types: if child { parents.clone() } else { vec![] },
                    policy_id: None,
                },
            })?;
        }
        Ok(())
    }
    fn refund_consumed_native_storage(
        &mut self,
        object: ObjectId,
        already_changed_gas: Option<ObjectId>,
    ) -> Result<(), ChainError> {
        let Some((payer, refund)) = self
            .native_coin
            .as_mut()
            .unwrap()
            .storage_deposits
            .remove(&object)
        else {
            return Ok(());
        };
        if self.locked_gas_objects.contains_key(&payer) {
            return Err(invalid("storage refund payer is locked"));
        }
        let gas = self
            .gas_objects
            .get_mut(&payer)
            .ok_or_else(|| invalid("storage refund account absent"))?;
        gas.balance = checked_add(gas.balance, refund)?;
        if already_changed_gas != Some(payer) {
            gas.version = checked_add(gas.version, 1)?;
        }
        Ok(())
    }
    pub fn native_coin_economy(&self) -> Option<&NativeCoinEconomy> {
        self.native_coin.as_ref()
    }
    pub(crate) fn native_system_transaction_seen(&self, id: u64) -> bool {
        self.coin_migrations.contains_key(&id)
            || self
                .native_coin
                .as_ref()
                .is_some_and(|state| state.system_transactions.contains(&id))
    }
    fn native_transaction(&self, id: u64) -> Result<Self, ChainError> {
        let mut candidate = self.clone();
        let state = candidate
            .native_coin
            .as_mut()
            .ok_or_else(|| invalid("native coin is not initialized"))?;
        if !state.system_transactions.insert(id) {
            return Err(invalid("duplicate native system transaction"));
        }
        Ok(candidate)
    }
    fn insert_native_object(
        &mut self,
        kind: u32,
        uid: [u8; 32],
        body: &[u8],
        owner: OwnerIdentity,
    ) -> Result<ObjectId, ChainError> {
        if self.coin_uids.contains_key(&uid) {
            return Err(invalid("duplicate native UID"));
        }
        let id = self.next_object_id.max(1);
        self.next_object_id = id
            .checked_add(1)
            .ok_or_else(|| invalid("object id overflow"))?;
        if self.objects.contains_key(&id) || self.gas_objects.contains_key(&id) {
            return Err(invalid("native object id collision"));
        }
        let mut data = uid.to_vec();
        data.extend_from_slice(body);
        self.objects.insert(
            id,
            LedgerObject {
                id,
                version: 0,
                owner,
                object_type_id: kind,
                data,
            },
        );
        self.coin_uids.insert(uid, id);
        Ok(id)
    }
    fn insert_native_coin(
        &mut self,
        id: u64,
        ordinal: u64,
        owner: u64,
        value: u64,
    ) -> Result<ObjectId, ChainError> {
        if ordinal == 0 || ordinal > 64 {
            return Err(invalid("native UID capacity"));
        }
        self.insert_native_object(
            TX_COIN_TYPE,
            transaction_uid(id, ordinal),
            &value.to_le_bytes(),
            OwnerIdentity::Account(owner),
        )
    }
    pub fn initialize_native_coin(
        &mut self,
        actor: u64,
        genesis: NativeCoinGenesis,
    ) -> Result<Vec<ObjectId>, ChainError> {
        if actor != 0
            || self.coin_registered
            || self.native_coin.is_some()
            || genesis.allocations.len() > 61
        {
            return Err(invalid(
                "native genesis requires unique system initialization",
            ));
        }
        let metadata_body = metadata(&genesis)?;
        let supply = genesis
            .allocations
            .iter()
            .try_fold(0u64, |total, (_, value)| checked_add(total, *value))?;
        let mut candidate = self.clone();
        candidate.ensure_concrete_coin_types()?;
        for kind in [
            TX_COIN_TYPE,
            TREASURY_TYPE,
            METADATA_TYPE,
            CURRENCY_REGISTRY_TYPE,
            TX_GAS_TYPE,
        ] {
            if !candidate.object_types.contains_key(&kind) {
                candidate.register_object_type(ObjectType {
                    id: kind,
                    layout_ref: 1,
                    max_logical_length: 4096,
                    transfer_policy: crate::abi::ObjectTransferPolicy {
                        transferable: true,
                        allowed_recipient_kinds: vec![
                            crate::abi::OwnerKind::Contract,
                            crate::abi::OwnerKind::Address,
                            crate::abi::OwnerKind::Shared,
                            crate::abi::OwnerKind::Immutable,
                        ],
                        allowed_recipient_object_types: vec![],
                        policy_id: None,
                    },
                })?;
            }
        }
        let cap_uid = transaction_uid(0, 1);
        let metadata_uid = transaction_uid(0, 2);
        let registry_uid = transaction_uid(0, 3);
        let mut receipt = supply.to_le_bytes().to_vec();
        receipt.push(2);
        candidate.insert_native_object(
            TREASURY_TYPE,
            cap_uid,
            &receipt,
            OwnerIdentity::Account(0),
        )?;
        let mut body = metadata_body;
        body.resize(MAX_METADATA_BYTES, 0);
        candidate.insert_native_object(
            METADATA_TYPE,
            metadata_uid,
            &body,
            OwnerIdentity::Immutable,
        )?;
        let mut registry = [0; 146];
        registry[..32].copy_from_slice(&cap_uid);
        registry[32..64].copy_from_slice(&metadata_uid);
        registry[129] = 1;
        registry[138..146].copy_from_slice(NATIVE_BANK_MAGIC);
        candidate.insert_native_object(
            CURRENCY_REGISTRY_TYPE,
            registry_uid,
            &registry,
            OwnerIdentity::Account(0),
        )?;
        let mut ids = Vec::new();
        for (index, (owner, value)) in genesis.allocations.into_iter().enumerate() {
            ids.push(candidate.insert_native_coin(0, index as u64 + 4, owner, value)?);
        }
        candidate.coin_registered = true;
        candidate.native_coin = Some(NativeCoinEconomy {
            initial_supply: supply,
            storage_price_per_byte: genesis.storage_price_per_byte,
            system_transactions: BTreeSet::from([0]),
            ..NativeCoinEconomy::default()
        });
        candidate.validate_native_conservation()?;
        *self = candidate;
        Ok(ids)
    }
    pub fn deposit_coin_to_gas(
        &mut self,
        actor: u64,
        tx: u64,
        coin_id: ObjectId,
        version: u64,
        gas_id: ObjectId,
    ) -> Result<u64, ChainError> {
        let mut next = self.native_transaction(tx)?;
        let coin = next.object(coin_id)?.clone();
        if coin.object_type_id != TX_COIN_TYPE
            || coin.version != version
            || !owned_by(&coin, actor)
            || next.locked_gas_objects.contains_key(&gas_id)
        {
            return Err(invalid("invalid native gas deposit authority"));
        }
        let (amount, tag) =
            amount_record(&coin.data).ok_or_else(|| invalid("invalid native coin"))?;
        if tag != 0 {
            return Err(invalid("gas deposit requires a Coin"));
        }
        if !next.gas_objects.contains_key(&gas_id) {
            if next.objects.contains_key(&gas_id) {
                return Err(invalid("gas identity collides with an object"));
            }
            next.gas_objects.insert(
                gas_id,
                GasObject {
                    id: gas_id,
                    version: 0,
                    owner: actor,
                    balance: 0,
                    object_type_id: TX_GAS_TYPE,
                },
            );
            next.next_object_id = next.next_object_id.max(
                gas_id
                    .checked_add(1)
                    .ok_or_else(|| invalid("gas id overflow"))?,
            );
            next.native_coin
                .as_mut()
                .unwrap()
                .gas_objects
                .insert(gas_id);
        }
        if !next
            .native_coin
            .as_ref()
            .unwrap()
            .gas_objects
            .contains(&gas_id)
        {
            return Err(invalid("gas object is not backed by TXCoin"));
        }
        let gas = next.gas_objects.get_mut(&gas_id).unwrap();
        if gas.owner != actor {
            return Err(invalid("caller does not own native gas"));
        }
        gas.balance = checked_add(gas.balance, amount)?;
        gas.version = checked_add(gas.version, 1)?;
        next.refund_consumed_native_storage(coin_id, Some(gas_id))?;
        next.objects.remove(&coin_id);
        next.coin_uids
            .remove::<[u8; 32]>(&coin.data[..32].try_into().unwrap());
        next.validate_native_conservation()?;
        *self = next;
        Ok(amount)
    }
    pub fn withdraw_gas_to_coin(
        &mut self,
        actor: u64,
        tx: u64,
        gas_id: ObjectId,
        version: u64,
        amount: u64,
    ) -> Result<ObjectId, ChainError> {
        let mut next = self.native_transaction(tx)?;
        if !next
            .native_coin
            .as_ref()
            .unwrap()
            .gas_objects
            .contains(&gas_id)
            || next.locked_gas_objects.contains_key(&gas_id)
        {
            return Err(invalid("native gas unavailable"));
        }
        let gas = next
            .gas_objects
            .get_mut(&gas_id)
            .ok_or_else(|| invalid("native gas absent"))?;
        if gas.owner != actor || gas.version != version {
            return Err(invalid("invalid native gas withdrawal authority"));
        }
        gas.balance = gas
            .balance
            .checked_sub(amount)
            .ok_or_else(|| invalid("native gas balance insufficient"))?;
        gas.version = checked_add(gas.version, 1)?;
        let id = next.insert_native_coin(tx, 1, actor, amount)?;
        next.validate_native_conservation()?;
        *self = next;
        Ok(id)
    }
    pub fn stake_native_coin(
        &mut self,
        actor: u64,
        tx: u64,
        coin_id: ObjectId,
        version: u64,
    ) -> Result<u64, ChainError> {
        let mut next = self.native_transaction(tx)?;
        let coin = next.object(coin_id)?.clone();
        if coin.object_type_id != TX_COIN_TYPE || coin.version != version || !owned_by(&coin, actor)
        {
            return Err(invalid("invalid stake authority"));
        }
        let (amount, tag) =
            amount_record(&coin.data).ok_or_else(|| invalid("invalid stake coin"))?;
        if tag != 0 || amount == 0 {
            return Err(invalid("invalid stake amount"));
        }
        let stake = next
            .native_coin
            .as_mut()
            .unwrap()
            .stakes
            .entry(actor)
            .or_default();
        *stake = checked_add(*stake, amount)?;
        next.refund_consumed_native_storage(coin_id, None)?;
        next.objects.remove(&coin_id);
        next.coin_uids
            .remove::<[u8; 32]>(&coin.data[..32].try_into().unwrap());
        next.validate_native_conservation()?;
        *self = next;
        Ok(amount)
    }
    pub fn unstake_native_coin(
        &mut self,
        actor: u64,
        tx: u64,
        amount: u64,
    ) -> Result<ObjectId, ChainError> {
        let mut next = self.native_transaction(tx)?;
        let stake = next
            .native_coin
            .as_mut()
            .unwrap()
            .stakes
            .get_mut(&actor)
            .ok_or_else(|| invalid("no stake"))?;
        *stake = stake
            .checked_sub(amount)
            .ok_or_else(|| invalid("stake insufficient"))?;
        let id = next.insert_native_coin(tx, 1, actor, amount)?;
        next.validate_native_conservation()?;
        *self = next;
        Ok(id)
    }
    pub fn distribute_native_rewards(
        &mut self,
        actor: u64,
        tx: u64,
        epoch: u64,
        budget: u64,
    ) -> Result<Vec<ObjectId>, ChainError> {
        let mut next = self.native_transaction(tx)?;
        let state = next.native_coin.as_ref().unwrap();
        if actor != 0 || epoch <= state.last_reward_epoch || budget > state.fee_pool {
            return Err(invalid("invalid funded reward settlement"));
        }
        let stakes: Vec<_> = state
            .stakes
            .iter()
            .filter(|(_, value)| **value != 0)
            .map(|(actor, value)| (*actor, *value))
            .collect();
        if stakes.len() > 64 {
            return Err(invalid("reward recipient capacity"));
        }
        let total = stakes
            .iter()
            .try_fold(0u64, |total, (_, value)| checked_add(total, *value))?;
        let mut paid = 0u64;
        let mut ids = Vec::new();
        if total != 0 {
            for (index, (owner, stake)) in stakes.into_iter().enumerate() {
                let value = ((budget as u128) * (stake as u128) / (total as u128)) as u64;
                if value != 0 {
                    ids.push(next.insert_native_coin(tx, index as u64 + 1, owner, value)?);
                    paid = checked_add(paid, value)?;
                }
            }
        }
        let state = next.native_coin.as_mut().unwrap();
        state.fee_pool -= paid;
        state.last_reward_epoch = epoch;
        let pool = state.fee_pool;
        let bank = next
            .objects
            .values_mut()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(|| invalid("native bank missing"))?;
        bank.data[162..170].copy_from_slice(&pool.to_le_bytes());
        bank.version = checked_add(bank.version, 1)?;
        next.validate_native_conservation()?;
        *self = next;
        Ok(ids)
    }
    /// Prepare fee and refundable storage accounting beside the candidate
    /// business objects. Publish it only after all commit checks pass.
    pub(crate) fn settle_native_candidates(
        &self,
        objects: &mut BTreeMap<ObjectId, LedgerObject>,
        gas: &mut BTreeMap<ObjectId, GasObject>,
        fee: Option<&FeeSettlement>,
    ) -> Result<Option<NativeCoinEconomy>, ChainError> {
        let Some(mut state) = self.native_coin.clone() else {
            return Ok(None);
        };
        let bank = objects
            .values()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(|| invalid("native bank missing"))?;
        state.fee_pool =
            native_fee_pool(&bank.data).ok_or_else(|| invalid("invalid native bank"))?;
        let native_fee = fee.filter(|fee| state.gas_objects.contains(&fee.gas_object_id));
        if let Some(fee) = native_fee {
            state.fee_pool = checked_add(state.fee_pool, fee.fee_amount)?;
        }
        if state.storage_price_per_byte != 0 {
            let ids: BTreeSet<_> = self.objects.keys().chain(objects.keys()).copied().collect();
            for id in ids {
                let old = self.objects.get(&id);
                let new = objects.get(&id);
                if new
                    .or(old)
                    .is_some_and(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
                {
                    continue;
                }
                if old.map(|o| &o.data) == new.map(|o| &o.data) {
                    continue;
                }
                // Only successful business commits enter this method with changed
                // objects. System operations have their own atomic settlement.
                let old_deposit = state.storage_deposits.get(&id).copied().unwrap_or((0, 0));
                let required = new.map_or(Ok(0), |object| {
                    (object.data.len() as u64)
                        .checked_mul(state.storage_price_per_byte)
                        .ok_or_else(|| invalid("storage price overflow"))
                })?;
                if required > old_deposit.1 {
                    let payer = native_fee
                        .ok_or_else(|| invalid("storage growth requires funded TX gas"))?
                        .gas_object_id;
                    if old_deposit.1 != 0 && old_deposit.0 != payer {
                        return Err(invalid(
                            "storage growth requires the original deposit payer",
                        ));
                    }
                    let charge = required - old_deposit.1;
                    let balance = &mut gas
                        .get_mut(&payer)
                        .ok_or_else(|| invalid("storage payer absent"))?
                        .balance;
                    *balance = balance
                        .checked_sub(charge)
                        .ok_or_else(|| invalid("storage funding insufficient"))?;
                    state.storage_deposits.insert(id, (payer, required));
                } else if required < old_deposit.1 {
                    let refund = old_deposit.1 - required;
                    let payer = gas
                        .get_mut(&old_deposit.0)
                        .ok_or_else(|| invalid("storage refund account absent"))?;
                    payer.balance = checked_add(payer.balance, refund)?;
                    // Current fee payment already increments this gas version.
                    if native_fee.is_none_or(|fee| fee.gas_object_id != old_deposit.0) {
                        payer.version = checked_add(payer.version, 1)?;
                    }
                    if required == 0 {
                        state.storage_deposits.remove(&id);
                    } else {
                        state.storage_deposits.insert(id, (old_deposit.0, required));
                    }
                }
            }
        }
        let bank = objects
            .values_mut()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(|| invalid("native bank missing"))?;
        if native_fee_pool(&bank.data) != Some(state.fee_pool) {
            bank.data[162..170].copy_from_slice(&state.fee_pool.to_le_bytes());
            bank.version = self
                .objects
                .get(&bank.id)
                .map_or(Ok(0), |old| checked_add(old.version, 1))?;
        }
        let mut candidate = self.clone();
        candidate.objects = objects.clone();
        candidate.gas_objects = gas.clone();
        candidate.native_coin = Some(state.clone());
        candidate.validate_native_conservation()?;
        Ok(Some(state))
    }

    pub(crate) fn validate_native_conservation(&self) -> Result<(), ChainError> {
        let Some(state) = &self.native_coin else {
            return Ok(());
        };
        let mut assets = state.fee_pool as u128;
        let mut supply = 0u128;
        for object in self.objects.values() {
            if matches!(object.object_type_id, TX_COIN_TYPE | TREASURY_TYPE) {
                let (value, tag) = amount_record(&object.data)
                    .ok_or_else(|| invalid("invalid native asset layout"))?;
                if object.object_type_id == TX_COIN_TYPE {
                    if tag == 2 {
                        return Err(invalid("invalid balance tag"));
                    }
                    assets += value as u128;
                } else {
                    supply += value as u128;
                }
            }
        }
        for id in &state.gas_objects {
            assets += self
                .gas_objects
                .get(id)
                .ok_or_else(|| invalid("native gas backing absent"))?
                .balance as u128;
        }
        for value in state.stakes.values() {
            assets += *value as u128;
        }
        for (_, value) in state.storage_deposits.values() {
            assets += *value as u128;
        }
        let bank = self
            .objects
            .values()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(|| invalid("native bank missing"))?;
        if native_fee_pool(&bank.data) != Some(state.fee_pool) {
            return Err(invalid("native bank accounting mismatch"));
        }
        if assets != supply || supply != state.initial_supply as u128 {
            return Err(invalid("native supply conservation failed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn genesis() -> NativeCoinGenesis {
        NativeCoinGenesis {
            decimals: 6,
            symbol: b"TX".to_vec(),
            name: b"Tx".to_vec(),
            description: vec![],
            allocations: vec![(42, 600), (43, 400)],
            storage_price_per_byte: 1,
        }
    }
    #[test]
    fn genesis_and_gas_conversion_are_funded_unique_and_atomic() {
        let mut ledger = MemoryLedger::new();
        let ids = ledger.initialize_native_coin(0, genesis()).unwrap();
        let initial = ledger.snapshot();
        assert!(ledger.initialize_native_coin(0, genesis()).is_err());
        assert_eq!(ledger.snapshot(), initial);
        assert!(ledger.deposit_coin_to_gas(43, 1, ids[0], 0, 90).is_err());
        assert_eq!(ledger.snapshot(), initial);
        assert_eq!(
            ledger.deposit_coin_to_gas(42, 1, ids[0], 0, 90).unwrap(),
            600
        );
        let funded = ledger.snapshot();
        assert!(ledger.withdraw_gas_to_coin(43, 2, 90, 1, 10).is_err());
        assert_eq!(ledger.snapshot(), funded);
        let cash = ledger.withdraw_gas_to_coin(42, 2, 90, 1, 100).unwrap();
        assert_eq!(
            amount_record(&ledger.object(cash).unwrap().data),
            Some((100, 0))
        );
        assert_eq!(ledger.gas_object(90).unwrap().balance, 500);
        assert!(ledger.withdraw_gas_to_coin(42, 2, 90, 2, 100).is_err());
        ledger.validate_native_conservation().unwrap();
    }
    #[test]
    fn staking_and_gas_deposits_refund_prepaid_coin_storage() {
        let mut ledger = MemoryLedger::new();
        let ids = ledger.initialize_native_coin(0, genesis()).unwrap();
        ledger.deposit_coin_to_gas(42, 1, ids[0], 0, 90).unwrap();
        let coin = ledger.withdraw_gas_to_coin(42, 2, 90, 1, 100).unwrap();
        ledger.gas_objects.get_mut(&90).unwrap().balance -= 40;
        ledger
            .native_coin
            .as_mut()
            .unwrap()
            .storage_deposits
            .insert(coin, (90, 40));
        ledger.validate_native_conservation().unwrap();
        let before = ledger.snapshot();
        assert!(ledger.stake_native_coin(43, 3, coin, 0).is_err());
        assert_eq!(ledger.snapshot(), before);
        let mut deposit = ledger.clone();
        deposit.deposit_coin_to_gas(42, 3, coin, 0, 90).unwrap();
        assert_eq!(deposit.gas_object(90).unwrap().balance, 600);
        assert_eq!(deposit.gas_object(90).unwrap().version, 3);
        assert!(
            deposit
                .native_coin_economy()
                .unwrap()
                .storage_deposits
                .is_empty()
        );
        ledger.stake_native_coin(42, 3, coin, 0).unwrap();
        assert_eq!(ledger.gas_object(90).unwrap().balance, 500);
        assert!(
            ledger
                .native_coin_economy()
                .unwrap()
                .storage_deposits
                .is_empty()
        );
        ledger.validate_native_conservation().unwrap();
    }
    #[test]
    fn execution_fees_fund_epoch_rewards_without_inflating_supply() {
        let mut ledger = MemoryLedger::new();
        let ids = ledger.initialize_native_coin(0, genesis()).unwrap();
        ledger.deposit_coin_to_gas(42, 1, ids[0], 0, 90).unwrap();
        ledger.stake_native_coin(43, 2, ids[1], 0).unwrap();
        ledger
            .register_fee_terms(FeeTerms {
                id: 1,
                gas_price: 1,
                fee_asset: TX_COIN_TYPE,
            })
            .unwrap();
        ledger.lock_gas_object(90, 42, 200, 1, 1).unwrap();
        let settlement = ledger.fee_settlement(90, 1, 100).unwrap();
        ledger
            .apply_writes_and_fee(3, &[], Some(&settlement))
            .unwrap();
        assert_eq!(ledger.native_coin_economy().unwrap().fee_pool, 100);
        let before = ledger.snapshot();
        assert!(ledger.distribute_native_rewards(42, 4, 1, 100).is_err());
        assert_eq!(ledger.snapshot(), before);
        assert!(ledger.distribute_native_rewards(0, 4, 1, 101).is_err());
        assert_eq!(ledger.snapshot(), before);
        let rewards = ledger.distribute_native_rewards(0, 4, 1, 100).unwrap();
        assert_eq!(rewards.len(), 1);
        assert_eq!(
            ledger.object(rewards[0]).unwrap().owner,
            OwnerIdentity::Account(43)
        );
        assert_eq!(
            amount_record(&ledger.object(rewards[0]).unwrap().data)
                .unwrap()
                .0,
            100
        );
        assert!(ledger.distribute_native_rewards(0, 5, 1, 0).is_err());
        ledger.unstake_native_coin(43, 5, 400).unwrap();
        ledger.validate_native_conservation().unwrap();
        assert_eq!(ledger.native_coin_economy().unwrap().initial_supply, 1000);
    }
    #[test]
    fn storage_deposits_refund_original_payer_and_rejection_has_no_storage_effect() {
        let mut ledger = MemoryLedger::new();
        let ids = ledger.initialize_native_coin(0, genesis()).unwrap();
        ledger.deposit_coin_to_gas(42, 1, ids[0], 0, 90).unwrap();
        ledger
            .register_fee_terms(FeeTerms {
                id: 1,
                gas_price: 1,
                fee_asset: TX_COIN_TYPE,
            })
            .unwrap();
        ledger.lock_gas_object(90, 42, 100, 1, 1).unwrap();
        let fee = ledger.fee_settlement(90, 1, 10).unwrap();
        let mut objects = ledger.objects.clone();
        objects.insert(
            200,
            LedgerObject {
                id: 200,
                version: 0,
                owner: OwnerIdentity::Account(42),
                object_type_id: 99,
                data: vec![0; 20],
            },
        );
        let mut gas = ledger.gas_objects.clone();
        gas.get_mut(&90).unwrap().balance -= 10;
        gas.get_mut(&90).unwrap().version += 1;
        let state = ledger
            .settle_native_candidates(&mut objects, &mut gas, Some(&fee))
            .unwrap();
        ledger.objects = objects;
        ledger.gas_objects = gas;
        ledger.native_coin = state;
        assert_eq!(ledger.gas_object(90).unwrap().balance, 570);
        assert_eq!(
            ledger.native_coin_economy().unwrap().storage_deposits[&200],
            (90, 20)
        );
        let saved = ledger.snapshot();
        ledger.restore(&saved);
        ledger.validate_native_conservation().unwrap();
        let mut objects = ledger.objects.clone();
        objects.remove(&200);
        let mut gas = ledger.gas_objects.clone();
        gas.get_mut(&90).unwrap().balance -= 10;
        gas.get_mut(&90).unwrap().version += 1;
        let state = ledger
            .settle_native_candidates(&mut objects, &mut gas, Some(&fee))
            .unwrap();
        ledger.objects = objects;
        ledger.gas_objects = gas;
        ledger.native_coin = state;
        assert_eq!(ledger.gas_object(90).unwrap().balance, 580);
        assert!(
            ledger
                .native_coin_economy()
                .unwrap()
                .storage_deposits
                .is_empty()
        );
        ledger.validate_native_conservation().unwrap();
    }
}
