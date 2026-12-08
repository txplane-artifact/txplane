//! Explicit, atomic migration of legacy concrete coin objects. Generic Sui
//! Bag/Table exports require normalization before using this concrete format.
use super::*;
use txplane_abi::suite::stable_v1::coin::*;

#[derive(Clone, Debug, serde::Deserialize)]
pub struct LegacyCoinObject {
    pub object_id: ObjectId,
    pub expected_version: u64,
    pub expected_type: u32,
}
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoinMigrationPlan {
    pub transaction_id: u64,
    pub treasury: LegacyCoinObject,
    pub metadata: LegacyCoinObject,
    pub coins: Vec<LegacyCoinObject>,
    pub freeze_metadata: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoinMigrationReport {
    pub transaction_id: u64,
    pub uid_changes: Vec<([u8; 32], [u8; 32])>,
    pub migrated_objects: Vec<ObjectId>,
}
fn invalid(detail: &str) -> ChainError {
    ChainError::new(ErrorCode::InvalidTransaction, detail)
}
fn source(ledger: &MemoryLedger, reference: &LegacyCoinObject) -> Result<LedgerObject, ChainError> {
    let object = ledger.object(reference.object_id)?.clone();
    if object.version != reference.expected_version
        || object.object_type_id != reference.expected_type
        || object.data.len() < 32
        || ledger
            .bound_state_bindings
            .values()
            .any(|id| *id == object.id)
    {
        return Err(invalid("legacy source version/type/binding mismatch"));
    }
    Ok(object)
}
impl MemoryLedger {
    /// Upgrade the first native service's role ownership without rewriting UIDs
    /// or historical metadata links. Data/amount formats remain unchanged.
    pub fn upgrade_legacy_coin_roles(
        &mut self,
        actor: u64,
        tx: u64,
    ) -> Result<CoinMigrationReport, ChainError> {
        if actor != 0 || !self.coin_registered || self.native_system_transaction_seen(tx) {
            return Err(invalid("invalid native role upgrade"));
        }
        let registration = self
            .objects
            .values()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .ok_or_else(|| invalid("legacy registry missing"))?;
        if !is_basic_registry(&registration.data) {
            return Err(invalid("legacy registry layout"));
        }
        let frozen_metadata = if registration.data[161] == 1 {
            Some(registration.data[64..96].to_vec())
        } else {
            None
        };
        let mut next = self.clone();
        next.ensure_concrete_coin_types()?;
        let mut report = CoinMigrationReport {
            transaction_id: tx,
            uid_changes: vec![],
            migrated_objects: vec![],
        };
        for object in next.objects.values_mut() {
            let owner = if object.object_type_id == METADATA_TYPE
                && frozen_metadata.as_deref() == object.data.get(..32)
            {
                Some(OwnerIdentity::Immutable)
            } else {
                None
            };
            if let Some(owner) = owner {
                if object.owner != owner {
                    object.owner = owner;
                    object.version = object
                        .version
                        .checked_add(1)
                        .ok_or_else(|| invalid("legacy version overflow"))?;
                    report.migrated_objects.push(object.id);
                }
            }
        }
        if report.migrated_objects.is_empty() {
            return Err(invalid("no legacy native roles to upgrade"));
        }
        // Role ownership changes are authorized only by this system migration;
        // normal transaction immutability checks remain strict.
        next.coin_migrations.insert(tx, report.clone());
        next.validate_native_conservation()?;
        *self = next;
        Ok(report)
    }
    pub fn migrate_legacy_coin(
        &mut self,
        actor: u64,
        plan: CoinMigrationPlan,
    ) -> Result<CoinMigrationReport, ChainError> {
        if actor != 0
            || self.coin_registered
            || self.native_coin.is_some()
            || self.coin_migrations.contains_key(&plan.transaction_id)
            || plan.transaction_id == 0
            || plan.coins.len() > 58
        {
            return Err(invalid(
                "legacy migration requires unregistered system context",
            ));
        }
        let treasury = source(self, &plan.treasury)?;
        let metadata = source(self, &plan.metadata)?;
        if treasury.data.len() != 40 {
            return Err(invalid("legacy treasury is not UID + supply"));
        }
        let supply = u64::from_le_bytes(treasury.data[32..40].try_into().unwrap());
        let mut coins = Vec::new();
        let mut total = 0u64;
        for reference in &plan.coins {
            let coin = source(self, reference)?;
            if coin.data.len() != 40 {
                return Err(invalid("legacy coin is not UID + amount"));
            }
            total = total
                .checked_add(u64::from_le_bytes(coin.data[32..40].try_into().unwrap()))
                .ok_or_else(|| invalid("legacy supply overflow"))?;
            coins.push(coin);
        }
        if total != supply {
            return Err(invalid("legacy coin amounts do not match supply"));
        }
        let body = &metadata.data[32..];
        let length = (5..=body.len().min(MAX_METADATA_BYTES))
            .find(|length| {
                valid_metadata_body(&body[..*length])
                    && body[*length..].iter().all(|byte| *byte == 0)
            })
            .ok_or_else(|| invalid("invalid legacy metadata"))?;
        let mut meta_body = body[..length].to_vec();
        meta_body.resize(MAX_METADATA_BYTES, 0);
        let mut selected = vec![treasury.clone(), metadata.clone()];
        selected.extend(coins);
        let mut old_uids = BTreeSet::new();
        if selected
            .iter()
            .any(|object| !old_uids.insert(object.data[..32].to_vec()))
        {
            return Err(invalid("duplicate legacy UID"));
        }
        let mut unique = BTreeSet::new();
        if selected.iter().any(|object| !unique.insert(object.id)) {
            return Err(invalid("duplicate legacy source object"));
        }
        let mut next = self.clone();
        next.ensure_concrete_coin_types()?;
        let mut report = CoinMigrationReport {
            transaction_id: plan.transaction_id,
            uid_changes: Vec::new(),
            migrated_objects: Vec::new(),
        };
        let mut ids = BTreeMap::new();
        for (index, object) in selected.iter().enumerate() {
            let uid = transaction_uid(plan.transaction_id, index as u64 + 1);
            ids.insert(object.id, uid);
            report
                .uid_changes
                .push((object.data[..32].try_into().unwrap(), uid));
        }
        for object in selected {
            let uid = ids[&object.id];
            let mut converted = object.clone();
            converted.version = converted
                .version
                .checked_add(1)
                .ok_or_else(|| invalid("legacy version overflow"))?;
            converted.data = uid.to_vec();
            if object.id == treasury.id {
                converted.object_type_id = TREASURY_TYPE;
                converted.data.extend_from_slice(&supply.to_le_bytes());
            } else if object.id == metadata.id {
                converted.object_type_id = METADATA_TYPE;
                converted.data.extend_from_slice(&meta_body);
                if plan.freeze_metadata {
                    converted.owner = OwnerIdentity::Immutable;
                }
            } else {
                converted.object_type_id = TX_COIN_TYPE;
                converted.data.extend_from_slice(&object.data[32..40]);
            }
            report.migrated_objects.push(object.id);
            next.objects.insert(object.id, converted);
        }
        let mut registry = [0; 130];
        registry[..32].copy_from_slice(&ids[&treasury.id]);
        registry[32..64].copy_from_slice(&ids[&metadata.id]);
        registry[129] = plan.freeze_metadata as u8;
        let ordinal = report.uid_changes.len() as u64 + 1;
        let id = next.next_object_id.max(1);
        next.next_object_id = id
            .checked_add(1)
            .ok_or_else(|| invalid("object id overflow"))?;
        let mut data = transaction_uid(plan.transaction_id, ordinal).to_vec();
        data.extend_from_slice(&registry);
        next.objects.insert(
            id,
            LedgerObject {
                id,
                version: 0,
                owner: OwnerIdentity::Account(0),
                object_type_id: CURRENCY_REGISTRY_TYPE,
                data,
            },
        );
        report.migrated_objects.push(id);
        let mut index = BTreeMap::new();
        for object in next.objects.values() {
            if let Some(uid) = coin_object_uid(object)? {
                if index.insert(uid, object.id).is_some() {
                    return Err(invalid("duplicate migrated UID"));
                }
            }
        }
        next.coin_uids = index;
        next.coin_registered = true;
        validate_coin_amount_transition(&BTreeMap::new(), &next.objects, false)?;
        validate_public_object_transition(&BTreeMap::new(), &next.objects)?;
        next.coin_migrations
            .insert(plan.transaction_id, report.clone());
        *self = next;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retired_coin_objects_are_rejected_at_admission() {
        let mut ledger = MemoryLedger::new();
        for kind in 0x434f_0004..=0x434f_0007 {
            assert!(
                ledger
                    .put_genesis_object(object(100, kind, &[0; 32]))
                    .is_err()
            );
        }
        let mut registry = object(100, CURRENCY_REGISTRY_TYPE, &[0; 130]);
        registry.data[96] = 1;
        assert!(ledger.put_genesis_object(registry).is_err());
        assert!(ledger.objects.is_empty());
    }
    fn object(id: u64, kind: u32, body: &[u8]) -> LedgerObject {
        let mut data = [id as u8; 32].to_vec();
        data.extend_from_slice(body);
        LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: kind,
            data,
        }
    }
    fn setup() -> (MemoryLedger, CoinMigrationPlan) {
        let mut ledger = MemoryLedger::new();
        ledger
            .put_genesis_object(object(10, 100, &10u64.to_le_bytes()))
            .unwrap();
        ledger
            .put_genesis_object(object(11, 101, &[6, 2, b'T', b'x', 2, b'T', b'X', 0, 0]))
            .unwrap();
        ledger
            .put_genesis_object(object(12, 102, &10u64.to_le_bytes()))
            .unwrap();
        let reference = |id, kind| LegacyCoinObject {
            object_id: id,
            expected_version: 0,
            expected_type: kind,
        };
        (
            ledger,
            CoinMigrationPlan {
                transaction_id: 77,
                treasury: reference(10, 100),
                metadata: reference(11, 101),
                coins: vec![reference(12, 102)],
                freeze_metadata: true,
            },
        )
    }
    #[test]
    fn migration_preserves_money_owners_and_object_ids_and_records_uid_mapping() {
        let (mut ledger, plan) = setup();
        let report = ledger.migrate_legacy_coin(0, plan).unwrap();
        assert_eq!(report.uid_changes.len(), 3);
        assert_eq!(ledger.object(12).unwrap().owner, OwnerIdentity::Account(42));
        assert_eq!(ledger.object(12).unwrap().object_type_id, TX_COIN_TYPE);
        assert_eq!(
            amount_record(&ledger.object(12).unwrap().data),
            Some((10, 0))
        );
        assert_eq!(ledger.object(11).unwrap().owner, OwnerIdentity::Immutable);
        assert_eq!(
            ledger
                .coin_object_by_uid(&transaction_uid(77, 3))
                .unwrap()
                .id,
            12
        );
        let snapshot = ledger.snapshot();
        ledger.restore(&snapshot);
        assert!(ledger.native_system_transaction_seen(77));
    }
    #[test]
    fn native_role_upgrade_preserves_uids_and_rejects_replay() {
        let (mut ledger, mut plan) = setup();
        plan.freeze_metadata = false;
        ledger.migrate_legacy_coin(0, plan).unwrap();
        ledger.objects.get_mut(&11).unwrap().owner = OwnerIdentity::Account(0);
        let registry = ledger
            .objects
            .values_mut()
            .find(|object| object.object_type_id == CURRENCY_REGISTRY_TYPE)
            .unwrap();
        registry.data[161] = 1;
        let uid = ledger.objects[&11].data[..32].to_vec();
        let before = ledger.snapshot();
        assert!(ledger.upgrade_legacy_coin_roles(42, 78).is_err());
        assert_eq!(ledger.snapshot(), before);
        let report = ledger.upgrade_legacy_coin_roles(0, 78).unwrap();
        assert_eq!(report.migrated_objects, vec![11]);
        assert_eq!(ledger.objects[&11].owner, OwnerIdentity::Immutable);
        assert_eq!(&ledger.objects[&11].data[..32], uid.as_slice());
        let saved = ledger.snapshot();
        assert!(ledger.upgrade_legacy_coin_roles(0, 78).is_err());
        assert_eq!(ledger.snapshot(), saved);
        assert!(ledger.object_types.contains_key(&TX_COIN_TYPE));
    }
    #[test]
    fn migration_rejects_wrong_actor_versions_and_unfunded_amounts_atomically() {
        let (mut ledger, mut plan) = setup();
        let before = ledger.snapshot();
        assert!(ledger.migrate_legacy_coin(42, plan.clone()).is_err());
        assert_eq!(ledger.snapshot(), before);
        plan.coins[0].expected_version = 1;
        assert!(ledger.migrate_legacy_coin(0, plan.clone()).is_err());
        assert_eq!(ledger.snapshot(), before);
        plan.coins[0].expected_version = 0;
        ledger.objects.get_mut(&12).unwrap().data[32..40].copy_from_slice(&9u64.to_le_bytes());
        let before = ledger.snapshot();
        assert!(ledger.migrate_legacy_coin(0, plan).is_err());
        assert_eq!(ledger.snapshot(), before);
    }
    #[test]
    fn migration_rejects_ambiguous_uids() {
        let (mut ledger, plan) = setup();
        let uid = ledger.objects[&10].data[..32].to_vec();
        ledger.objects.get_mut(&12).unwrap().data[..32].copy_from_slice(&uid);
        let before = ledger.snapshot();
        assert!(ledger.migrate_legacy_coin(0, plan).is_err());
        assert_eq!(ledger.snapshot(), before);
    }

    #[test]
    fn migration_rejects_retired_plan_fields() {
        let plan = r#"{"transaction_id":1,"treasury":{"object_id":1,"expected_version":0,"expected_type":100},"metadata":{"object_id":2,"expected_version":0,"expected_type":101},"coins":[],"freeze_metadata":false,"regulation":null}"#;
        assert!(serde_json::from_str::<CoinMigrationPlan>(plan).is_err());
    }
}
