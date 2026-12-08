//! Sharded committed state. VM execution only receives transaction-local views.
use super::{
    execution_core::resolve_contract_closure,
    ledger::{FrozenCatalog, GasObject, LedgerSnapshot, MemoryLedger},
    parallel_scheduler::{LeaseMode, ResourceKey, ResourcePlan},
};
use crate::{
    ChainError, ErrorCode,
    abi::{AccessMode, LedgerObject, OwnerKind, Transaction, TransactionPayload},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, MutexGuard, RwLock, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

type BindingKey = (u64, u32);
#[derive(Default)]
struct LedgerShard {
    objects: BTreeMap<u64, Arc<LedgerObject>>,
    gas: BTreeMap<u64, GasObject>,
    bindings: BTreeMap<BindingKey, u64>,
    reverse: BTreeMap<u64, BTreeSet<BindingKey>>,
}

/// Coin supply, UID uniqueness and native settlement are ledger-wide invariants.
/// Coin-enabled views use the existing exclusive configuration barrier.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct CoinLedgerState {
    uids: BTreeMap<[u8; 32], u64>,
    registered: bool,
    native: Option<super::ledger::NativeCoinEconomy>,
    migrations: BTreeMap<u64, super::ledger::CoinMigrationReport>,
}
impl CoinLedgerState {
    fn from_ledger(ledger: &MemoryLedger) -> Self {
        Self {
            uids: ledger.coin_uids.clone(),
            registered: ledger.coin_registered,
            native: ledger.native_coin.clone(),
            migrations: ledger.coin_migrations.clone(),
        }
    }
    fn install(&self, ledger: &mut MemoryLedger) {
        ledger.coin_uids.clone_from(&self.uids);
        ledger.coin_registered = self.registered;
        ledger.native_coin.clone_from(&self.native);
        ledger.coin_migrations.clone_from(&self.migrations);
    }
}

pub struct ParallelLedger {
    catalog: RwLock<Arc<FrozenCatalog>>,
    shards: Vec<Mutex<LedgerShard>>,
    contentions: Vec<AtomicU64>,
    pub(super) allocator: Mutex<u64>,
    gas_handle: Mutex<u32>,
    context: LedgerSnapshot,
    coin_state: Mutex<CoinLedgerState>,
    #[cfg(test)]
    install_barrier: Option<Arc<std::sync::Barrier>>,
}

/// All mutable records here are limited to the granted resource plan.
/// The immutable catalog is shared, never cloned per transaction.
pub(super) struct ExecutionReadView {
    pub ledger: MemoryLedger,
}

impl super::host_backend::LedgerRead for ExecutionReadView {
    fn artifact(&self, id: u64) -> Result<&crate::abi::Artifact, ChainError> {
        self.ledger.artifact(id)
    }
    fn object(&self, id: u64) -> Result<&LedgerObject, ChainError> {
        self.ledger.object(id)
    }
}

pub(super) struct ValidatedDelta {
    before: MemoryLedger,
    after: MemoryLedger,
}

fn fault(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::CommitFailed, message)
}
fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, ChainError> {
    mutex
        .lock()
        .map_err(|_| fault("parallel ledger lock poisoned; discard run"))
}
fn mode(access: AccessMode) -> LeaseMode {
    if access == AccessMode::Read {
        LeaseMode::Read
    } else {
        LeaseMode::Write
    }
}

impl ParallelLedger {
    pub fn new(mut initial: LedgerSnapshot, shard_count: usize) -> Result<Self, ChainError> {
        if shard_count == 0 || shard_count > 4096 || !initial.locked_gas_objects.is_empty() {
            return Err(fault("invalid shard count or nonquiescent initial state"));
        }
        let objects = std::mem::take(&mut initial.objects);
        let gas = std::mem::take(&mut initial.gas_objects);
        let bindings = std::mem::take(&mut initial.bound_state_bindings);
        let coin_state = CoinLedgerState {
            uids: initial.coin_uids.clone(),
            registered: initial.coin_registered,
            native: initial.native_coin.clone(),
            migrations: initial.coin_migrations.clone(),
        };
        let ledger = Self {
            catalog: RwLock::new(initial.catalog.clone()),
            shards: (0..shard_count).map(|_| Mutex::default()).collect(),
            contentions: (0..shard_count).map(|_| AtomicU64::new(0)).collect(),
            allocator: Mutex::new(initial.next_object_id),
            gas_handle: Mutex::new(initial.next_gas_handle),
            context: initial,
            coin_state: Mutex::new(coin_state),
            #[cfg(test)]
            install_barrier: None,
        };
        for (id, value) in objects {
            lock(&ledger.shards[ledger.shard(ResourceKey::Object(id))])?
                .objects
                .insert(id, Arc::new(value));
        }
        for (id, value) in gas {
            lock(&ledger.shards[ledger.shard(ResourceKey::Gas(id))])?
                .gas
                .insert(id, value);
        }
        for (key, id) in bindings {
            lock(&ledger.shards[ledger.shard(ResourceKey::Binding(key.0, key.1))])?
                .bindings
                .insert(key, id);
            lock(&ledger.shards[ledger.shard(ResourceKey::Object(id))])?
                .reverse
                .entry(id)
                .or_default()
                .insert(key);
        }
        Ok(ledger)
    }

    fn lock_shard(&self, index: usize) -> Result<MutexGuard<'_, LedgerShard>, ChainError> {
        match self.shards[index].try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => {
                self.contentions[index].fetch_add(1, Ordering::Relaxed);
                lock(&self.shards[index])
            }
            Err(TryLockError::Poisoned(_)) => Err(fault("parallel shard poisoned")),
        }
    }
    pub fn contention_counts(&self) -> Vec<u64> {
        self.contentions
            .iter()
            .map(|n| n.load(Ordering::Relaxed))
            .collect()
    }

    fn shard(&self, key: ResourceKey) -> usize {
        let (id, tag) = match key {
            ResourceKey::Object(id) => (id, 0),
            ResourceKey::Gas(id) => (id, 1),
            ResourceKey::Binding(id, _) | ResourceKey::BindingDirectory(id) => (id, 2),
            ResourceKey::ConfigEpoch => (0, 3),
        };
        ((id ^ (id >> 32))
            .wrapping_mul(0x9e3779b97f4a7c15)
            .wrapping_add(tag)
            % self.shards.len() as u64) as usize
    }
    fn catalog_view(&self) -> Result<MemoryLedger, ChainError> {
        Ok(MemoryLedger {
            catalog: self
                .catalog
                .read()
                .map_err(|_| fault("catalog poisoned"))?
                .clone(),
            ..MemoryLedger::default()
        })
    }

    /// Quiescent diagnostic planning; never used as a source of authority.
    pub fn resource_plan(&self, tx: &Transaction) -> Result<ResourcePlan, ChainError> {
        self.plan(tx, &BTreeSet::new(), &BTreeSet::new(), false)?
            .ok_or_else(|| fault("unexpected unresolved directory"))
    }

    /// None means this input needs a directory changed by an earlier reservation.
    /// Later inputs cannot pass this unresolved input; unrelated registered work runs on.
    pub(super) fn plan(
        &self,
        tx: &Transaction,
        directory_writers: &BTreeSet<u64>,
        pending_binding_objects: &BTreeSet<u64>,
        pending_creators: bool,
    ) -> Result<Option<ResourcePlan>, ChainError> {
        let mut view = self.catalog_view()?;
        let mut plan = ResourcePlan::default();
        plan.reserve(ResourceKey::ConfigEpoch, LeaseMode::Read);
        if let Some(gas) = tx.gas_payment {
            plan.reserve(ResourceKey::Gas(gas.gas_object_id), LeaseMode::Write);
        }
        let TransactionPayload::Invoke {
            entry_contract,
            object_inputs,
            ..
        } = &tx.payload
        else {
            plan.configuration_barrier = true;
            plan.reserve(ResourceKey::ConfigEpoch, LeaseMode::Write);
            return Ok(Some(plan));
        };
        if pending_creators {
            let next = *lock(&self.allocator)?;
            if object_inputs.iter().any(|input| input.object_id >= next) {
                return Ok(None);
            }
        }
        let coin_enabled = super::ledger::coin_service_enabled(
            view.kernel_artifact_config_snapshot(self.context.runner_block_height().unwrap_or(0))
                .ok()
                .flatten()
                .as_ref(),
        );
        let monetary_state = {
            let state = lock(&self.coin_state)?;
            state.registered
                || !state.uids.is_empty()
                || state.native.is_some()
                || !state.migrations.is_empty()
        };
        if coin_enabled || monetary_state {
            plan.configuration_barrier = true;
            plan.may_create = coin_enabled;
            plan.reserve(ResourceKey::ConfigEpoch, LeaseMode::Write);
            return Ok(Some(plan));
        }
        for input in object_inputs {
            plan.reserve(
                ResourceKey::Object(input.object_id),
                mode(input.access_mode),
            );
            plan.reserve(ResourceKey::Gas(input.object_id), LeaseMode::Read);
        }
        // Invalid metadata is rejected by the same preparation path, after prior Gas users.
        let Ok((_, manifests)) = resolve_contract_closure(&view, *entry_contract) else {
            return Ok(Some(plan));
        };
        // A configuration barrier still participates in CREATE numbering.
        // Derive creation authority before any barrier can return its plan.
        let mut bindable_types = BTreeSet::new();
        for manifest in &manifests {
            bindable_types.extend(manifest.creatable_object_types.iter().copied());
            if let Some(types) = view
                .contract_domains
                .get(&manifest.contract_artifact_id)
                .and_then(|d| view.domain_create_type_sets.get(d))
                .and_then(|r| view.create_type_sets.get(r))
            {
                bindable_types.extend(types.iter().copied());
            }
        }
        plan.may_create = !bindable_types.is_empty();
        let governance = view
            .kernel_artifact_config
            .as_ref()
            .and_then(|c| c.governance_contract_id);
        if manifests
            .iter()
            .any(|m| Some(m.contract_artifact_id) == governance)
            || view.kernel_artifact_config.as_ref().is_some_and(|c| {
                object_inputs
                    .iter()
                    .any(|i| i.object_id == c.object_id && i.access_mode != AccessMode::Read)
            })
        {
            plan.configuration_barrier = true;
            plan.reserve(ResourceKey::ConfigEpoch, LeaseMode::Write);
            return Ok(Some(plan));
        }
        let domains: BTreeSet<_> = manifests
            .iter()
            .filter_map(|m| view.contract_domains.get(&m.contract_artifact_id).copied())
            .filter(|id| {
                view.domain_bindings.get(id).is_some_and(|d| {
                    d.members.iter().any(|m| {
                        view.contract_bound_state_slots
                            .get(&m.contract_artifact_id)
                            .is_some_and(|s| !s.is_empty())
                    })
                })
            })
            .collect();
        if domains.iter().any(|d| directory_writers.contains(d)) {
            return Ok(None);
        }
        for domain in &domains {
            plan.reserve(ResourceKey::BindingDirectory(*domain), LeaseMode::Read);
            let shard = self.lock_shard(self.shard(ResourceKey::BindingDirectory(*domain)))?;
            for (&key, &id) in shard.bindings.range((*domain, 0)..=(*domain, u32::MAX)) {
                view.bound_state_bindings.insert(key, id);
                plan.reserve(ResourceKey::Binding(key.0, key.1), LeaseMode::Read);
            }
        }
        for manifest in &manifests {
            if let Ok((domain, _)) = view.domain_binding_for_contract(manifest.contract_artifact_id)
            {
                let domain_id = domain.id;
                for member in &domain.members {
                    if let Some(slots) = view
                        .contract_bound_state_slots
                        .get(&member.contract_artifact_id)
                    {
                        for (&key, slot) in slots {
                            // Reserve absent declared slots as well as occupied ones.
                            plan.reserve(ResourceKey::Binding(domain_id, key), LeaseMode::Read);
                            if let Some(id) = view.bound_state_bindings.get(&(domain_id, key)) {
                                plan.reserve(ResourceKey::Object(*id), mode(slot.access_mode));
                                plan.reserve(ResourceKey::Gas(*id), LeaseMode::Read);
                            }
                        }
                    }
                }
            }
        }
        let object_keys: Vec<_> = plan
            .resources
            .iter()
            .filter_map(|(k, m)| {
                if let ResourceKey::Object(id) = k {
                    Some((*id, *m))
                } else {
                    None
                }
            })
            .collect();
        for (id, access) in object_keys {
            if access == LeaseMode::Write && pending_binding_objects.contains(&id) {
                return Ok(None);
            }
            let shard = self.lock_shard(self.shard(ResourceKey::Object(id)))?;
            if access == LeaseMode::Write {
                if let Some(object) = shard.objects.get(&id) {
                    if view
                        .object_types
                        .get(&object.object_type_id)
                        .is_some_and(|t| {
                            t.transfer_policy.transferable
                                && t.transfer_policy
                                    .allowed_recipient_kinds
                                    .contains(&OwnerKind::Contract)
                        })
                    {
                        bindable_types.insert(object.object_type_id);
                    }
                }
                if let Some(bindings) = shard.reverse.get(&id) {
                    for &(domain, key) in bindings {
                        if directory_writers.contains(&domain) {
                            return Ok(None);
                        }
                        plan.reserve(ResourceKey::Binding(domain, key), LeaseMode::Write);
                        plan.reserve(ResourceKey::BindingDirectory(domain), LeaseMode::Write);
                    }
                }
            }
        }
        for manifest in &manifests {
            let Some(domain) = view.contract_domains.get(&manifest.contract_artifact_id) else {
                continue;
            };
            for slot in &manifest.bound_state_slots {
                if bindable_types.contains(&slot.object_type_id) {
                    plan.reserve(
                        ResourceKey::Binding(*domain, slot.bound_state_key),
                        LeaseMode::Write,
                    );
                    plan.reserve(ResourceKey::BindingDirectory(*domain), LeaseMode::Write);
                }
            }
        }
        Ok(Some(plan))
    }

    pub(super) fn read_view(
        &self,
        plan: &ResourcePlan,
    ) -> Result<(ExecutionReadView, u64), ChainError> {
        let began = Instant::now();
        if plan.configuration_barrier {
            let mut ledger = MemoryLedger::default();
            ledger.restore(&self.snapshot()?);
            self.assign_gas_handle(plan, &mut ledger)?;
            return Ok((
                ExecutionReadView { ledger },
                began.elapsed().as_nanos() as u64,
            ));
        }
        let mut ledger = self.catalog_view()?;
        let indices: BTreeSet<_> = plan
            .resources
            .keys()
            .filter(|k| **k != ResourceKey::ConfigEpoch)
            .map(|k| self.shard(*k))
            .collect();
        let guards: Vec<_> = indices
            .into_iter()
            .map(|id| Ok((id, self.lock_shard(id)?)))
            .collect::<Result<_, ChainError>>()?;
        let wait = began.elapsed().as_nanos() as u64;
        for (key, _) in &plan.resources {
            if *key == ResourceKey::ConfigEpoch {
                continue;
            }
            let shard = &guards
                .iter()
                .find(|(i, _)| *i == self.shard(*key))
                .expect("locked shard")
                .1;
            match *key {
                ResourceKey::Object(id) => {
                    if let Some(object) = shard.objects.get(&id) {
                        ledger.objects.insert(id, (**object).clone());
                    }
                    // Importing a Gas object must still hit the original pre-VM rejection.
                }
                ResourceKey::Gas(id) => {
                    if let Some(gas) = shard.gas.get(&id) {
                        ledger.gas_objects.insert(id, gas.clone());
                    }
                }
                ResourceKey::Binding(domain, key) => {
                    if let Some(id) = shard.bindings.get(&(domain, key)) {
                        ledger.bound_state_bindings.insert((domain, key), *id);
                    }
                }
                ResourceKey::BindingDirectory(domain) => {
                    for (&key, &id) in shard.bindings.range((domain, 0)..=(domain, u32::MAX)) {
                        ledger.bound_state_bindings.insert(key, id);
                    }
                }
                ResourceKey::ConfigEpoch => {}
            }
        }
        drop(guards);
        self.assign_gas_handle(plan, &mut ledger)?;
        Ok((ExecutionReadView { ledger }, wait))
    }

    fn assign_gas_handle(
        &self,
        plan: &ResourcePlan,
        ledger: &mut MemoryLedger,
    ) -> Result<(), ChainError> {
        if plan
            .resources
            .iter()
            .any(|(key, mode)| matches!(key, ResourceKey::Gas(_)) && *mode == LeaseMode::Write)
        {
            let mut handle = lock(&self.gas_handle)?;
            ledger.next_gas_handle = *handle;
            *handle = handle
                .checked_add(1)
                .ok_or_else(|| fault("Gas handle space exhausted"))?;
        }
        Ok(())
    }

    /// The shared execution core has validated this local result using the serial rules.
    pub(super) fn stage(before: MemoryLedger, after: MemoryLedger) -> ValidatedDelta {
        ValidatedDelta { before, after }
    }

    pub(super) fn apply(
        &self,
        delta: ValidatedDelta,
        plan: &ResourcePlan,
    ) -> Result<u64, ChainError> {
        let ValidatedDelta { before, after } = delta;
        if !after.locked_gas_objects.is_empty() {
            return Err(fault("unfinished Gas settlement"));
        }
        let mut writes = BTreeSet::new();
        let ids: BTreeSet<_> = before
            .objects
            .keys()
            .chain(after.objects.keys())
            .copied()
            .collect();
        for id in ids {
            if before.objects.get(&id) != after.objects.get(&id) {
                if !plan.configuration_barrier
                    && !plan.allows_write(ResourceKey::Object(id))
                    && !(plan.may_create && !before.objects.contains_key(&id))
                {
                    return Err(fault(format!("unplanned object delta {id}")));
                }
                writes.insert(ResourceKey::Object(id));
            }
        }
        for id in before.gas_objects.keys().chain(after.gas_objects.keys()) {
            if before.gas_objects.get(id) != after.gas_objects.get(id) {
                if !plan.configuration_barrier && !plan.allows_write(ResourceKey::Gas(*id)) {
                    return Err(fault("unplanned Gas delta"));
                }
                writes.insert(ResourceKey::Gas(*id));
            }
        }
        let keys: BTreeSet<_> = before
            .bound_state_bindings
            .keys()
            .chain(after.bound_state_bindings.keys())
            .copied()
            .collect();
        for key in keys {
            if before.bound_state_bindings.get(&key) != after.bound_state_bindings.get(&key) {
                if !plan.configuration_barrier
                    && !plan.allows_write(ResourceKey::Binding(key.0, key.1))
                    && !plan.allows_write(ResourceKey::BindingDirectory(key.0))
                {
                    return Err(fault("unplanned binding delta"));
                }
                writes.insert(ResourceKey::Binding(key.0, key.1));
            }
        }
        if !Arc::ptr_eq(&before.catalog, &after.catalog)
            && *before.catalog != *after.catalog
            && !plan.configuration_barrier
        {
            return Err(fault("unplanned catalog delta"));
        }
        let mut indices: BTreeSet<_> = plan
            .resources
            .keys()
            .chain(writes.iter())
            .filter(|k| **k != ResourceKey::ConfigEpoch)
            .map(|k| self.shard(*k))
            .collect();
        if plan.configuration_barrier {
            indices.extend(0..self.shards.len());
        }
        for key in &writes {
            if let ResourceKey::Binding(d, k) = *key {
                for id in before
                    .bound_state_bindings
                    .get(&(d, k))
                    .into_iter()
                    .chain(after.bound_state_bindings.get(&(d, k)))
                {
                    indices.insert(self.shard(ResourceKey::Object(*id)));
                }
            }
        }
        let began = Instant::now();
        let mut guards: Vec<_> = indices
            .into_iter()
            .map(|id| Ok((id, self.lock_shard(id)?)))
            .collect::<Result<_, ChainError>>()?;
        let wait = began.elapsed().as_nanos() as u64;
        let mut coin_guard = if plan.configuration_barrier {
            Some(lock(&self.coin_state)?)
        } else {
            None
        };
        let before_coin = CoinLedgerState::from_ledger(&before);
        let after_coin = CoinLedgerState::from_ledger(&after);
        if let Some(state) = coin_guard.as_ref() {
            if **state != before_coin {
                return Err(fault("Coin state changed during execution"));
            }
        } else if before_coin != after_coin {
            return Err(fault("unplanned Coin state delta"));
        }
        // Recheck all read records before installing anything.
        for (id, object) in &before.objects {
            let shard = &guards
                .iter()
                .find(|(i, _)| *i == self.shard(ResourceKey::Object(*id)))
                .ok_or_else(|| fault("unplanned read"))?
                .1;
            if shard.objects.get(id).map(Arc::as_ref) != Some(object) {
                return Err(fault("logical object lease changed during execution"));
            }
        }
        for (id, gas) in &before.gas_objects {
            if let Some((_, shard)) = guards
                .iter()
                .find(|(i, _)| *i == self.shard(ResourceKey::Gas(*id)))
            {
                if shard.gas.get(id) != Some(gas) {
                    return Err(fault("logical Gas lease changed during execution"));
                }
            }
        }
        for (key, id) in &before.bound_state_bindings {
            let shard = &guards
                .iter()
                .find(|(i, _)| *i == self.shard(ResourceKey::Binding(key.0, key.1)))
                .ok_or_else(|| fault("unplanned binding read"))?
                .1;
            if shard.bindings.get(key) != Some(id) {
                return Err(fault("logical binding lease changed during execution"));
            }
        }
        for key in plan.resources.keys().chain(writes.iter()) {
            if *key == ResourceKey::ConfigEpoch || matches!(key, ResourceKey::BindingDirectory(_)) {
                continue;
            }
            let shard = &guards
                .iter()
                .find(|(i, _)| *i == self.shard(*key))
                .ok_or_else(|| fault("unplanned record"))?
                .1;
            let same = match *key {
                ResourceKey::Object(id) => {
                    shard.objects.get(&id).map(Arc::as_ref) == before.objects.get(&id)
                }
                ResourceKey::Gas(id) => shard.gas.get(&id) == before.gas_objects.get(&id),
                ResourceKey::Binding(d, k) => {
                    shard.bindings.get(&(d, k)) == before.bound_state_bindings.get(&(d, k))
                }
                _ => true,
            };
            if !same {
                return Err(fault(
                    "reserved record or absent slot changed before atomic installation",
                ));
            }
        }
        #[cfg(test)]
        if let Some(barrier) = &self.install_barrier {
            barrier.wait();
        }
        // All fallible validation precedes these bounded map updates. Allocation failure
        // or poisoning is fatal to the run, never converted to a business rejection.
        for key in writes {
            let index = self.shard(key);
            match key {
                ResourceKey::Object(id) => {
                    let shard = &mut guards.iter_mut().find(|(i, _)| *i == index).unwrap().1;
                    if let Some(object) = after.objects.get(&id) {
                        shard.objects.insert(id, Arc::new(object.clone()));
                    } else {
                        shard.objects.remove(&id);
                    }
                }
                ResourceKey::Gas(id) => {
                    let shard = &mut guards.iter_mut().find(|(i, _)| *i == index).unwrap().1;
                    if let Some(gas) = after.gas_objects.get(&id) {
                        shard.gas.insert(id, gas.clone());
                    } else {
                        shard.gas.remove(&id);
                    }
                }
                ResourceKey::Binding(d, k) => {
                    let binding = (d, k);
                    if let Some(old) = before.bound_state_bindings.get(&binding) {
                        let shard = &mut guards
                            .iter_mut()
                            .find(|(i, _)| *i == self.shard(ResourceKey::Object(*old)))
                            .unwrap()
                            .1;
                        if let Some(keys) = shard.reverse.get_mut(old) {
                            keys.remove(&binding);
                            if keys.is_empty() {
                                shard.reverse.remove(old);
                            }
                        }
                    }
                    if let Some(new) = after.bound_state_bindings.get(&binding) {
                        guards
                            .iter_mut()
                            .find(|(i, _)| *i == self.shard(ResourceKey::Object(*new)))
                            .unwrap()
                            .1
                            .reverse
                            .entry(*new)
                            .or_default()
                            .insert(binding);
                    }
                    let shard = &mut guards.iter_mut().find(|(i, _)| *i == index).unwrap().1;
                    if let Some(id) = after.bound_state_bindings.get(&binding) {
                        shard.bindings.insert(binding, *id);
                    } else {
                        shard.bindings.remove(&binding);
                    }
                }
                _ => unreachable!(),
            }
        }
        if let Some(state) = coin_guard.as_mut() {
            **state = after_coin;
        }
        if plan.configuration_barrier {
            *self
                .catalog
                .write()
                .map_err(|_| fault("catalog poisoned"))? = after.catalog;
        }
        Ok(wait)
    }

    /// Caller must reach a quiescent boundary; lock ordering matches CREATE commits.
    pub fn snapshot(&self) -> Result<LedgerSnapshot, ChainError> {
        let allocator = lock(&self.allocator)?;
        let guards = self
            .shards
            .iter()
            .map(lock)
            .collect::<Result<Vec<_>, _>>()?;
        let mut ledger = self.catalog_view()?;
        ledger.next_object_id = *allocator;
        ledger.next_gas_handle = *lock(&self.gas_handle)?;
        for shard in guards {
            ledger
                .objects
                .extend(shard.objects.iter().map(|(k, v)| (*k, (**v).clone())));
            ledger.gas_objects.extend(shard.gas.clone());
            ledger.bound_state_bindings.extend(shard.bindings.clone());
        }
        lock(&self.coin_state)?.install(&mut ledger);
        Ok(ledger.snapshot().with_runner_context(
            self.context.runner_block_height().unwrap_or(0),
            self.context.runner_environment().unwrap_or((0, 0, 0)),
            self.context.runner_epoch_history().clone(),
            self.context.runner_epoch_system_invocations().clone(),
            self.context.runner_suite4_kernel_config().cloned(),
            self.context
                .runner_runtime_suite_id()
                .unwrap_or(txplane_abi::suite::stable_v1::SUITE_ID),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{FeeTerms, LedgerOperation, ObjectImport, ObjectMaterial, OwnerIdentity};

    #[test]
    fn native_coin_views_keep_global_state_and_settle_fees_atomically() {
        use txplane_abi::suite::stable_v1::coin::{METADATA_TYPE, TX_COIN_TYPE};
        let mut initial = MemoryLedger::new();
        let coins = initial
            .initialize_native_coin(
                0,
                super::super::ledger::NativeCoinGenesis {
                    decimals: 6,
                    symbol: b"TX".to_vec(),
                    name: b"Tx".to_vec(),
                    description: vec![],
                    allocations: vec![(42, 600)],
                    storage_price_per_byte: 0,
                },
            )
            .unwrap();
        initial.deposit_coin_to_gas(42, 1, coins[0], 0, 90).unwrap();
        initial
            .register_fee_terms(FeeTerms {
                id: 1,
                gas_price: 1,
                fee_asset: TX_COIN_TYPE,
            })
            .unwrap();
        let metadata = initial
            .objects
            .values()
            .find(|o| o.object_type_id == METADATA_TYPE)
            .unwrap();
        let uid: [u8; 32] = metadata.data[..32].try_into().unwrap();
        let metadata_id = metadata.id;
        let ledger = ParallelLedger::new(initial.snapshot(), 4).unwrap();
        let tx = Transaction {
            id: 2,
            caller: 42,
            resource_limit: 50,
            gas_payment: None,
            payload: TransactionPayload::Invoke {
                entry_contract: 999,
                contract_dependencies: vec![],
                arguments: vec![],
                object_inputs: vec![],
            },
        };
        let mut plan = ledger.resource_plan(&tx).unwrap();
        assert!(plan.configuration_barrier);
        assert!(plan.allows_write(ResourceKey::ConfigEpoch));
        plan.reserve(ResourceKey::Gas(90), LeaseMode::Write);
        let before = ledger.read_view(&plan).unwrap().0.ledger;
        assert_eq!(before.native_coin, initial.native_coin);
        assert_eq!(before.coin_object_by_uid(&uid).unwrap().id, metadata_id);
        let mut after = before.clone();
        after
            .lock_gas_object(90, 42, 50, 1, before.gas_object(90).unwrap().version)
            .unwrap();
        let fee = after.fee_settlement(90, 1, 3).unwrap();
        after.commit_materials(&[], &[], Some(&fee)).unwrap();
        ledger
            .apply(ParallelLedger::stage(before, after), &plan)
            .unwrap();
        let mut restored = MemoryLedger::new();
        restored.restore(&ledger.snapshot().unwrap());
        assert_eq!(restored.native_coin_economy().unwrap().fee_pool, 3);
        assert_eq!(restored.gas_object(90).unwrap().balance, 597);
        assert_eq!(restored.coin_object_by_uid(&uid).unwrap().id, metadata_id);
        restored.validate_native_conservation().unwrap();
    }

    #[test]
    fn monetary_state_cannot_escape_an_ordinary_resource_plan() {
        let ledger = ParallelLedger::new(initial().snapshot(), 4).unwrap();
        let plan = plan(7);
        let before = ledger.read_view(&plan).unwrap().0.ledger;
        let mut after = before.clone();
        after.coin_registered = true;
        let snapshot = ledger.snapshot().unwrap();
        assert!(
            ledger
                .apply(ParallelLedger::stage(before, after), &plan)
                .is_err()
        );
        assert_eq!(ledger.snapshot().unwrap(), snapshot);
    }

    fn initial() -> MemoryLedger {
        let mut ledger = MemoryLedger::new();
        for id in [7, 8] {
            ledger
                .put_genesis_object(LedgerObject {
                    id,
                    version: 0,
                    owner: OwnerIdentity::Account(42),
                    object_type_id: 0,
                    data: vec![0],
                })
                .unwrap();
        }
        ledger
            .register_fee_terms(FeeTerms {
                id: 1,
                gas_price: 1,
                fee_asset: 1,
            })
            .unwrap();
        ledger
            .put_gas_object(GasObject {
                id: 90,
                version: 0,
                owner: 42,
                balance: 100,
                object_type_id: 0,
            })
            .unwrap();
        ledger
    }
    fn plan(id: u64) -> ResourcePlan {
        let mut p = ResourcePlan::default();
        p.reserve(ResourceKey::Object(id), LeaseMode::Write);
        p
    }
    #[test]
    fn deleting_or_transferring_a_bound_object_removes_both_indexes_atomically() {
        use crate::abi::{ObjectTransferPolicy, ObjectType, OwnershipMaterial, OwnershipRecipient};
        for delete in [false, true] {
            let mut initial = initial();
            initial
                .register_object_type(ObjectType {
                    id: 7,
                    layout_ref: 9,
                    max_logical_length: 32,
                    transfer_policy: ObjectTransferPolicy {
                        transferable: true,
                        allowed_recipient_kinds: vec![OwnerKind::Address],
                        ..Default::default()
                    },
                })
                .unwrap();
            let object = initial.objects.get_mut(&7).unwrap();
            object.owner = OwnerIdentity::Contract(99);
            object.object_type_id = 7;
            initial.bound_state_bindings.insert((99, 1), 7);
            let ledger = ParallelLedger::new(initial.snapshot(), 64).unwrap();
            let mut p = plan(7);
            p.reserve(ResourceKey::Binding(99, 1), LeaseMode::Write);
            p.reserve(ResourceKey::BindingDirectory(99), LeaseMode::Write);
            p.reserve(ResourceKey::Gas(90), LeaseMode::Write);
            let before = ledger.read_view(&p).unwrap().0.ledger;
            let mut after = before.clone();
            after.lock_gas_object(90, 42, 100, 1, 0).unwrap();
            let fee = after.fee_settlement(90, 1, 3).unwrap();
            let import = ObjectImport {
                host_object_handle: 0,
                ledger_object_id: 7,
                input_version: 0,
                page_span_handle: 1,
                object_type_id: 7,
                object_layout_ref: 9,
                logical_length: 1,
            };
            let material = ObjectMaterial {
                object_id: 0,
                operation: if delete {
                    LedgerOperation::Delete
                } else {
                    LedgerOperation::Update
                },
                object_type_id: None,
                logical_length: if delete { 0 } else { 1 },
                data: if delete { vec![] } else { vec![0] },
                ownership: if delete {
                    None
                } else {
                    Some(OwnershipMaterial {
                        source_grant_id: 1,
                        source_frame_id: 1,
                        source_contract_handle: None,
                        source_grant_status: None,
                        bound_state_key: 0,
                        recipient: OwnershipRecipient::Encoded(
                            crate::abi::account_address_v1(42).to_vec(),
                        ),
                    })
                },
                write_epochs: vec![],
            };
            after
                .commit_materials(&[import], &[material], Some(&fee))
                .unwrap();
            ledger
                .apply(ParallelLedger::stage(before, after.clone()), &p)
                .unwrap();
            let snapshot = ledger.snapshot().unwrap();
            assert!(snapshot.bound_state_bindings.is_empty());
            assert!(
                !lock(&ledger.shards[ledger.shard(ResourceKey::Object(7))])
                    .unwrap()
                    .reverse
                    .contains_key(&7)
            );
            assert_eq!(snapshot.gas_objects[&90].balance, 97);
            assert_eq!(snapshot.objects.get(&7), after.objects.get(&7));
            assert!(snapshot.locked_gas_objects.is_empty());
        }
    }
    #[test]
    fn independent_shard_installations_overlap_while_both_hold_storage_locks() {
        let mut ledger = ParallelLedger::new(initial().snapshot(), 64).unwrap();
        assert_ne!(
            ledger.shard(ResourceKey::Object(7)),
            ledger.shard(ResourceKey::Object(8))
        );
        ledger.install_barrier = Some(Arc::new(std::sync::Barrier::new(2)));
        std::thread::scope(|scope| {
            for id in [7, 8] {
                let ledger = &ledger;
                scope.spawn(move || {
                    let p = plan(id);
                    let view = ledger.read_view(&p).unwrap().0;
                    assert_eq!(
                        super::super::host_backend::LedgerRead::object(&view, id)
                            .unwrap()
                            .id,
                        id
                    );
                    assert!(
                        super::super::host_backend::LedgerRead::object(&view, 15 - id).is_err()
                    );
                    let before = view.ledger;
                    let mut after = before.clone();
                    after.objects.get_mut(&id).unwrap().data = vec![1];
                    after.objects.get_mut(&id).unwrap().version += 1;
                    ledger
                        .apply(ParallelLedger::stage(before, after), &p)
                        .unwrap();
                });
            }
        });
        let state = ledger.snapshot().unwrap();
        assert_eq!(state.objects[&7].version, 1);
        assert_eq!(state.objects[&8].version, 1);
    }
    #[test]
    fn final_gas_validation_failure_never_installs_earlier_object_changes() {
        let ledger = ParallelLedger::new(initial().snapshot(), 64).unwrap();
        let original = ledger.snapshot().unwrap();
        let mut p = plan(7);
        p.reserve(ResourceKey::Object(8), LeaseMode::Write);
        p.reserve(ResourceKey::Gas(90), LeaseMode::Write);
        let before = ledger.read_view(&p).unwrap().0.ledger;
        let mut after = before.clone();
        let gas = after.lock_gas_object(90, 42, 100, 1, 0).unwrap();
        let mut fee = after.fee_settlement(gas.gas_object_id, 1, 1).unwrap();
        fee.fee_amount = 101;
        let imports: Vec<_> = [7, 8]
            .into_iter()
            .enumerate()
            .map(|(i, id)| ObjectImport {
                host_object_handle: i as u32,
                ledger_object_id: id,
                input_version: 0,
                page_span_handle: i as u32 + 1,
                object_type_id: 0,
                object_layout_ref: 0,
                logical_length: 1,
            })
            .collect();
        let materials: Vec<_> = (0..2)
            .map(|id| ObjectMaterial {
                object_id: id,
                operation: LedgerOperation::Update,
                object_type_id: None,
                logical_length: 1,
                data: vec![3],
                ownership: None,
                write_epochs: vec![],
            })
            .collect();
        assert!(
            after
                .commit_materials(&imports, &materials, Some(&fee))
                .is_err()
        );
        after.unlock_gas_object(90);
        ledger
            .apply(ParallelLedger::stage(before, after), &p)
            .unwrap();
        assert!(original.durable_eq(&ledger.snapshot().unwrap()));
    }
    #[test]
    fn missing_reservation_or_changed_last_record_fails_before_installing_anything() {
        let ledger = ParallelLedger::new(initial().snapshot(), 64).unwrap();
        let mut p = plan(7);
        p.reserve(ResourceKey::Object(8), LeaseMode::Write);
        p.reserve(ResourceKey::Gas(90), LeaseMode::Write);
        let before = ledger.read_view(&p).unwrap().0.ledger;
        let mut after = before.clone();
        after.objects.get_mut(&7).unwrap().version = 1;
        after.objects.get_mut(&8).unwrap().version = 1;
        after.gas_objects.get_mut(&90).unwrap().version = 1;
        let mut missing = p.clone();
        missing.resources.remove(&ResourceKey::Gas(90));
        assert!(
            ledger
                .apply(
                    ParallelLedger::stage(before.clone(), after.clone()),
                    &missing
                )
                .is_err()
        );
        let gas_shard = ledger.shard(ResourceKey::Gas(90));
        lock(&ledger.shards[gas_shard])
            .unwrap()
            .gas
            .get_mut(&90)
            .unwrap()
            .version = 5;
        let unchanged = ledger.snapshot().unwrap();
        assert!(
            ledger
                .apply(ParallelLedger::stage(before, after), &p)
                .is_err()
        );
        assert!(unchanged.durable_eq(&ledger.snapshot().unwrap()));
    }
    #[test]
    fn occupied_empty_slot_and_create_collision_are_not_overwritten() {
        let ledger = ParallelLedger::new(initial().snapshot(), 64).unwrap();
        let mut p = ResourcePlan::default();
        p.reserve(ResourceKey::Binding(1, 1), LeaseMode::Write);
        let before = ledger.read_view(&p).unwrap().0.ledger;
        let mut after = before.clone();
        after.bound_state_bindings.insert((1, 1), 7);
        lock(&ledger.shards[ledger.shard(ResourceKey::Binding(1, 1))])
            .unwrap()
            .bindings
            .insert((1, 1), 8);
        assert!(
            ledger
                .apply(ParallelLedger::stage(before, after), &p)
                .is_err()
        );
        let mut p = ResourcePlan::default();
        p.may_create = true;
        let before = ledger.read_view(&p).unwrap().0.ledger;
        let mut after = before.clone();
        after.objects.insert(7, initial().objects[&7].clone());
        assert!(
            ledger
                .apply(ParallelLedger::stage(before, after), &p)
                .is_err()
        );
    }
}
