//! Memoize only the Coin-enabled predicate, never transaction authority.

use std::cell::{Cell, RefCell};

use crate::abi::KernelConfigSnapshot;

#[cfg(test)]
const MAX_RETAINED_BYTES: usize = 64 * 1024; // Independent baseline golden.

fn retained_bytes(snapshot: &KernelConfigSnapshot) -> Option<usize> {
    let metadata = std::mem::size_of::<crate::abi::PersistentObjectSnapshot>()
        .checked_mul(snapshot.referenced_objects.len())?;
    let fixed = std::mem::size_of::<KernelConfigSnapshot>()
        .checked_add(snapshot.encoded.len())?
        .checked_add(metadata)?;
    snapshot
        .referenced_objects
        .iter()
        .try_fold(fixed, |bytes, object| bytes.checked_add(object.data.len()))
}

#[derive(Default)]
struct CoinConfigMemo {
    entry: Option<(KernelConfigSnapshot, bool, usize)>,
}

impl CoinConfigMemo {
    fn get_or_compute(
        &mut self,
        snapshot: &KernelConfigSnapshot,
        budget: usize,
        compute: impl FnOnce(&KernelConfigSnapshot) -> bool,
    ) -> (bool, bool) {
        // Check the current caller budget before a hit; another runner on the
        // same thread may have retained a larger snapshot.
        if let Some((cached, enabled, retained)) = &self.entry {
            if *retained <= budget && cached == snapshot {
                return (*enabled, true);
            }
        }
        let Some(bytes) = retained_bytes(snapshot).filter(|bytes| *bytes <= budget) else {
            self.entry = None;
            return (compute(snapshot), false);
        };

        let enabled = compute(snapshot);
        // Public snapshots can be independently decoded or mutated. Compare
        // their complete contents, including referenced bytes, rather than
        // treating ledger IDs or versions as a globally unique cache key.
        self.entry = Some((snapshot.clone(), enabled, bytes));
        (enabled, false)
    }
}

thread_local! {
    // Retain at most one snapshot within the current runner's frozen budget.
    // A changed block, configuration, or restored snapshot is a normal miss.
    static MEMO_BUDGET: Cell<usize> = const { Cell::new(0) };
    static COIN_CONFIG: RefCell<CoinConfigMemo> = const {
        RefCell::new(CoinConfigMemo { entry: None })
    };
}

/// Scope a runner's frozen budget to one prepare/commit operation. Restoration is
/// panic-safe; nested operations and different runners cannot replace defaults.
pub(super) struct MemoBudgetGuard(usize);
impl Drop for MemoBudgetGuard {
    fn drop(&mut self) {
        MEMO_BUDGET.set(self.0);
    }
}
pub(super) fn with_budget(bytes: usize) -> MemoBudgetGuard {
    COIN_CONFIG.with(|cache| {
        let mut memo = cache.borrow_mut();
        if memo
            .entry
            .as_ref()
            .is_some_and(|(_, _, retained)| *retained > bytes)
        {
            memo.entry = None;
        }
    });
    MemoBudgetGuard(MEMO_BUDGET.replace(bytes))
}

/// Returns the decision and whether its exact frozen input was already cached.
pub(super) fn enabled(snapshot: &KernelConfigSnapshot) -> (bool, bool) {
    COIN_CONFIG.with(|cache| {
        cache.borrow_mut().get_or_compute(
            snapshot,
            MEMO_BUDGET.get(),
            super::ledger::coin_service_enabled_uncached,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    use crate::abi::PersistentObjectSnapshot;
    use txplane_abi::suite::stable_v1::{
        artifact::{ArtifactRefV1, KernelReleaseRefV1, ModuleRefV1},
        coin,
        execution_profile::{OBJECT_DELETE_OWNER, ObjectTypeRuntimeEntryV1},
        kernel_config::{
            ConfigTableRefV1, CoreServiceBindingV1, FunctionKCallBindingV1,
            FunctionModuleActivationV1, KernelDomainConfigV2,
        },
    };

    #[derive(Clone, Copy)]
    enum Binding {
        None,
        Core,
        Function,
    }

    fn snapshot(binding: Binding) -> KernelConfigSnapshot {
        let mut header = KernelDomainConfigV2 {
            total_size: KernelDomainConfigV2::BYTE_LEN as u32,
            base_kernel_release_ref: KernelReleaseRefV1::new(20, 1),
            cost_schedule_ref: ArtifactRefV1::new(30, 0),
            resource_limits_ref: ArtifactRefV1::new(31, 0),
            object_type_directory_ref: ArtifactRefV1::new(32, 0),
            ..Default::default()
        };
        let mut tables: [Vec<u8>; 9] = std::array::from_fn(|_| Vec::new());
        let kcall_id = coin::basic::Service::Split as u32;
        match binding {
            Binding::None => {}
            Binding::Core => {
                tables[8] = CoreServiceBindingV1::new(kcall_id).to_le_bytes().to_vec();
                header.core_services = ConfigTableRefV1::new(
                    header.total_size,
                    1,
                    1,
                    CoreServiceBindingV1::BYTE_LEN as u32,
                );
                header.total_size += tables[8].len() as u32;
            }
            Binding::Function => {
                tables[2] = FunctionModuleActivationV1 {
                    module_ref: ModuleRefV1::new(21, 1),
                    kcall_first: 0,
                    kcall_count: 1,
                }
                .to_le_bytes()
                .to_vec();
                header.function_modules = ConfigTableRefV1::new(
                    header.total_size,
                    1,
                    1,
                    FunctionModuleActivationV1::BYTE_LEN as u32,
                );
                header.total_size += tables[2].len() as u32;
                tables[3] = FunctionKCallBindingV1 {
                    kcall_id,
                    handler_export_id: 1,
                }
                .to_le_bytes()
                .to_vec();
                header.function_kcalls = ConfigTableRefV1::new(
                    header.total_size,
                    1,
                    1,
                    FunctionKCallBindingV1::BYTE_LEN as u32,
                );
                header.total_size += tables[3].len() as u32;
            }
        }
        let mut encoded = vec![0; header.total_size as usize];
        header
            .encode_fixed(
                &mut encoded,
                std::array::from_fn(|index| tables[index].as_slice()),
            )
            .expect("valid Coin config fixture");
        let data = [
            coin::TX_COIN_TYPE,
            coin::TREASURY_TYPE,
            coin::METADATA_TYPE,
            coin::CURRENCY_REGISTRY_TYPE,
        ]
        .into_iter()
        .flat_map(|object_type_id| {
            ObjectTypeRuntimeEntryV1 {
                object_type_id,
                object_layout_ref: 1,
                owner_access_rights: 3,
                transfer_flags: 0,
                delete_policy: OBJECT_DELETE_OWNER,
                effect_projection: 0,
                max_logical_length: 4096,
                capacity_length: 4096,
            }
            .to_le_bytes()
        })
        .collect();
        KernelConfigSnapshot {
            object_id: 40,
            object_version: 0,
            block_height: 0,
            encoded,
            referenced_objects: vec![PersistentObjectSnapshot {
                object_id: 32,
                object_version: 0,
                object_type_id: 7,
                data,
            }],
        }
    }

    #[test]
    fn equal_allocations_reuse_both_enabled_and_disabled_decisions() {
        for binding in [Binding::None, Binding::Core, Binding::Function] {
            let _budget = with_budget(MAX_RETAINED_BYTES);
            let original = snapshot(binding);
            let expected = !matches!(binding, Binding::None);
            let calls = Cell::new(0);
            let compute = |input: &KernelConfigSnapshot| {
                calls.set(calls.get() + 1);
                super::super::ledger::coin_service_enabled_uncached(input)
            };
            let mut cache = CoinConfigMemo::default();
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, compute),
                (expected, false)
            );
            assert_eq!(
                cache.get_or_compute(&original.clone(), MAX_RETAINED_BYTES, compute),
                (expected, true)
            );
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn every_snapshot_field_participates_in_cache_identity() {
        let _budget = with_budget(MAX_RETAINED_BYTES);
        let original = snapshot(Binding::Core);
        let mut variants = Vec::new();
        let mut changed = original.clone();
        changed.object_id += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.object_version += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.block_height += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.encoded[0] ^= 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.referenced_objects[0].object_id += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.referenced_objects[0].object_version += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.referenced_objects[0].object_type_id += 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed.referenced_objects[0].data[0] ^= 1;
        variants.push(changed);

        for changed in variants {
            let mut cache = CoinConfigMemo::default();
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, |_| true),
                (true, false)
            );
            let calls = Cell::new(0);
            assert_eq!(
                cache.get_or_compute(&changed, MAX_RETAINED_BYTES, |_| {
                    calls.set(calls.get() + 1);
                    false
                }),
                (false, false)
            );
            assert_eq!(calls.get(), 1);
            assert_eq!(
                cache.get_or_compute(&changed.clone(), MAX_RETAINED_BYTES, |_| panic!(
                    "cache miss"
                )),
                (false, true)
            );
            // A restore is another miss after the single entry was replaced.
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, |_| true),
                (true, false)
            );
        }
    }

    #[test]
    fn warmed_enabled_decision_cannot_hide_invalid_or_disabled_inputs() {
        let _budget = with_budget(MAX_RETAINED_BYTES);
        let original = snapshot(Binding::Core);
        let mut invalid = vec![snapshot(Binding::None)];
        let mut malformed = original.clone();
        malformed.encoded[0] ^= 1;
        invalid.push(malformed);
        let mut nonzero_padding = original.clone();
        let mut header = KernelDomainConfigV2::decode_and_validate(&original.encoded).unwrap();
        header.total_size += 4;
        nonzero_padding
            .encoded
            .resize(header.total_size as usize, 0);
        nonzero_padding.encoded[..KernelDomainConfigV2::BYTE_LEN]
            .copy_from_slice(&header.to_le_bytes());
        *nonzero_padding.encoded.last_mut().unwrap() = 1;
        assert!(KernelDomainConfigV2::decode_and_validate(&nonzero_padding.encoded).is_err());
        invalid.push(nonzero_padding);
        let mut invalid_range = original.clone();
        let mut header = KernelDomainConfigV2::decode_and_validate(&original.encoded).unwrap();
        header.core_services.offset = header.total_size;
        invalid_range.encoded[..KernelDomainConfigV2::BYTE_LEN]
            .copy_from_slice(&header.to_le_bytes());
        assert!(KernelDomainConfigV2::decode_and_validate(&invalid_range.encoded).is_err());
        invalid.push(invalid_range);
        let mut truncated = original.clone();
        truncated.encoded.pop();
        assert!(KernelDomainConfigV2::decode_and_validate(&truncated.encoded).is_err());
        invalid.push(truncated);
        let mut missing_directory = original.clone();
        missing_directory.referenced_objects.clear();
        invalid.push(missing_directory);
        let mut partial_row = original.clone();
        partial_row.referenced_objects[0].data.pop();
        invalid.push(partial_row);
        for index in 0..4 {
            let mut missing_type = original.clone();
            let offset = index * ObjectTypeRuntimeEntryV1::BYTE_LEN;
            // Keep identity and length identical while removing one required type.
            missing_type.referenced_objects[0].data[offset..offset + 4]
                .copy_from_slice(&0u32.to_le_bytes());
            invalid.push(missing_type);
        }

        let compute = super::super::ledger::coin_service_enabled_uncached;
        let mut cache = CoinConfigMemo::default();
        for changed in invalid {
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, compute),
                (true, false)
            );
            assert_eq!(
                cache.get_or_compute(&changed, MAX_RETAINED_BYTES, compute),
                (false, false)
            );
            assert_eq!(
                cache.get_or_compute(&changed.clone(), MAX_RETAINED_BYTES, compute),
                (false, true)
            );
        }
        assert_eq!(
            cache.get_or_compute(&original, MAX_RETAINED_BYTES, compute),
            (true, false)
        );
    }

    #[test]
    fn oversized_inputs_keep_original_decision_without_retaining_a_snapshot() {
        let _budget = with_budget(MAX_RETAINED_BYTES);
        let original = snapshot(Binding::Core);
        let mut large_config = original.clone();
        large_config.encoded.resize(MAX_RETAINED_BYTES + 1, 0);
        let mut large_directory = original.clone();
        large_directory.referenced_objects[0]
            .data
            .resize(MAX_RETAINED_BYTES, 0);
        // Repeated references with empty payloads test the metadata accounting.
        let mut large_metadata = original.clone();
        let mut empty_object = original.referenced_objects[0].clone();
        empty_object.data.clear();
        large_metadata.referenced_objects =
            vec![
                empty_object;
                MAX_RETAINED_BYTES / std::mem::size_of::<PersistentObjectSnapshot>() + 1
            ];

        let uncached = super::super::ledger::coin_service_enabled_uncached;
        assert!(uncached(&large_directory));
        for oversized in [large_config, large_directory, large_metadata] {
            assert!(retained_bytes(&oversized).unwrap() > MAX_RETAINED_BYTES);
            let expected = uncached(&oversized);
            let mut cache = CoinConfigMemo::default();
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, uncached),
                (true, false)
            );
            let calls = Cell::new(0);
            for _ in 0..2 {
                assert_eq!(
                    cache.get_or_compute(&oversized, MAX_RETAINED_BYTES, |input| {
                        calls.set(calls.get() + 1);
                        uncached(input)
                    }),
                    (expected, false)
                );
                assert!(cache.entry.is_none());
            }
            assert_eq!(calls.get(), 2);
            assert_eq!(
                cache.get_or_compute(&original, MAX_RETAINED_BYTES, uncached),
                (true, false)
            );
        }
    }

    #[test]
    fn production_cache_uses_exact_snapshot_and_is_separate_per_thread() {
        COIN_CONFIG.with(|cache| *cache.borrow_mut() = CoinConfigMemo::default());
        let _budget = with_budget(MAX_RETAINED_BYTES);
        let original = snapshot(Binding::Core);
        assert_eq!(enabled(&original), (true, false));
        assert_eq!(enabled(&original.clone()), (true, true));
        let worker_snapshot = original.clone();
        std::thread::spawn(move || {
            let _budget = with_budget(MAX_RETAINED_BYTES);
            assert_eq!(enabled(&worker_snapshot), (true, false));
            assert_eq!(enabled(&worker_snapshot), (true, true));
        })
        .join()
        .unwrap();
        assert_eq!(enabled(&original), (true, true));
        COIN_CONFIG.with(|cache| *cache.borrow_mut() = CoinConfigMemo::default());
    }

    #[test]
    fn lower_budget_on_same_thread_cannot_hit_an_oversized_retained_entry() {
        COIN_CONFIG.with(|cache| *cache.borrow_mut() = CoinConfigMemo::default());
        let original = snapshot(Binding::Core);
        let _large = with_budget(MAX_RETAINED_BYTES);
        assert_eq!(enabled(&original), (true, false));
        assert_eq!(enabled(&original), (true, true));
        {
            let _disabled = with_budget(0);
            assert_eq!(enabled(&original), (true, false));
            assert_eq!(enabled(&original), (true, false));
        }
        assert_eq!(enabled(&original), (true, false));
        assert_eq!(enabled(&original), (true, true));
    }

    #[test]
    fn different_runners_apply_frozen_memo_budgets_even_on_early_rejection() {
        use super::super::runtime_config::FrozenRuntimeConfig;
        use crate::{RunnerConfig, TransactionRunner};
        let runtime = FrozenRuntimeConfig::project().unwrap().clone();
        let mut disabled = runtime.cache().clone();
        disabled.coin_config_memo_bytes = 0;
        let mut large = TransactionRunner::new_with_runtime(
            crate::vm::VmRouter::new(),
            RunnerConfig::default(),
            runtime.clone(),
        )
        .unwrap();
        let mut small = TransactionRunner::new_with_runtime(
            crate::vm::VmRouter::new(),
            RunnerConfig::default(),
            runtime.with_cache(disabled).unwrap(),
        )
        .unwrap();
        let original = snapshot(Binding::Core);
        let _outer = with_budget(MAX_RETAINED_BYTES);
        COIN_CONFIG.with(|cache| *cache.borrow_mut() = CoinConfigMemo::default());
        assert_eq!(enabled(&original), (true, false));
        for (id, runner, retained) in [(101, &mut large, true), (102, &mut small, false)] {
            let tx = crate::sdk::TransactionBuilder::new(id, 999)
                .caller(42)
                .encode()
                .unwrap();
            runner.submit_transaction(&tx).unwrap();
            assert!(matches!(
                runner.run_next().unwrap().status,
                crate::abi::ReceiptStatus::Rejected(_)
            ));
            assert_eq!(
                COIN_CONFIG.with(|cache| cache.borrow().entry.is_some()),
                retained
            );
            assert_eq!(
                MEMO_BUDGET.get(),
                MAX_RETAINED_BYTES,
                "caller budget restored"
            );
        }
        assert_eq!(enabled(&original), (true, false));
    }
}
