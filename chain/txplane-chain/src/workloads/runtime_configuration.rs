//! One validated runtime projection per frontend invocation, outside service clocks.
use crate::chain::runtime_config::FrozenRuntimeConfig;
use serde_json::{Value, json};
use std::{cell::RefCell, ffi::OsString, marker::PhantomData, path::Path, rc::Rc};

pub(super) const SCHEMA: &str = "txplane.runtime-configuration.v1";

struct Binding {
    config: FrozenRuntimeConfig,
    metadata: Value,
}

impl Binding {
    fn new(config: FrozenRuntimeConfig, hash: &str) -> Result<Self, super::DynError> {
        let value = serde_json::to_value(&config)?;
        Ok(Self {
            config,
            metadata: json!({
                "schema": SCHEMA,
                "manifest_sha256": hash,
                "execution_identity": value["execution_identity"],
                "chain": value["chain"],
            }),
        })
    }
}

thread_local! {
    // The outer Option distinguishes no active frontend from a legacy frontend
    // that has no explicit manifest. Never retain a previous frontend's settings.
    static ACTIVE: RefCell<Option<Option<Binding>>> = const { RefCell::new(None) };
}

#[must_use = "retain the runtime selection for the entire frontend invocation"]
pub(super) struct Selection {
    // A frontend scope may only be dropped on the thread that installed it.
    _thread_bound: PhantomData<Rc<()>>,
}

impl Selection {
    pub(super) fn from_environment() -> Result<Self, super::DynError> {
        Self::from_environment_values(
            std::env::var_os("TXPLANE_RUNTIME_MANIFEST"),
            std::env::var_os("TXPLANE_RUNTIME_MANIFEST_SHA256"),
        )
    }

    fn from_environment_values(
        path: Option<OsString>,
        hash: Option<OsString>,
    ) -> Result<Self, super::DynError> {
        let binding = match (path, hash) {
            (None, None) => None,
            (Some(path), Some(hash)) => {
                let hash = hash
                    .to_str()
                    .ok_or("runtime manifest SHA256 must be UTF-8")?;
                let config = FrozenRuntimeConfig::from_manifest(Path::new(&path), hash)?;
                Some(Binding::new(config, hash)?)
            }
            _ => return Err("runtime manifest path and SHA256 must be provided together".into()),
        };
        Self::enter(binding)
    }

    fn enter(binding: Option<Binding>) -> Result<Self, super::DynError> {
        ACTIVE.with(|active| {
            let mut active = active.borrow_mut();
            if active.is_some() {
                return Err("nested runtime configuration selection".into());
            }
            *active = Some(binding);
            Ok(Self {
                _thread_bound: PhantomData,
            })
        })
    }
}

impl Drop for Selection {
    fn drop(&mut self) {
        ACTIVE.with(|active| *active.borrow_mut() = None);
    }
}

/// Pass the selected frozen value explicitly into every runner created by this
/// frontend. Compatibility entry points without a manifest retain project().
pub(super) fn selected() -> Result<FrozenRuntimeConfig, crate::ChainError> {
    let selected = ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .and_then(Option::as_ref)
            .map(|binding| binding.config.clone())
    });
    match selected {
        Some(config) => Ok(config),
        None => FrozenRuntimeConfig::project().cloned(),
    }
}

pub(super) fn metadata() -> Option<Value> {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .and_then(Option::as_ref)
            .map(|binding| binding.metadata.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn binding(workers: usize, memo_bytes: usize) -> Binding {
        let bytes = serde_json::to_vec(&json!({
            "schema_version": 1,
            "execution_identity": txplane_abi::configuration::EXECUTION_CONFIG_ID,
            "effective": {"chain": {
                "scheduler": {"workers": workers, "window_size": 8, "ledger_shards": 2, "cpu_set": []},
                "cache": {"object_backing_mib": 0, "domain_template_entries": 1, "coin_config_memo_bytes": memo_bytes}
            }}
        })).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        Binding::new(
            FrozenRuntimeConfig::from_manifest_bytes(&bytes, &hash).unwrap(),
            &hash,
        )
        .unwrap()
    }

    #[test]
    fn incomplete_manifest_binding_is_rejected_without_resolving_project() {
        assert!(Selection::from_environment_values(Some("unused.json".into()), None).is_err());
        assert!(Selection::from_environment_values(None, Some("0".repeat(64).into())).is_err());
        assert!(metadata().is_none());
    }

    #[test]
    fn scopes_freeze_independent_runner_inputs_on_one_thread() {
        let first_scope = Selection::enter(Some(binding(1, 0))).unwrap();
        let first = selected().unwrap();
        let first_runner = crate::TransactionRunner::new_with_runtime(
            crate::vm::VmRouter::new(),
            crate::RunnerConfig::default(),
            first.clone(),
        )
        .unwrap();
        assert_eq!(
            metadata().unwrap()["chain"]["cache"]["coin_config_memo_bytes"],
            0
        );
        assert!(Selection::enter(Some(binding(2, 4096))).is_err());
        drop(first_scope);
        assert!(metadata().is_none());
        let second_scope = Selection::enter(Some(binding(2, 4096))).unwrap();
        let second = selected().unwrap();
        let _second_runner = crate::TransactionRunner::new_with_runtime(
            crate::vm::VmRouter::new(),
            crate::RunnerConfig::default(),
            second.clone(),
        )
        .unwrap();
        assert_eq!(first.scheduler().workers, 1);
        assert_eq!(first.cache().coin_config_memo_bytes, 0);
        assert_eq!(second.scheduler().workers, 2);
        assert_eq!(second.cache().coin_config_memo_bytes, 4096);
        assert_eq!(metadata().unwrap()["chain"]["scheduler"]["workers"], 2);
        drop(first_runner);
        drop(second_scope);
        assert!(metadata().is_none());
    }

    #[test]
    fn legacy_scope_never_inherits_preceding_binding() {
        {
            let _scope = Selection::enter(Some(binding(1, 4096))).unwrap();
            assert!(metadata().is_some());
        }
        let _legacy = Selection::enter(None).unwrap();
        assert!(metadata().is_none());
        assert!(Selection::enter(None).is_err());
    }
}
