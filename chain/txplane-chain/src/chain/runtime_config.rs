//! Validated node-local settings, frozen before creating execution resources.
use crate::{ChainError, ErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command, sync::OnceLock};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChainCacheConfig {
    pub object_backing_mib: usize,
    pub domain_template_entries: usize,
    pub coin_config_memo_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSchedulerConfig {
    pub workers: usize,
    pub window_size: usize,
    pub ledger_shards: usize,
    pub cpu_set: Vec<usize>,
    pub control_cpu: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChainSettings {
    scheduler: ChainSchedulerConfig,
    cache: ChainCacheConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenRuntimeConfig {
    chain: ChainSettings,
    execution_identity: String,
}

fn error(message: impl Into<String>) -> ChainError {
    ChainError::new(
        ErrorCode::VmCreateFailed,
        format!("node configuration: {}", message.into()),
    )
}

impl FrozenRuntimeConfig {
    /// Parse exactly once at initialization using the project's sole resolver.
    pub fn load(config: Option<&Path>, local: Option<&Path>) -> Result<Self, ChainError> {
        if config.is_none() && local.is_none() {
            if let Some(path) = std::env::var_os("TXPLANE_RUNTIME_MANIFEST") {
                if let Some(hash) = std::env::var_os("TXPLANE_RUNTIME_MANIFEST_SHA256") {
                    return Self::from_manifest(
                        Path::new(&path),
                        hash.to_str()
                            .ok_or_else(|| error("manifest SHA256 must be UTF-8"))?,
                    );
                }
                // Retain the old explicit manifest API for non-protocol callers.
                // Measurement frontends require the hash-bound pair instead.
                let bytes = std::fs::read(path).map_err(|e| error(e.to_string()))?;
                return Self::parse_manifest(&bytes);
            } else if std::env::var_os("TXPLANE_RUNTIME_MANIFEST_SHA256").is_some() {
                return Err(error("runtime manifest SHA256 requires a manifest path"));
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let python = std::env::var_os("TXPLANE_CONFIG_PYTHON").unwrap_or_else(|| "python3".into());
        let mut command = Command::new(python);
        command
            .arg("-B")
            .arg(root.join("scripts/configure.py"))
            .args(["explain", "--runtime-only"]);
        if let Some(path) = config {
            command.arg("--config").arg(path);
        }
        if let Some(path) = local {
            command.arg("--local-config").arg(path);
        }
        let result = command.output().map_err(|e| error(e.to_string()))?;
        if !result.status.success() {
            return Err(error(String::from_utf8_lossy(&result.stderr)));
        }
        let config: Self =
            serde_json::from_slice(&result.stdout).map_err(|e| error(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Load exactly the bytes named by the launcher's frozen content hash.
    /// Hashing and deserialization use the same buffer, so a path replacement
    /// cannot substitute different settings between verification and use.
    pub fn from_manifest(path: &Path, expected_sha256: &str) -> Result<Self, ChainError> {
        let bytes = std::fs::read(path).map_err(|e| error(e.to_string()))?;
        Self::from_manifest_bytes(&bytes, expected_sha256)
    }

    pub fn from_manifest_bytes(bytes: &[u8], expected_sha256: &str) -> Result<Self, ChainError> {
        if expected_sha256.len() != 64
            || !expected_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || format!("{:x}", Sha256::digest(bytes)) != expected_sha256
        {
            return Err(error("frozen runtime manifest SHA256 mismatch"));
        }
        Self::parse_manifest(bytes)
    }

    fn parse_manifest(bytes: &[u8]) -> Result<Self, ChainError> {
        // Ignore the other component projections, but deserialize runtime fields
        // directly so duplicate known keys and unknown Chain settings fail closed.
        #[derive(Deserialize)]
        struct Manifest {
            schema_version: u32,
            effective: Effective,
            execution_identity: String,
        }
        #[derive(Deserialize)]
        struct Effective {
            chain: ChainSettings,
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|e| error(e.to_string()))?;
        if manifest.schema_version != 1 {
            return Err(error("unsupported frozen runtime manifest schema version"));
        }
        let config = Self {
            chain: manifest.effective.chain,
            execution_identity: manifest.execution_identity,
        };
        config.validate()?;
        Ok(config)
    }

    /// Compatibility constructors resolve the project once, never once per tx.
    pub fn project() -> Result<&'static Self, ChainError> {
        static CONFIG: OnceLock<Result<FrozenRuntimeConfig, String>> = OnceLock::new();
        CONFIG
            .get_or_init(|| Self::load(None, None).map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| error(e.clone()))
    }

    pub fn cache(&self) -> &ChainCacheConfig {
        &self.chain.cache
    }
    pub fn scheduler(&self) -> &ChainSchedulerConfig {
        &self.chain.scheduler
    }

    pub fn with_cache(mut self, cache: ChainCacheConfig) -> Result<Self, ChainError> {
        self.chain.cache = cache;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), ChainError> {
        if self.execution_identity != txplane_abi::configuration::EXECUTION_CONFIG_ID {
            return Err(error(
                "host binary and project execution rules differ; rebuild with this configuration",
            ));
        }
        let cache = self.cache();
        if cache.domain_template_entries > 128
            || cache.object_backing_mib > u32::MAX as usize
            || cache.coin_config_memo_bytes > u32::MAX as usize
            || cache.object_backing_mib.checked_mul(1048576).is_none()
        {
            return Err(error("invalid Chain cache capacity"));
        }
        let scheduler = self.scheduler();
        if !(1..=256).contains(&scheduler.workers)
            || !(1..=u32::MAX as usize).contains(&scheduler.window_size)
            || !(1..=u32::MAX as usize).contains(&scheduler.ledger_shards)
            || (!scheduler.cpu_set.is_empty() && scheduler.cpu_set.len() != scheduler.workers)
            || scheduler
                .cpu_set
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != scheduler.cpu_set.len()
            || scheduler
                .cpu_set
                .iter()
                .chain(scheduler.control_cpu.iter())
                .any(|cpu| *cpu > u32::MAX as usize)
            || scheduler
                .control_cpu
                .is_some_and(|cpu| scheduler.cpu_set.contains(&cpu))
        {
            return Err(error("invalid scheduler capacity"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_and_local_cache_settings_preserve_execution_identity() {
        let original = FrozenRuntimeConfig::project().unwrap();
        assert_eq!(original.scheduler().workers, 1);
        assert_eq!(original.cache().object_backing_mib, 64);
        assert_eq!(original.cache().domain_template_entries, 128);
        let mut cache = original.cache().clone();
        cache.object_backing_mib = 0;
        cache.domain_template_entries = 1;
        cache.coin_config_memo_bytes = 0;
        original.clone().with_cache(cache.clone()).unwrap();
        cache.domain_template_entries = 129;
        assert!(original.clone().with_cache(cache).is_err());
    }

    fn manifest() -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "execution_identity": txplane_abi::configuration::EXECUTION_CONFIG_ID,
            "effective": {"chain": {
                "scheduler": {"workers": 1, "window_size": 8, "ledger_shards": 2, "cpu_set": []},
                "cache": {"object_backing_mib": 0, "domain_template_entries": 1, "coin_config_memo_bytes": 4096}
            }}
        })
    }

    fn load_value(value: &serde_json::Value) -> Result<FrozenRuntimeConfig, ChainError> {
        let bytes = serde_json::to_vec(value).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        FrozenRuntimeConfig::from_manifest_bytes(&bytes, &hash)
    }

    #[test]
    fn frozen_manifest_hash_and_execution_identity_are_mandatory() {
        let value = manifest();
        let bytes = serde_json::to_vec(&value).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        assert!(FrozenRuntimeConfig::from_manifest_bytes(&bytes, &hash).is_ok());
        for invalid in ["".into(), "a".repeat(63), "A".repeat(64), "0".repeat(64)] {
            assert!(FrozenRuntimeConfig::from_manifest_bytes(&bytes, &invalid).is_err());
        }
        let mut changed = value.clone();
        changed["effective"]["chain"]["cache"]["coin_config_memo_bytes"] = serde_json::json!(0);
        assert!(
            FrozenRuntimeConfig::from_manifest_bytes(&serde_json::to_vec(&changed).unwrap(), &hash)
                .is_err()
        );
        assert!(load_value(&changed).is_ok());
        changed["execution_identity"] = serde_json::json!("stale-rules");
        assert!(load_value(&changed).is_err());
    }

    #[test]
    fn frozen_manifest_rejects_missing_unknown_duplicate_and_invalid_fields() {
        for version in [
            serde_json::json!(2),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            let mut invalid = manifest();
            invalid["schema_version"] = version;
            assert!(load_value(&invalid).is_err());
        }
        let mut unversioned = manifest();
        unversioned
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        assert!(load_value(&unversioned).is_err());
        let mut missing = manifest();
        missing["effective"]["chain"]["scheduler"]
            .as_object_mut()
            .unwrap()
            .remove("workers");
        assert!(load_value(&missing).is_err());
        let mut unknown = manifest();
        unknown["effective"]["chain"]["cache"]["unregistered"] = serde_json::json!(0);
        assert!(load_value(&unknown).is_err());
        for (field, value) in [
            ("workers", serde_json::json!(0)),
            ("window_size", serde_json::json!(0)),
            ("ledger_shards", serde_json::json!(4294967296u64)),
            ("cpu_set", serde_json::json!([0, 0])),
            ("workers", serde_json::json!("1")),
        ] {
            let mut invalid = manifest();
            invalid["effective"]["chain"]["scheduler"][field] = value;
            assert!(load_value(&invalid).is_err(), "{field}");
        }
        let mut too_large = manifest();
        too_large["effective"]["chain"]["cache"]["domain_template_entries"] =
            serde_json::json!(129);
        assert!(load_value(&too_large).is_err());
        let bytes = serde_json::to_string(&manifest())
            .unwrap()
            .replace("\"workers\":1", "\"workers\":1,\"workers\":2")
            .into_bytes();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        assert!(FrozenRuntimeConfig::from_manifest_bytes(&bytes, &hash).is_err());
    }
}
