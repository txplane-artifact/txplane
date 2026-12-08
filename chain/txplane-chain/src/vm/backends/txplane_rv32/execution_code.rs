//! Immutable module linking cache, independent of active dispatch/config tables.
use crate::error::{ChainError, ErrorCode};
use riscv32_vm::core::{
    elf_loader::{
        ElfFile, ElfParser, materialize_position_independent_module_with_scan,
        module_executable_pages,
    },
    module_runtime::MODULE_IMAGE_POOL_SIZE,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub(super) struct LinkedModule {
    pub elf: ElfFile,
    pub image: Arc<[u8]>,
    pub entry: u32,
    pub executable_pages: Arc<[bool]>,
    /// Test observation of the mandatory final-byte scan; production still
    /// performs the same validation before publishing a linked image.
    #[cfg(test)]
    pub static_scan: txplane_abi::support::rv32_verify::ScanSummary,
}
#[derive(Default)]
struct State {
    entries: BTreeMap<[u8; 32], Arc<LinkedModule>>,
    links: u64,
}
#[derive(Clone, Default)]
pub(super) struct ModuleCodeCache(Arc<Mutex<State>>);
impl ModuleCodeCache {
    pub fn load(&self, payload: &[u8]) -> Result<Arc<LinkedModule>, ChainError> {
        let key = Sha256::digest(payload).into();
        let mut state = self
            .0
            .lock()
            .map_err(|_| invalid("poisoned module cache"))?;
        if let Some(image) = state.entries.get(&key) {
            return Ok(Arc::clone(image));
        }
        let image = Arc::new(link(payload)?);
        state.links += 1;
        if state.entries.len() >= 16 {
            state.entries.clear();
        }
        state.entries.insert(key, Arc::clone(&image));
        Ok(image)
    }
    pub fn link_count(&self) -> u64 {
        self.0.lock().map(|state| state.links).unwrap_or(u64::MAX)
    }
}
pub(super) fn load(
    payload: &[u8],
    cache: Option<&ModuleCodeCache>,
) -> Result<Arc<LinkedModule>, ChainError> {
    match cache {
        Some(cache) => cache.load(payload),
        None => link(payload).map(Arc::new),
    }
}
fn link(payload: &[u8]) -> Result<LinkedModule, ChainError> {
    let elf = ElfParser::parse_data(payload).map_err(invalid)?;
    let (image, entry, _static_scan) =
        materialize_position_independent_module_with_scan(&elf, MODULE_IMAGE_POOL_SIZE)
            .map_err(invalid)?;
    let executable_pages = module_executable_pages(&elf, image.len() as u32)
        .map_err(invalid)?
        .into();
    Ok(LinkedModule {
        elf,
        image: image.into(),
        entry,
        executable_pages,
        #[cfg(test)]
        static_scan: _static_scan,
    })
}
fn invalid(error: impl std::fmt::Display) -> ChainError {
    ChainError::new(ErrorCode::InvalidAbi, format!("module link cache: {error}"))
}

// A separate experiment probe of the production loader. No clocks, counters or
// branches are added to normal loading, and this API is absent in production.
#[cfg(feature = "workload-measurement")]
impl super::adapter::TxPlaneRv32Factory {
    pub(crate) fn measure_function_module_load(
        payload: &[u8],
    ) -> Result<serde_json::Value, ChainError> {
        let mut samples = Vec::new();
        for iteration in 0..3 {
            let cache = ModuleCodeCache::default();
            for cache_state in ["cold", "warm"] {
                let start = std::time::Instant::now();
                let linked = load(payload, Some(&cache))?;
                let elapsed_ns = u64::try_from(start.elapsed().as_nanos())
                    .map_err(|_| invalid("loader clock overflow"))?;
                // Evidence construction is deliberately outside the interval.
                samples.push(serde_json::json!({"iteration":iteration,
                    "cache_state":cache_state,"elapsed_ns":elapsed_ns,
                    "module_links":cache.link_count(),"entry":linked.entry,
                    "image_bytes":linked.image.len(),
                    "image_sha256":format!("{:x}",Sha256::digest(&linked.image))}));
            }
        }
        Ok(
            serde_json::json!({"schema":"txplane.e05.function.module-load.v1",
            "boundary":"execution_code::load",
            "payload_sha256":format!("{:x}",Sha256::digest(payload)),
            "samples":samples}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(feature = "workload-measurement")]
    fn function_loader_probe_uses_fresh_caches_and_reuses_each_linked_image() {
        let mut elf = crate::vm::stub_rv32_elf();
        elf[84..88].copy_from_slice(&0x00008067u32.to_le_bytes());
        let report =
            super::super::adapter::TxPlaneRv32Factory::measure_function_module_load(&elf).unwrap();
        let rows = report["samples"].as_array().unwrap();
        assert_eq!(rows.len(), 6);
        for pair in rows.chunks_exact(2) {
            assert_eq!(pair[0]["cache_state"], "cold");
            assert_eq!(pair[1]["cache_state"], "warm");
            assert_eq!(pair[0]["module_links"], 1);
            assert_eq!(pair[1]["module_links"], 1);
            assert_eq!(pair[0]["image_sha256"], pair[1]["image_sha256"]);
            assert!(
                pair.iter()
                    .all(|row| row["elapsed_ns"].as_u64().unwrap() > 0)
            );
        }
        assert!(
            super::super::adapter::TxPlaneRv32Factory::measure_function_module_load(b"bad ELF")
                .is_err()
        );
    }
    #[test]
    fn t10_module_cache_reuses_linked_code_and_counts_cold_builds() {
        let cache = ModuleCodeCache::default();
        let mut elf = crate::vm::stub_rv32_elf();
        // A returning function is a complete four-byte code region.
        elf[84..88].copy_from_slice(&0x00008067u32.to_le_bytes());
        let first = cache.load(&elf).unwrap();
        let second = cache.load(&elf).unwrap();
        assert!(Arc::ptr_eq(&first.image, &second.image));
        assert!(Arc::ptr_eq(
            &first.executable_pages,
            &second.executable_pages
        ));
        assert_eq!(first.executable_pages.as_ref(), &[true]);
        assert_eq!(cache.link_count(), 1);
        assert_eq!(first.static_scan.instructions, 1);
        assert_eq!(first.static_scan, second.static_scan);
        elf[84..88].copy_from_slice(&0x0000006fu32.to_le_bytes()); // bounded code, Gas-limited loop
        let third = cache.load(&elf).unwrap();
        assert_ne!(first.image, third.image);
        assert_eq!(cache.link_count(), 2);
        elf[84..88].copy_from_slice(&0x13u32.to_le_bytes()); // no successor
        assert!(cache.load(&elf).is_err());
        assert_eq!(cache.link_count(), 2);
        assert!(cache.load(b"not an ELF").is_err());
        assert_eq!(cache.link_count(), 2);
    }
}
