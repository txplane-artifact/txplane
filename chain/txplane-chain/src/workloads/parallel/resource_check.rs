//! Lifecycle accounting for the benchmark's fully reclaimed VM instances.
use serde_json::Value;

const FIELDS: [&str; 5] = ["reserved_bytes", "windows", "stores", "pages", "aliases"];

fn usage(value: &Value) -> Result<[u64; 5], String> {
    let object = value
        .as_object()
        .ok_or("Host resource observation is not an object")?;
    if object.len() != FIELDS.len() {
        return Err("Host resource observation has missing/extra fields".into());
    }
    let mut result = [0; 5];
    for (slot, key) in result.iter_mut().zip(FIELDS) {
        *slot = object
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("invalid Host resource counter {key}"))?;
    }
    Ok(result)
}

/// Empty cache entries may have different geometries after worker teardown.
/// Check their actual ownership and the implementation's count/geometry bounds,
/// rather than requiring an identical cache population on successive rounds.
/// No VM, scheduler, cache policy or measured execution path is changed here.
pub fn verify_empty_host_cache(sample: &Value) -> Result<(), String> {
    let host = sample
        .get("host_resources")
        .ok_or("Host resource observation missing")?;
    let cached = sample
        .get("host_empty_cache")
        .ok_or("Host empty cache observation missing")?;
    let detail = sample
        .get("host_empty_cache_detail")
        .ok_or("Host cache decomposition missing")?;
    if !cfg!(feature = "host-mmu") {
        return if host.is_null() && cached.is_null() && detail.is_null() {
            Ok(())
        } else {
            Err("software-only executable reported Host resources".into())
        };
    }
    let total = usage(host)?;
    let empty = usage(cached)?;
    if total != empty || total[2..] != [0, 0, 0] {
        return Err(
            "Host-MMU retained active resources outside empty caches; see resources.json".into(),
        );
    }
    let detail = detail
        .as_object()
        .ok_or("Host cache decomposition is not an object")?;
    if detail.len() != 2 {
        return Err("Host cache decomposition has missing/extra fields".into());
    }
    #[cfg(feature = "host-mmu")]
    let (execution_limit, canonical_limit) =
        riscv32_vm::core::host_mmu::state::process_empty_window_limits();
    #[cfg(not(feature = "host-mmu"))]
    let (execution_limit, canonical_limit) = (0, 0);
    let mut sum = [0u64; 5];
    for (kind, limit) in [
        ("execution", execution_limit),
        ("canonical", canonical_limit),
    ] {
        let part = usage(detail.get(kind).ok_or("Host cache kind missing")?)?;
        // The chain's RV32 interpreter has a 2^32-byte canonical address space;
        // execution windows are no larger. Every reservation has two 4 KiB
        // guard pages; even the smallest nonempty geometry occupies one page.
        let windows = part[1];
        if windows > limit as u64
            || part[2..] != [0, 0, 0]
            || part[0] < windows * 3 * 4096
            || part[0] > windows * ((1u64 << 32) + 2 * 4096)
            || part[0] % 4096 != 0
        {
            return Err(format!(
                "Host-MMU {kind} empty cache exceeds its bound; see resources.json"
            ));
        }
        for (value, component) in sum.iter_mut().zip(part) {
            *value = value
                .checked_add(component)
                .ok_or("Host cache counter overflow")?;
        }
    }
    if sum != empty {
        return Err(
            "Host cache decomposition differs from total ownership; see resources.json".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(feature = "host-mmu")]
    fn fixture(bytes: u64) -> Value {
        let canonical = (1u64 << 32) + 8192;
        let part = |bytes, windows| {
            json!({"reserved_bytes":bytes,"windows":windows,
            "stores":0,"pages":0,"aliases":0})
        };
        json!({"host_resources":part(canonical+bytes,5),
            "host_empty_cache":part(canonical+bytes,5),
            "host_empty_cache_detail":{"execution":part(bytes,4),"canonical":part(canonical,1)}})
    }

    #[cfg(feature = "host-mmu")]
    #[test]
    fn parallel_resource_check_accepts_bounded_geometry_changes() {
        for bytes in [813_015_040, 1_323_982_848, 813_015_040] {
            verify_empty_host_cache(&fixture(bytes)).unwrap();
        }
    }

    #[cfg(feature = "host-mmu")]
    #[test]
    fn parallel_resource_check_rejects_leaks_false_totals_and_excess_cache() {
        for pointer in [
            "/host_resources/pages",
            "/host_empty_cache/aliases",
            "/host_empty_cache_detail/execution/stores",
            "/host_empty_cache_detail/canonical/windows",
        ] {
            let mut sample = fixture(813_015_040);
            *sample.pointer_mut(pointer).unwrap() = json!(99);
            assert!(verify_empty_host_cache(&sample).is_err(), "{pointer}");
        }
        let mut sample = fixture(813_015_040);
        sample["host_empty_cache_detail"]["execution"]["windows"] = json!(5);
        sample["host_resources"]["windows"] = json!(6);
        sample["host_empty_cache"]["windows"] = json!(6);
        assert!(verify_empty_host_cache(&sample).is_err());
        let mut sample = fixture(813_015_040);
        sample["host_empty_cache_detail"]["execution"]["reserved_bytes"] = json!(u64::MAX);
        assert!(verify_empty_host_cache(&sample).is_err());
        let mut sample = fixture(813_015_040);
        sample["host_resources"]["reserved_bytes"] = json!(-1);
        assert!(verify_empty_host_cache(&sample).is_err());
        sample
            .as_object_mut()
            .unwrap()
            .remove("host_empty_cache_detail");
        assert!(verify_empty_host_cache(&sample).is_err());
    }

    #[test]
    fn parallel_resource_check_requires_backend_specific_observations() {
        let sample =
            json!({"host_resources":null,"host_empty_cache":null,"host_empty_cache_detail":null});
        assert_eq!(
            verify_empty_host_cache(&sample).is_ok(),
            !cfg!(feature = "host-mmu")
        );
        assert!(verify_empty_host_cache(&json!({})).is_err());
    }
}
