//! Detached MMU observations. This module is absent from production timing builds.
use riscv32_vm::core::mmu_flow_profile::{self, Counter};
use serde_json::{Value, json};
use std::cell::RefCell;

thread_local! {
    static ROWS: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn begin() {
    mmu_flow_profile::reset();
}

pub(super) fn finish(transaction_id: u64) {
    let snapshot = mmu_flow_profile::snapshot();
    let counters: serde_json::Map<String, Value> = Counter::ALL
        .iter()
        .map(|&counter| (counter.name().to_owned(), json!(snapshot.counter(counter))))
        .collect();
    let mut row = json!({"transaction_id": transaction_id, "overflowed": snapshot.overflowed,
        "event_count": snapshot.events.len(), "event_capacity": mmu_flow_profile::MAX_EVENTS,
        "counters": counters, "events": snapshot.events.iter().map(|event| json!({
            "id": event.id, "parent_id": event.parent_id, "phase": event.phase.name(),
            "start_ns": event.start_ns, "elapsed_ns": event.elapsed_ns, "success": event.success,
        })).collect::<Vec<_>>()});
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    {
        use riscv32_vm::core::host_mmu::resources;
        row["host_resources_after"] = match resources::process_usage() {
            Ok(usage) => json!({"reserved_bytes": usage.reserved_bytes, "windows": usage.windows,
                "stores": usage.stores, "pages": usage.pages, "aliases": usage.aliases}),
            Err(error) => json!({"error": error.to_string()}),
        };
    }
    #[cfg(feature = "host-mmu-diagnostics")]
    {
        let peak = riscv32_vm::core::host_mmu::diagnostics::snapshot();
        row["host_resource_process_peaks"] = json!({"reserved_bytes": peak.resource_peak_reserved_bytes,
            "windows": peak.resource_peak_windows, "stores": peak.resource_peak_stores,
            "pages": peak.resource_peak_pages, "aliases": peak.resource_peak_aliases});
    }
    ROWS.with(|rows| rows.borrow_mut().push(row));
}

pub(super) fn take() -> Vec<Value> {
    ROWS.with(|rows| std::mem::take(&mut *rows.borrow_mut()))
}
