//! G2 compile-fixed transport. No production configuration or Guest ABI changes.
#[cfg(feature = "e07-ipc-copy")]
pub const TRANSPORT: &str = "ipc-copy-buffer";
#[cfg(feature = "e07-ipc-share-ro")]
pub const TRANSPORT: &str = "ipc-share-ro";
#[cfg(feature = "e07-ipc-cow-rw")]
pub const TRANSPORT: &str = "ipc-cow-rw";
#[cfg(feature = "e07-ipc-handoff-rw")]
pub const TRANSPORT: &str = "ipc-handoff-rw";

/// Label from the single linked object, read outside the service window.
#[cfg(feature = "e07-transport-isolated")]
pub fn transport_name() -> &'static str {
    super::core::guest_memory::g2_static_transport_name()
}
#[cfg(not(feature = "e07-transport-isolated"))]
pub fn transport_name() -> &'static str {
    TRANSPORT
}

#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
mod probe {
    use serde_json::{Value, json};
    use std::{
        cell::RefCell,
        collections::{BTreeMap, BTreeSet},
    };
    #[derive(Default)]
    struct Probe {
        counts: BTreeMap<&'static str, u64>,
        events: Vec<Value>,
        dropped: u64,
        root_view: Option<u32>,
        ipc_start: Option<std::time::Instant>,
        arguments_delivered: bool,
        pending_result_bytes: u32,
        object_pages: BTreeSet<u32>,
        dirty_pages: BTreeSet<u32>,
        current_view: Option<u32>,
        // Diagnostic-only byte snapshots. They do not supply or retain the
        // writable backing; off builds contain none of this observation work.
        sources: BTreeMap<u32, (std::sync::Arc<[u8; 4096]>, Box<[u8; 4096]>)>,
    }
    thread_local! { static PROBE: RefCell<Probe> = RefCell::new(Probe::default()); }
    pub fn reset() {
        PROBE.with_borrow_mut(|p| *p = Probe::default());
    }
    pub(crate) fn add(key: &'static str, n: u64) {
        PROBE.with_borrow_mut(|p| *p.counts.entry(key).or_default() += n);
    }
    pub(crate) fn peak(key: &'static str, value: u64) {
        PROBE.with_borrow_mut(|p| {
            let entry = p.counts.entry(key).or_default();
            *entry = (*entry).max(value);
        });
    }
    pub(crate) fn begin_ipc(view: u32) {
        PROBE.with_borrow_mut(|p| {
            if p.root_view == Some(view) {
                p.ipc_start = Some(std::time::Instant::now());
                p.arguments_delivered = false;
                p.pending_result_bytes = 0;
            }
        });
    }
    pub(crate) fn resume(view: u32) {
        PROBE.with_borrow_mut(|p| {
            if p.root_view == Some(view) {
                if let Some(start) = p.ipc_start.take() {
                    *p.counts.entry("ipc_round_trip_ns").or_default() +=
                        start.elapsed().as_nanos() as u64;
                    if p.arguments_delivered {
                        *p.counts.entry("ipc_completed_calls").or_default() += 1;
                        *p.counts.entry("parameter_result_bytes").or_default() +=
                            u64::from(p.pending_result_bytes);
                    }
                }
            }
        });
    }
    // Count delivered payloads at actual publication/return, with the same
    // boundary as Kernel resource_ledger::on_call_args_copied/on_child_return.
    // This does not count the Kernel's internal scratch-buffer writes.
    pub(crate) fn parameters_entered(view: u32, packet_len: u32) {
        PROBE.with_borrow_mut(|p| {
            if p.ipc_start.is_some() && p.root_view != Some(view) && !p.arguments_delivered {
                if let Some(bytes) = packet_len.checked_sub(4) {
                    *p.counts.entry("parameter_argument_bytes").or_default() += u64::from(bytes);
                    p.arguments_delivered = true;
                }
            }
        });
    }
    pub(crate) fn parameters_returned(view: u32, result_len: u32) {
        PROBE.with_borrow_mut(|p| {
            if p.ipc_start.is_some() && p.root_view != Some(view) && p.arguments_delivered {
                p.pending_result_bytes = result_len;
            }
        });
    }
    pub(crate) fn track(view: u32) {
        PROBE.with_borrow_mut(|p| {
            p.root_view.get_or_insert(view);
            p.current_view = Some(view);
        });
    }
    pub(crate) fn dirty(address: u32, len: usize) {
        if len == 0 {
            return;
        }
        PROBE.with_borrow_mut(|p| {
            for page in address / 4096..=((u64::from(address) + len as u64 - 1) / 4096) as u32 {
                if p.object_pages.contains(&page) {
                    p.dirty_pages.insert(page);
                }
            }
        });
    }
    pub(crate) fn source_fork(index: u32, page: &std::sync::Arc<[u8; 4096]>) {
        PROBE.with_borrow_mut(|p| {
            *p.counts.entry("source_fork_pages").or_default() += 1;
            p.sources.entry(index).or_insert_with(|| (page.clone(), Box::new(**page)));
        });
    }
    // Called after a successful USER word access, not for copy/readback/Kernel.
    pub(crate) fn business_word(address: u32, write: bool) {
        PROBE.with_borrow_mut(|p| {
            if !p.object_pages.contains(&(address / 4096)) { return; }
            *p.counts.entry(if write {"business_write_bytes"} else {"business_read_bytes"}).or_default() += 4;
            if p.current_view != p.root_view {
                *p.counts.entry(if write {"callee_write_bytes"} else {"callee_read_bytes"}).or_default() += 4;
            }
        });
    }
    pub(crate) struct Clock(std::time::Instant);
    pub(crate) fn clock() -> Clock {
        Clock(std::time::Instant::now())
    }
    impl Drop for Clock {
        fn drop(&mut self) {
            add("transport_ns", self.0.elapsed().as_nanos() as u64);
        }
    }
    pub(crate) fn event(_view: u32, _ranges: &[(u32, u32)]) {
        #[cfg(feature = "e07-ipc-copy")]
        PROBE.with_borrow_mut(|p| {
            if p.root_view == Some(_view) {
                *p.counts.entry("return_copy_bytes").or_default() += _ranges.len() as u64 * 4096;
            }
        });
        #[cfg(feature = "e07-probe-trace")]
        PROBE.with_borrow_mut(|p| {
            if p.events.len() < 4096 {
                p.events
                    .push(json!({"view":_view,"transport_operation_ranges":_ranges}));
            } else {
                p.dropped += 1;
            }
        });
    }
    #[cfg(feature = "e07-transport-isolated")]
    pub(crate) fn isolated_return_copy(view: u32, bytes: u64) {
        PROBE.with_borrow_mut(|p| {
            if p.root_view == Some(view) {
                *p.counts.entry("return_copy_bytes").or_default() += bytes;
            }
        });
    }
    pub(crate) fn authority(view: u32, entries: &[(u32, u32, u32)], crossing: bool) {
        use txplane_abi::suite::stable_v1::core::PAGE_W;
        let mut writers = BTreeMap::<u32, u64>::new();
        let mut projected = BTreeSet::new();
        for &(owner, physical, permission) in entries {
            if owner == view {
                projected.insert(physical);
            }
            if permission & u32::from(PAGE_W) != 0 {
                *writers.entry(physical).or_default() += 1;
            }
        }
        peak("peak_writable_aliases", writers.values().copied().max().unwrap_or(0));
        // Count-only observation of published authority. The transport never
        // receives this set. A projected page need not incur a page operation.
        PROBE.with_borrow_mut(|p| {
            p.object_pages.extend(projected.iter().map(|address| address / 4096));
            if crossing {
                *p.counts.entry("transport_pages").or_default() += projected.len() as u64;
                #[cfg(feature = "e07-probe-trace")]
                if let Some(event) = p.events.last_mut().filter(|e| e["view"] == view) {
                    event["authority"] = json!(entries);
                    event["physical_ranges"] = json!(projected.iter().map(|&p| (p, 4096)).collect::<Vec<_>>());
                }
            }
        });
    }
    pub fn snapshot() -> Value {
        PROBE.with_borrow(|p| {
            let mut counts = p.counts.clone();
            for key in [
                "crossings",
                "transport_pages",
                "transport_operation_pages",
                "ipc_copy_bytes",
                "cow_armed_pages",
                "cow_first_write_pages",
                "cow_split_pages",
                "cow_unique_pages",
                "cow_ownership_checks",
                "initial_clone_operations",
                "initial_clone_bytes",
                "mapped_pages",
                "unmapped_pages",
                "permission_updates",
                "transport_ns",
                "ipc_round_trip_ns",
                "ipc_completed_calls",
                "parameter_argument_bytes",
                "parameter_result_bytes",
                "cow_metadata_allocations",
                "peak_writable_aliases",
                "peak_transport_extra_pages",
                "return_copy_bytes",
                "logical_clone_bytes",
                "source_cache_copy_bytes",
                "source_fork_pages",
                "source_first_write_pages",
                "source_first_write_bytes",
                "source_transport_copy_bytes",
                "business_read_bytes",
                "business_write_bytes",
                "callee_read_bytes",
                "callee_write_bytes",
            ] {
                counts.entry(key).or_default();
            }
            counts.insert(
                "temporary_parameter_copy_bytes",
                counts["parameter_argument_bytes"] + counts["parameter_result_bytes"],
            );
            counts.insert("dirty_pages", p.dirty_pages.len() as u64);
            counts.insert("immutable_source_pages_checked", p.sources.len() as u64);
            counts.insert("immutable_source_pages_changed", p.sources.values().filter(|(page, before)| page.as_ref() != before.as_ref()).count() as u64);
            json!({"schema":"txplane.e07.g2-probe.v1", "transport_mode":super::transport_name(),
                "probe_mode":crate::e07_cleanup::PROBE_MODE, "counts":counts,
                "events":p.events,"dropped_events":p.dropped,"ipc_incomplete":p.ipc_start.is_some(),
                "tlb":"unavailable","pmu":"unavailable"})
        })
    }
}
#[cfg(all(
    feature = "e07-transport-isolated",
    any(feature = "e07-probe-count", feature = "e07-probe-trace")
))]
pub(crate) use probe::isolated_return_copy;
#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
pub(crate) use probe::{
    add, authority, begin_ipc, clock, dirty, event, parameters_entered, parameters_returned, peak,
    resume, track, source_fork, business_word,
};
#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
pub use probe::{reset, snapshot};

/// The Chain calls this only after copying actual committed bytes into a cache
/// page. This work precedes VM import and is separate from private/IPC copies.
#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
pub fn observe_source_cache_copy(bytes: u64) {
    probe::add("source_cache_copy_bytes", bytes);
}
