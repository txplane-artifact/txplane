//! E07 G1 build provenance and optional, read-only cleanup diagnostics.
//! Off builds contain only the two constants; clean builds omit this module.

#[cfg(feature = "e07-cleanup-full-private-pages")]
pub const CLEANUP_POLICY: &str = "full-private-pages";
#[cfg(not(feature = "e07-cleanup-full-private-pages"))]
pub const CLEANUP_POLICY: &str = "dirty-pages";
pub const PROBE_MODE: &str = if cfg!(feature = "e07-probe-trace") {
    "trace"
} else if cfg!(feature = "e07-probe-count") {
    "count"
} else {
    "off"
};

#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
pub(crate) use diagnostics::{Scope, add, clock_for, context, legacy_reset_page, reset_page};
#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
pub use diagnostics::{reset, snapshot};

#[cfg(feature = "e07-probe-trace")]
pub(crate) use diagnostics::frozen_page;

#[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
mod diagnostics {
    use std::{cell::RefCell, collections::BTreeMap, time::Instant};

    use serde_json::{Value, json};

    use crate::core::domain_load::{MemberPageBlueprint, MemberPageClass, PageResetBaseV1};

    // Three G5 N64 admissions include every cold reset recipe and frozen page.
    // This remains bounded and only exists in diagnostic trace builds.
    #[cfg(feature = "e07-probe-trace")]
    const TRACE_EVENT_LIMIT: usize = if cfg!(feature = "e07-lifetime") { 65_536 } else { 4096 };

    #[derive(Default)]
    struct Counters {
        active: Option<&'static str>,
        #[cfg(feature = "e07-probe-trace")]
        owner_slot: u32,
        #[cfg(feature = "e07-probe-trace")]
        domain_load_handle: u32,
        #[cfg(feature = "e07-probe-trace")]
        restore_id: u64,
        paths: BTreeMap<&'static str, BTreeMap<&'static str, u64>>,
        #[cfg(feature = "e07-probe-trace")]
        events: Vec<Value>,
        #[cfg(feature = "e07-probe-trace")]
        dropped_events: u64,
    }

    thread_local! {
        static COUNTERS: RefCell<Counters> = RefCell::new(Counters::default());
    }

    /// Reset the calling execution thread's diagnostic interval.
    pub fn reset() {
        COUNTERS.with(|state| *state.borrow_mut() = Counters::default());
    }

    /// Timings are diagnostic only. Staging, prepare and publication are separate
    /// brackets; the production driver owns the complete off-mode wall clock.
    pub fn snapshot() -> Value {
        COUNTERS.with(|state| {
            let state = state.borrow();
            let mut paths = state.paths.clone();
            for path in ["cold", "resident", "store"] {
                let values = paths.entry(path).or_default();
                for key in ["calls", "failed_calls", "dirty_pages", "reset_eligible_pages",
                    "reset_pages", "reset_bytes", "template_read_pages", "template_read_bytes", "zero_pages",
                    "zero_bytes", "copy_pages", "copy_bytes", "clean_adopted_pages",
                    "restore_staging_ns"] {
                    values.entry(key).or_default();
                }
            }
            let output = json!({
                "schema": "e07-cleanup-probe/v1", "cleanup_policy": super::CLEANUP_POLICY,
                "probe_mode": super::PROBE_MODE, "paths": paths,
                "timing_scope": "staging excludes memory prepare and publication; all probe timings diagnostic",
                "counter_scope": "reset/zero/template/copy describe reset recipes; legacy cold observes actual pending private-page initialization including full materialized template copies; reset_write is bytes supplied to private backing; staging_copy and pending writes separately include the common atomic MEMORY batch and response"
            });
            #[cfg(feature = "e07-probe-trace")]
            let output = {
                let mut output = output;
                output["events"] = json!(state.events);
                output["event_limit"] = json!(TRACE_EVENT_LIMIT);
                output["dropped_events"] = json!(state.dropped_events);
                output
            };
            output
        })
    }

    pub(crate) fn add(key: &'static str, value: u64) {
        COUNTERS.with(|state| {
            let mut state = state.borrow_mut();
            let path = state.active.unwrap_or("publication");
            *state.paths.entry(path).or_default().entry(key).or_default() += value;
        });
    }

    pub(crate) fn context(_owner_slot: u32, _domain_load_handle: u32) {
        #[cfg(feature = "e07-probe-trace")]
        COUNTERS.with(|state| {
            let mut state = state.borrow_mut();
            state.owner_slot = _owner_slot;
            state.domain_load_handle = _domain_load_handle;
            state.restore_id += 1;
        });
    }

    pub(crate) struct Scope {
        previous: Option<&'static str>,
        start: Instant,
        complete: bool,
    }

    impl Scope {
        pub(crate) fn new(path: &'static str) -> Self {
            let previous = COUNTERS.with(|state| state.borrow_mut().active.replace(path));
            add("calls", 1);
            Self {
                previous,
                start: Instant::now(),
                complete: false,
            }
        }

        pub(crate) fn complete(&mut self) {
            self.complete = true;
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            add("restore_staging_ns", self.start.elapsed().as_nanos() as u64);
            if !self.complete {
                add("failed_calls", 1);
            }
            COUNTERS.with(|state| state.borrow_mut().active = self.previous);
        }
    }

    pub(crate) struct Clock(&'static str, Instant, Option<&'static str>);
    pub(crate) fn clock_for(path: Option<&'static str>, key: &'static str) -> Clock {
        let previous =
            COUNTERS.with(|state| std::mem::replace(&mut state.borrow_mut().active, path));
        Clock(key, Instant::now(), previous)
    }
    impl Drop for Clock {
        fn drop(&mut self) {
            add(self.0, self.1.elapsed().as_nanos() as u64);
            COUNTERS.with(|state| state.borrow_mut().active = self.2);
        }
    }

    #[cfg(feature = "e07-probe-trace")]
    pub(crate) fn frozen_page(virtual_address: u32, member_index: u32) {
        COUNTERS.with(|state| {
            let mut state = state.borrow_mut();
            if state.events.len() < TRACE_EVENT_LIMIT {
                let event = json!({"path": state.active, "operation": "frozen_dirty",
                    "restore_id": state.restore_id, "owner_slot": state.owner_slot,
                    "domain_load_handle": state.domain_load_handle,
                    "member_index": member_index, "virtual_address": virtual_address});
                state.events.push(event);
            } else {
                state.dropped_events += 1;
            }
        });
    }

    pub(crate) fn reset_page(page: &MemberPageBlueprint, _member_base: u32) {
        let recipe = page
            .reset
            .as_ref()
            .expect("a rebuilt page has a reset recipe");
        add("reset_pages", 1);
        add("reset_bytes", 4096);
        // Every recipe starts with a zero page, including template tail padding.
        add("zero_pages", 1);
        add("zero_bytes", 4096);
        if let PageResetBaseV1::TemplatePage {
            initialized_len, ..
        } = recipe.base
        {
            add("template_read_pages", 1);
            add("template_read_bytes", u64::from(initialized_len));
            add("copy_pages", 1);
            add("copy_bytes", u64::from(initialized_len));
        }
        #[cfg(feature = "e07-probe-trace")]
        COUNTERS.with(|state| {
            let mut state = state.borrow_mut();
            if state.events.len() < TRACE_EVENT_LIMIT {
                let event = json!({"path": state.active, "operation": "reset_recipe",
                    "restore_id": state.restore_id, "owner_slot": state.owner_slot,
                    "domain_load_handle": state.domain_load_handle, "member_base": _member_base,
                    "virtual_address": _member_base + page.member_page_offset,
                    "member_page_offset": page.member_page_offset, "class": format!("{:?}", page.class)});
                state.events.push(event);
            } else {
                state.dropped_events += 1;
            }
        });
    }

    /// Legacy cold loads clone materialized pages, whereas resident restores
    /// rebuild a zero/template baseline. Their byte-operation counters are
    /// supplied by the caller instead of assuming every page uses a recipe.
    pub(crate) fn legacy_reset_page(_virtual_address: u32, _class: MemberPageClass) {
        add("reset_pages", 1);
        add("reset_bytes", 4096);
        #[cfg(feature = "e07-probe-trace")]
        COUNTERS.with(|state| {
            let mut state = state.borrow_mut();
            if state.events.len() < TRACE_EVENT_LIMIT {
                let event = json!({"path": state.active, "operation": "reset_recipe",
                    "restore_id": state.restore_id, "owner_slot": state.owner_slot,
                    "domain_load_handle": state.domain_load_handle,
                    "virtual_address": _virtual_address, "class": format!("{:?}", _class),
                    "baseline_kind": "legacy-image"});
                state.events.push(event);
            } else {
                state.dropped_events += 1;
            }
        });
    }
}
