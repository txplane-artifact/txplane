//! Bounded, lossless retired USER memory evidence. No workload-specific filters.
//! Compression is diagnostic-only; overflow invalidates evidence, never the guest.
use std::collections::BTreeMap;
use std::io::Write;

use flate2::{Compression, write::ZlibEncoder};

use super::{call_gate::ExecutionMode, vm_state::VMState};

pub const MAX_MEMORY_ROWS: u32 = 1 << 20;
const MAX_VIEWS: usize = 128;

#[derive(Debug, Clone, Copy)]
pub struct UserView {
    pub id: u32,
    pub slot_id: u32,
    pub slot_base: u32,
    pub load_handle: u32,
    pub epoch: u64,
    pub initial_pte_count: usize,
}

#[derive(Debug)]
pub struct UserObservation {
    pub views: BTreeMap<u32, UserView>,
    pub rows: u32,
    pub error: Option<String>,
    /// Actual pre-instruction/HCALL exhaustion point: (USER?, view, PC).
    pub oog: Option<(bool, u32, u32)>,
    pub compressed: Vec<u8>,
    encoder: Option<ZlibEncoder<Vec<u8>>>,
}

impl Default for UserObservation {
    fn default() -> Self {
        Self {
            views: BTreeMap::new(),
            rows: 0,
            error: None,
            oog: None,
            compressed: Vec::new(),
            encoder: Some(ZlibEncoder::new(Vec::new(), Compression::fast())),
        }
    }
}

impl UserObservation {
    fn push(&mut self, row: [u32; 7]) {
        if self.error.is_some() {
            return;
        }
        if self.rows == MAX_MEMORY_ROWS {
            self.error = Some("retired memory observation capacity exceeded".into());
            return;
        }
        let mut bytes = [0u8; 28];
        for (slot, value) in bytes.chunks_exact_mut(4).zip(row) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        if self
            .encoder
            .as_mut()
            .is_none_or(|e| e.write_all(&bytes).is_err())
        {
            self.error = Some("retired memory encoding failed or already finalized".into());
            return;
        }
        self.rows += 1;
    }

    pub fn finish(&mut self) {
        if let Some(encoder) = self.encoder.take() {
            match encoder.finish() {
                Ok(bytes) => self.compressed = bytes,
                Err(_) => self.error = Some("retired memory compression failed".into()),
            }
        }
    }
}

impl VMState {
    pub(crate) fn observe_user_view(&mut self, view_id: u32) {
        let Some(observer) = self.workload_observation.as_ref() else {
            return;
        };
        if observer.user.views.contains_key(&view_id) {
            return;
        }
        let view = self.memory_views.resolve_view(view_id).and_then(|v| {
            self.memory_views
                .backing_identity(v.owner_slot)
                .map(|(load_handle, _, _)| UserView {
                    id: view_id,
                    slot_id: v.owner_slot,
                    slot_base: v.slot_base,
                    load_handle,
                    epoch: v.execution_epoch,
                    initial_pte_count: self.memory_views.observed_pte_count(view_id).unwrap_or(0),
                })
        });
        let observer = &mut self.workload_observation.as_mut().unwrap().user;
        if observer.views.len() == MAX_VIEWS {
            observer.error = Some("USER view observation capacity exceeded".into());
        } else if let Some(view) = view {
            observer.views.insert(view_id, view);
        } else {
            observer.error = Some("USER view has no live backing identity".into());
        }
    }

    /// Called only AFTER a successful guest load/store. Host snapshots do not call here.
    pub(crate) fn observe_user_memory(
        &mut self,
        address: u32,
        width: u32,
        write: bool,
        value: u32,
    ) {
        if self.workload_observation.as_ref().is_none_or(|o| {
            o.counts_only
                || o.trace_scope == super::workload_observation::WorkloadTraceScope::SecurityOnly
        }) {
            return;
        }
        let _cost_pause = super::host_cost::suspend();
        let Some(private) = self
            .private_state()
            .filter(|p| p.mode() == ExecutionMode::User)
        else {
            return;
        };
        let view = private.active_memory_view();
        self.observe_user_view(view);
        use super::memory_view::AccessKind;
        let physical = self.memory_views.translate_user_one(
            view,
            address,
            width,
            if write {
                AccessKind::Write
            } else {
                AccessKind::Read
            },
        );
        let Ok(physical) = physical else {
            self.workload_observation.as_mut().unwrap().user.error =
                Some("retired address translation unavailable".into());
            return;
        };
        let mask = match width {
            1 => 0xff,
            2 => 0xffff,
            4 => u32::MAX,
            _ => unreachable!(),
        };
        self.workload_observation.as_mut().unwrap().user.push([
            view,
            self.pc,
            address,
            width,
            u32::from(write),
            value & mask,
            physical,
        ]);
    }

    pub(crate) fn observe_workload_oog(&mut self) {
        if self.workload_observation.is_none() {
            return;
        }
        let Some(p) = self.private_state() else {
            return;
        };
        let (user, view) = (p.mode() == ExecutionMode::User, p.active_memory_view());
        if user {
            self.observe_user_view(view);
        }
        self.workload_observation.as_mut().unwrap().user.oog = Some((user, view, self.pc));
    }

    pub fn finish_workload_observation(&mut self) {
        if let Some(o) = self.workload_observation.as_mut() {
            o.user.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn lossless_ordered_rows_and_idempotent_finish() {
        let mut o = UserObservation::default();
        o.push([7, 0x100, 0x200, 4, 1, 123, 0x300]);
        o.push([7, 0x104, 0x200, 4, 0, 123, 0x300]);
        o.finish();
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(o.compressed.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        let expected: Vec<_> = [
            7u32, 0x100, 0x200, 4, 1, 123, 0x300, 7, 0x104, 0x200, 4, 0, 123, 0x300,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        assert_eq!(decoded, expected);
        o.finish();
        assert_eq!(o.rows, 2);
        assert!(o.error.is_none());
        o.push([0; 7]);
        assert!(o.error.is_some());
    }

    #[test]
    fn overflow_is_explicit_and_never_publishes_truncated_success() {
        let mut o = UserObservation {
            rows: MAX_MEMORY_ROWS,
            ..Default::default()
        };
        o.push([0; 7]);
        o.finish();
        assert!(o.error.is_some());
        assert_eq!(o.rows, MAX_MEMORY_ROWS);
    }
}
