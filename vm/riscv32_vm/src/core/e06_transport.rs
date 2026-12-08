//! Experimental physical-byte transport, not a second authorization/map table.
//! All virtual accesses still pass normal MemoryView/WritePermit checks. A live
//! receiver buffer is the actual data source for GuestMemory reads and writes;
//! it is reconciled before the next ecall, and never survives reclaim/reset.
use super::guest_memory::{GuestMemory, securely_zero_bytes};
use std::cell::{Cell, RefCell};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_RANGES: usize = 4096;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Reference,
    DirectCopy,
    IpcCopy,
}
impl Mode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "reference" => Ok(Self::Reference),
            "direct-copy" => Ok(Self::DirectCopy),
            "ipc-copy" => Ok(Self::IpcCopy),
            _ => Err("unknown E06 transport".into()),
        }
    }
}
thread_local! {
    static MODE: Cell<Mode> = const { Cell::new(Mode::Reference) };
    static RECORDS: RefCell<Option<Vec<Record>>> = const { RefCell::new(None) };
    static INVOCATION: RefCell<Option<String>> = const { RefCell::new(None) };
}
pub struct Record {
    pub transaction_id: u64,
    pub session_instance_id: Option<String>,
    pub stats: Stats,
}

/// Establish the ledger identity before execution; record it with VM counters.
/// A fresh first-invoke ledger starts its transaction counter again at 1.
pub struct InvocationScope;
impl InvocationScope {
    pub fn start(session: &str) -> Result<Self, String> {
        if session.is_empty() {
            return Err("empty transport invocation session".into());
        }
        INVOCATION.with_borrow_mut(|slot| {
            if slot.is_some() {
                return Err("nested transport invocation session".into());
            }
            *slot = Some(session.to_owned());
            Ok(Self)
        })
    }
}
impl Drop for InvocationScope {
    fn drop(&mut self) {
        INVOCATION.with_borrow_mut(|slot| *slot = None);
    }
}
pub fn mode() -> Mode {
    MODE.with(Cell::get)
}
pub struct Session;
impl Session {
    pub fn start(mode: Mode) -> Result<Self, String> {
        RECORDS.with_borrow_mut(|slot| -> Result<(), String> {
            if slot.is_some() {
                return Err("nested transport session".into());
            }
            *slot = Some(Vec::new());
            Ok(())
        })?;
        MODE.with(|v| v.set(mode));
        Ok(Self)
    }
    pub fn finish(self) -> Vec<Record> {
        RECORDS.with_borrow_mut(|slot| slot.take().unwrap())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        MODE.with(|v| v.set(Mode::Reference));
        RECORDS.with_borrow_mut(|v| *v = None);
    }
}
pub fn record(tx: u64, stats: Stats) {
    RECORDS.with_borrow_mut(|rows| {
        if let Some(rows) = rows {
            assert!(rows.len() < 4096, "transport observation capacity exceeded");
            rows.push(Record {
                transaction_id: tx,
                session_instance_id: INVOCATION.with_borrow(Clone::clone),
                stats,
            });
        }
    });
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub installations: u64,
    pub source_bytes: u64,
    pub intermediate_bytes: u64,
    pub receiver_reads: Cell<u64>,
    pub receiver_writes: u64,
    pub writeback_bytes: u64,
    pub discarded_bytes: u64,
    pub peak_live_bytes: usize,
}
#[derive(Clone, Debug)]
pub(crate) struct Buffer {
    pub address: u32,
    pub bytes: Vec<u8>,
    dirty: bool,
}
impl Drop for Buffer {
    fn drop(&mut self) {
        securely_zero_bytes(&mut self.bytes);
    }
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Buffers {
    pub regions: Vec<Buffer>,
    pub stats: Stats,
    pub last_user_view: Option<u32>,
    pub ipc_started: bool,
}
impl Buffers {
    pub fn overlaps(&self, address: u32, len: usize) -> bool {
        len != 0
            && self.regions.iter().any(|r| {
                u64::from(address) < u64::from(r.address) + r.bytes.len() as u64
                    && u64::from(r.address) < u64::from(address) + len as u64
            })
    }
    pub fn read(&self, address: u32) -> Option<u8> {
        let r = self
            .regions
            .iter()
            .find(|r| address >= r.address && (address - r.address) < r.bytes.len() as u32)?;
        self.stats
            .receiver_reads
            .set(self.stats.receiver_reads.get() + 1);
        Some(r.bytes[(address - r.address) as usize])
    }
    pub fn write(&mut self, address: u32, byte: u8) -> bool {
        if let Some(r) = self
            .regions
            .iter_mut()
            .find(|r| address >= r.address && (address - r.address) < r.bytes.len() as u32)
        {
            r.bytes[(address - r.address) as usize] = byte;
            r.dirty = true;
            self.stats.receiver_writes += 1;
            true
        } else {
            false
        }
    }
}
impl GuestMemory {
    /// Preflight all ranges and construct every receiver before publication.
    /// Source ranges are translated by the gate, not supplied by guest bytes.
    pub(crate) fn transport_install(
        &mut self,
        ranges: &[(u32, u32)],
        ipc: bool,
    ) -> Result<(), String> {
        let _stage = ranges
            .iter()
            .any(|(_, len)| *len != 0)
            .then(|| super::workload_stage::span("vm.transport_install"));
        if !self.transport.regions.is_empty() {
            return Err("nested byte transport".into());
        }
        let total = ranges
            .iter()
            .try_fold(0usize, |n, (_, len)| n.checked_add(*len as usize))
            .ok_or("transport size overflow")?;
        if total > MAX_BYTES || ranges.len() > MAX_RANGES {
            return Err("E06 transport budget exceeded; no fallback".into());
        }
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        if sorted
            .windows(2)
            .any(|r| u64::from(r[0].0) + u64::from(r[0].1) > u64::from(r[1].0))
        {
            return Err("overlapping transport ranges".into());
        }
        let mut staged = Vec::with_capacity(sorted.len());
        let mut resident = 0usize;
        let mut peak = 0usize;
        for (address, len) in sorted {
            if len == 0 {
                continue;
            }
            // Read validates backend extent. Writeback is allowed only if stores
            // subsequently pass the unchanged VM permission/write-permit path.
            let mut source = self.read_bytes(address, len as usize)?;
            peak = peak.max(resident + source.len() * if ipc { 2 } else { 1 });
            let bytes = if ipc {
                let receiver = source.clone();
                securely_zero_bytes(&mut source);
                receiver
            } else {
                source
            };
            staged.push(Buffer {
                address,
                bytes,
                dirty: false,
            });
            resident += len as usize;
        }
        if !staged.is_empty() {
            self.transport.stats.installations += 1;
            self.transport.stats.source_bytes += total as u64;
            if ipc {
                self.transport.stats.intermediate_bytes += total as u64;
            }
            self.transport.stats.peak_live_bytes = self.transport.stats.peak_live_bytes.max(peak);
        }
        self.transport.regions = staged;
        Ok(())
    }
    pub(crate) fn transport_flush(&mut self) -> Result<(), String> {
        let _stage = (!self.transport.regions.is_empty())
            .then(|| super::workload_stage::span("vm.transport_flush"));
        // No partial writeback on a bad destination. No maps can be mutated
        // while a USER receiver is live: MEMORY operations first reenter here.
        for r in &self.transport.regions {
            if r.dirty {
                self.writable_range(r.address, r.bytes.len())?;
            }
        }
        let buffers = std::mem::take(&mut self.transport.regions);
        for r in &buffers {
            if r.dirty {
                self.write_bytes(r.address, &r.bytes)?;
                self.transport.stats.writeback_bytes += r.bytes.len() as u64;
            }
        }
        Ok(())
    }
    pub fn transport_discard(&mut self) {
        let _stage = (!self.transport.regions.is_empty())
            .then(|| super::workload_stage::span("vm.transport_discard"));
        self.transport.stats.discarded_bytes += self
            .transport
            .regions
            .iter()
            .map(|r| r.bytes.len() as u64)
            .sum::<u64>();
        self.transport.regions.clear();
    }
    pub fn transport_stats(&self) -> Stats {
        self.transport.stats.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_is_actual_storage_then_writeback_reconciles() {
        for ipc in [false, true] {
            let mut m = GuestMemory::new(8192);
            m.write_bytes(4094, &[1, 2, 3, 4]).unwrap();
            m.transport_install(&[(4094, 4)], ipc).unwrap();
            m.store_word(4094, 0x88776655).unwrap();
            assert_eq!(m.load_word(4094).unwrap(), 0x88776655);
            // Snapshot bypasses receiver: proves the write did not go to the
            // canonical page and the copied bytes are not unused memcpy work.
            assert_eq!(&m.copy_page(0)[4094..], &[1, 2]);
            assert_eq!(&m.copy_page(1)[..2], &[3, 4]);
            m.transport_flush().unwrap();
            assert_eq!(&m.copy_page(0)[4094..], &[0x55, 0x66]);
            assert_eq!(&m.copy_page(1)[..2], &[0x77, 0x88]);
            assert_eq!(m.transport_stats().writeback_bytes, 4);
            assert_eq!(
                m.transport_stats().intermediate_bytes,
                if ipc { 4 } else { 0 }
            );
            assert_eq!(m.transport_stats().receiver_reads.get(), 4);
            assert!(m.transport.regions.is_empty());
        }
    }

    #[test]
    fn fault_discard_and_reclaim_do_not_leak_receiver_writes() {
        for ipc in [false, true] {
            let mut m = GuestMemory::new(8192);
            m.store_word(4096, 123).unwrap();
            m.transport_install(&[(4096, 4)], ipc).unwrap();
            m.store_word(4096, 456).unwrap();
            m.transport_discard();
            assert_eq!(m.load_word(4096).unwrap(), 123);
            assert_eq!(m.transport_stats().discarded_bytes, 4);
            m.transport_install(&[(4096, 4)], ipc).unwrap();
            m.store_word(4096, 789).unwrap();
            m.reclaim();
            assert_eq!(m.load_word(4096).unwrap(), 0);
            assert!(m.transport.regions.is_empty());
        }
    }

    #[test]
    fn invalid_ranges_fail_atomically_without_fallback() {
        let mut m = GuestMemory::new(8192);
        m.store_word(0, 123).unwrap();
        for ranges in [
            vec![(0, 4), (8192, 4)],
            vec![(0, 4), (2, 4)],
            vec![(0, (MAX_BYTES + 1) as u32)],
        ] {
            assert!(m.transport_install(&ranges, true).is_err());
            assert!(m.transport.regions.is_empty());
            assert_eq!(m.transport_stats().installations, 0);
            assert_eq!(m.load_word(0).unwrap(), 123);
        }
    }

    #[test]
    fn immutable_backing_still_rejects_receiver_writes() {
        let mut m = GuestMemory::new_sparse(8192);
        m.adopt_shared_page(1, std::sync::Arc::new([7; 4096]))
            .unwrap();
        m.transport_install(&[(4096, 4096)], true).unwrap();
        assert_eq!(m.load_byte(4096).unwrap(), 7);
        assert!(m.store_byte(4096, 8).is_err());
        assert_eq!(m.transport_stats().receiver_writes, 0);
        m.transport_flush().unwrap();
        assert_eq!(m.copy_page(1)[0], 7);
    }

    #[test]
    fn session_is_explicit_non_nested_and_resets() {
        let s = Session::start(Mode::IpcCopy).unwrap();
        assert!(Session::start(Mode::DirectCopy).is_err());
        assert_eq!(mode(), Mode::IpcCopy);
        record(1, Stats::default());
        assert_eq!(s.finish().len(), 1);
        assert_eq!(mode(), Mode::Reference);
    }

    #[test]
    fn fresh_invocation_identity_is_captured_before_publication_and_scope_resets() {
        let recording = Session::start(Mode::DirectCopy).unwrap();
        for session in ["process:invoke:0", "process:invoke:1"] {
            let _scope = InvocationScope::start(session).unwrap();
            assert!(InvocationScope::start("nested").is_err());
            record(2, Stats::default());
        }
        record(3, Stats::default());
        let rows = recording.finish();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].transaction_id, 2);
        assert_eq!(rows[1].transaction_id, 2);
        assert_eq!(
            rows[0].session_instance_id.as_deref(),
            Some("process:invoke:0")
        );
        assert_eq!(
            rows[1].session_instance_id.as_deref(),
            Some("process:invoke:1")
        );
        assert_eq!(rows[2].session_instance_id, None);
        assert!(InvocationScope::start("").is_err());
    }

    #[test]
    fn copied_receiver_never_grants_revoked_or_read_only_access() {
        use crate::core::{
            call_gate::VmPrivateStateV1, memory_view::MemoryBackendConfig, vm_state::VMState,
        };
        use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};
        let mut state = VMState::new(0x10000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 1,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        state
            .memory_views
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state.memory_views.mark_slot_private(0x4000, 1, 0).unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_R | PAGE_U)
            .unwrap();
        let mut private = VmPrivateStateV1::new(1000, view);
        private.enter_user_mode();
        state.install_private_state(private);
        state.memory.store_word(0x1000, 123).unwrap();
        state
            .memory
            .transport_install(&[(0x1000, 4096)], true)
            .unwrap();
        let mut bytes = Vec::new();
        state.load_bytes(&mut bytes, 0x4000, 4).unwrap();
        assert_eq!(bytes, 123u32.to_le_bytes());
        assert!(state.store_word(0x4000, 456).is_err());
        state.memory_views.clear_view_perm(view, 0x4000, 1).unwrap();
        // Deliberately leave the receiver live. Revoking the real view still
        // prevents byte consumption through the checked virtual-buffer API.
        let reads = state.memory.transport_stats().receiver_reads.get();
        assert!(state.load_bytes(&mut Vec::new(), 0x4000, 4).is_err());
        assert!(state.store_word(0x4000, 789).is_err());
        assert_eq!(state.memory.transport_stats().receiver_reads.get(), reads);
        state.memory.transport_discard();
        assert_eq!(state.memory.load_word(0x1000).unwrap(), 123);
    }
}
