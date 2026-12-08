//! Same-build Kernel-private layout decoder, NOT the 32-byte host Grant ABI.
//! `kernel/src/grant.rs` fixes these layouts with repr(C) and size assertions.
use std::collections::BTreeSet;
use txplane_abi::suite::stable_v1::{
    hook::ProposedGrantViewV1, kernel_module::GRANT_POLICY_PARENT_KEEP,
};
use txplane_chain::vm::TxPlaneTestController;

pub const GRANT_TAG: u32 = 6;
pub const PROJECTION_TAG: u32 = 7;
pub const PENDING_TAG: u32 = 12;
const WORD: usize = 4;
// `GrantRow` is the frozen 12-word `GrantRecordV1` followed by the
// Kernel-private effective mapping permission.  The latter is deliberately
// absent from the host ABI, but this same-build observer watches the private
// Kernel table and must retain its stride when locating subsequent rows and
// the trailing count.
const GRANT_WORDS: usize = 13;
const GRANT_CAPACITY: usize = txplane_abi::suite::stable_v1::ledger::MAX_GRANTS;
const PROJECTION_WORDS: usize = 7;
const PROJECTION_CAPACITY: usize =
    txplane_abi::suite::stable_v1::resource_budget::ACTIVE_PROJECTIONS as usize;
const PENDING_CAPACITY: usize =
    txplane_abi::suite::stable_v1::resource_budget::PENDING_GRANTS as usize;
const NONE: u32 = u32::MAX;
// These are Kernel-private tags, deliberately not Suite 4 host subject tags.
const FRAME: u32 = 1;
const DOMAIN: u32 = 2;
const ACTIVE: u32 = 1;
const SUSPENDED: u32 = 2;

#[derive(Clone)]
pub struct GrantReplay {
    table: Vec<u8>,
    projections: Vec<u8>,
    pending: Vec<u8>,
    pub writes: usize,
    pub first_entries: usize,
    peak_count: usize,
    count_at_last_user: usize,
    observed_views: BTreeSet<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(replay: &mut GrantReplay, tag: u32, offset: usize, words: &[u32]) {
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(replay.apply(tag, offset, &bytes));
    }

    fn control() -> (GrantReplay, ProposedGrantViewV1) {
        let mut replay = GrantReplay::new();
        put(
            &mut replay,
            GRANT_TAG,
            0,
            &[NONE, 7, FRAME, 1, 0, 0, 1, ACTIVE, 0, NONE, 0, 0, 1],
        );
        put(
            &mut replay,
            GRANT_TAG,
            GRANT_CAPACITY * GRANT_WORDS * WORD,
            &[1],
        );
        put(&mut replay, PROJECTION_TAG, 0, &[0, 7, 3, 4096, 1, 1, NONE]);
        let candidate = ProposedGrantViewV1 {
            source_kind: 1,
            effective_grant_id: 0,
            parent_grant_id: NONE,
            object_id: 7,
            rights: 1,
            receiver_scope: FRAME,
            parent_action: 0,
            policy_id: NONE,
        };
        (replay, candidate)
    }

    #[test]
    fn staged_candidate_is_observed_before_publication() {
        let (mut replay, _) = control();
        put(
            &mut replay,
            PENDING_TAG,
            0,
            &[0, 7, 1, NONE, NONE, 0, 0, 1, 1, 0, FRAME, NONE],
        );
        put(&mut replay, PENDING_TAG, PENDING_CAPACITY * 48, &[1]);
        let candidate = replay.pending_candidate();
        assert_eq!(candidate.len(), 1);
        assert_eq!(candidate[0].effective_grant_id, 1);
        assert_eq!(candidate[0].parent_grant_id, 0);
        assert_eq!(candidate[0].object_id, 7);
        assert_eq!(candidate[0].rights, 1);
        assert_eq!(replay.count(), 1, "observation must not mint a Grant");
        for (offset, value) in [
            (PENDING_CAPACITY * 48, PENDING_CAPACITY as u32 + 1),
            (0, 9),
            (4, 8),
            (28, 3),
        ] {
            let mut corrupt = replay.clone();
            put(&mut corrupt, PENDING_TAG, offset, &[value]);
            assert!(std::panic::catch_unwind(|| corrupt.pending_candidate()).is_err());
        }
    }

    #[test]
    fn suspended_writer_in_another_view_is_rejected() {
        let (mut replay, proposed) = control();
        put(
            &mut replay,
            GRANT_TAG,
            GRANT_WORDS * WORD,
            &[NONE, 7, FRAME, 2, 0, 0, 3, SUSPENDED, 0, NONE, 0, 0, 3],
        );
        put(
            &mut replay,
            GRANT_TAG,
            GRANT_CAPACITY * GRANT_WORDS * WORD,
            &[2],
        );
        put(
            &mut replay,
            PROJECTION_TAG,
            PROJECTION_WORDS * WORD,
            &[1, 7, 4, 4096, 1, 3, NONE],
        );
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                replay.user_entry(1, 8, 3, true, &[proposed], (0, 9));
            }))
            .is_err(),
            "closed epoch alone cannot excuse a suspended write projection"
        );
    }

    #[test]
    fn publication_counterexamples_fail_closed() {
        #[derive(Clone, Copy, Debug)]
        enum Corruption {
            Rights,
            Subject,
            Object,
            MissingProjection,
            ExtraGrant,
            WriteEpoch,
        }
        let (mut baseline, proposed) = control();
        baseline.user_entry(1, 8, 3, true, &[proposed], (0, 9));
        baseline.refused_target(&BTreeSet::from([3]));
        for corruption in [
            Corruption::Rights,
            Corruption::Subject,
            Corruption::Object,
            Corruption::MissingProjection,
            Corruption::ExtraGrant,
            Corruption::WriteEpoch,
        ] {
            let (mut replay, proposed) = control();
            match corruption {
                Corruption::Rights => put(&mut replay, GRANT_TAG, 6 * WORD, &[3]),
                Corruption::Subject => put(&mut replay, GRANT_TAG, 3 * WORD, &[2]),
                Corruption::Object => put(&mut replay, PROJECTION_TAG, WORD, &[8]),
                Corruption::MissingProjection => put(&mut replay, PROJECTION_TAG, 0, &[NONE]),
                Corruption::WriteEpoch => put(&mut replay, PROJECTION_TAG, 6 * WORD, &[0]),
                Corruption::ExtraGrant => {
                    put(
                        &mut replay,
                        GRANT_TAG,
                        GRANT_WORDS * WORD,
                        &[NONE, 8, FRAME, 1, 0, 0, 1, ACTIVE, 0, NONE, 0, 0],
                    );
                    put(
                        &mut replay,
                        GRANT_TAG,
                        GRANT_CAPACITY * GRANT_WORDS * WORD,
                        &[2],
                    );
                }
            }
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    replay.user_entry(1, 8, 3, true, &[proposed], (0, 9));
                }))
                .is_err(),
                "accepted {corruption:?}"
            );
        }
    }

    #[test]
    fn transient_denied_publications_are_not_hidden_by_cleanup() {
        for mint in [true, false] {
            let (mut replay, proposed) = control();
            replay.user_entry(1, 8, 3, true, &[proposed], (0, 9));
            if mint {
                let count_offset = GRANT_CAPACITY * GRANT_WORDS * WORD;
                put(&mut replay, GRANT_TAG, count_offset, &[2]);
                put(&mut replay, GRANT_TAG, count_offset, &[1]);
            } else {
                put(&mut replay, PROJECTION_TAG, 2 * WORD, &[4]);
                put(&mut replay, PROJECTION_TAG, 2 * WORD, &[3]);
            }
            assert!(
                std::panic::catch_unwind(|| replay.refused_target(&BTreeSet::from([3]))).is_err()
            );
        }
    }
}

fn word(bytes: &[u8], index: usize) -> u32 {
    u32::from_le_bytes(bytes[index * WORD..(index + 1) * WORD].try_into().unwrap())
}

impl GrantReplay {
    pub fn new() -> Self {
        // Kernel tables start with zero UNPUBLISHED rows, not the sentinel
        // EMPTY rows used when retiring formerly live storage. Count/view
        // fields keep these untouched rows outside the authority set.
        Self {
            table: vec![0; GRANT_CAPACITY * GRANT_WORDS * WORD + WORD],
            pending: [
                NONE,
                0,
                0,
                NONE,
                0,
                0,
                0,
                0,
                0,
                GRANT_POLICY_PARENT_KEEP,
                FRAME,
                NONE,
            ]
            .repeat(PENDING_CAPACITY)
            .into_iter()
            .chain([0])
            .flat_map(u32::to_le_bytes)
            .collect(),
            projections: vec![0; PROJECTION_CAPACITY * PROJECTION_WORDS * WORD],
            writes: 0,
            first_entries: 0,
            peak_count: 0,
            count_at_last_user: 0,
            observed_views: BTreeSet::new(),
        }
    }

    pub fn install(kernel: &[u8], symbols: &str, controller: &TxPlaneTestController) {
        let initial = Self::new();
        for (name, bytes, tag) in [
            (
                "minikernel::grant::TABLE",
                initial.table.as_slice(),
                GRANT_TAG,
            ),
            (
                "minikernel::grant::PROJECTIONS",
                initial.projections.as_slice(),
                PROJECTION_TAG,
            ),
            (
                "minikernel::grant::PENDING",
                initial.pending.as_slice(),
                PENDING_TAG,
            ),
        ] {
            let matches: Vec<_> = symbols
                .lines()
                .filter(|line| line.ends_with(name))
                .collect();
            assert_eq!(matches.len(), 1, "missing/ambiguous private Grant symbol");
            let fields: Vec<_> = matches[0].split_whitespace().collect();
            let symbol_address = u32::from_str_radix(fields[0], 16).unwrap();
            let symbol_size = usize::from_str_radix(fields[1], 16).unwrap();
            assert!(
                symbol_size >= bytes.len(),
                "private Grant symbol is smaller than its repr(C) payload"
            );
            // gkostd::SingleHartCell is repr(C) and stores its value last. The
            // leading bytes are its borrow guard plus alignment padding; watch
            // only the address-stable table payload used by this same build.
            let payload_offset = symbol_size - bytes.len();
            assert_eq!(
                payload_offset, WORD,
                "private Grant cell prefix changed; refresh the same-build observer layout"
            );
            let address = symbol_address
                .checked_add(payload_offset as u32)
                .expect("private Grant payload address overflow");
            // ELF32 program-header layout. Replay seeds must match the executed
            // PT_LOAD image; an incompatible private layout fails closed.
            let half = |offset| {
                u16::from_le_bytes(kernel[offset..offset + 2].try_into().unwrap()) as usize
            };
            let at = |offset| {
                u32::from_le_bytes(kernel[offset..offset + 4].try_into().unwrap()) as usize
            };
            let mut found = false;
            for index in 0..half(44) {
                let ph = at(28) + index * half(42);
                let va = at(ph + 8);
                if at(ph) != 1
                    || (address as usize) < va
                    || address as usize + bytes.len() > va + at(ph + 20)
                {
                    continue;
                }
                for (offset, expected) in bytes.iter().enumerate() {
                    let relative = address as usize + offset - va;
                    let actual = if relative < at(ph + 16) {
                        kernel[at(ph + 4) + relative]
                    } else {
                        0
                    };
                    assert_eq!(
                        actual, *expected,
                        "private Grant initial image differs: {name}+{offset}"
                    );
                }
                found = true;
            }
            assert!(found, "Grant symbol outside load image");
            controller.watch_kernel_memory(address, bytes.len() as u32, tag);
        }
    }

    pub fn apply(&mut self, tag: u32, offset: usize, bytes: &[u8]) -> bool {
        let target = match tag {
            GRANT_TAG => &mut self.table,
            PROJECTION_TAG => &mut self.projections,
            PENDING_TAG => &mut self.pending,
            _ => return false,
        };
        target[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.writes += 1;
        self.peak_count = self.peak_count.max(self.count());
        for row in self.projections.chunks_exact(PROJECTION_WORDS * WORD) {
            if word(row, 0) != NONE && word(row, 2) != 0 && word(row, 4) != 0 {
                self.observed_views.insert(word(row, 2));
            }
        }
        true
    }

    fn count(&self) -> usize {
        let count = word(&self.table, GRANT_CAPACITY * GRANT_WORDS) as usize;
        assert!(count <= GRANT_CAPACITY, "Grant count overflow");
        count
    }

    fn row(&self, id: u32) -> &[u8] {
        assert!(
            (id as usize) < self.count(),
            "candidate Grant was not minted"
        );
        let start = id as usize * GRANT_WORDS * WORD;
        &self.table[start..start + GRANT_WORDS * WORD]
    }

    /// Root imports already exist before root CALL_ENTER. Read their observed
    /// rows at that boundary, before contract execution can change the table.
    pub fn root_candidate(&self) -> Vec<ProposedGrantViewV1> {
        use txplane_abi::suite::stable_v1::hook::{
            PROPOSED_GRANT_DOMAIN_BOUND, PROPOSED_GRANT_ROOT_ARGUMENT,
        };
        (0..self.count() as u32)
            .map(|id| {
                let r = self.row(id);
                assert_eq!(word(r, 7), ACTIVE);
                assert_eq!(word(r, 0), NONE);
                let kind = match (word(r, 2), word(r, 3)) {
                    (FRAME, 0) => PROPOSED_GRANT_ROOT_ARGUMENT,
                    (DOMAIN, _) => PROPOSED_GRANT_DOMAIN_BOUND,
                    _ => panic!("invalid observed root Grant"),
                };
                ProposedGrantViewV1 {
                    source_kind: kind,
                    effective_grant_id: id,
                    parent_grant_id: NONE,
                    object_id: word(r, 1),
                    rights: word(r, 6),
                    receiver_scope: word(r, 2),
                    parent_action: 0,
                    policy_id: NONE,
                }
            })
            .collect()
    }

    /// Read the real, staged child candidate, never the later published table.
    pub fn pending_candidate(&self) -> Vec<ProposedGrantViewV1> {
        use txplane_abi::suite::stable_v1::hook::{
            PROPOSED_GRANT_DERIVED, PROPOSED_GRANT_DOMAIN_BOUND,
        };
        let count = word(&self.pending, PENDING_CAPACITY * 12) as usize;
        assert!(count <= PENDING_CAPACITY, "pending Grant count overflow");
        let mut derived = 0;
        (0..count)
            .map(|i| {
                let slot = &self.pending[i * 48..(i + 1) * 48];
                let parent = word(slot, 0);
                if parent == NONE {
                    let id = word(slot, 11);
                    let row = self.row(id);
                    assert_eq!(word(row, 2), DOMAIN);
                    assert_eq!(word(row, 7), ACTIVE);
                    ProposedGrantViewV1 {
                        source_kind: PROPOSED_GRANT_DOMAIN_BOUND,
                        effective_grant_id: id,
                        parent_grant_id: NONE,
                        object_id: word(row, 1),
                        rights: word(row, 6),
                        receiver_scope: DOMAIN,
                        parent_action: 0,
                        policy_id: NONE,
                    }
                } else {
                    let row = self.row(parent);
                    assert_eq!(
                        word(slot, 1),
                        word(row, 1),
                        "pending object differs from parent"
                    );
                    assert_eq!(
                        word(slot, 7) & !word(row, 6),
                        0,
                        "pending rights amplification"
                    );
                    let id = self.count() as u32 + derived;
                    derived += 1;
                    assert!((id as usize) < GRANT_CAPACITY);
                    ProposedGrantViewV1 {
                        source_kind: PROPOSED_GRANT_DERIVED,
                        effective_grant_id: id,
                        parent_grant_id: parent,
                        object_id: word(slot, 1),
                        rights: word(slot, 7),
                        receiver_scope: word(slot, 10),
                        parent_action: word(slot, 9),
                        policy_id: word(slot, 3),
                    }
                }
            })
            .collect()
    }

    pub fn user_entry(
        &mut self,
        frame: u32,
        domain: u32,
        view: u32,
        first: bool,
        proposed: &[ProposedGrantViewV1],
        caller: (u32, u32),
    ) {
        let mut available = BTreeSet::new();
        for id in 0..self.count() as u32 {
            let row = self.row(id);
            if word(row, 7) == ACTIVE
                && ((word(row, 2) == FRAME && word(row, 3) == frame)
                    || (word(row, 2) == DOMAIN && word(row, 3) == domain))
            {
                available.insert(id);
            }
        }
        if first {
            for grant in proposed {
                let row = self.row(grant.effective_grant_id);
                assert_eq!(word(row, 7), ACTIVE);
                // Root CALL_ENTER enumerates imported roots for all domains;
                // only this frame's own domain roots may be projected. Child
                // CALL_ENTER instead enumerates this invocation's candidates.
                if frame != 0 {
                    assert!(
                        available.contains(&grant.effective_grant_id),
                        "candidate absent from active authority"
                    );
                }
                assert_eq!(word(row, 0), grant.parent_grant_id);
                assert_eq!(word(row, 1), grant.object_id);
                assert_eq!(
                    word(row, 2),
                    grant.receiver_scope,
                    "publication-time receiver scope"
                );
                assert_eq!(word(row, 6), grant.rights);
                if grant.parent_grant_id != NONE {
                    let parent = self.row(grant.parent_grant_id);
                    assert_eq!(word(parent, 1), grant.object_id);
                    assert_eq!(
                        grant.rights & !word(parent, 6),
                        0,
                        "derived rights amplification"
                    );
                    assert!(
                        (word(parent, 2) == FRAME && word(parent, 3) == caller.0)
                            || (word(parent, 2) == DOMAIN && word(parent, 3) == caller.1),
                        "derived source does not belong to the actual caller"
                    );
                }
            }
            for id in &available {
                let row = self.row(*id);
                assert!(
                    word(row, 2) == DOMAIN || proposed.iter().any(|p| p.effective_grant_id == *id),
                    "unannounced active frame Grant"
                );
            }
            self.first_entries += 1;
        }
        let mut projected = BTreeSet::new();
        for row in self.projections.chunks_exact(PROJECTION_WORDS * WORD) {
            if word(row, 0) == NONE || word(row, 4) == 0 {
                continue;
            }
            if word(row, 2) != view {
                let grant = self.row(word(row, 0));
                assert!(
                    word(grant, 7) != SUSPENDED || word(row, 5) & 2 == 0,
                    "suspended Grant retains a writable projection at real USER entry"
                );
                assert_eq!(
                    word(row, 6),
                    NONE,
                    "suspended view retains an open write interval"
                );
                continue;
            }
            let id = word(row, 0);
            assert!(
                available.contains(&id),
                "projection exposes unavailable Grant"
            );
            assert_eq!(
                word(row, 1),
                word(self.row(id), 1),
                "projection object mismatch"
            );
            const WRITE: u32 = 2;
            assert_eq!(
                word(row, 6) != NONE,
                word(row, 5) & WRITE != 0,
                "active projection write interval disagrees with MappingRights"
            );
            assert_eq!(
                word(row, 5),
                word(self.row(id), 12),
                "installed MappingRights differ from Grant M"
            );
            assert_eq!(
                word(row, 5) & !word(self.row(id), 6),
                0,
                "M amplifies logical Grant rights"
            );
            assert!(projected.insert(id), "duplicate projection");
        }
        if first {
            // Independent Grants keep their own logical/M permissions. The
            // physical object mapping is their union, never publication order.
            let objects = |ids: &BTreeSet<u32>| {
                ids.iter()
                    .map(|id| word(self.row(*id), 1))
                    .collect::<BTreeSet<_>>()
            };
            assert_eq!(
                objects(&projected),
                objects(&available),
                "initial object projection incomplete"
            );
            for grant in proposed
                .iter()
                .filter(|p| available.contains(&p.effective_grant_id))
            {
                assert!(
                    projected.contains(&grant.effective_grant_id),
                    "requested Grant lacks a projection"
                );
            }
        }
        // Every activation, including parent resume, must expose all and only
        // its available Grants. Other views may retain PTEs but no open epoch.
        assert_eq!(
            projected, available,
            "USER projection differs from current authority"
        );
        self.count_at_last_user = self.count();
        eprintln!(
            "T9_GRANT_PUBLICATION frame={frame} domain={domain} view={view} first={first} available={available:?} projected={projected:?}"
        );
    }

    pub fn refused_target(&self, published_views: &BTreeSet<u32>) {
        // All T9 denial/fail-stop cases terminate the transaction. No subsequent
        // object creation can legitimately mint a Grant after the last USER entry.
        assert_eq!(
            self.peak_count, self.count_at_last_user,
            "refused candidate minted a Grant, even transiently"
        );
        assert!(
            self.observed_views.is_subset(published_views),
            "refused target transiently acquired a projection"
        );
        for row in self.projections.chunks_exact(PROJECTION_WORDS * WORD) {
            if word(row, 0) != NONE && word(row, 2) != 0 && word(row, 4) != 0 {
                assert!(
                    published_views.contains(&word(row, 2)),
                    "refused target acquired a projection"
                );
            }
        }
    }
}
