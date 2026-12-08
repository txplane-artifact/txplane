//! Input-ordered reservations. Waiting transactions reserve every resource too.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ResourceKey {
    Object(u64),
    Gas(u64),
    Binding(u64, u32),
    BindingDirectory(u64),
    ConfigEpoch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseMode {
    Read,
    Write,
}

#[derive(Clone, Debug, Default)]
pub struct ResourcePlan {
    pub resources: BTreeMap<ResourceKey, LeaseMode>,
    pub may_create: bool,
    pub configuration_barrier: bool,
}

impl ResourcePlan {
    pub fn reserve(&mut self, key: ResourceKey, mode: LeaseMode) {
        self.resources
            .entry(key)
            .and_modify(|old| {
                if mode == LeaseMode::Write {
                    *old = mode;
                }
            })
            .or_insert(mode);
    }

    pub fn allows_write(&self, key: ResourceKey) -> bool {
        self.resources.get(&key) == Some(&LeaseMode::Write)
    }
}

#[derive(Default)]
struct Reservation {
    writer: Option<usize>,
    readers: BTreeSet<usize>,
}

struct Waiting {
    plan: ResourcePlan,
    predecessors: usize,
    dependents: BTreeSet<usize>,
    dispatched: bool,
}

/// The coordinator owns this small index; workers never wait inside it.
#[derive(Default)]
pub(crate) struct Scheduler {
    resources: BTreeMap<ResourceKey, Reservation>,
    pending: BTreeMap<usize, Waiting>,
    ready: BTreeSet<usize>,
}

impl Scheduler {
    pub fn register(&mut self, seq: usize, plan: ResourcePlan) -> usize {
        assert!(!self.pending.contains_key(&seq));
        let mut predecessors = BTreeSet::new();
        for (key, mode) in &plan.resources {
            let reservation = self.resources.entry(*key).or_default();
            predecessors.extend(reservation.writer);
            if *mode == LeaseMode::Read {
                reservation.readers.insert(seq);
            } else {
                predecessors.append(&mut reservation.readers);
                reservation.writer = Some(seq);
            }
        }
        for predecessor in &predecessors {
            assert!(*predecessor < seq, "reservations must follow input order");
            self.pending
                .get_mut(predecessor)
                .expect("live reservation")
                .dependents
                .insert(seq);
        }
        let count = predecessors.len();
        if count == 0 {
            self.ready.insert(seq);
        }
        self.pending.insert(
            seq,
            Waiting {
                plan,
                predecessors: count,
                dependents: BTreeSet::new(),
                dispatched: false,
            },
        );
        count
    }

    pub fn pop_ready(&mut self) -> Option<(usize, ResourcePlan)> {
        let seq = self.ready.pop_first()?;
        let transaction = self.pending.get_mut(&seq).expect("ready transaction");
        assert!(!transaction.dispatched);
        transaction.dispatched = true;
        Some((seq, transaction.plan.clone()))
    }

    pub fn complete(&mut self, seq: usize) {
        let transaction = self.pending.remove(&seq).expect("terminal transaction");
        assert!(transaction.dispatched);
        for key in transaction.plan.resources.keys() {
            let reservation = self.resources.get_mut(key).expect("registered resource");
            if reservation.writer == Some(seq) {
                reservation.writer = None;
            }
            reservation.readers.remove(&seq);
            if reservation.writer.is_none() && reservation.readers.is_empty() {
                self.resources.remove(key);
            }
        }
        for dependent in transaction.dependents {
            let next = self.pending.get_mut(&dependent).expect("live successor");
            next.predecessors -= 1;
            if next.predecessors == 0 {
                self.ready.insert(dependent);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(keys: &[(u64, LeaseMode)]) -> ResourcePlan {
        let mut plan = ResourcePlan::default();
        for (key, mode) in keys {
            plan.reserve(ResourceKey::Object(*key), *mode);
        }
        plan
    }
    use LeaseMode::{Read as R, Write as W};

    #[test]
    fn waiting_writer_reserves_all_keys_and_does_not_block_unrelated_work() {
        let mut s = Scheduler::default();
        assert_eq!(s.register(0, plan(&[(1, W)])), 0);
        assert_eq!(s.register(1, plan(&[(1, W), (2, W)])), 1);
        assert_eq!(s.register(2, plan(&[(2, W)])), 1);
        s.register(3, plan(&[(3, W)]));
        assert_eq!(s.pop_ready().unwrap().0, 0);
        assert_eq!(s.pop_ready().unwrap().0, 3);
        assert!(s.pop_ready().is_none());
        s.complete(0);
        assert_eq!(s.pop_ready().unwrap().0, 1);
        s.complete(1);
        assert_eq!(s.pop_ready().unwrap().0, 2);
        s.complete(2);
        s.complete(3);
        assert!(s.resources.is_empty());
    }

    #[test]
    fn readers_share_but_cannot_pass_a_waiting_writer() {
        let mut s = Scheduler::default();
        for (seq, mode) in [R, R, W, R].into_iter().enumerate() {
            s.register(seq, plan(&[(1, mode)]));
        }
        assert_eq!(s.pop_ready().unwrap().0, 0);
        assert_eq!(s.pop_ready().unwrap().0, 1);
        s.complete(1);
        assert!(s.pop_ready().is_none());
        s.complete(0);
        assert_eq!(s.pop_ready().unwrap().0, 2);
        s.complete(2);
        assert_eq!(s.pop_ready().unwrap().0, 3);
        s.complete(3);
        assert!(s.resources.is_empty());
    }

    #[test]
    fn successor_starts_while_unrelated_slow_transaction_is_running() {
        let mut s = Scheduler::default();
        for (seq, key) in [1, 2, 1, 3].into_iter().enumerate() {
            s.register(seq, plan(&[(key, W)]));
        }
        assert_eq!(s.pop_ready().unwrap().0, 0);
        assert_eq!(s.pop_ready().unwrap().0, 1);
        s.complete(0);
        assert_eq!(s.pop_ready().unwrap().0, 2);
        assert_eq!(s.pop_ready().unwrap().0, 3);
    }
}
