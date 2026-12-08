//! Bounded open-loop admission. Producer never waits for transaction completion.
//! This is a local single-worker queue, not a network or consensus benchmark.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub interval_ns: u64,
    pub capacity: usize,
    pub drain_ns: u64,
}

impl Plan {
    pub fn validate(&self, count: usize) -> bool {
        (1..=256).contains(&count)
            && (1..=256).contains(&self.capacity)
            && (100_000..=100_000_000).contains(&self.interval_ns)
            && (1..=30_000_000_000).contains(&self.drain_ns)
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Record {
    pub index: usize,
    pub scheduled_ns: u64,
    pub attempted_ns: Option<u64>,
    pub enqueued_ns: Option<u64>,
    pub service_start_ns: Option<u64>,
    pub completed_ns: Option<u64>,
    pub transaction_id: Option<u64>,
    pub state: &'static str,
}

struct State {
    queue: VecDeque<usize>,
    records: Vec<Record>,
    done: bool,
    stop: bool,
    peak: usize,
}

pub(super) struct Queue {
    shared: Arc<(Mutex<State>, Condvar)>,
    producer: Option<JoinHandle<()>>,
    clock: Instant,
    pub origin_ns: u64,
    pub deadline_ns: u64,
    pub plan: Plan,
}

fn now(clock: Instant) -> u64 {
    clock.elapsed().as_nanos() as u64
}

impl Queue {
    pub fn start(plan: Plan, count: usize, clock: Instant) -> Self {
        assert!(plan.validate(count));
        let origin_ns = now(clock);
        let deadline_ns = origin_ns + (count as u64 - 1) * plan.interval_ns + plan.drain_ns;
        let shared = Arc::new((
            Mutex::new(State {
                queue: VecDeque::new(),
                records: (0..count)
                    .map(|index| Record {
                        index,
                        scheduled_ns: origin_ns + index as u64 * plan.interval_ns,
                        attempted_ns: None,
                        enqueued_ns: None,
                        service_start_ns: None,
                        completed_ns: None,
                        transaction_id: None,
                        state: "not-emitted",
                    })
                    .collect(),
                done: false,
                stop: false,
                peak: 0,
            }),
            Condvar::new(),
        ));
        let other = shared.clone();
        let capacity = plan.capacity;
        let producer = std::thread::spawn(move || {
            for index in 0..count {
                let scheduled = origin_ns + index as u64 * plan.interval_ns;
                let current = now(clock);
                if current < scheduled {
                    std::thread::sleep(Duration::from_nanos(scheduled - current));
                }
                let (lock, wake) = &*other;
                let mut state = lock.lock().unwrap();
                if state.stop {
                    break;
                }
                let emitted = now(clock);
                state.records[index].attempted_ns = Some(emitted);
                if emitted >= deadline_ns {
                    state.records[index].state = "deadline-before-enqueue";
                } else if state.queue.len() == capacity {
                    state.records[index].state = "queue-full";
                } else {
                    state.records[index].enqueued_ns = Some(emitted);
                    state.records[index].state = "queued";
                    state.queue.push_back(index);
                    state.peak = state.peak.max(state.queue.len());
                }
                wake.notify_one();
            }
            let (lock, wake) = &*other;
            lock.lock().unwrap().done = true;
            wake.notify_one();
        });
        Self {
            shared,
            producer: Some(producer),
            clock,
            origin_ns,
            deadline_ns,
            plan,
        }
    }

    pub fn next(&self) -> Option<usize> {
        let (lock, wake) = &*self.shared;
        let mut state = lock.lock().unwrap();
        loop {
            let current = now(self.clock);
            if current >= self.deadline_ns {
                return None;
            }
            if let Some(index) = state.queue.pop_front() {
                state.records[index].service_start_ns = Some(current);
                state.records[index].state = "in-service";
                return Some(index);
            }
            if state.done {
                return None;
            }
            state = wake
                .wait_timeout(state, Duration::from_nanos(self.deadline_ns - current))
                .unwrap()
                .0;
        }
    }

    pub fn complete(&self, index: usize, transaction_id: u64, end: u64, committed: bool) {
        let mut state = self.shared.0.lock().unwrap();
        let record = &mut state.records[index];
        record.completed_ns = Some(end);
        record.transaction_id = Some(transaction_id);
        record.state = if committed { "committed" } else { "rejected" };
    }

    pub fn finish(mut self) -> serde_json::Value {
        // Finish all planned arrival attempts even after drain deadline. No
        // in-flight VM cancellation: completion beyond deadline is explicit.
        self.producer.take().unwrap().join().unwrap();
        let state = self.shared.0.lock().unwrap();
        let mut records = state.records.clone();
        for record in &mut records {
            if record.state == "queued" {
                record.state = "drain-expired";
            }
        }
        serde_json::json!({"schema": "txplane.open-arrival.v1", "plan": self.plan,
            "origin_ns": self.origin_ns, "deadline_ns": self.deadline_ns,
            "end_ns": now(self.clock), "peak_queue": state.peak, "records": records,
            "cleanup": "included in run_next; no separate cleanup-completion clock",
            "worker_count": 1, "admission": "independent producer, nonblocking bounded FIFO",
            "retention": "bounded <=256 requests; receipts and dedup IDs retained until process exit"})
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let Some(producer) = self.producer.take() {
            self.shared.0.lock().unwrap().stop = true;
            let _ = producer.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn producer_does_not_wait_for_slow_consumer_and_keeps_overflow() {
        let q = Queue::start(
            Plan {
                interval_ns: 100_000,
                capacity: 1,
                drain_ns: 30_000_000_000,
            },
            16,
            Instant::now(),
        );
        std::thread::sleep(Duration::from_millis(20));
        let result = q.finish();
        let rows = result["records"].as_array().unwrap();
        assert_eq!(rows.len(), 16);
        assert!(rows.iter().all(|r| r["attempted_ns"].is_number()));
        assert_eq!(
            rows.iter().filter(|r| r["state"] == "queue-full").count(),
            15
        );
    }
    #[test]
    fn reject_unbounded_plans() {
        let p = Plan {
            interval_ns: 100_000,
            capacity: 8,
            drain_ns: 1000,
        };
        assert!(p.validate(256));
        assert!(!p.validate(257));
        assert!(!Plan { capacity: 0, ..p }.validate(1));
    }
}
