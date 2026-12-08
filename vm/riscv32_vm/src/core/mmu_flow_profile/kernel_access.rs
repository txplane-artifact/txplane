//! BB1 KERNEL scalar attribution, compiled only with Host flow diagnostics.
//! Sample LOAD and STORE separately, once per 512 eligible body entries. Only
//! completed successful scalar accesses contribute time; faults and bodies
//! which never enter scoped scalar access have separate populations. No signal
//! handler calls this collector, and no per-access timeline event is emitted.

use super::{Counter, HostDataPopulation, increment, increment_by};
use std::{cell::RefCell, marker::PhantomData, rc::Rc, time::Instant};

#[derive(Clone, Copy)]
pub(crate) enum KernelAccessStage {
    Envelope,
    Identity,
    Binding,
    Shape,
    Address,
    Access,
    WriteTarget,
    Evidence,
    Result,
}

impl KernelAccessStage {
    const COUNT: usize = 9;
}

struct Record {
    id: u64,
    store: bool,
    times: [u64; KernelAccessStage::COUNT],
    seen: u16,
    success: bool,
    closed: bool,
    invalid: bool,
}

#[derive(Default)]
struct Collector {
    ordinals: [u64; 2],
    next_id: u64,
    epoch: u64,
    depth: usize,
    active: Option<Record>,
}

thread_local! {
    static COLLECTOR: RefCell<Collector> = RefCell::new(Collector::default());
}

fn invalidate() {
    super::STATE.with(|state| state.borrow_mut().overflowed = true);
}

pub(super) fn reset() -> bool {
    COLLECTOR.with(|slot| {
        let mut state = slot.borrow_mut();
        let active = state.depth != 0;
        state.epoch = state.epoch.wrapping_add(1);
        state.ordinals = [0; 2];
        state.depth = 0;
        state.active = None;
        active
    })
}

pub(super) fn active() -> bool {
    COLLECTOR.with(|slot| slot.borrow().depth != 0)
}

/// Suspends a parent selection during re-entry, including USER and BB1's other
/// profiling group. None never reads the clock or creates a selected sample.
pub(crate) struct KernelAccessSample {
    previous: Option<Record>,
    epoch: u64,
    id: Option<u64>,
    _thread_local: PhantomData<Rc<()>>,
}

impl KernelAccessSample {
    pub(crate) fn begin(population: Option<HostDataPopulation>) -> Self {
        let store = match population {
            Some(HostDataPopulation::KernelLoad) => Some(false),
            Some(HostDataPopulation::KernelStore) => Some(true),
            _ => None,
        };
        COLLECTOR.with(|slot| {
            let mut state = slot.borrow_mut();
            let previous = state.active.take();
            state.depth += 1;
            if let Some(store) = store {
                let ordinal = &mut state.ordinals[usize::from(store)];
                let selected = *ordinal % super::BB_SAMPLE_STRIDE == 0;
                *ordinal = ordinal.saturating_add(1);
                increment(if store {
                    Counter::HostKernelStoreAttempts
                } else {
                    Counter::HostKernelLoadAttempts
                });
                if selected {
                    increment(if store {
                        Counter::HostKernelStoreSampleTargets
                    } else {
                        Counter::HostKernelLoadSampleTargets
                    });
                    state.next_id = state.next_id.wrapping_add(1);
                    state.active = Some(Record {
                        id: state.next_id,
                        store,
                        times: [0; KernelAccessStage::COUNT],
                        seen: 0,
                        success: false,
                        closed: false,
                        invalid: false,
                    });
                }
            }
            Self {
                previous,
                epoch: state.epoch,
                id: state.active.as_ref().map(|record| record.id),
                _thread_local: PhantomData,
            }
        })
    }
}

impl Drop for KernelAccessSample {
    fn drop(&mut self) {
        let record = COLLECTOR.with(|slot| {
            let mut state = slot.borrow_mut();
            if self.epoch != state.epoch
                || state.depth == 0
                || state.active.as_ref().map(|record| record.id) != self.id
            {
                invalidate();
                return None;
            }
            state.depth -= 1;
            std::mem::replace(&mut state.active, self.previous.take())
        });
        let Some(record) = record else { return };
        use Counter::*;
        if record.seen & 1 == 0 {
            increment(if record.store {
                HostKernelStoreMissedSamples
            } else {
                HostKernelLoadMissedSamples
            });
            return;
        }
        if !record.success {
            increment(if record.store {
                HostKernelStoreFailedSamples
            } else {
                HostKernelLoadFailedSamples
            });
            return;
        }
        let required = if record.store { 0x1ff } else { 0x13f };
        if record.invalid || record.seen != required || !record.closed {
            invalidate();
            return;
        }
        increment(if record.store {
            HostKernelStoreSuccessSamples
        } else {
            HostKernelLoadSuccessSamples
        });
        let counters = if record.store {
            [
                HostKernelStoreEnvelopeSampleNs,
                HostKernelStoreIdentitySampleNs,
                HostKernelStoreBindingSampleNs,
                HostKernelStoreShapeSampleNs,
                HostKernelStoreAddressSampleNs,
                HostKernelStoreAccessSampleNs,
                HostKernelStoreWriteTargetSampleNs,
                HostKernelStoreEvidenceSampleNs,
                HostKernelStoreResultSampleNs,
            ]
        } else {
            [
                HostKernelLoadEnvelopeSampleNs,
                HostKernelLoadIdentitySampleNs,
                HostKernelLoadBindingSampleNs,
                HostKernelLoadShapeSampleNs,
                HostKernelLoadAddressSampleNs,
                HostKernelLoadAccessSampleNs,
                HostKernelLoadWriteTargetSampleNs,
                HostKernelLoadEvidenceSampleNs,
                HostKernelLoadResultSampleNs,
            ]
        };
        // All counter writes happen after the access, outside its timers.
        for (counter, ns) in counters.into_iter().zip(record.times) {
            increment_by(counter, ns);
        }
    }
}

pub(crate) struct KernelAccessSpan {
    selected: Option<(u64, Instant)>,
    stage: KernelAccessStage,
    _thread_local: PhantomData<Rc<()>>,
}

impl KernelAccessSpan {
    #[inline]
    pub(crate) fn new(stage: KernelAccessStage) -> Self {
        let id = COLLECTOR.with(|slot| {
            slot.borrow()
                .active
                .as_ref()
                .filter(|record| !record.closed)
                .map(|record| record.id)
        });
        Self {
            selected: id.map(|id| (id, Instant::now())),
            stage,
            _thread_local: PhantomData,
        }
    }

    pub(crate) fn finish(&mut self) {
        let Some((id, started)) = self.selected.take() else {
            return;
        };
        let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        COLLECTOR.with(|slot| {
            let mut state = slot.borrow_mut();
            let Some(record) = state.active.as_mut().filter(|record| record.id == id) else {
                invalidate();
                return;
            };
            let bit = 1 << self.stage as usize;
            record.invalid |= record.seen & bit != 0 || ns == u64::MAX;
            record.seen |= bit;
            record.times[self.stage as usize] = ns;
            if matches!(self.stage, KernelAccessStage::Envelope) {
                record.closed = true;
            }
        });
    }
}

impl Drop for KernelAccessSpan {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) fn kernel_access_succeeded() {
    COLLECTOR.with(|slot| {
        if let Some(record) = slot.borrow_mut().active.as_mut() {
            record.invalid |= record.closed;
            record.success = true;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn successful_stages(store: bool) {
        let _envelope = KernelAccessSpan::new(KernelAccessStage::Envelope);
        for stage in [
            KernelAccessStage::Identity,
            KernelAccessStage::Binding,
            KernelAccessStage::Shape,
            KernelAccessStage::Address,
            KernelAccessStage::Access,
            KernelAccessStage::Result,
        ] {
            drop(KernelAccessSpan::new(stage));
        }
        if store {
            drop(KernelAccessSpan::new(KernelAccessStage::WriteTarget));
            drop(KernelAccessSpan::new(KernelAccessStage::Evidence));
        }
        kernel_access_succeeded();
    }

    #[test]
    fn successes_faults_and_misses_do_not_share_timing_population() {
        super::super::reset();
        {
            let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelLoad));
            successful_stages(false);
        }
        {
            let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelStore));
            let _failed = KernelAccessSpan::new(KernelAccessStage::Envelope);
        }
        let snapshot = super::super::snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.counter(Counter::HostKernelLoadSuccessSamples), 1);
        assert_eq!(snapshot.counter(Counter::HostKernelStoreFailedSamples), 1);
        assert_eq!(
            snapshot.counter(Counter::HostKernelStoreEnvelopeSampleNs),
            0
        );
        super::super::reset();
        drop(KernelAccessSample::begin(Some(
            HostDataPopulation::KernelLoad,
        )));
        assert_eq!(
            super::super::snapshot().counter(Counter::HostKernelLoadMissedSamples),
            1
        );
    }

    #[test]
    fn nested_user_and_unselected_accesses_cannot_pollute_parent() {
        super::super::reset();
        {
            let _outer = KernelAccessSample::begin(Some(HostDataPopulation::KernelStore));
            {
                let _user = KernelAccessSample::begin(Some(HostDataPopulation::UserLoad));
                successful_stages(false);
            }
            successful_stages(true);
        }
        for _ in 0..511 {
            let _unselected = KernelAccessSample::begin(Some(HostDataPopulation::KernelStore));
            successful_stages(true);
        }
        let snapshot = super::super::snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.counter(Counter::HostKernelStoreAttempts), 512);
        assert_eq!(snapshot.counter(Counter::HostKernelStoreSuccessSamples), 1);
        assert_eq!(snapshot.counter(Counter::HostKernelLoadAttempts), 0);
    }

    #[test]
    fn incomplete_success_and_active_reset_are_diagnostic_faults() {
        super::super::reset();
        {
            let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelLoad));
            let _envelope = KernelAccessSpan::new(KernelAccessStage::Envelope);
            kernel_access_succeeded();
        }
        assert!(super::super::snapshot().overflowed);
        super::super::reset();
        let sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelLoad));
        assert!(super::super::snapshot().overflowed);
        super::super::reset();
        drop(sample);
        assert!(super::super::snapshot().overflowed);
    }
}
