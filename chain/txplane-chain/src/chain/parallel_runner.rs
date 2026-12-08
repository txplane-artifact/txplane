//! An independent streaming runner. It shares execution rules, never a serial runner.
use super::{
    execution_core::{ExecutedTransaction, ExecutionCore},
    ledger::{LedgerSnapshot, MemoryLedger},
    parallel_ledger::ParallelLedger,
    parallel_scheduler::{LeaseMode, ResourceKey, ResourcePlan, Scheduler},
    runner::RunnerConfig,
};
use crate::{
    ChainError, ErrorCode,
    abi::{Transaction, TransactionReceipt, decode_transaction},
    vm::VmFactory,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, mpsc},
    time::Instant,
};

#[derive(Clone, Debug)]
pub struct ParallelRunnerConfig {
    pub runtime: super::runtime_config::FrozenRuntimeConfig,
    pub execution: RunnerConfig,
    pub workers: usize,
    pub window_size: usize,
    pub ledger_shards: usize,
    pub cpu_set: Vec<usize>,
    pub control_cpu: Option<usize>,
    pub capture_effects: bool,
}
impl ParallelRunnerConfig {
    pub fn from_runtime(runtime: &super::runtime_config::FrozenRuntimeConfig) -> Self {
        Self {
            runtime: runtime.clone(),
            execution: RunnerConfig::default(),
            workers: runtime.scheduler().workers,
            window_size: runtime.scheduler().window_size,
            ledger_shards: runtime.scheduler().ledger_shards,
            cpu_set: runtime.scheduler().cpu_set.clone(),
            control_cpu: runtime.scheduler().control_cpu,
            capture_effects: false,
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct TransactionTiming {
    pub seq: usize,
    pub transaction_id: u64,
    pub worker: usize,
    pub commit_worker: usize,
    pub entered_ns: u64,
    pub registered_ns: u64,
    pub execute_start_ns: u64,
    pub execute_end_ns: u64,
    pub commit_start_ns: u64,
    pub commit_end_ns: u64,
    pub terminal_ns: u64,
    pub storage_wait_ns: u64,
    pub create_wait_ns: u64,
    pub predecessors: usize,
    pub prepare_ns: u64,
    pub vm_ns: u64,
    pub vm_start_ns: Option<u64>,
    pub vm_end_ns: Option<u64>,
    pub cleanup_ns: u64,
    pub validate_ns: u64,
}

pub struct ParallelRun {
    pub receipts: Vec<TransactionReceipt>,
    pub effects: Vec<serde_json::Value>,
    pub timings: Vec<TransactionTiming>,
    pub elapsed_ns: u64,
    pub initialization_ns: u64,
    pub max_active: usize,
    pub shard_contentions: Vec<u64>,
}

pub struct ParallelTransactionRunner<B> {
    ledger: Arc<ParallelLedger>,
    config: ParallelRunnerConfig,
    builder: B,
    seen: BTreeSet<u64>,
    failed: bool,
}

struct PreparedWork {
    transaction: Transaction,
    plan: ResourcePlan,
    before: MemoryLedger,
    view: MemoryLedger,
    execution: ExecutedTransaction,
    timing: TransactionTiming,
}
enum Task {
    Execute(usize, Transaction, ResourcePlan, TransactionTiming),
    Commit(Box<PreparedWork>),
}
enum Event {
    Ready(usize),
    Prepared(usize, Box<PreparedWork>),
    Terminal(
        usize,
        usize,
        TransactionReceipt,
        TransactionTiming,
        serde_json::Value,
    ),
    Fault(ChainError),
}
fn fault(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::CommitFailed, message)
}
fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

/// Linux's existing taskset utility changes only the calling worker's TID.
/// This setup happens before admitting measured transactions.
pub fn pin_current_thread(cpu: usize) -> Result<(), ChainError> {
    let link = std::fs::read_link("/proc/thread-self").map_err(|e| fault(e.to_string()))?;
    let tid = link
        .file_name()
        .ok_or_else(|| fault("missing native thread id"))?;
    let result = std::process::Command::new("taskset")
        .args(["-pc", &cpu.to_string()])
        .arg(tid)
        .output()
        .map_err(|e| fault(e.to_string()))?;
    if !result.status.success() {
        return Err(fault(format!(
            "worker affinity failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let status =
        std::fs::read_to_string("/proc/thread-self/status").map_err(|e| fault(e.to_string()))?;
    if !status.lines().any(|l| {
        l.strip_prefix("Cpus_allowed_list:")
            .is_some_and(|v| v.trim() == cpu.to_string())
    }) {
        return Err(fault("worker affinity did not match requested CPU"));
    }
    Ok(())
}

impl<F, B> ParallelTransactionRunner<B>
where
    F: VmFactory,
    B: Fn(usize) -> Result<F, ChainError> + Sync,
{
    pub fn new(
        initial: LedgerSnapshot,
        config: ParallelRunnerConfig,
        builder: B,
    ) -> Result<Self, ChainError> {
        if config.workers == 0
            || config.window_size == 0
            || config.workers > 256
            || (!config.cpu_set.is_empty() && config.cpu_set.len() != config.workers)
        {
            return Err(fault(
                "workers/window must be positive and affinity must name each worker",
            ));
        }
        let mut physical = BTreeSet::new();
        for cpu in config.cpu_set.iter().chain(config.control_cpu.as_ref()) {
            let root = format!("/sys/devices/system/cpu/cpu{cpu}/topology");
            let package = std::fs::read_to_string(format!("{root}/physical_package_id"))
                .map_err(|e| fault(e.to_string()))?;
            let core = std::fs::read_to_string(format!("{root}/core_id"))
                .map_err(|e| fault(e.to_string()))?;
            if !physical.insert((package, core)) {
                return Err(fault(
                    "workers and coordinator require different physical cores, not SMT siblings",
                ));
            }
        }
        let initial = if initial.runner_environment().is_none() {
            let height = initial
                .runner_block_height()
                .unwrap_or(config.execution.block_height);
            let suite = initial
                .runner_runtime_suite_id()
                .unwrap_or(txplane_abi::suite::stable_v1::SUITE_ID);
            let kernel = initial.runner_suite4_kernel_config().cloned();
            initial.with_runner_context(
                height,
                (
                    config.execution.epoch,
                    config.execution.timestamp,
                    config.execution.timestamp,
                ),
                BTreeMap::new(),
                BTreeSet::new(),
                kernel,
                suite,
            )
        } else {
            initial
        };
        let ledger = Arc::new(ParallelLedger::new(initial, config.ledger_shards)?);
        Ok(Self {
            ledger,
            config,
            builder,
            seen: BTreeSet::new(),
            failed: false,
        })
    }
    pub fn snapshot(&self) -> Result<LedgerSnapshot, ChainError> {
        self.ledger.snapshot()
    }

    /// Configuration activation is a quiescent, explicit block boundary.
    pub fn set_block_height(&mut self, height: u64) -> Result<(), ChainError> {
        if self.failed {
            return Err(fault("cannot activate a failed runner"));
        }
        let initial = self.ledger.snapshot()?;
        let next = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut core = ExecutionCore::new_with_runtime(
                        (self.builder)(0)?,
                        self.config.execution,
                        self.config.runtime.clone(),
                    )?;
                    core.restore(&initial)?;
                    core.set_block_height(height)?;
                    Ok::<_, ChainError>(core.snapshot())
                })
                .join()
                .map_err(|_| fault("configuration activation panicked"))?
        })?;
        self.config.execution.block_height = height;
        self.ledger = Arc::new(ParallelLedger::new(next, self.config.ledger_shards)?);
        Ok(())
    }

    pub fn run(&mut self, input: &[Vec<u8>]) -> Result<ParallelRun, ChainError> {
        self.run_with_warmup(input, &[])
    }

    pub fn run_with_warmup(
        &mut self,
        input: &[Vec<u8>],
        warmup: &[Vec<u8>],
    ) -> Result<ParallelRun, ChainError> {
        // G7 freezes serial transaction execution. In particular, its pending
        // resource owner must receive the final receipt on the same Factory;
        // ENG-002 is allowed to commit a CREATE on another worker.
        if cfg!(feature = "e07-execution") {
            return Err(fault(
                "G7 execution organization requires the serial transaction runner",
            ));
        }
        if self.failed {
            return Err(fault("parallel run previously failed; discard this runner"));
        }
        let initial = self.ledger.snapshot()?;
        let config = self.config.clone();
        let ledger = &self.ledger;
        let builder = &self.builder;
        let seen = &mut self.seen;
        let mut admission_rejected = false;
        let result = std::thread::scope(|scope| {
            let setup = Instant::now();
            let (events_tx, events_rx) = mpsc::channel();
            let mut senders = Vec::new();
            let mut handles = Vec::new();
            // A shared monotonic origin includes setup only in initialization_ns.
            let origin = Instant::now();
            for worker in 0..config.workers {
                let (tx, rx) = mpsc::sync_channel::<Task>(1);
                senders.push(tx);
                let events = events_tx.clone();
                let ledger = Arc::clone(ledger);
                let config = &config;
                let initial = &initial;
                handles.push(scope.spawn(move || {
                    let mut current = None;
                    let work = catch_unwind(AssertUnwindSafe(|| -> Result<(), ChainError> {
                        if let Some(cpu) = config.cpu_set.get(worker) {
                            pin_current_thread(*cpu)?;
                        }
                        let mut core = ExecutionCore::new_with_runtime(builder(worker)?, config.execution, config.runtime.clone())?;
                        core.config.block_height = initial
                            .runner_block_height()
                            .unwrap_or(config.execution.block_height);
                        if let Some((epoch, timestamp, start)) = initial.runner_environment() {
                            core.config.epoch = epoch;
                            core.config.timestamp = timestamp;
                            core.epoch_start_ms = start;
                        }
                        core.epoch_history = initial.runner_epoch_history().clone();
                        core.epoch_system_invocations = initial.runner_epoch_system_invocations().clone();
                        core.suite4_block_config = initial.runner_suite4_kernel_config().cloned();
                        if !warmup.is_empty() {
                            core.ledger.restore(initial);
                            core.warmup(warmup)?;
                            core.ledger = MemoryLedger::default();
                        }
                        let mut catalog = initial.catalog.clone();
                        events
                            .send(Event::Ready(worker))
                            .map_err(|_| fault("coordinator gone"))?;
                        while let Ok(task) = rx.recv() {
                            let pending = match task {
                                Task::Execute(seq, transaction, plan, mut timing) => {
                                    current = Some(transaction.id);
                                    timing.worker = worker;
                                    timing.execute_start_ns = ns(origin);
                                    let (view, wait) = ledger.read_view(&plan)?;
                                    timing.storage_wait_ns += wait;
                                    if !Arc::ptr_eq(&catalog, &view.ledger.catalog) {
                                        core.vm_factory.clear_cached_materials();
                                        core.object_cache.borrow_mut().clear();
                                        core.domain_cache.clear();
                                        catalog = view.ledger.catalog.clone();
                                    }
                                    core.ledger = view.ledger;
                                    let before = core.ledger.clone();
                                    let execution = core.prepare_transaction(&transaction);
                                    if let ExecutedTransaction::Fatal(receipt) = &execution {
                                        return Err(fault(format!(
                                            "fatal transaction {}: {:?}; {:?}",
                                            transaction.id, receipt.status, receipt.trace
                                        )));
                                    }
                                    timing.prepare_ns = core.last_costs.prepare_ns;
                                    timing.vm_ns = core.last_costs.execute_ns;
                                    if let Some((begin, end)) = core.last_vm_interval {
                                        timing.vm_start_ns =
                                            Some(begin.duration_since(origin).as_nanos() as u64);
                                        timing.vm_end_ns =
                                            Some(end.duration_since(origin).as_nanos() as u64);
                                    }
                                    timing.cleanup_ns = core.last_costs.cleanup_ns;
                                    timing.validate_ns = core.last_costs.validate_ns;
                                    timing.execute_end_ns = ns(origin);
                                    let pending = PreparedWork {
                                        transaction,
                                        plan,
                                        before,
                                        view: std::mem::take(&mut core.ledger),
                                        execution,
                                        timing,
                                    };
                                    if pending.execution.has_creates() && !pending.plan.may_create {
                                        return Err(fault(
                                            "CREATE escaped trusted resource metadata",
                                        ));
                                    }
                                    if pending.execution.has_creates() {
                                        events
                                            .send(Event::Prepared(worker, Box::new(pending)))
                                            .map_err(|_| fault("coordinator gone"))?;
                                        continue;
                                    }
                                    let _ = seq;
                                    pending
                                }
                                Task::Commit(pending) => {
                                    current = Some(pending.transaction.id);
                                    *pending
                                }
                            };
                            let PreparedWork {
                                transaction,
                                plan,
                                before,
                                view,
                                execution,
                                mut timing,
                            } = pending;
                            timing.commit_worker = worker;
                            timing.commit_start_ns = ns(origin);
                            let creates = execution.has_creates();
                            let mut allocator = if creates || plan.configuration_barrier {
                                Some(
                                    ledger
                                        .allocator
                                        .lock()
                                        .map_err(|_| fault("allocator poisoned"))?,
                                )
                            } else {
                                None
                            };
                            core.ledger = view;
                            if let Some(ref value) = allocator {
                                core.ledger.next_object_id = **value;
                            }
                            let guest_succeeded = matches!(&execution, ExecutedTransaction::Pending(p)
                                if p.result.status == crate::abi::VmStatus::Success);
                            let receipt = core.finish_execution(execution);
                            if guest_succeeded && matches!(receipt.status,
                                crate::abi::ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed
                                    | ErrorCode::VmCreateFailed | ErrorCode::VmBackendUnavailable | ErrorCode::VmCleanupFailed)) {
                                return Err(fault(format!("Host failure during transaction {} commit: {:?}", transaction.id, receipt.status)));
                            }
                            if let Some(gas) = transaction.gas_payment {
                                core.ledger.unlock_gas_object(gas.gas_object_id);
                            }
                            let effects = if config.capture_effects {
                                super::execution_core::receipt_effects(&core.ledger, &receipt)
                            } else {
                                serde_json::Value::Null
                            };
                            let next_id = core.ledger.next_object_id;
                            timing.storage_wait_ns += ledger.apply(
                                ParallelLedger::stage(before, std::mem::take(&mut core.ledger)),
                                &plan,
                            )?;
                            if let Some(ref mut value) = allocator {
                                **value = next_id;
                            }
                            drop(allocator);
                            timing.commit_end_ns = ns(origin);
                            timing.terminal_ns = timing.commit_end_ns;
                            let seq = timing.seq;
                            events
                                .send(Event::Terminal(worker, seq, receipt, timing, effects))
                                .map_err(|_| fault("coordinator gone"))?;
                        }
                        Ok(())
                    }));
                    let error = match work {
                        Ok(Ok(())) => None,
                        Ok(Err(e)) => Some(e),
                        Err(_) => Some(fault(format!(
                            "worker {worker} panic in transaction {current:?}; discard complete run"
                        ))),
                    };
                    if let Some(error) = error {
                        let _ = events.send(Event::Fault(fault(format!(
                            "worker {worker}, transaction {current:?}: {error}"
                        ))));
                    }
                }));
            }
            drop(events_tx);
            let result = (|| {
                let mut idle = BTreeSet::new();
                while idle.len() < config.workers {
                    match events_rx
                        .recv()
                        .map_err(|_| fault("workers exited during startup"))?
                    {
                        Event::Ready(w) => {
                            idle.insert(w);
                        }
                        Event::Fault(e) => return Err(e),
                        _ => return Err(fault("unexpected startup event")),
                    }
                }
                if let Some(cpu) = config.control_cpu {
                    pin_current_thread(cpu)?;
                }
                let initialization_ns = ns(setup);
                let start_ns = ns(origin);
                let mut transactions = Vec::with_capacity(input.len());
                let mut entered = Vec::with_capacity(input.len());
                let mut admitted_ids = BTreeSet::new();
                for bytes in input {
                    entered.push(ns(origin));
                    let tx = decode_transaction(bytes).map_err(|error| {
                        admission_rejected = true;
                        error
                    })?;
                    if initial.runner_epoch_system_invocations().contains(&tx.id)
                        && (tx.caller != 0 || tx.is_deploy())
                    {
                        admission_rejected = true;
                        return Err(ChainError::new(
                            ErrorCode::InvalidTransaction,
                            "epoch invocation requires a system caller",
                        ));
                    }
                    if initial
                        .native_coin
                        .as_ref()
                        .is_some_and(|state| state.system_transactions.contains(&tx.id))
                        || initial.runner_epoch_history().contains_key(&tx.id)
                        || seen.contains(&tx.id)
                        || !admitted_ids.insert(tx.id)
                    {
                        admission_rejected = true;
                        return Err(ChainError::new(
                            ErrorCode::DuplicateTransaction,
                            "duplicate transaction in parallel input",
                        ));
                    }
                    transactions.push(tx);
                }
                // Reject the whole input atomically: a bad suffix must not
                // consume IDs from its valid prefix or invalidate the ledger.
                seen.extend(admitted_ids);
                let mut scheduler = Scheduler::default();
                let mut next = 0;
                let mut completed = 0;
                let mut creators = BTreeSet::new();
                let mut parked = BTreeMap::<usize, Box<PreparedWork>>::new();
                let mut plans = BTreeMap::<usize, ResourcePlan>::new();
                let mut samples = BTreeMap::new();
                let mut effect_rows = BTreeMap::new();
                let mut receipts: BTreeMap<usize, TransactionReceipt> = BTreeMap::new();
                let mut barrier = None;
                let mut max_active = 0;
                while completed < transactions.len() {
                    while next < transactions.len()
                        && scheduler.len() < config.window_size
                        && barrier.is_none()
                    {
                        let writers = plans
                            .values()
                            .flat_map(|p| {
                                p.resources.iter().filter_map(|(k, m)| match (k, m) {
                                    (ResourceKey::BindingDirectory(d), LeaseMode::Write) => {
                                        Some(*d)
                                    }
                                    _ => None,
                                })
                            })
                            .collect();
                        let binding_objects = plans
                            .values()
                            .filter(|p| {
                                p.resources.iter().any(|(k, m)| {
                                    matches!(k, ResourceKey::BindingDirectory(_))
                                        && *m == LeaseMode::Write
                                })
                            })
                            .flat_map(|p| {
                                p.resources.iter().filter_map(|(k, m)| {
                                    if let (ResourceKey::Object(id), LeaseMode::Write) = (k, m) {
                                        Some(*id)
                                    } else {
                                        None
                                    }
                                })
                            })
                            .collect();
                        let Some(plan) = ledger.plan(
                            &transactions[next],
                            &writers,
                            &binding_objects,
                            !creators.is_empty(),
                        )?
                        else {
                            break;
                        };
                        if plan.may_create {
                            creators.insert(next);
                        }
                        if plan.configuration_barrier {
                            barrier = Some(next);
                        }
                        let predecessors = scheduler.register(next, plan.clone());
                        samples.insert(
                            next,
                            TransactionTiming {
                                seq: next,
                                transaction_id: transactions[next].id,
                                entered_ns: entered[next],
                                registered_ns: ns(origin),
                                predecessors,
                                ..Default::default()
                            },
                        );
                        plans.insert(next, plan);
                        next += 1;
                    }
                    if let Some(first) = creators.first().copied() {
                        if !idle.is_empty() {
                            if let Some(mut pending) = parked.remove(&first) {
                                pending.timing.create_wait_ns =
                                    ns(origin) - pending.timing.execute_end_ns;
                                let worker = idle.pop_first().unwrap();
                                senders[worker]
                                    .send(Task::Commit(pending))
                                    .map_err(|_| fault("commit worker exited"))?;
                            }
                        }
                    }
                    while !idle.is_empty() {
                        let Some((seq, plan)) = scheduler.pop_ready() else {
                            break;
                        };
                        let worker = idle.pop_first().unwrap();
                        senders[worker]
                            .send(Task::Execute(
                                seq,
                                transactions[seq].clone(),
                                plan,
                                samples.remove(&seq).unwrap(),
                            ))
                            .map_err(|_| fault("execution worker exited"))?;
                    }
                    max_active = max_active.max(config.workers - idle.len());
                    if idle.len() == config.workers {
                        return Err(fault("scheduler made no progress"));
                    }
                    match events_rx
                        .recv()
                        .map_err(|_| fault("worker completion channel closed"))?
                    {
                        Event::Prepared(worker, pending) => {
                            idle.insert(worker);
                            parked.insert(pending.timing.seq, pending);
                        }
                        Event::Terminal(worker, seq, receipt, timing, effects) => {
                            idle.insert(worker);
                            scheduler.complete(seq);
                            plans.remove(&seq);
                            creators.remove(&seq);
                            if barrier == Some(seq) {
                                barrier = None;
                            }
                            effect_rows.insert(seq, effects);
                            receipts.insert(seq, receipt);
                            samples.insert(seq, timing);
                            completed += 1;
                        }
                        Event::Fault(e) => return Err(e),
                        Event::Ready(_) => return Err(fault("duplicate worker startup")),
                    }
                }
                let elapsed_ns = ns(origin) - start_ns;
                let mut timings: Vec<_> = samples.into_values().collect();
                for t in &mut timings {
                    t.entered_ns -= start_ns;
                    t.registered_ns -= start_ns;
                    t.execute_start_ns -= start_ns;
                    t.execute_end_ns -= start_ns;
                    t.commit_start_ns -= start_ns;
                    t.commit_end_ns -= start_ns;
                    t.terminal_ns -= start_ns;
                    t.vm_start_ns = t.vm_start_ns.map(|n| n - start_ns);
                    t.vm_end_ns = t.vm_end_ns.map(|n| n - start_ns);
                }
                Ok(ParallelRun {
                    receipts: receipts.into_values().collect(),
                    effects: effect_rows.into_values().collect(),
                    timings,
                    elapsed_ns,
                    initialization_ns,
                    max_active,
                    shard_contentions: ledger.contention_counts(),
                })
            })();
            drop(senders);
            for handle in handles {
                if handle.join().is_err() {
                    admission_rejected = false;
                    return Err(fault("worker join panic"));
                }
            }
            // A shutdown fault takes precedence over an admission rejection.
            if admission_rejected {
                for event in events_rx.try_iter() {
                    if let Event::Fault(error) = event {
                        admission_rejected = false;
                        return Err(error);
                    }
                }
            }
            result
        });
        self.failed = result.is_err() && !admission_rejected;
        result
    }
}
