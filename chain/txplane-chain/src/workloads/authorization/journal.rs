//! Bounded governance journal reuses the long-run fsync/segment implementation.
use super::super::long_run::{Archive, rss_kib};
use super::*;
use std::io::{BufRead, BufReader};

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    pub max_duration_ms: u64,
    pub max_rss_kib: u64,
    pub max_output_bytes: u64,
    pub max_history_ids: usize,
    pub segment_transactions: usize,
}
impl Limits {
    pub fn validate(&self) -> Result<(), DynError> {
        if !(1..=256).contains(&self.segment_transactions)
            || self.max_duration_ms == 0
            || self.max_rss_kib == 0
            || self.max_output_bytes < 1024 * 1024
            || self.max_history_ids < 2
        {
            return Err("invalid governance stream budget".into());
        }
        Ok(())
    }
}

pub(super) struct Journal {
    root: Option<PathBuf>,
    archive: Option<Archive>,
    limits: Option<Limits>,
    clock: Instant,
    execution: protocol::ExecutionRequest,
    memory: Vec<Value>,
    count: u64,
    peak_rss: u64,
}

impl Journal {
    pub fn new(
        root: Option<PathBuf>,
        limits: Option<Limits>,
        execution: &protocol::ExecutionRequest,
    ) -> Result<Self, DynError> {
        let archive = if let Some(root) = &root {
            let limits = limits.as_ref().ok_or("missing stream limits")?;
            limits.validate()?;
            std::fs::create_dir(root)?;
            Some(Archive::create(
                &root.join("primary"),
                &serde_json::to_vec(limits)?,
                limits.segment_transactions,
            )?)
        } else {
            None
        };
        Ok(Self {
            root,
            archive,
            limits,
            clock: Instant::now(),
            execution: execution.clone(),
            memory: Vec::new(),
            count: 0,
            peak_rss: 0,
        })
    }

    pub fn push(
        &mut self,
        height: u64,
        deps: usize,
        mut row: Value,
        runner: &mut TransactionRunner<VmRouter>,
    ) -> Result<(), DynError> {
        row["logical_operation_id"] = json!(format!(
            "{}:tx:{}",
            self.execution.logical_sequence_id, self.count
        ));
        row["attempt_id"] = json!(self.execution.attempt_id);
        let tx = row["receipt"]["transaction_id"]
            .as_u64()
            .ok_or("journal transaction id missing")?;
        let rss = rss_kib()?;
        self.peak_rss = self.peak_rss.max(rss);
        row["process_rss_kib"] = json!(rss);
        row["cache"] = serde_json::to_value(runner.workload_domain_cache_observation())?;
        let value = json!({"height":height, "deps":deps, "row":row});
        if let Some(archive) = &mut self.archive {
            if archive.append(tx, &value)? {
                runner.workload_release_archived_receipts(tx);
            }
            let limits = self.limits.as_ref().unwrap();
            if rss >= limits.max_rss_kib
                || self.clock.elapsed().as_millis() >= u128::from(limits.max_duration_ms)
                || archive.bytes() + 192 * 1024 >= limits.max_output_bytes
                || runner.workload_history_counts().1 >= limits.max_history_ids
            {
                return Err("governance stream resource/duration/history budget reached; retain partial evidence".into());
            }
        } else {
            self.memory.push(value);
        }
        self.count += 1;
        Ok(())
    }

    pub fn seal(&mut self, runner: &mut TransactionRunner<VmRouter>) -> Result<(), DynError> {
        if let Some(archive) = &mut self.archive {
            archive.seal()?;
            runner.workload_release_archived_receipts(self.count);
        }
        Ok(())
    }

    pub fn replay(
        &self,
        runner: &mut TransactionRunner<VmRouter>,
        mut execute: impl FnMut(&mut TransactionRunner<VmRouter>, &Value) -> Result<Value, DynError>,
    ) -> Result<Vec<Value>, DynError> {
        let Some(root) = &self.root else {
            return self.memory.iter().map(|v| execute(runner, v)).collect();
        };
        let limits = self.limits.as_ref().unwrap();
        let mut output = Archive::create(
            &root.join("replay"),
            &serde_json::to_vec(limits)?,
            limits.segment_transactions,
        )?;
        let start = Instant::now();
        let manifest = std::fs::File::open(root.join("primary/segments.jsonl"))?;
        for line in BufReader::new(manifest).lines() {
            let entry: Value = serde_json::from_str(&line?)?;
            let name = entry["file"].as_str().ok_or("segment name missing")?;
            let bytes = std::fs::read(root.join("primary").join(name))?;
            if hex_bytes(&Sha256::digest(&bytes)) != entry["sha256"] {
                return Err("journal segment hash changed".into());
            }
            for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let original: Value = serde_json::from_slice(line)?;
                let row = execute(runner, &original)?;
                let tx = row["receipt"]["transaction_id"]
                    .as_u64()
                    .ok_or("replay id missing")?;
                if output.append(tx, &row)? {
                    runner.workload_release_archived_receipts(tx);
                }
                if rss_kib()? >= limits.max_rss_kib
                    || start.elapsed().as_millis() >= u128::from(limits.max_duration_ms)
                    || output.bytes() + 192 * 1024 >= limits.max_output_bytes
                {
                    return Err("replay resource/duration budget reached".into());
                }
            }
        }
        output.seal()?;
        runner.workload_release_archived_receipts(self.count);
        Ok(Vec::new())
    }

    pub fn rows(&self) -> Vec<Value> {
        self.memory.iter().map(|v| v["row"].clone()).collect()
    }
    pub fn summary(&self) -> Value {
        if self.root.is_none() {
            return Value::Null;
        }
        json!({"schema":"txplane.governance-stream.v1", "transactions":self.count, "peak_rss_kib":self.peak_rss,
            "limits":self.limits, "stop_reason":"workload-complete", "receipt_retention":"release after fsynced segment",
            "dedup_retention":"all IDs retained, bounded by max_history_ids", "tail_admission":false})
    }
}
