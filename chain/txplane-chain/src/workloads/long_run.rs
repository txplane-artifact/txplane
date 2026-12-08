//! Streaming, bounded experiment driver. One ledger/factory for the whole run.
//! Budgets are cooperative checks BETWEEN transactions, not OS hard limits.
use super::{
    evidence::{checked_bytes, execute_next, ns, receipt_json},
    protocol, *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::Path,
};

const ROW_RESERVE: u64 = 128 * 1024;
const FINAL_RESERVE: u64 = 64 * 1024;
mod residency;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Mix {
    pattern: Vec<String>,
    mode: String,
    recovery_window: u32,
    early_txar: PathBuf,
    early_sha256: String,
    late_txar: PathBuf,
    late_sha256: String,
}

impl Mix {
    fn validate(&self) -> Result<(), DynError> {
        if self.pattern.is_empty()
            || self.pattern.len() > 256
            || !self.pattern.iter().any(|s| s == "update")
            || !self.pattern.iter().any(|s| s != "update")
            || self
                .pattern
                .iter()
                .any(|s| !matches!(s.as_str(), "update" | "early" | "late" | "oog"))
            || !matches!(self.mode.as_str(), "mixed" | "zero-failure")
            || !(1..=16).contains(&self.recovery_window)
        {
            return Err("invalid frozen mixture".into());
        }
        Ok(())
    }
    fn scheduled(&self, position: u64) -> &str {
        &self.pattern[(position % self.pattern.len() as u64) as usize]
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    execution: protocol::ExecutionRequest,
    bpa: PathBuf,
    bpa_sha256: String,
    kernel: PathBuf,
    kernel_sha256: String,
    /// minimal or persistent-update; other application recipes are not inferred.
    workload: String,
    max_transactions: u64,
    max_duration_ms: u64,
    max_rss_kib: u64,
    max_output_bytes: u64,
    max_history_ids: usize,
    segment_transactions: usize,
    resource_limit: u64,
    #[serde(default)]
    mix: Option<Mix>,
    #[serde(default)]
    residency: Option<residency::Residency>,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        if let Some(residency) = &self.residency {
            residency.validate(self)?;
        }
        if let Some(mix) = &self.mix {
            mix.validate()?;
            if self.workload != "persistent-update" {
                return Err("mixture requires persistent state".into());
            }
        }
        if self.schema != "txplane.long-run.request.v1"
            || !matches!(
                self.workload.as_str(),
                "minimal" | "persistent-update" | "cache-activation"
            )
            || (self.workload == "cache-activation") != self.residency.is_some()
            || self.max_transactions == 0
            || self.max_transactions == u64::MAX
            || self.max_duration_ms == 0
            || self.max_rss_kib == 0
            || self.max_output_bytes < 4 * ROW_RESERVE
            || self.max_history_ids < 2
            || !(1..=256).contains(&self.segment_transactions)
            || !(1..=20_000_000).contains(&self.resource_limit)
        {
            return Err("invalid long-run recipe, budget or segment bound".into());
        }
        if self.execution.formal_loop()? == "reference-with-step" {
            return Err(
                "long-run requires quiet loop; unbounded progress logs are not permitted".into(),
            );
        }
        self.execution.validate_long_run(self.segment_transactions)
    }

    fn stop(
        &self,
        completed: u64,
        elapsed_ms: u128,
        rss: u64,
        ids: usize,
        bytes: u64,
    ) -> Option<&'static str> {
        // Resource violations take precedence over planned completion.
        if rss >= self.max_rss_kib {
            Some("rss-budget")
        } else if bytes.saturating_add(ROW_RESERVE + FINAL_RESERVE) > self.max_output_bytes {
            Some("output-budget")
        } else if completed >= self.max_transactions {
            Some("transaction-limit")
        } else if elapsed_ms >= u128::from(self.max_duration_ms) {
            Some("duration-limit")
        } else if ids >= self.max_history_ids {
            Some("history-budget")
        } else {
            None
        }
    }
}

pub(super) fn rss_kib() -> Result<u64, DynError> {
    let text = std::fs::read_to_string("/proc/self/status")?;
    text.lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or_else(|| "RSS monitoring unavailable; refusing unmonitored run".into())
}

/// A segment is sealed only after fsync; manifest entries are also fsynced.
/// Interrupted .partial files are retained, never accepted as complete evidence.
pub(super) struct Archive {
    directory: PathBuf,
    writer: Option<BufWriter<File>>,
    manifest: File,
    digest: Sha256,
    rows: usize,
    segments: u64,
    first: u64,
    last: u64,
    bytes: u64,
    limit: usize,
}

impl Archive {
    pub(super) fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(super) fn create(directory: &Path, request: &[u8], limit: usize) -> Result<Self, DynError> {
        std::fs::create_dir(directory)?; // Exclusive: never overwrite a prior run.
        let mut frozen = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("request.json"))?;
        frozen.write_all(request)?;
        frozen.sync_all()?;
        let manifest = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("segments.jsonl"))?;
        File::open(directory)?.sync_all()?;
        Ok(Self {
            directory: directory.into(),
            writer: None,
            manifest,
            digest: Sha256::new(),
            rows: 0,
            segments: 0,
            first: 0,
            last: 0,
            bytes: request.len() as u64,
            limit,
        })
    }

    pub(super) fn append(&mut self, tx: u64, value: &Value) -> Result<bool, DynError> {
        let mut row = serde_json::to_vec(value)?;
        row.push(b'\n');
        if row.len() as u64 > ROW_RESERVE - 2048 {
            return Err("transaction record exceeds frozen row reserve".into());
        }
        if self.writer.is_none() {
            let file = OpenOptions::new().write(true).create_new(true).open(
                self.directory
                    .join(format!("segment-{:08}.partial", self.segments)),
            )?;
            self.writer = Some(BufWriter::with_capacity(64 * 1024, file));
            self.first = tx;
        }
        self.writer.as_mut().unwrap().write_all(&row)?;
        self.digest.update(&row);
        self.bytes += row.len() as u64;
        self.rows += 1;
        self.last = tx;
        if self.rows == self.limit {
            self.seal()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn seal(&mut self) -> Result<(), DynError> {
        let Some(mut writer) = self.writer.take() else {
            return Ok(());
        };
        writer.flush()?;
        writer.get_ref().sync_all()?;
        let name = format!("segment-{:08}.jsonl", self.segments);
        std::fs::rename(
            self.directory
                .join(format!("segment-{:08}.partial", self.segments)),
            self.directory.join(&name),
        )?;
        File::open(&self.directory)?.sync_all()?;
        let hash = std::mem::take(&mut self.digest).finalize();
        let mut record = serde_json::to_vec(&json!({"file": name, "sha256": hex_bytes(&hash),
            "rows": self.rows, "first_transaction_id": self.first, "last_transaction_id": self.last}))?;
        record.push(b'\n');
        self.manifest.write_all(&record)?;
        self.manifest.sync_all()?;
        self.bytes += record.len() as u64;
        self.rows = 0;
        self.segments += 1;
        Ok(())
    }
}

fn produce(request: &Request, archive: &mut Archive) -> Result<Value, DynError> {
    if let Some(residency) = &request.residency {
        return residency::produce(request, residency, archive);
    }
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let update = request.workload == "persistent-update";
    let (module, function, entry_id, parameters) = if request.mix.is_some() {
        ("state", "scan", 3, vec!["u32"])
    } else if update {
        ("state", "update", 1, vec!["u32"])
    } else {
        ("bench", "minimal", 0, vec![])
    };
    let entry = package
        .modules
        .iter()
        .find(|m| m.name == module)
        .and_then(|m| {
            m.contract_manifest
                .entries
                .iter()
                .find(|e| e.name == function)
        })
        .ok_or("long-run entry missing")?;
    if entry.entry_id != entry_id || entry.parameters != parameters {
        return Err("long-run entry signature mismatch".into());
    }
    let dependencies = contract_closure(&package, &artifacts, module)?;
    if request.mix.is_some() {
        for (member, name, id, parameters) in [
            ("state", "update", 1, 1),
            ("state", "late_write", 2, 1),
            ("depth0", "walk", 0, 2),
        ] {
            let entry = package
                .modules
                .iter()
                .find(|m| m.name == member)
                .and_then(|m| m.contract_manifest.entries.iter().find(|e| e.name == name))
                .ok_or("mixture entry missing")?;
            if entry.entry_id != id || entry.parameters != vec!["u32"; parameters] {
                return Err("mixture entry signature differs".into());
            }
        }
    }
    let mut runner = build_runner_with_genesis(
        &kernel,
        request.resource_limit,
        CALLER,
        true,
        None,
        false,
        &package.modules.iter().flat_map(|m| m.contract_manifest.creatable_object_types.iter().copied())
            .filter(|id| *id != OBJECT_TYPE_ID).collect::<Vec<_>>(),
        false,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |runner| {
            let types = runner.register_genesis_package_types(&package, &artifacts)?;
            if update {
                runner.put_genesis_object(LedgerObject {
                    id: 97,
                    version: 0,
                    owner: OwnerIdentity::Account(CALLER),
                    object_type_id: *types.get(&OBJECT_TYPE_ID).ok_or("long-run type missing/ambiguous")?,
                    data: vec![0; 4096],
                })?;
            }
            Ok(())
        },
    )?;
    if let Some(mix) = &request.mix {
        checked_bytes(&mix.early_txar, &mix.early_sha256)?;
        checked_bytes(&mix.late_txar, &mix.late_sha256)?;
        activate_security_module(&mut runner, &mix.early_txar, 1, None, 2, false)?;
        activate_security_module_at(
            &mut runner,
            &mix.late_txar,
            3,
            None,
            2,
            false,
            SECURITY_MODULE_ARTIFACT_ID + 1,
            false,
        )?;
        runner.set_block_height(2)?;
    }
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(request.resource_limit)
    .encode()?;
    let clock = Instant::now();
    let mut completed = 0u64;
    let mut successful = 0u64;
    let mut rejected = 0u64;
    let mut last_failure_slot: Option<u64> = None;
    let mut service_ns = 0u64;
    let mut peak_rss = rss_kib()?;
    let mut stopped = request.stop(0, 0, peak_rss, 0, archive.bytes);
    let mut tx = 1u64;
    while stopped.is_none() {
        let preparing_ns = ns(clock);
        let mut imports = Vec::new();
        let scheduled = request
            .mix
            .as_ref()
            .map_or("update", |m| m.scheduled(completed));
        let operation = if request.mix.as_ref().is_some_and(|m| m.mode == "mixed") {
            scheduled
        } else {
            "update"
        };
        let recovery = request.mix.as_ref().and_then(|m| {
            last_failure_slot
                .map(|last| completed - last)
                .filter(|n| *n > 0 && *n <= u64::from(m.recovery_window))
        });
        let (selected_module, selected_function, payload, budget) = match operation {
            "early" => ("state", "update", vec![1, 0, 0, 0], request.resource_limit),
            "late" => (
                "state",
                "late_write",
                vec![1, 0, 0, 0],
                request.resource_limit,
            ),
            "oog" => ("depth0", "walk", vec![3, 0, 0, 0, 1, 0, 0, 0], 2_000_000),
            _ => (
                module,
                function,
                if update {
                    vec![if request.mix.is_some() { 2 } else { 1 }, 0, 0, 0]
                } else {
                    vec![]
                },
                request.resource_limit,
            ),
        };
        let selected_dependencies = if operation == "update" {
            dependencies.clone()
        } else {
            contract_closure(&package, &artifacts, selected_module)?
        };
        if tx == 1 {
            runner.submit_transaction(&deployment)?;
        } else {
            if update && matches!(operation, "update" | "early") {
                let object = runner.object(97).ok_or("persistent object missing")?;
                if object.version != successful {
                    return Err("persistent version progression mismatch".into());
                }
                imports.push((97, object.version, AccessMode::Write));
            }
            submit_contract_with_objects(
                &mut runner,
                tx,
                artifacts[selected_module],
                CALLER,
                budget,
                selected_module,
                selected_function,
                &payload,
                &selected_dependencies,
                &imports,
            )?;
        }
        // One-transaction stage session: no sequence-sized stage vector, no 1089 cap.
        let stages = request
            .execution
            .stages()
            .then(crate::workload_stages::Session::start_transaction);
        let (start, end, receipt) = execute_next(&mut runner, clock)?;
        let stage_rows = stages.map(crate::workload_stages::Session::finish);
        let record = receipt_json(
            &receipt,
            &indexes,
            if tx == 1 {
                0
            } else {
                selected_dependencies.len()
            },
            tx == 1,
        )?;
        let committed = receipt.status == ReceiptStatus::Committed;
        let expected_rejection = tx > 1 && operation != "update";
        let status_ok = if !expected_rejection {
            committed
        } else if operation == "oog" {
            receipt.status == ReceiptStatus::Rejected(ChainErrorCode::ResourceExhausted)
                && receipt.resource_usage.cross_domain_calls >= 3
        } else {
            receipt.status == ReceiptStatus::Rejected(ChainErrorCode::InvalidEffect)
                && receipt.failure.as_ref().is_some_and(|f| f.error_code == 77)
        };
        let returned_ok = tx == 1
            || expected_rejection
            || record["returned_hex"]
                == json!(if update {
                    hex_bytes(
                        &((successful as u32).wrapping_add(1).wrapping_mul(1024)).to_le_bytes(),
                    )
                } else {
                    String::new()
                });
        let effects_ok = tx == 1
            || (receipt.created_objects.is_empty()
                && receipt.deleted_objects.is_empty()
                && receipt.events.is_empty()
                && receipt.event_materials.is_empty()
                && receipt.changed_objects
                    == if update && !expected_rejection {
                        vec![97]
                    } else {
                        vec![]
                    });
        let rss = rss_kib()?;
        let sealed = archive.append(tx, &json!({"transaction_id":tx, "role":if tx==1 {"deploy"} else {"measure"},
            "preparing_ns":preparing_ns, "service_start_ns":start, "service_end_ns":end,
            "imports":imports.iter().map(|(id,v,_)|json!({"id":id,"version":v})).collect::<Vec<_>>(),
            "receipt":record,"stages":stage_rows,"process_rss_kib":rss,
            "scheduled_kind":if tx==1 {"deploy"} else {scheduled},
            "operation":if tx==1 {"deploy"} else {operation},
            "recovery_position":if tx==1 || scheduled!="update" {None} else {recovery},
            "runner_history_counts_before_archive":runner.workload_history_counts()}))?;
        if sealed {
            runner.workload_release_archived_receipts(tx);
        }
        if tx > 1 {
            if committed {
                successful += 1;
            } else {
                rejected += 1;
            }
            if scheduled != "update" {
                last_failure_slot = Some(completed);
            }
            completed += 1;
            service_ns += end - start;
        }
        peak_rss = peak_rss.max(rss);
        stopped = if !status_ok || !returned_ok || !effects_ok {
            Some("semantic-failure")
        } else {
            request.stop(
                completed,
                clock.elapsed().as_millis(),
                rss,
                runner.workload_history_counts().1,
                archive.bytes,
            )
        };
        tx += 1;
    }
    archive.seal()?;
    runner.workload_release_archived_receipts(tx - 1);
    let state = if update {
        let object = runner.object(97).ok_or("final object missing")?;
        let word = (successful as u32).to_le_bytes();
        let valid = object.version == successful
            && object.data.len() == 4096
            && object.data.chunks_exact(4).all(|v| v == word)
            && object.owner == OwnerIdentity::Account(CALLER)
            && Some(object.object_type_id) == runner.declared_object_type(artifacts["state"], OBJECT_TYPE_ID);
        if !valid {
            stopped = Some("semantic-failure");
        }
        json!({"id":97,"version":object.version,"data_hex":hex_bytes(&object.data),"valid":valid})
    } else {
        Value::Null
    };
    let reason = if completed == 0 && stopped == Some("duration-limit") {
        "insufficient-work"
    } else {
        stopped.unwrap()
    };
    Ok(
        json!({"stop_reason":reason, "terminal_status": if matches!(reason,"transaction-limit"|"duration-limit") {"completed"} else {"stopped"},
        "completed_invocations":completed,"service_ns":service_ns,"elapsed_ns":ns(clock),
        "successful_invocations":successful,"rejected_invocations":rejected,
        "peak_sampled_process_rss_kib":peak_rss,"history_counts":runner.workload_history_counts(),
        "final_object":state,"segments":archive.segments,"driver_receipt_buffer_limit":1,
        "runner_receipt_buffer_limit":request.segment_transactions,"diagnostic_snapshot_buffer_limit":0,
        "stage_transaction_buffer_limit":1,"dedup_policy":"retain-all-until-process-exit; stop-at-history-budget",
        "receipt_policy":"release-only-after-segment-and-manifest-fsync",
        "timing":"service excludes archive/resource checks; elapsed includes preparation, output, checks and final verification",
        "budget_enforcement":"cooperative between transactions; RSS may overshoot during a transaction; not cgroup limits",
        "diagnostics":"no per-instruction or per-transaction object snapshots; RSS sampled each transaction",
        "science_pass":false}),
    )
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args.len() != 2 {
        return Err("usage: --long-run FROZEN-REQUEST.json NEW-OUTPUT-DIRECTORY".into());
    }
    let bytes = std::fs::read(&args[0])?;
    if bytes.len() > FINAL_RESERVE as usize {
        return Err("long-run request too large".into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    let mut archive = Archive::create(Path::new(&args[1]), &bytes, request.segment_transactions)?;
    let result = produce(&request, &mut archive);
    let mut summary = result
        .as_ref()
        .cloned()
        .unwrap_or_else(|e| json!({"terminal_status":"infrastructure-fail","error":e.to_string()}));
    summary["schema"] = json!("txplane.long-run.result.v1");
    summary["request_sha256"] = json!(hex_bytes(&Sha256::digest(&bytes)));
    summary["driver_sha256"] = json!(hex_bytes(&Sha256::digest(std::fs::read(
        std::env::current_exe()?
    )?)));
    summary["process_id"] = json!(std::process::id());
    summary["bytes_before_summary"] = json!(archive.bytes);
    let encoded = serde_json::to_vec_pretty(&summary)?;
    if encoded.len() as u64 > FINAL_RESERVE {
        return Err("summary reserve exceeded".into());
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(Path::new(&args[1]).join("summary.json"))?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    File::open(&args[1])?.sync_all()?;
    result?;
    if summary["terminal_status"] != "completed" {
        return Err(format!("long-run stopped: {}", summary["stop_reason"]).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request {
        let mut configuration = protocol::configuration(42, false);
        configuration["receipt_buffer_limit"] = json!(16);
        configuration["engine"]["interpreter_loop"] = json!("reference-with-step-quiet");
        configuration["engine"]["vm_logging"] = json!("quiet");
        Request {
            schema: "txplane.long-run.request.v1".into(),
            execution: protocol::ExecutionRequest {
                logical_sequence_id: "long".into(),
                attempt_id: 1,
                configuration,
            },
            bpa: "x".into(),
            kernel: "k".into(),
            bpa_sha256: "x".into(),
            kernel_sha256: "k".into(),
            workload: "minimal".into(),
            max_transactions: 10000,
            max_duration_ms: 60000,
            max_rss_kib: 1000000,
            max_output_bytes: 1 << 30,
            max_history_ids: 20000,
            segment_transactions: 16,
            resource_limit: 5000000,
            mix: None,
            residency: None,
        }
    }
    #[test]
    fn budgets_are_explicit_and_stop_without_erasing_history() {
        let mut r = request();
        r.validate().unwrap();
        assert_eq!(r.stop(0, 0, 1, 20000, 0), Some("history-budget"));
        assert_eq!(r.stop(0, 60000, 1, 2, 0), Some("duration-limit"));
        assert_eq!(r.stop(10000, 0, 1, 2, 0), Some("transaction-limit"));
        assert_eq!(r.stop(0, 0, 1000000, 2, 0), Some("rss-budget"));
        assert_eq!(r.stop(0, 0, 1, 2, 1 << 30), Some("output-budget"));
        r.segment_transactions = 0;
        assert!(r.validate().is_err());
        r = request();
        r.max_duration_ms = 0;
        assert!(r.validate().is_err());
        r = request();
        r.execution.configuration["receipt_buffer_limit"] = json!(1089);
        assert!(r.validate().is_err());
    }
    #[test]
    fn stages_can_be_drained_beyond_old_sequence_limit() {
        for tx in 0..2200 {
            let session = crate::workload_stages::Session::start_transaction();
            crate::workload_stages::begin(Instant::now());
            crate::workload_stages::finish(tx, 0, 0);
            assert_eq!(session.finish().len(), 1);
        }
    }

    #[test]
    fn mixture_schedule_is_bounded_and_control_keeps_the_same_slots() {
        let mut mix = Mix {
            pattern: vec!["update".into(), "early".into(), "late".into(), "oog".into()],
            mode: "mixed".into(),
            recovery_window: 4,
            early_txar: "early".into(),
            early_sha256: "x".into(),
            late_txar: "late".into(),
            late_sha256: "y".into(),
        };
        mix.validate().unwrap();
        assert_eq!(mix.scheduled(1001), "early");
        mix.mode = "zero-failure".into();
        mix.validate().unwrap();
        assert_eq!(mix.scheduled(1001), "early");
        mix.pattern = vec!["update".into(); 257];
        assert!(mix.validate().is_err());
        mix.pattern = vec!["late".into()];
        assert!(mix.validate().is_err());
    }

    #[test]
    fn segments_are_exclusive_sealed_and_bounded() {
        let directory = std::env::temp_dir().join(format!(
            "txplane-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut archive = Archive::create(&directory, b"{}", 2).unwrap();
        assert!(!archive.append(1, &json!({"tx":1})).unwrap());
        assert!(directory.join("segment-00000000.partial").exists());
        assert!(archive.append(2, &json!({"tx":2})).unwrap());
        assert!(directory.join("segment-00000000.jsonl").exists());
        assert!(!directory.join("segment-00000000.partial").exists());
        assert!(Archive::create(&directory, b"{}", 2).is_err());
        archive.append(3, &json!({"tx":3})).unwrap();
        archive.seal().unwrap();
        assert_eq!(archive.segments, 2);
        let rows = std::fs::read_to_string(directory.join("segments.jsonl")).unwrap();
        let rows: Vec<Value> = rows
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(rows[1]["rows"], 1);
        let data = std::fs::read(directory.join("segment-00000000.jsonl")).unwrap();
        assert_eq!(rows[0]["sha256"], hex_bytes(&Sha256::digest(data)));
        drop(archive);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
