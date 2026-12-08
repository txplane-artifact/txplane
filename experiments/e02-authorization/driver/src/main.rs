//! Linux-only isolated functional experiment. Parent deploys but never runs USER.
//! Every sample forks a new process, constructs a new Factory and restores the
//! same prepared ledger. No expected result is calculated in this executable.
mod boundary;
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};
use txplane_chain::{
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind, TraceLevel,
    },
    bpa, bpa_artifact_ids,
    chain::ledger::{GasObject, GovernanceCapability, LedgerSnapshot},
    sdk::{encode_dynamic_entry_arguments, TransactionBuilder},
    vm::{TxPlaneRv32Observer, TxPlaneTestController},
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
};
use txplane_experiment_driver::{
    install_profile_with_trace_and_types, native_state, observed, receipt, sha, watch, Result,
    LIMIT, TYPE,
};
type Runner = TransactionRunner<boundary::Factory>;
const CONTRACT: &str = "e02-equivalence-v5-grant-family-20261119";
unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn _exit(status: i32) -> !;
}

struct Artifacts {
    kernel: Vec<u8>,
    bpa: Vec<u8>,
    symbols: String,
    policies: Vec<Vec<u8>>,
}
struct Prepared {
    snapshot: LedgerSnapshot,
    proof: Value,
    proof_hash: String,
}
fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON")
}
fn save(path: &Path, value: &Value) -> Result<()> {
    let pending = path.with_extension(format!("pending-{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    serde_json::to_writer(&mut f, value)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    fs::hard_link(&pending, path)?; // atomic publication, never replaces raw
    fs::remove_file(&pending)?;
    fs::File::open(path.parent().ok_or("missing output parent")?)?.sync_all()?;
    Ok(())
}
fn factory(a: &Artifacts) -> Result<(Runner, TxPlaneRv32Observer, boundary::Shared, Value)> {
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::new();
    controller.enable_functional_evidence();
    let watches = watch(&a.kernel, &a.symbols, &controller)?;
    let control = Rc::new(RefCell::new(boundary::Control::default()));
    let inner = TxPlaneRv32Factory::default()
        .with_observer(observer.clone())
        .with_test_controller(controller.clone());
    let mut runner = Runner::new(
        boundary::Factory {
            inner,
            control: control.clone(),
        },
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
    )?;
    runner.install_foundation_test_support(observer.clone(), controller);
    Ok((runner, observer, control, watches))
}
fn prepare(a: &Artifacts, length: usize, layout: &str, level: TraceLevel) -> Result<Prepared> {
    let (mut r, _, _, watches) = factory(a)?;
    for local in [TYPE, TYPE + 1] {
        r.register_object_type(ObjectType {
            id: local,
            layout_ref: 1,
            max_logical_length: 8192,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![
                    OwnerKind::Account,
                    OwnerKind::Contract,
                    OwnerKind::Address,
                ],
                ..Default::default()
            },
        })?;
    }
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    r.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: 42,
        balance: 1_000_000_000,
        object_type_id: TYPE,
    })?;
    use txplane_abi::suite::stable_v1::execution_profile::{
        ObjectTypeRuntimeEntryV1, OBJECT_DELETE_OWNER,
    };
    let rules = [TYPE, TYPE + 1].map(|object_type_id| ObjectTypeRuntimeEntryV1 {
        object_type_id,
        object_layout_ref: 1,
        owner_access_rights: 3,
        transfer_flags: 0,
        delete_policy: OBJECT_DELETE_OWNER,
        effect_projection: 0,
        max_logical_length: 8192,
        capacity_length: 8192,
    });
    install_profile_with_trace_and_types(
        &mut r,
        &a.kernel,
        &a.policies,
        level,
        &rules,
    )?;
    let package = bpa::read_verified_package(&a.bpa)?;
    let members = bpa_artifact_ids(&package, 100)?;
    let definitions = r.register_genesis_package_types(&package, &members)?;
    let input_type = *definitions.get(&TYPE).ok_or("missing child input type")?;
    let created_type = *definitions
        .get(&(TYPE + 1))
        .ok_or("missing root create type")?;
    if input_type != 0x8000_0001 || created_type != 0x8000_0000 {
        return Err("unexpected independent genesis type allocation".into());
    }
    let mut body = vec![0; length];
    body[0] = 7;
    r.put_genesis_object(LedgerObject {
        id: 101,
        version: 0,
        owner: OwnerIdentity::Account(42),
        object_type_id: input_type,
        data: body,
    })?;
    let bytes = TransactionBuilder::deploy(
        1,
        100,
        ArtifactFormat::RiscvElf32Le,
        a.bpa.clone(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..Default::default()
        },
    )
    .caller(42)
    .resource_limit(LIMIT)
    .encode()?;
    r.submit_transaction(&bytes)?;
    let deployed = r.run_next().ok_or("missing deploy")?;
    if deployed.status != txplane_chain::abi::ReceiptStatus::Committed {
        return Err(format!("deployment: {deployed:?}").into());
    }
    let child_id = r
        .contract_manifest(100)
        .ok_or("root manifest")?
        .dependencies[0];
    let mut snapshot = r.snapshot();
    if layout == "object" {
        snapshot.unbind_genesis_for_experiment(100, 1, 42)?;
        r.restore(&snapshot)?;
    }
    let proof = json!({"transaction":bytes,"receipt":receipt(&deployed),"layout":layout,"length":length,"suite":7,
        "kernel_sha256":sha(&a.kernel),"bpa_sha256":sha(&a.bpa),"child_id":child_id,"watches":watches,"trace_level":level as u8,
        "prestate":native_state(&r,&BTreeSet::from([101]),90),
        "registered_types":{"input":input_type,"created":created_type,"input_definer":members["life_child"],"created_definer":100},
        "policy_hashes":a.policies.iter().map(|p|sha(p)).collect::<Vec<_>>()});
    Ok(Prepared {
        snapshot,
        proof_hash: sha(&canonical(&proof)),
        proof,
    })
}
fn invoke(
    r: &mut Runner,
    o: &TxPlaneRv32Observer,
    control: &boundary::Shared,
    case: &Value,
    id: u64,
) -> Result<Value> {
    control.borrow_mut().sources.clear();
    o.clear();
    let mutation = case["mutation"].as_str().ok_or("mutation")?;
    let entry = case["entry"].as_str().ok_or("entry")?;
    let foreign = mutation == "wrong_caller";
    let gas = if foreign { 89 } else { 90 };
    if foreign {
        r.put_gas_object(GasObject {
            id: gas,
            version: 0,
            owner: 43,
            balance: 1_000_000_000,
            object_type_id: TYPE,
        })?;
    }
    let mut ids = BTreeSet::from([101]);
    let before = native_state(r, &ids, gas);
    let mut tx = TransactionBuilder::new(id, 100)
        .caller(if foreign { 43 } else { 42 })
        .resource_limit(LIMIT)
        .gas_payment(gas, 1)
        .expected_gas_version(r.gas_object(gas).unwrap().version)
        .arguments(encode_dynamic_entry_arguments(
            "life_root",
            entry,
            &((case["op"].as_u64().ok_or("op")? as u32)
                | if case["settle"].as_bool().unwrap_or(false) {
                    1 << 16
                } else {
                    0
                })
            .to_le_bytes(),
        ));
    if entry != "bound" {
        let mode = match entry {
            "read" | "policy_allow" | "policy_deny" | "policy_escalate" => AccessMode::Read,
            "write" => AccessMode::Write,
            _ => AccessMode::WriteDelete,
        };
        tx = tx.object(
            101,
            r.object(101).ok_or("input object")?.version + u64::from(mutation == "stale_version"),
            mode,
        );
    }
    for id in &r.contract_manifest(100).unwrap().dependencies {
        tx = tx.contract_dependency(*id)
    }
    let bytes = tx.encode()?;
    r.submit_transaction(&bytes)?;
    let received = r.run_next().ok_or("no receipt")?;
    ids.extend(&received.created_objects);
    Ok(
        json!({"input":bytes,"input_sha256":sha(&bytes),"limit":LIMIT,"before":before,"after":native_state(r,&ids,gas),"receipt":receipt(&received),"observations":observed(o),"source_pages":control.borrow().source_evidence()}),
    )
}
fn sample(
    a: &Artifacts,
    p: &Prepared,
    case: &Value,
    condition: &str,
    batch: &str,
) -> Result<Value> {
    let started = Instant::now();
    let (mut r, o, control, _) = factory(a)?;
    r.restore(&p.snapshot)?;
    let mut precursor = Value::Null;
    if condition == "history" {
        let mut input = case.clone();
        input["entry"] = json!(if case["layout"] == "bind" {
            "bound"
        } else {
            "read"
        });
        input["op"] = json!(0);
        input["settle"] = json!(false);
        input["mutation"] = json!("none");
        precursor = invoke(&mut r, &o, &control, &input, 9)?;
        r.restore(&p.snapshot)?;
    }
    let before_engines = control.borrow().engines;
    let name = case["mutation"].as_str().ok_or("mutation")?;
    let boundary = case["boundary"].as_str().ok_or("boundary")?;
    let mut mutation = Value::Null;
    match boundary {
        "package" | "transport" => control.borrow_mut().request = name.to_owned(),
        "ledger-snapshot" => {
            let mut snap = r.snapshot();
            let before = native_state(&r, &BTreeSet::from([101]), 90);
            let detail = snap.corrupt_bound_source_for_experiment(100, 1, name)?;
            r.restore(&snap)?;
            mutation = json!({"name":name,"boundary":boundary,"hit_count":1,"before":before,"after":{"state":native_state(&r,&BTreeSet::from([101]),90),"detail":detail}});
        }
        "transaction" => {
            mutation = json!({"name":name,"boundary":boundary,"hit_count":1,"before":if name=="stale_version"{json!(0)}else{json!(42)},"after":if name=="stale_version"{json!(1)}else{json!(43)}});
        }
        "configuration" => {
            let before = r.encode_kernel_artifact_config()?;
            let rejection = if name == "governance" {
                let reference = r.kernel_artifact_config().unwrap().base_kernel_release;
                r.schedule_kernel_release(
                    None,
                    GovernanceCapability { id: 123 },
                    20,
                    reference,
                )
                .err()
                .map(|e| format!("{e:?}"))
            } else {
                use txplane_chain::abi::{Artifact, ArtifactKind};
                let req = txplane_abi::suite::stable_v1::MODULE_REQUIREMENT;
                let manifest = txplane_kernel_module::PolicyModuleArtifactManifestV1 {
                    module_id: 700,
                    policy_id: 16,
                    primary_export_id: 0,
                    abi_requirement: txplane_kernel_module::ModuleAbiRequirementV1 {
                        txplane_abi: req.txplane_abi,
                        kcall_abi: req.kcall_abi,
                        hcall_abi: req.hcall_abi,
                        hook_abi: 0,
                        kernel_module_abi: req.kernel_module_abi,
                    },
                    stack_budget: 128,
                    trace_requirement: 1,
                    required_hcalls: vec![],
                    error_codes: vec![],
                };
                let changed =
                    txplane_kernel_module::encode_policy_artifact(&manifest, &a.policies[1])?;
                r.register_artifact(Artifact::new(
                    70,
                    ArtifactKind::PolicyModule,
                    ArtifactFormat::TxPlaneArtifactV1,
                    changed,
                ))
                .err()
                .map(|e| format!("{e:?}"))
            };
            mutation = json!({"name":name,"boundary":boundary,"hit_count":1,"before":sha(&before),"after":sha(&r.encode_kernel_artifact_config()?),"rejection":rejection});
        }
        "none" => (),
        _ => return Err("unknown boundary".into()),
    }
    let execution = invoke(&mut r, &o, &control, case, 10)?;
    if boundary == "package" || boundary == "transport" {
        mutation = control.borrow().record.clone();
    }
    Ok(
        json!({"contract":CONTRACT,"suite":7,"batch":batch,"case":case,"condition":condition,"deployment_sha256":p.proof_hash,
        "execution":execution,"mutation":mutation,"precursor":precursor,
        "engines_before":before_engines,"engines_after":control.borrow().engines,
        "restore_scope":"ledger+derived-caches-cleared; engine-pool-retained","elapsed_seconds":started.elapsed().as_secs_f64(),"pid":std::process::id()}),
    )
}
fn deployment_key(case: &Value) -> String {
    let suffix = if case["trace_level"] == "lineage" { "-lineage" } else { "" };
    format!("{}-{}{suffix}", case["layout"].as_str().unwrap(), case["length"])
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 5 {
        return Err("driver ARTIFACTS TASKS OUTPUT JOBS BATCH".into());
    }
    let art = Path::new(&args[0]);
    let output = PathBuf::from(&args[2]);
    let jobs = args[3].parse::<usize>()?;
    if jobs == 0 || jobs > 4 {
        return Err("jobs must be 1..4".into());
    }
    let a = Artifacts {
        kernel: fs::read(art.join("kernel.elf"))?,
        bpa: fs::read(art.join("workload.bpa"))?,
        symbols: fs::read_to_string(art.join("kernel-symbols.txt"))?,
        policies: (0..4)
            .map(|i| fs::read(art.join(format!("policy-{i}.elf"))))
            .collect::<io::Result<_>>()?,
    };
    if !a.kernel.windows(19).any(|s| s == b"TXPLANE_ABI_SUITE_7") {
        return Err("wrong kernel Suite".into());
    }
    let tasks: Vec<Value> = serde_json::from_slice(&fs::read(&args[1])?)?;
    let mut prepared = BTreeMap::new();
    for task in &tasks {
        let c = &task["case"];
        let key = deployment_key(c);
        if !prepared.contains_key(&key) {
            let p = prepare(
                &a,
                c["length"].as_u64().unwrap() as usize,
                c["layout"].as_str().unwrap(),
                if c["trace_level"] == "lineage" { TraceLevel::Lineage } else { TraceLevel::Effect },
            )?;
            let path = output.join(format!("deployment-{key}.json"));
            if path.exists() {
                let previous: Value = serde_json::from_slice(&fs::read(&path)?)?;
                if previous != p.proof {
                    return Err("deployment changed on resume".into());
                }
            } else {
                save(&path, &p.proof)?
            }
            prepared.insert(key, p);
        }
    }
    // No threads or VM execution in the deployment parent: safe fork boundary.
    if fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err("threaded parent cannot fork snapshots".into());
    }
    io::stdout().flush()?;
    io::stderr().flush()?;
    let mut active: BTreeMap<i32, (String, Instant)> = BTreeMap::new();
    let mut cursor = 0;
    let mut failures = 0;
    while cursor < tasks.len() || !active.is_empty() {
        while cursor < tasks.len() && active.len() < jobs {
            let task = &tasks[cursor];
            let c = &task["case"];
            let condition = task["condition"].as_str().unwrap();
            let id = format!("{}.{}", c["id"].as_str().unwrap(), condition);
            let key = deployment_key(c);
            let p = &prepared[&key];
            let pid = unsafe { fork() };
            if pid < 0 {
                return Err(io::Error::last_os_error().into());
            }
            if pid == 0 {
                let log_name = format!("{id}-{}.log", std::process::id());
                let log = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(output.join(&log_name))?;
                if unsafe { dup2(log.as_raw_fd(), 1) } < 0
                    || unsafe { dup2(log.as_raw_fd(), 2) } < 0
                {
                    unsafe { _exit(2) }
                }
                let code = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sample(&a, p, c, condition, &args[4])
                })) {
                    Ok(Ok(mut raw)) => {
                        io::stdout().flush()?;
                        io::stderr().flush()?;
                        log.sync_all()?;
                        raw["diagnostics_log"] = json!(log_name);
                        match save(&output.join(format!("{id}.json")), &raw) {
                            Ok(()) => 0,
                            Err(e) => {
                                eprintln!("{id}: {e}");
                                2
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        eprintln!("{id}: {e}");
                        2
                    }
                    Err(_) => 2,
                };
                unsafe { _exit(code) }
            }
            active.insert(pid, (id, Instant::now()));
            cursor += 1;
        }
        for (pid, (_, start)) in &active {
            if start.elapsed() > Duration::from_secs(60) {
                unsafe { kill(*pid, 9) };
            }
        }
        let mut status = 0;
        let pid = unsafe { waitpid(-1, &mut status, 1) };
        if pid == 0 {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        if pid < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        let (id, start) = active.remove(&pid).ok_or("unknown child")?;
        let code = if status & 0x7f == 0 {
            (status >> 8) & 255
        } else {
            128 + (status & 0x7f)
        };
        if code != 0 {
            failures += 1
        }
        println!(
            "{}",
            json!({"id":id,"exit_code":code,"seconds":start.elapsed().as_secs_f64()})
        );
        io::stdout().flush()?;
    }
    if failures > 0 {
        return Err(format!("{failures} worker failures").into());
    }
    Ok(())
}
