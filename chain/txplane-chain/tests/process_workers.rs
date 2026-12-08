//! The process adapter must keep execution in distinct, resident OS processes.
//! Real transaction/state equivalence is exercised by process-acceptance.py.
#![cfg(all(target_os = "linux", feature = "riscv32-vm"))]

use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use riscv32_vm::core::MemoryBackendKind;
use txplane_chain::{
    ErrorCode,
    abi::{
        Artifact, ArtifactFormat, ArtifactKind, Environment, ExecutionPackage, ExecutionProfile,
    },
    chain::runtime_config::FrozenRuntimeConfig,
    vm::{ProcessVmFactory, VmFactory},
};

fn backend() -> MemoryBackendKind {
    if cfg!(feature = "host-mmu-only") {
        MemoryBackendKind::HostMmu
    } else {
        MemoryBackendKind::SoftwareMmu
    }
}

fn spawn() -> ProcessVmFactory {
    ProcessVmFactory::spawn(
        Path::new(env!("CARGO_BIN_EXE_txplane-parallel-bench")),
        backend(),
    )
    .expect("start a resident VM worker")
}

fn proc_path(pid: u32) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/proc/{pid}"))
}

fn assert_child(pid: u32) {
    assert_ne!(pid, std::process::id());
    let status = std::fs::read_to_string(proc_path(pid).join("status")).unwrap();
    let parent = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert_eq!(parent, std::process::id());
    assert_eq!(
        std::fs::read_link(proc_path(pid).join("exe")).unwrap(),
        std::fs::canonicalize(env!("CARGO_BIN_EXE_txplane-parallel-bench")).unwrap(),
    );
}

#[test]
fn workers_are_distinct_resident_processes_and_drop_reaps_them() {
    let mut first = spawn();
    let mut second = spawn();
    let first_pid = first.worker_pid();
    let second_pid = second.worker_pid();
    assert_ne!(first_pid, second_pid);
    assert_child(first_pid);
    assert_child(second_pid);

    // These are protocol requests, not new process launches. Immutable caches
    // may be reset repeatedly without replacing either execution process.
    for _ in 0..4 {
        first.clear_cached_materials();
        second.clear_cached_materials();
        assert_eq!(first.worker_pid(), first_pid);
        assert_eq!(second.worker_pid(), second_pid);
        assert_child(first_pid);
        assert_child(second_pid);
    }
    drop(first);
    assert!(
        !proc_path(first_pid).exists(),
        "first worker was not reaped"
    );
    assert_child(second_pid);
    drop(second);
    assert!(
        !proc_path(second_pid).exists(),
        "second worker was not reaped"
    );
}

/// Deliberately unsupported: once the connection is poisoned, the factory must
/// reject before examining or serializing another transaction package.
fn unsupported_package() -> ExecutionPackage {
    ExecutionPackage {
        transaction_id: 1,
        caller: 42,
        abi_suite_id: 1,
        kernel_config: None,
        profile: ExecutionProfile::default(),
        kernel_artifact: None,
        entry_artifact: Artifact::new(
            2,
            ArtifactKind::UserContract,
            ArtifactFormat::RiscvElf32Le,
            Vec::new(),
        ),
        referenced_artifacts: Vec::new(),
        domain_load_plans: Vec::new(),
        contract_manifests: Vec::new(),
        object_inputs: Vec::new(),
        contract_imports: Vec::new(),
        call_binding_imports: Vec::new(),
        entry_runtime_records: Vec::new(),
        entry_metadata: Vec::new(),
        object_imports: Vec::new(),
        bound_state_access: Vec::new(),
        root_argument_access: Vec::new(),
        environment: Environment::default(),
        gas_payment: None,
        arguments: Vec::new(),
        resource_limit: 100,
    }
}

#[test]
fn worker_death_fails_requests_without_respawn_and_is_reaped() {
    let mut factory = spawn();
    let pid = factory.worker_pid();
    assert_child(pid);
    assert!(
        Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    let started = Instant::now();
    // CLEAR sends a real transport request without needing a guest deployment.
    // The terminated peer must poison the connection and reap its process.
    factory.clear_cached_materials();
    assert!(
        !proc_path(pid).exists(),
        "failed RPC did not reap the worker"
    );
    let package = unsupported_package();
    for _ in 0..2 {
        let error = match factory.create(&package) {
            Ok(_) => panic!("dead worker unexpectedly created a VM"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::VmExecutionFailed);
    }
    assert_eq!(
        factory.worker_pid(),
        pid,
        "a failed worker was silently replaced"
    );
    assert!(started.elapsed().as_secs() < 10, "dead worker request hung");
    drop(factory);
    assert!(!proc_path(pid).exists(), "dead worker remains as a zombie");
}

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Self {
        let id = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("txplane-worker-test-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestChild(Child);
impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn explicit_runtime() -> FrozenRuntimeConfig {
    serde_json::from_value(serde_json::json!({
        "execution_identity": txplane_abi::configuration::EXECUTION_CONFIG_ID,
        "chain": {
            "scheduler": {"workers": 1, "window_size": 8, "ledger_shards": 2,
                "cpu_set": [], "control_cpu": null},
            "cache": {"object_backing_mib": 0, "domain_template_entries": 1,
                "coin_config_memo_bytes": 0}
        }
    }))
    .unwrap()
}

#[test]
fn worker_uses_explicit_runtime_without_child_configuration_lookup() {
    let directory = TestDirectory::new();
    let shim = directory.0.join("worker.sh");
    let executable = env!("CARGO_BIN_EXE_txplane-parallel-bench").replace('\'', "'\\''");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\nexport TXPLANE_RUNTIME_MANIFEST='{}/missing.json'\n\
             export TXPLANE_RUNTIME_MANIFEST_SHA256='{}'\n\
             export TXPLANE_CONFIG_PYTHON='{}/missing-python'\n\
             exec '{executable}' \"$@\"\n",
            directory.0.display(),
            "0".repeat(64),
            directory.0.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let first_runtime = explicit_runtime();
    first_runtime.validate().unwrap();
    let mut second_cache = first_runtime.cache().clone();
    second_cache.domain_template_entries = 0;
    second_cache.object_backing_mib = 1;
    let second_runtime = first_runtime.clone().with_cache(second_cache).unwrap();
    let mut first = ProcessVmFactory::spawn_with_runtime(&shim, backend(), &first_runtime)
        .expect("child must use explicit configuration despite unusable config environment");
    let mut second = ProcessVmFactory::spawn_with_runtime(&shim, backend(), &second_runtime)
        .expect("second child must bind its own explicit configuration");
    let first_pid = first.worker_pid();
    let second_pid = second.worker_pid();
    assert_ne!(first_pid, second_pid);
    for factory in [&mut first, &mut second] {
        assert_child(factory.worker_pid());
        factory.clear_cached_materials();
        assert_child(factory.worker_pid());
    }
    drop(first);
    drop(second);
    assert!(!proc_path(first_pid).exists());
    assert!(!proc_path(second_pid).exists());
}

#[test]
fn worker_rejects_invalid_runtime_before_ready() {
    let directory = TestDirectory::new();
    let socket = directory.0.join("worker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = TestChild(
        Command::new(env!("CARGO_BIN_EXE_txplane-parallel-bench"))
            .args(["--process-vm-worker", &backend().to_string()])
            .env("TXPLANE_PROCESS_VM_SOCKET", &socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("accept worker: {error}"),
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "worker exited before handshake"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "worker failed to connect"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut invalid = serde_json::to_value(explicit_runtime()).unwrap();
    invalid["chain"]["cache"]["domain_template_entries"] = 129.into();
    let bytes = serde_json::to_vec(&invalid).unwrap();
    let mut startup = b"TXPLANE-VM-PROCESS/2".to_vec();
    startup.push(6); // CONFIGURE in the private protocol.
    startup.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    startup.extend_from_slice(&bytes);
    stream
        .write_all(&(startup.len() as u32).to_le_bytes())
        .unwrap();
    stream.write_all(&startup).unwrap();
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let length = u32::from_le_bytes(length) as usize;
    assert!(length < 4096, "unbounded startup error");
    let mut response = vec![0; length];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(
        response.first(),
        Some(&1),
        "invalid config received successful ready"
    );
    assert!(String::from_utf8_lossy(&response).contains("invalid Chain cache capacity"));
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success(), "invalid worker startup succeeded");
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "invalid worker startup hung"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
