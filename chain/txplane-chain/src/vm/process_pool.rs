//! Resident, exec-created VM workers. Ledger authority stays in the parent.
//!
//! Each factory owns one child and admits one live transaction at a time. Only
//! immutable artifact bytes survive transactions; the real VM must acknowledge
//! cleanup before its process can accept another transaction. The protocol is
//! private to the same executable, versioned, bounded, and never a guest ABI.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use chain_vm_api::{
    CapacityObservation, CapacityObservationSource, CapacityTerminalBoundary,
    PreparedExecutionMaterials, PreparedObjectBacking,
};
use riscv32_vm::core::MemoryBackendKind;
use sha2::{Digest, Sha256};

use super::{HostBackend, TxPlaneRv32Factory, VmFactory, VmInstance, VmSession};
use crate::{
    abi::{
        AccessMode, Artifact, ArtifactContent, ExecutionPackage, decode_process_execution_package,
        encode_execution_package, encode_process_execution_package,
    },
    chain::runtime_config::FrozenRuntimeConfig,
    error::{ChainError, ErrorCode},
};

const SOCKET_ENV: &str = "TXPLANE_PROCESS_VM_SOCKET";
const PROTOCOL: &[u8] = b"TXPLANE-VM-PROCESS/2";
const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FRAME: usize = 64 * 1024 * 1024;
const CACHE_BYTES: usize = 256 * 1024 * 1024;
const CACHE_ENTRIES: usize = 4096;
const CREATE: u8 = 1;
const EXECUTE: u8 = 2;
const CLEANUP: u8 = 3;
const CLEAR: u8 = 4;
const SHUTDOWN: u8 = 5;
const CONFIGURE: u8 = 6;
const OK: u8 = 0;
const ERROR: u8 = 1;
const CALLBACK: u8 = 2;
static NEXT_SOCKET: AtomicU64 = AtomicU64::new(0);

fn fault(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::VmExecutionFailed, message)
}

fn io_fault(error: io::Error) -> ChainError {
    fault(format!("execution process transport: {error}"))
}

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<(), ChainError> {
    if bytes.len() > MAX_FRAME {
        return Err(fault("execution process frame exceeds limit"));
    }
    stream
        .write_all(&(bytes.len() as u32).to_le_bytes())
        .map_err(io_fault)?;
    stream.write_all(bytes).map_err(io_fault)
}

fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, ChainError> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).map_err(io_fault)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(fault("execution process frame exceeds limit"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).map_err(io_fault)?;
    Ok(bytes)
}

fn read_command(stream: &mut UnixStream) -> Result<Vec<u8>, ChainError> {
    // Only a command in progress has a deadline; an idle worker is resident.
    stream.set_read_timeout(None).map_err(io_fault)?;
    let frame = read_frame(stream)?;
    stream.set_read_timeout(Some(TIMEOUT)).map_err(io_fault)?;
    Ok(frame)
}

fn push_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ChainError> {
    if bytes.len() > MAX_FRAME || output.len().saturating_add(bytes.len() + 4) > MAX_FRAME {
        return Err(fault("execution process payload exceeds limit"));
    }
    output.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ChainError> {
        if n > self.0.len() {
            return Err(fault("truncated execution process message"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8, ChainError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ChainError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<&'a [u8], ChainError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn end(self) -> Result<(), ChainError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(fault("trailing execution process message bytes"))
        }
    }
}

// Configuration is a startup message, not an environment lookup in each child.
// The ready response binds the exact validated bytes before any work is admitted.
fn runtime_frame(runtime: &FrozenRuntimeConfig) -> Result<(Vec<u8>, [u8; 32]), ChainError> {
    runtime.validate()?;
    let bytes = serde_json::to_vec(runtime)
        .map_err(|error| fault(format!("encode process runtime configuration: {error}")))?;
    let digest = Sha256::digest(&bytes).into();
    let mut frame = PROTOCOL.to_vec();
    frame.push(CONFIGURE);
    push_bytes(&mut frame, &bytes)?;
    Ok((frame, digest))
}

fn decode_runtime(frame: &[u8]) -> Result<(FrozenRuntimeConfig, [u8; 32]), ChainError> {
    let mut input = Input(frame);
    if input.take(PROTOCOL.len())? != PROTOCOL || input.byte()? != CONFIGURE {
        return Err(fault("invalid process runtime configuration handshake"));
    }
    let bytes = input.bytes()?;
    input.end()?;
    let runtime: FrozenRuntimeConfig = serde_json::from_slice(bytes)
        .map_err(|error| fault(format!("decode process runtime configuration: {error}")))?;
    runtime.validate()?;
    Ok((runtime, Sha256::digest(bytes).into()))
}

fn ready_message(pid: u32, backend: MemoryBackendKind, runtime_digest: &[u8; 32]) -> Vec<u8> {
    let mut hello = PROTOCOL.to_vec();
    hello.extend_from_slice(&pid.to_le_bytes());
    hello.extend_from_slice(backend.to_string().as_bytes());
    hello.extend_from_slice(runtime_digest);
    hello
}

fn worker_caches(
    runtime: &FrozenRuntimeConfig,
) -> (
    crate::domain_template_cache::DomainLoadTemplateCache<chain_vm_api::PreparedDomainTemplate>,
    crate::object_cache::ObjectBackingCache,
) {
    (
        crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(
            runtime.cache().domain_template_entries,
        ),
        crate::object_cache::ObjectBackingCache::new(
            runtime.cache().object_backing_mib as u64 * 1048576,
        ),
    )
}

fn result_frame(result: Result<&[u8], ChainError>) -> Result<Vec<u8>, ChainError> {
    match result {
        Ok(bytes) => {
            let mut output = vec![OK];
            output.extend_from_slice(bytes);
            Ok(output)
        }
        Err(error) => {
            let mut output = vec![ERROR];
            output.extend_from_slice(&(error.code as u16).to_le_bytes());
            push_bytes(&mut output, error.message.as_bytes())?;
            Ok(output)
        }
    }
}

fn response(bytes: &[u8]) -> Result<&[u8], ChainError> {
    let mut input = Input(bytes);
    match input.byte()? {
        OK => Ok(input.0),
        ERROR => {
            let code = u16::from_le_bytes(input.take(2)?.try_into().unwrap());
            let code = match code {
                1 => ErrorCode::InvalidTransaction,
                2 => ErrorCode::DuplicateTransaction,
                3 => ErrorCode::ArtifactNotFound,
                4 => ErrorCode::ArtifactDigestMismatch,
                5 => ErrorCode::ArtifactConflict,
                6 => ErrorCode::ObjectNotFound,
                7 => ErrorCode::ObjectVersionMismatch,
                8 => ErrorCode::ProfileNotFound,
                9 => ErrorCode::ProfileBusy,
                10 => ErrorCode::VmCreateFailed,
                11 => ErrorCode::VmExecutionFailed,
                12 => ErrorCode::UnsealedEffect,
                13 => ErrorCode::InvalidEffect,
                14 => ErrorCode::ResourceExhausted,
                15 => ErrorCode::CommitFailed,
                16 => ErrorCode::CodecError,
                17 => ErrorCode::ManifestNotFound,
                18 => ErrorCode::InvalidManifest,
                19 => ErrorCode::InvalidAbi,
                20 => ErrorCode::ResourceLimitExceeded,
                21 => ErrorCode::VmCleanupFailed,
                22 => ErrorCode::VmBackendUnavailable,
                23 => ErrorCode::GasObjectImported,
                24 => ErrorCode::DeploymentVerificationFailed,
                _ => return Err(fault("unknown execution process error code")),
            };
            let message = std::str::from_utf8(input.bytes()?)
                .map_err(|_| fault("invalid execution process error text"))?
                .to_owned();
            input.end()?;
            Err(ChainError::new(code, message))
        }
        _ => Err(fault("unexpected execution process response")),
    }
}

struct Connection {
    child: Child,
    stream: UnixStream,
    directory: PathBuf,
    broken: bool,
    live: bool,
    sent: BTreeMap<[u8; 32], usize>,
}

impl Connection {
    fn poison(&mut self) {
        self.broken = true;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, ChainError> {
        if self.broken {
            return Err(fault(
                "execution process is unavailable after an earlier failure",
            ));
        }
        let result =
            write_frame(&mut self.stream, request).and_then(|()| read_frame(&mut self.stream));
        if result.is_err() {
            self.poison();
        }
        result
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // A normal exit flushes LLVM profiles. A live, failed, or unresponsive
        // worker cannot be reused and is forcibly reaped below.
        if !self.broken && !self.live {
            let _ = self.stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = self.stream.set_write_timeout(Some(Duration::from_secs(5)));
            if write_frame(&mut self.stream, &[SHUTDOWN])
                .and_then(|()| read_frame(&mut self.stream))
                .is_ok_and(|reply| reply == [OK])
            {
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(5) {
                    if matches!(self.child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        // Never leave a worker or zombie behind, including parent-side panic.
        self.poison();
        let _ = fs::remove_file(self.directory.join("worker.sock"));
        let _ = fs::remove_dir(&self.directory);
    }
}

/// One resident process, normally owned by one parallel runner worker thread.
pub struct ProcessVmFactory {
    connection: Rc<RefCell<Connection>>,
}

impl ProcessVmFactory {
    /// Compatibility entry: resolve once in the parent, then freeze each child.
    pub fn spawn(executable: &Path, backend: MemoryBackendKind) -> Result<Self, ChainError> {
        Self::spawn_with_runtime(executable, backend, FrozenRuntimeConfig::project()?)
    }

    /// Spawn the same executable with the caller's already frozen node settings.
    pub fn spawn_with_runtime(
        executable: &Path,
        backend: MemoryBackendKind,
        runtime: &FrozenRuntimeConfig,
    ) -> Result<Self, ChainError> {
        let (startup, runtime_digest) = runtime_frame(runtime)?;
        backend
            .ensure_available()
            .map_err(|e| fault(e.to_string()))?;
        if cfg!(feature = "e07-execution") {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "resident execution processes do not support E07 execution-resource ownership",
            ));
        }
        let directory = loop {
            let id = NEXT_SOCKET.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("txplane-vm-{}-{id}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_fault(e)),
            }
        };
        let socket = directory.join("worker.sock");
        let listener = match UnixListener::bind(&socket) {
            Ok(listener) => listener,
            Err(e) => {
                let _ = fs::remove_dir(&directory);
                return Err(io_fault(e));
            }
        };
        listener.set_nonblocking(true).map_err(io_fault)?;
        let child = Command::new(executable)
            .arg("--process-vm-worker")
            .arg(backend.to_string())
            .env(SOCKET_ENV, &socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(e) => {
                let _ = fs::remove_file(&socket);
                let _ = fs::remove_dir(&directory);
                return Err(io_fault(e));
            }
        };
        let start = Instant::now();
        let accepted = loop {
            match listener.accept() {
                Ok((stream, _)) => break Ok(stream),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => break Err(io_fault(e)),
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    break Err(fault(format!(
                        "execution process exited at startup: {status}"
                    )));
                }
                Ok(None) => {}
                Err(e) => break Err(io_fault(e)),
            }
            if start.elapsed() >= TIMEOUT {
                break Err(fault("execution process startup timed out"));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let stream = match accepted {
            Ok(stream) => stream,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&socket);
                let _ = fs::remove_dir(&directory);
                return Err(e);
            }
        };
        let mut connection = Connection {
            child,
            stream,
            directory,
            broken: false,
            live: false,
            sent: BTreeMap::new(),
        };
        connection
            .stream
            .set_read_timeout(Some(TIMEOUT))
            .map_err(io_fault)?;
        connection
            .stream
            .set_write_timeout(Some(TIMEOUT))
            .map_err(io_fault)?;
        let hello = connection.exchange(&startup)?;
        let expected = ready_message(connection.child.id(), backend, &runtime_digest);
        let admission = response(&hello).and_then(|hello| {
            if hello == expected {
                Ok(())
            } else {
                Err(fault(
                    "execution process identity/backend/runtime handshake differs",
                ))
            }
        });
        if let Err(error) = admission {
            connection.poison();
            return Err(error);
        }
        Ok(Self {
            connection: Rc::new(RefCell::new(connection)),
        })
    }

    pub fn worker_pid(&self) -> u32 {
        self.connection.borrow().child.id()
    }

    fn create_remote(
        &mut self,
        package: &ExecutionPackage,
        preloaded: bool,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        let mut connection = self.connection.borrow_mut();
        if connection.live {
            return Err(fault("execution process still owns a live transaction"));
        }
        if connection.broken {
            return Err(fault("execution process is unavailable"));
        }
        let all_bytes: usize = connection.sent.values().copied().sum();
        let new_bytes: usize = artifacts(package)
            .filter(|a| !connection.sent.contains_key(a.content.sha256()))
            .map(|a| a.content.len())
            .sum();
        let reset = all_bytes.saturating_add(new_bytes) > CACHE_BYTES
            || connection.sent.len() + artifacts(package).count() > CACHE_ENTRIES;
        let mut next_sent = if reset {
            BTreeMap::new()
        } else {
            connection.sent.clone()
        };
        let mut request = vec![CREATE, u8::from(preloaded), u8::from(reset)];
        request.extend_from_slice(&(artifacts(package).count() as u32).to_le_bytes());
        for artifact in artifacts(package) {
            let hash = *artifact.content.sha256();
            request.extend_from_slice(&hash);
            let fresh = !next_sent.contains_key(&hash);
            request.push(u8::from(fresh));
            if fresh {
                push_bytes(&mut request, &artifact.content)?;
                next_sent.insert(hash, artifact.content.len());
            }
        }
        push_bytes(&mut request, &encode_process_execution_package(package)?)?;
        let reply = connection.exchange(&request)?;
        connection.sent = next_sent;
        response(&reply)?;
        connection.live = true;
        Ok(Box::new(ProcessVm {
            connection: Rc::clone(&self.connection),
            cleaned: false,
            executed: false,
            capacity: CapacityObservation::default(),
        }))
    }
}

impl VmFactory for ProcessVmFactory {
    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        self.create_remote(package, false)
    }
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        validate_materials(package, &materials)?;
        self.create_remote(package, true)
    }
    fn clear_cached_materials(&mut self) {
        let mut connection = self.connection.borrow_mut();
        if connection.live {
            connection.poison();
            return;
        }
        let result = connection
            .exchange(&[CLEAR])
            .and_then(|r| response(&r).map(|_| ()));
        if result.is_err() {
            connection.poison();
        } else {
            connection.sent.clear();
        }
    }
}

struct ProcessVm {
    connection: Rc<RefCell<Connection>>,
    cleaned: bool,
    executed: bool,
    capacity: CapacityObservation,
}

impl VmInstance for ProcessVm {
    fn needs_encoded_package(&self) -> bool {
        false
    }
    fn capacity_observation(&self) -> CapacityObservation {
        self.capacity.clone()
    }
    fn execute(
        &mut self,
        _encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        if self.cleaned || self.executed {
            return Err(fault(
                "execution process transaction already executed or cleaned",
            ));
        }
        self.executed = true;
        let mut reply = self.connection.borrow_mut().exchange(&[EXECUTE])?;
        let started = Instant::now();
        loop {
            if reply.first() != Some(&CALLBACK) {
                break;
            }
            if started.elapsed() > TIMEOUT {
                self.connection.borrow_mut().poison();
                return Err(fault("execution process callback deadline exceeded"));
            }
            let dispatched = host.dispatch(&reply[1..]);
            let response = result_frame(dispatched.as_deref().map_err(Clone::clone))?;
            reply = self.connection.borrow_mut().exchange(&response)?;
        }
        let payload = response(&reply)?;
        let mut payload = Input(payload);
        self.capacity = decode_capacity(&mut payload)?;
        let result = response(payload.bytes()?)?.to_vec();
        payload.end()?;
        Ok(result)
    }
    fn cleanup(&mut self) -> Result<(), ChainError> {
        if self.cleaned {
            return Err(ChainError::new(
                ErrorCode::VmCleanupFailed,
                "process VM already cleaned",
            ));
        }
        let mut connection = self.connection.borrow_mut();
        let result = connection
            .exchange(&[CLEANUP])
            .and_then(|r| response(&r).map(|_| ()));
        if let Err(error) = result {
            connection.poison();
            return Err(ChainError::new(
                ErrorCode::VmCleanupFailed,
                error.to_string(),
            ));
        }
        connection.live = false;
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for ProcessVm {
    fn drop(&mut self) {
        if !self.cleaned && self.cleanup().is_err() {
            self.connection.borrow_mut().poison();
        }
    }
}

fn artifacts(package: &ExecutionPackage) -> impl Iterator<Item = &Artifact> {
    package
        .kernel_artifact
        .iter()
        .chain(std::iter::once(&package.entry_artifact))
        .chain(&package.referenced_artifacts)
}
/// Rebuilding a preload lease in another process is allowed only after proving
/// the consumed parent lease is exactly the canonical package projection. This
/// includes bytes/padding and staging flags, not just transaction IDs or hashes.
fn validate_materials(
    package: &ExecutionPackage,
    materials: &PreparedExecutionMaterials,
) -> Result<(), ChainError> {
    let invalid = || {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "process preload lease differs from execution package",
        )
    };
    if materials.transaction_id != package.transaction_id
        || materials.abi_suite_id != package.abi_suite_id
        || materials.objects.len() != package.object_inputs.len()
        || materials.objects.len() != package.object_imports.len()
        || materials.domains.len() != package.domain_load_plans.len()
    {
        return Err(invalid());
    }
    for (index, ((prepared, input), import)) in materials
        .objects
        .iter()
        .zip(&package.object_inputs)
        .zip(&package.object_imports)
        .enumerate()
    {
        if prepared.key.canonical_identity != input.id.to_le_bytes()
            || prepared.key.version != input.version
            || prepared.key.type_id != import.object_type_id
            || prepared.key.layout_ref != import.object_layout_ref
            || prepared.key.codec_version != 1
            || prepared.object_id != index as u32
            || prepared.host_object_handle != import.host_object_handle
            || matches!(prepared.backing, PreparedObjectBacking::Private(_))
                != crate::preload_batch::requires_private_backing(input.access_mode)
            || prepared.backing.bytes() != input.data.as_ref()
            || prepared.canonical_pages.len() != input.data.len().div_ceil(4096).max(1)
        {
            return Err(invalid());
        }
        for (page_index, page) in prepared.canonical_pages.iter().enumerate() {
            let start = page_index * 4096;
            let len = input.data.len().saturating_sub(start).min(4096);
            if page[..len]
                != input.data[start.min(input.data.len())..start.min(input.data.len()) + len]
                || page[len..].iter().any(|byte| *byte != 0)
            {
                return Err(invalid());
            }
        }
    }
    for (prepared, plan) in materials.domains.iter().zip(&package.domain_load_plans) {
        let t = &prepared.template;
        let root = plan.load_member_set.iter().any(|i| {
            plan.members
                .get(*i as usize)
                .is_some_and(|m| m.contract_artifact_id == package.entry_artifact.id)
        });
        if prepared.domain_id != plan.domain_id
            || prepared.domain_load_handle != plan.domain_load_handle
            || prepared.prepare_initial_staging != root
            || t.domain_load_key != plan.domain_load_key
            || t.domain_binding_id != plan.domain_binding_id
            || t.members != plan.members
            || t.links != plan.link_bindings
            || t.load_member_set != plan.load_member_set
            || t.link_span != plan.link_span
            || t.domain_span != plan.domain_span
            || t.member_images.len() != plan.load_member_set.len()
        {
            return Err(invalid());
        }
        for ((index, image), expected) in t.member_images.iter().zip(&plan.load_member_set) {
            if index != expected {
                return Err(invalid());
            }
            let member = plan.members.get(*index as usize).ok_or_else(invalid)?;
            let mut source = std::iter::once(&package.entry_artifact)
                .chain(&package.referenced_artifacts)
                .filter(|a| a.id == member.code_artifact_id);
            let artifact = source.next().ok_or_else(invalid)?;
            if source.next().is_some() || image.as_ref() != artifact.content.as_slice() {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn encode_capacity(output: &mut Vec<u8>, value: &CapacityObservation) {
    for number in [
        value.frames,
        value.grants,
        value.write_epochs,
        value.events,
        value.event_bytes,
    ] {
        output.push(u8::from(number.is_some()));
        output.extend_from_slice(&number.unwrap_or(0).to_le_bytes());
    }
    output.push(match value.terminal_boundary {
        None => 0,
        Some(CapacityTerminalBoundary::Stage) => 1,
        Some(CapacityTerminalBoundary::Abort) => 2,
    });
    output.push(match value.source {
        None => 0,
        Some(CapacityObservationSource::GuestTerminalSnapshot) => 1,
        Some(CapacityObservationSource::LegacyHistorySnapshots) => 2,
    });
}

fn decode_capacity(input: &mut Input<'_>) -> Result<CapacityObservation, ChainError> {
    let mut numbers = [None; 5];
    for number in &mut numbers {
        let present = input.byte()?;
        let value = input.u32()?;
        *number = match present {
            0 if value == 0 => None,
            1 => Some(value),
            _ => return Err(fault("invalid process capacity option")),
        };
    }
    Ok(CapacityObservation {
        frames: numbers[0],
        grants: numbers[1],
        write_epochs: numbers[2],
        events: numbers[3],
        event_bytes: numbers[4],
        terminal_boundary: match input.byte()? {
            0 => None,
            1 => Some(CapacityTerminalBoundary::Stage),
            2 => Some(CapacityTerminalBoundary::Abort),
            _ => return Err(fault("invalid process capacity boundary")),
        },
        source: match input.byte()? {
            0 => None,
            1 => Some(CapacityObservationSource::GuestTerminalSnapshot),
            2 => Some(CapacityObservationSource::LegacyHistorySnapshots),
            _ => return Err(fault("invalid process capacity source")),
        },
    })
}

struct RemoteHost<'a>(&'a mut UnixStream);
impl HostBackend for RemoteHost<'_> {
    fn dispatch(&mut self, request: &[u8]) -> Result<Vec<u8>, ChainError> {
        let mut frame = vec![CALLBACK];
        frame.extend_from_slice(request);
        write_frame(self.0, &frame)?;
        let reply = read_frame(self.0)?;
        Ok(response(&reply)?.to_vec())
    }
}

struct WorkerVm {
    vm: VmSession,
    encoded: Vec<u8>,
    executed: bool,
}

/// Private executable entry point. Call before the ordinary command-line parser.
/// This process never opens a ledger; every host call is answered by the parent.
pub fn run_worker(backend: MemoryBackendKind) -> Result<(), ChainError> {
    let socket = std::env::var_os(SOCKET_ENV).ok_or_else(|| fault("missing process VM socket"))?;
    let mut stream = UnixStream::connect(socket).map_err(io_fault)?;
    stream.set_read_timeout(Some(TIMEOUT)).map_err(io_fault)?;
    stream.set_write_timeout(Some(TIMEOUT)).map_err(io_fault)?;
    let startup = read_frame(&mut stream).and_then(|frame| decode_runtime(&frame));
    let (runtime, runtime_digest) = match startup {
        Ok(startup) => startup,
        Err(error) => {
            write_frame(&mut stream, &result_frame(Err(error.clone()))?)?;
            return Err(error);
        }
    };
    let factory = TxPlaneRv32Factory::new_with_memory_backend(backend)
        .map(TxPlaneRv32Factory::without_candidate_background);
    let mut factory = match factory {
        Ok(factory) => factory,
        Err(error) => {
            write_frame(&mut stream, &result_frame(Err(error.clone()))?)?;
            return Err(error);
        }
    };
    let (mut domains, mut objects) = worker_caches(&runtime);
    let hello = ready_message(std::process::id(), backend, &runtime_digest);
    write_frame(&mut stream, &result_frame(Ok(&hello))?)?;
    let mut content = BTreeMap::<[u8; 32], ArtifactContent>::new();
    let mut live: Option<WorkerVm> = None;
    loop {
        // An idle resident process has no transaction deadline. EOF still
        // detects a vanished parent; active callback waits remain bounded.
        let frame = read_command(&mut stream)?;
        let mut input = Input(&frame);
        match input.byte()? {
            CREATE => {
                if live.is_some() {
                    return Err(fault("process worker received create before cleanup"));
                }
                let preloaded = match input.byte()? {
                    0 => false,
                    1 => true,
                    _ => return Err(fault("invalid process preload flag")),
                };
                match input.byte()? {
                    0 => {}
                    1 => content.clear(),
                    _ => return Err(fault("invalid process cache flag")),
                }
                let count = input.u32()? as usize;
                if count > CACHE_ENTRIES {
                    return Err(fault("too many process artifacts"));
                }
                let mut hashes = Vec::with_capacity(count);
                let mut total_bytes: usize = content.values().map(|c| c.len()).sum();
                for _ in 0..count {
                    let hash: [u8; 32] = input.take(32)?.try_into().unwrap();
                    match input.byte()? {
                        0 => {}
                        1 => {
                            let bytes: ArtifactContent = input.bytes()?.to_vec().into();
                            if *bytes.sha256() != hash {
                                return Err(fault("process artifact transport digest mismatch"));
                            }
                            if let Some(old) = content.get(&hash) {
                                if old != &bytes {
                                    return Err(fault("process artifact cache collision"));
                                }
                            } else {
                                total_bytes = total_bytes.saturating_add(bytes.len());
                                if total_bytes > CACHE_BYTES || content.len() >= CACHE_ENTRIES {
                                    return Err(fault("process artifact cache limit exceeded"));
                                }
                                content.insert(hash, bytes);
                            }
                        }
                        _ => return Err(fault("invalid process artifact content flag")),
                    }
                    hashes.push(hash);
                }
                let package = decode_process_execution_package(input.bytes()?, &content)?;
                input.end()?;
                if artifacts(&package).count() != hashes.len() {
                    return Err(fault("process artifact directory differs"));
                }
                for (artifact, hash) in artifacts(&package).zip(hashes) {
                    if artifact.content.sha256() != &hash {
                        return Err(fault("process artifact directory differs from package"));
                    }
                }
                let result = if preloaded {
                    crate::preload_batch::PreloadBatch::prepare_all(
                        &package,
                        &mut domains,
                        &mut objects,
                    )
                    .and_then(|batch| batch.into_materials())
                    .and_then(|materials| {
                        // Cache only the parent's frozen input bytes, after the
                        // complete preload projection validated them. Writable
                        // guest backing and execution effects never enter here.
                        for (prepared, input) in
                            materials.objects.iter().zip(&package.object_inputs)
                        {
                            let entry = crate::object_cache::ObjectBackingEntry::new(
                                std::sync::Arc::clone(&input.data),
                                input.data.len() as u32,
                            );
                            match objects.insert(prepared.key.clone(), std::sync::Arc::new(entry)) {
                                Ok(()) | Err(crate::object_cache::CacheError::OutOfBudget) => {}
                                Err(error) => {
                                    return Err(fault(format!(
                                        "process object material cache: {error}"
                                    )));
                                }
                            }
                        }
                        factory.create_preloaded(&package, materials)
                    })
                } else {
                    factory.create(&package)
                };
                let result = result.and_then(|vm| {
                    let vm = VmSession::new(vm);
                    let encoded = if vm.needs_encoded_package() {
                        encode_execution_package(&package)?
                    } else {
                        Vec::new()
                    };
                    live = Some(WorkerVm {
                        vm,
                        encoded,
                        executed: false,
                    });
                    Ok(())
                });
                write_frame(&mut stream, &result_frame(result.map(|()| &[][..]))?)?;
            }
            EXECUTE => {
                input.end()?;
                let current = live
                    .as_mut()
                    .ok_or_else(|| fault("process worker has no VM to execute"))?;
                if current.executed {
                    return Err(fault("process VM execute repeated"));
                }
                current.executed = true;
                let result = current
                    .vm
                    .execute(&current.encoded, &mut RemoteHost(&mut stream));
                // Observations exist even when execution fails, just as for
                // the in-process VM. Keep the execution Result inside them.
                let mut output = Vec::new();
                encode_capacity(&mut output, &current.vm.capacity_observation());
                push_bytes(
                    &mut output,
                    &result_frame(result.as_deref().map_err(Clone::clone))?,
                )?;
                write_frame(&mut stream, &result_frame(Ok(&output))?)?;
            }
            CLEANUP => {
                input.end()?;
                let current = live
                    .as_mut()
                    .ok_or_else(|| fault("process worker has no VM to clean"))?;
                let result = current.vm.cleanup();
                write_frame(
                    &mut stream,
                    &result_frame(result.clone().map(|()| &[][..]))?,
                )?;
                result?;
                live = None;
            }
            CLEAR => {
                input.end()?;
                if live.is_some() {
                    return Err(fault("process worker cache clear with live VM"));
                }
                factory.clear_cached_materials();
                domains.clear();
                objects.clear();
                content.clear();
                write_frame(&mut stream, &[OK])?;
            }
            SHUTDOWN => {
                input.end()?;
                if live.is_some() {
                    return Err(fault("process worker shutdown with live VM"));
                }
                write_frame(&mut stream, &[OK])?;
                return Ok(());
            }
            _ => return Err(fault("unknown execution process command")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn runtime_fixture() -> FrozenRuntimeConfig {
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

    fn unchecked_runtime_frame(bytes: &[u8]) -> Vec<u8> {
        let mut frame = PROTOCOL.to_vec();
        frame.push(CONFIGURE);
        push_bytes(&mut frame, bytes).unwrap();
        frame
    }

    #[test]
    fn runtime_handshake_binds_explicit_cache_budgets_before_ready() {
        use crate::object_cache::{CacheError, ObjectBackingEntry, ObjectBackingKey};
        use txplane_abi::support::domain_load_key::DomainLoadKey;

        let original = runtime_fixture();
        let (frame, digest) = runtime_frame(&original).unwrap();
        let (runtime, child_digest) = decode_runtime(&frame).unwrap();
        assert_eq!(digest, child_digest);
        assert_eq!(
            serde_json::to_value(&runtime).unwrap(),
            serde_json::to_value(&original).unwrap()
        );
        let (mut domains, mut objects) = worker_caches(&runtime);
        let prepared =
            crate::preload_batch::PreloadBatch::prepare(&crate::preload_batch::tests::package())
                .unwrap()
                .into_materials()
                .unwrap();
        let template = &prepared.domains[0].template;
        let first = DomainLoadKey::from_bytes([1; 32]);
        let second = DomainLoadKey::from_bytes([2; 32]);
        domains.insert(first, Arc::clone(template));
        domains.insert(second, Arc::clone(template));
        assert_eq!(domains.len(), 1, "explicit single-entry budget was lost");
        assert!(domains.lookup(&first).is_some(), "live lease was evicted");
        assert!(domains.lookup(&second).is_none());
        let key = ObjectBackingKey {
            canonical_identity: vec![1],
            version: 1,
            type_id: 1,
            layout_ref: 0,
            codec_version: 1,
        };
        assert_eq!(
            objects.insert(
                key,
                Arc::new(ObjectBackingEntry::new(Arc::from(&b"body"[..]), 4))
            ),
            Err(CacheError::OutOfBudget)
        );
        assert_eq!(objects.entry_count(), 0, "explicit disabled cache was lost");

        let mut cache = runtime.cache().clone();
        cache.domain_template_entries = 0;
        let other = runtime.with_cache(cache).unwrap();
        let (_, other_digest) = runtime_frame(&other).unwrap();
        assert_ne!(
            ready_message(42, MemoryBackendKind::SoftwareMmu, &digest),
            ready_message(42, MemoryBackendKind::SoftwareMmu, &other_digest),
            "ready must bind the caller's cache budget"
        );
        let (mut disabled_domains, _) = worker_caches(&other);
        disabled_domains.insert(first, Arc::clone(template));
        assert!(disabled_domains.is_empty());
        assert_eq!(
            domains.len(),
            1,
            "independent worker budget changed first worker"
        );
    }

    #[test]
    fn runtime_handshake_rejects_invalid_configuration_and_protocol() {
        let valid = serde_json::to_value(runtime_fixture()).unwrap();
        let mut stale = valid.clone();
        stale["execution_identity"] = "stale".into();
        let mut excessive_cache = valid.clone();
        excessive_cache["chain"]["cache"]["domain_template_entries"] = 129.into();
        let mut invalid_scheduler = valid.clone();
        invalid_scheduler["chain"]["scheduler"]["workers"] = 0.into();
        let mut unknown = valid.clone();
        unknown["chain"]["cache"]["unknown"] = 1.into();
        let mut missing = valid.clone();
        missing["chain"]["cache"]
            .as_object_mut()
            .unwrap()
            .remove("object_backing_mib");
        for value in [stale, excessive_cache, invalid_scheduler, unknown, missing] {
            let bytes = serde_json::to_vec(&value).unwrap();
            assert!(decode_runtime(&unchecked_runtime_frame(&bytes)).is_err());
        }
        let bytes = serde_json::to_string(&valid).unwrap();
        let duplicate = format!("{{\"execution_identity\":\"stale\",{}", &bytes[1..]);
        assert!(decode_runtime(&unchecked_runtime_frame(duplicate.as_bytes())).is_err());
        let (frame, _) = runtime_frame(&runtime_fixture()).unwrap();
        let mut old_protocol = frame.clone();
        old_protocol[PROTOCOL.len() - 1] = b'1';
        assert!(decode_runtime(&old_protocol).is_err());
        let mut trailing = frame;
        trailing.push(0);
        assert!(decode_runtime(&trailing).is_err());
        assert!(decode_runtime(&unchecked_runtime_frame(b"{}")).is_err());
    }

    #[test]
    fn frame_length_and_truncation_are_rejected_before_allocation() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer
            .write_all(&((MAX_FRAME + 1) as u32).to_le_bytes())
            .unwrap();
        assert!(
            read_frame(&mut reader)
                .unwrap_err()
                .message
                .contains("exceeds limit")
        );
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&8_u32.to_le_bytes()).unwrap();
        writer.write_all(&[1, 2]).unwrap();
        drop(writer);
        assert!(read_frame(&mut reader).is_err());
    }

    #[test]
    fn idle_worker_outlives_socket_deadline_and_restores_active_timeout() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            write_frame(&mut writer, &[CLEAR]).unwrap();
        });
        assert_eq!(read_command(&mut reader).unwrap(), [CLEAR]);
        assert_eq!(reader.read_timeout().unwrap(), Some(TIMEOUT));
        sender.join().unwrap();
    }

    #[test]
    fn error_and_capacity_transport_preserve_protocol_values() {
        let original = ChainError::new(ErrorCode::VmCleanupFailed, "revoke failed");
        assert_eq!(
            response(&result_frame(Err(original.clone())).unwrap()).unwrap_err(),
            original
        );
        let original = CapacityObservation {
            frames: Some(0),
            grants: None,
            write_epochs: Some(7),
            events: Some(2),
            event_bytes: Some(90),
            terminal_boundary: Some(CapacityTerminalBoundary::Abort),
            source: Some(CapacityObservationSource::GuestTerminalSnapshot),
        };
        let mut bytes = Vec::new();
        encode_capacity(&mut bytes, &original);
        let mut input = Input(&bytes);
        assert_eq!(decode_capacity(&mut input).unwrap(), original);
        input.end().unwrap();
    }

    #[test]
    fn rebuilding_preload_requires_identical_authority_bytes_and_padding() {
        let package = crate::preload_batch::tests::package();
        let prepare = || {
            crate::preload_batch::PreloadBatch::prepare(&package)
                .unwrap()
                .into_materials()
                .unwrap()
        };
        validate_materials(&package, &prepare()).unwrap();
        let mut materials = prepare();
        materials.transaction_id += 1;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        materials.objects[0].key.version += 1;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        materials.objects[0].host_object_handle += 1;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        materials.objects[0].backing = PreparedObjectBacking::Private(b"body".to_vec());
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        materials.objects[0].backing = PreparedObjectBacking::Shared(Arc::from(&b"fake"[..]));
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        let pages = Arc::make_mut(&mut materials.objects[0].canonical_pages);
        Arc::make_mut(&mut pages[0])[4095] = 1;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        materials.domains[0].prepare_initial_staging = false;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        let template = Arc::make_mut(&mut materials.domains[0].template);
        template.domain_span += 4096;
        assert!(validate_materials(&package, &materials).is_err());
        let mut materials = prepare();
        let template = Arc::make_mut(&mut materials.domains[0].template);
        Arc::make_mut(&mut template.member_images[0].1)[0] ^= 1;
        assert!(validate_materials(&package, &materials).is_err());
    }
}
