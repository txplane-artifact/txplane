//! Bounded host-only observations of real SECURITY PIC transitions and reads.
//! No expected workload values, guest writes, mock backend, or gas adjustment.
use super::vm_state::VMState;
use txplane_abi::suite::stable_v1::hook::SecurityHookInputHeaderV1;
mod failure;
pub mod guest;
pub mod reset;
pub mod stages;
pub use failure::FailureObservation;

// Uniform diagnostic storage bound, not a protocol/execution allowance.
// R05 cross-domain Coin N=8 has 179 actual FUNCTION invocations. This module
// is absent from observer-off builds; the byte bound stays unchanged.
const MAX_CALLS: usize = 256;
const MAX_BYTES: usize = 1 << 20;
const MAX_CONFIG: usize = 4096;
// Actual-use BTreeMap storage, not a preallocated array. Distinct views retain
// separate edges across all 65 historical frames; observer-off builds omit it.
const MAX_USER_TRANSFERS: usize = 16_384;

/// Host evidence policy. SecurityOnly keeps authorization material and Gas
/// evidence without collecting the unrelated retired USER memory stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WorkloadTraceScope {
    #[default]
    Full,
    SecurityOnly,
}

impl WorkloadTraceScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::SecurityOnly => "security-only",
        }
    }
}

/// Diagnostic-only handler costs, NOT additive to the outer run_to_exit span.
/// Input/capacity are validated top-level buffers, not deep copied bytes.
#[derive(Debug, Default)]
pub struct HcallObservation {
    pub calls: u64,
    pub handler_errors: u64,
    pub successful_returns: u64,
    pub input_bytes: u64,
    pub output_capacity: u64,
    pub output_bytes: u64,
    pub handler_ns: u64,
}

#[derive(Debug, Default)]
pub struct MemoryOpObservation {
    pub committed_ops: u64,
    /// The operation's declared page_count. DROP/CLONE may use zero to mean
    /// the whole resolved span; zero must NOT be reported as zero bytes copied.
    pub declared_pages: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FunctionImage {
    pub module_id: u32,
    pub start: u32,
    pub end: u32,
    pub entry: u32,
}

#[derive(Debug)]
pub struct FunctionInvocation {
    pub module_id: u32,
    pub kcall_id: Option<u32>,
    pub entry_pc: u32,
    pub request: Vec<u8>,
    pub status: Option<u32>,
    pub value: Option<u32>,
    pub result: Option<Vec<u8>>,
    pub sha256: Vec<(u32, Vec<u8>, Vec<u8>)>,
    image: FunctionImage,
    return_pc: u32,
    output_address: u32,
    output_capacity: u32,
}

#[derive(Debug)]
pub struct BorrowedObservationRange {
    pub kind: &'static str,
    pub address: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct SecurityInvocation {
    pub invocation_abi: u32,
    pub borrowed_descriptor: Option<Vec<u8>>,
    pub borrowed_ranges: Vec<BorrowedObservationRange>,
    pub module_id: Option<u32>,
    pub image_start: u32,
    pub entry_pc: u32,
    pub input: Vec<u8>,
    pub config_address: u32,
    pub config: Vec<u8>,
    /// Successful module load instructions overlapping each configuration byte.
    pub config_byte_reads: Vec<u64>,
    pub abi_status: Option<u32>,
    pub output: Option<Vec<u8>>,
    pub candidate: Option<CandidateObservation>,
    output_address: u32,
}

#[derive(Debug)]
pub struct CandidateObservation {
    pub stage: Vec<u8>,
    /// Actual PageSpan backend base plus bytes, in ObjectMaterial order.
    pub objects: Vec<(u32, Vec<u8>)>,
    /// Actual topics/payload bytes, in EventMaterial order.
    pub events: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct WorkloadObservation {
    pub counts_only: bool,
    pub coin_kcalls: std::collections::BTreeMap<u32, (u64, u64)>,
    pub(crate) coin_pending: Option<(u32, std::time::Instant)>,
    pub(crate) coin_bind_pending: Option<(Vec<u8>, u32)>,
    /// Actual admitted Bind request and Kernel-produced VIEW at USER resume.
    /// Bounded, diagnostic-only; never supplies authority to execution.
    pub coin_bind_views: Vec<(Vec<u8>, Vec<u8>)>,
    pub coin_native_body_ns: u64,

    pub guest: guest::GuestObservation,
    pub trace_scope: WorkloadTraceScope,
    pub failure: FailureObservation,
    pub hcall_handlers: std::collections::BTreeMap<(u32, &'static str), HcallObservation>,
    pub memory_ops: std::collections::BTreeMap<u16, MemoryOpObservation>,
    pub memory_batches_committed: u64,
    pub views_created: u64,
    pub views_destroyed: u64,
    /// Same instruction-body boundary as VM step metrics, BEFORE execution.
    /// Not retired instructions: a faulting body is included, preflight/OOG is not.
    pub kernel_steps: u64,
    pub user_steps: std::collections::BTreeMap<u32, u64>,
    pub instruction_classes: std::collections::BTreeMap<&'static str, u64>,
    pub user: super::workload_user::UserObservation,
    /// Successful USER jal/jalr transitions, including tail calls and returns.
    /// Consumers resolve PCs against the sealed symbols and loaded images;
    /// the VM does not guess which transitions belong to a benchmark call.
    pub user_transfers: std::collections::BTreeMap<(u32, u32, u32, u32), u64>,
    pub user_call_spans: std::collections::BTreeMap<(u32, u32, u32), (u64, u64, u64)>,
    user_call_stack: std::collections::BTreeMap<u32, Vec<(u32, u32, u32, std::time::Instant)>>,
    pub(crate) modules: Vec<(u32, u32)>,
    pub(crate) module_abis: std::collections::BTreeMap<u32, u32>,
    pub(crate) function_images: Vec<FunctionImage>,
    pub(crate) last_user_kcall: Option<u32>,
    pub function_calls: Vec<FunctionInvocation>,
    active_function: Option<usize>,
    pub security_calls: Vec<SecurityInvocation>,
    /// Fine-grained boundary records.  This is interior-mutable because the
    /// ledger's `MaterialResolver` is intentionally immutable; authority reads
    /// are still recorded at their real call sites without changing that trait.
    pub stages: std::cell::RefCell<stages::StageObservation>,
    /// An incomplete observation must never be admitted as cost evidence.
    pub error: Option<String>,
    bytes: usize,
    active: Option<usize>,
}

impl WorkloadObservation {
    pub fn coin_kcall_incomplete(&self) -> bool {
        self.coin_pending.is_some()
    }

    pub fn registered_security_images(&self) -> &[(u32, u32)] {
        &self.modules
    }

    fn reserve(&mut self, bytes: usize) -> bool {
        if self.error.is_some() {
            return false;
        }
        if self.security_calls.len() + self.function_calls.len() >= MAX_CALLS
            || bytes > MAX_BYTES.saturating_sub(self.bytes)
        {
            self.error = Some("module observation capacity exceeded".into());
            return false;
        }
        self.bytes += bytes;
        true
    }

    fn read(&mut self, address: u32, width: u32) {
        if self.trace_scope == WorkloadTraceScope::SecurityOnly {
            return;
        }
        let Some(call) = self
            .active
            .and_then(|index| self.security_calls.get_mut(index))
        else {
            return;
        };
        for offset in 0..width {
            if let Some(index) = address
                .checked_add(offset)
                .and_then(|a| a.checked_sub(call.config_address))
                && let Some(count) = call.config_byte_reads.get_mut(index as usize)
            {
                *count += 1;
            }
        }
    }
}

impl VMState {
    pub(crate) fn observe_stage_event(&self, stage: &'static str, success: Option<bool>) {
        if let Some(observer) = self.workload_observation.as_ref() {
            observer.stages.borrow_mut().event(stage, success);
        }
    }

    pub(crate) fn observe_stage_span(
        &self,
        stage: &'static str,
        elapsed_ns: u64,
        success: bool,
        bytes: u64,
        pages: u64,
    ) {
        if let Some(observer) = self.workload_observation.as_ref() {
            if observer.counts_only {
                observer.stages.borrow_mut().event(stage, Some(success));
                return;
            }
            observer
                .stages
                .borrow_mut()
                .span(stage, elapsed_ns, success, bytes, pages);
        }
    }

    pub(crate) fn observe_stage_translation(&self, cache_hit: bool, bytes: u64, success: bool) {
        if let Some(observer) = self.workload_observation.as_ref() {
            observer
                .stages
                .borrow_mut()
                .translation(cache_hit, bytes, success);
        }
    }

    pub fn configure_guest_cost_observation(&mut self, kernel: &[u8]) -> Result<(), String> {
        if let Some(observer) = self.workload_observation.as_mut() {
            if observer.counts_only {
                return Ok(());
            }
            observer.guest.configure(kernel)?;
        }
        Ok(())
    }
    pub fn configure_failure_observation(&mut self, kernel: &[u8]) {
        if self
            .workload_observation
            .as_ref()
            .is_some_and(|o| o.counts_only)
        {
            return;
        }
        if let Some(observer) = self.workload_observation.as_mut() {
            observer.failure.configure(kernel);
        }
    }

    pub fn observe_failure_terminal(&mut self, name: &'static str) {
        if let Some(observer) = self.workload_observation.as_mut() {
            observer.failure.mark(name, self.pc);
        }
    }

    pub(crate) fn workload_hcall_origin(&self) -> &'static str {
        let Some(observer) = self.workload_observation.as_ref() else {
            return "kernel";
        };
        if observer.active_function.is_some_and(|index| {
            let image = observer.function_calls[index].image;
            (image.start..image.end).contains(&self.pc)
        }) {
            "function"
        } else if self.security_module_is_executing() {
            "security"
        } else {
            "kernel"
        }
    }

    pub(crate) fn observe_hcall_handler(
        &mut self,
        id: u32,
        origin: &'static str,
        input: u32,
        capacity: u32,
        returned: Option<(u32, u32)>,
        failed: bool,
        ns: u64,
    ) {
        let Some(observer) = self.workload_observation.as_mut() else {
            return;
        };
        if observer.hcall_handlers.len() >= 192
            && !observer.hcall_handlers.contains_key(&(id, origin))
        {
            observer.error = Some("HCALL observation capacity exceeded".into());
            return;
        }
        let row = observer.hcall_handlers.entry((id, origin)).or_default();
        row.calls += 1;
        row.handler_errors += u64::from(failed);
        row.input_bytes += u64::from(input);
        row.output_capacity += u64::from(capacity);
        row.handler_ns += ns;
        if let Some((0, length)) = returned {
            if length > capacity {
                observer.error = Some("HCALL output exceeds observed capacity".into());
                return;
            }
            row.successful_returns += 1;
            row.output_bytes += u64::from(length);
        }
    }

    pub(crate) fn observe_memory_commit(
        &mut self,
        request: &txplane_abi::suite::stable_v1::memory::MemoryTxnRequestV1,
        bytes: &[u8],
    ) {
        use txplane_abi::suite::stable_v1::memory::{MEMORY_OP_V1_SIZE, MemoryOpV1};
        let Some(observer) = self.workload_observation.as_mut() else {
            return;
        };
        observer.memory_batches_committed += 1;
        observer.views_created += u64::from(request.creates_view());
        observer.views_destroyed += u64::from(request.destroys_view());
        observer
            .stages
            .borrow_mut()
            .event(stages::VIEW_MAP, Some(true));
        if request.restores_backing() || request.replaces_backing() {
            observer
                .stages
                .borrow_mut()
                .event(stages::EVICTION_REBUILD, Some(true));
        }
        if request.retires_backing() {
            observer
                .stages
                .borrow_mut()
                .event(stages::EVICTION_REBUILD, Some(true));
        }
        if request.destroys_view() {
            observer
                .stages
                .borrow_mut()
                .event(stages::RECLAIM_RESET, Some(true));
        }
        for bytes in bytes
            .chunks_exact(MEMORY_OP_V1_SIZE)
            .take(request.op_count as usize)
        {
            let Some(op) = MemoryOpV1::from_le_bytes(bytes) else {
                observer.error = Some("invalid committed memory op observation".into());
                return;
            };
            let row = observer.memory_ops.entry(op.opcode).or_default();
            row.committed_ops += 1;
            row.declared_pages += u64::from(op.page_count);
            let stage = match op.opcode {
                txplane_abi::suite::stable_v1::memory::opcode::MEM_CLONE_SPAN
                | txplane_abi::suite::stable_v1::memory::opcode::MEM_ZERO_SPAN => {
                    stages::COPY_MATERIALIZE
                }
                txplane_abi::suite::stable_v1::memory::opcode::MEM_DROP_SPAN => {
                    stages::RECLAIM_RESET
                }
                _ => stages::VIEW_MAP,
            };
            observer.stages.borrow_mut().event(stage, Some(true));
        }
    }

    pub(crate) fn observe_workload_step(&mut self, instruction: u32) {
        if self.workload_observation.is_none() {
            return;
        }
        let user_view = self.private_state().and_then(|p| {
            (p.mode() == super::call_gate::ExecutionMode::User).then(|| p.active_memory_view())
        });
        if user_view.is_some() {
            let pending = self
                .workload_observation
                .as_mut()
                .unwrap()
                .coin_bind_pending
                .take();
            if let Some((request, output_address)) = pending {
                let output = self.observation_bytes(output_address, 24);
                let observer = self.workload_observation.as_mut().unwrap();
                if let Some(output) = output {
                    if observer.coin_bind_views.len() < MAX_CALLS {
                        observer.coin_bind_views.push((request, output));
                    } else {
                        observer.error = Some("Coin Bind observation capacity exceeded".into());
                    }
                } else {
                    observer.error = Some("Coin Bind VIEW capture failed".into());
                }
            }
        }
        let o = self.workload_observation.as_mut().unwrap();
        if user_view.is_none() {
            o.failure.observe_pc(self.pc, self.registers[1]);
        }
        if user_view.is_some() {
            if let Some((id, start)) = o.coin_pending.take() {
                let row = o.coin_kcalls.entry(id).or_default();
                row.0 += 1;
                row.1 += u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            }
        }
        if o.guest.enabled {
            o.guest.lookup.observe(self.pc, instruction, user_view, self.registers[17], &o.guest.regions);
        }
        o.guest.observe(self.pc, instruction, user_view.is_some());
        if let Some(view) = user_view {
            if o.user_steps.len() >= 128 && !o.user_steps.contains_key(&view) {
                o.error = Some("instruction view capacity exceeded".into());
                return;
            }
            *o.user_steps.entry(view).or_default() += 1;
        } else {
            o.kernel_steps += 1;
        }
        let class = match instruction & 0x7f {
            0x33 if instruction >> 25 == 1 && (instruction >> 12) & 7 >= 4 => "divide-remainder",
            0x33 if instruction >> 25 == 1 => "multiply",
            0x63 => "branch",
            0x03 => "load",
            0x23 => "store",
            0x6f | 0x67 => "jump",
            0x73 => "system",
            _ => "integer-other",
        };
        *o.instruction_classes.entry(class).or_default() += 1;
    }

    pub(crate) fn observe_user_transfer(&mut self, instruction: u32, source: u32, target: u32) {
        if self.workload_observation.is_none() || !matches!(instruction & 0x7f, 0x6f | 0x67) {
            return;
        }
        let Some(view) = self.private_state().and_then(|p| {
            (p.mode() == super::call_gate::ExecutionMode::User).then(|| p.active_memory_view())
        }) else {
            return;
        };
        self.observe_user_view(view);
        let observer = self.workload_observation.as_mut().unwrap();
        let key = (view, source, target, (instruction >> 7) & 31);
        if observer.user_transfers.len() >= MAX_USER_TRANSFERS
            && !observer.user_transfers.contains_key(&key)
        {
            observer.error = Some("USER control transfer capacity exceeded".into());
            return;
        }
        *observer.user_transfers.entry(key).or_default() += 1;
        if observer.counts_only || observer.trace_scope == WorkloadTraceScope::SecurityOnly {
            return;
        }
        let stack = observer.user_call_stack.entry(view).or_default();
        let rd = (instruction >> 7) & 31;
        if matches!(rd, 1 | 5) {
            if stack.len() >= 1024 {
                observer.error = Some("USER call span stack capacity exceeded".into());
                return;
            }
            stack.push((source + 4, source, target, std::time::Instant::now()));
        } else if rd == 0 && stack.last().is_some_and(|s| s.0 == target) {
            let (_, call_pc, entry_pc, start) = stack.pop().unwrap();
            let elapsed = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            let span = observer
                .user_call_spans
                .entry((view, call_pc, entry_pc))
                .or_default();
            span.0 += 1;
            span.1 = span.1.saturating_add(elapsed);
            span.2 = span.2.max(elapsed);
        }
    }

    pub(crate) fn observe_function_transition(&mut self, source: u32, target: u32) {
        let Some(observer) = self.workload_observation.as_ref() else {
            return;
        };
        if observer.counts_only {
            return;
        }
        if self
            .private_state()
            .is_none_or(|p| p.mode() != super::call_gate::ExecutionMode::Kernel)
        {
            return;
        }
        if let Some(index) = observer.active_function {
            let call = &observer.function_calls[index];
            if target != call.return_pc || !(call.image.start..call.image.end).contains(&source) {
                return;
            }
            let (address, capacity) = (call.output_address, call.output_capacity);
            let (status, length) = (self.registers[10], self.registers[11]);
            let result = if status != 0 {
                Some(Vec::new())
            } else if length <= capacity && length as usize <= MAX_BYTES {
                self.observation_bytes(address, length as usize)
            } else {
                None
            };
            let observer = self.workload_observation.as_mut().unwrap();
            if result.is_none() {
                observer.error = Some("FUNCTION result capture failed".into());
            }
            let call = &mut observer.function_calls[index];
            call.status = Some(status);
            call.value = Some(length);
            call.result = result;
            observer.active_function = None;
            return;
        }
        let Some(image) = observer
            .function_images
            .iter()
            .find(|m| m.entry == target)
            .copied()
        else {
            return;
        };
        if (image.start..image.end).contains(&source) || self.registers[1] != source.wrapping_add(4)
        {
            return;
        }
        let (input_length, output_capacity) = (self.registers[11], self.registers[13]);
        let reserve = (input_length as usize).checked_add(output_capacity as usize);
        if !reserve.is_some_and(|size| self.workload_observation.as_mut().unwrap().reserve(size)) {
            return;
        }
        let request = self.observation_bytes(self.registers[10], input_length as usize);
        let observer = self.workload_observation.as_mut().unwrap();
        if let Some(request) = request {
            observer.active_function = Some(observer.function_calls.len());
            observer.function_calls.push(FunctionInvocation {
                module_id: image.module_id,
                image,
                entry_pc: target,
                kcall_id: observer.last_user_kcall,
                request,
                status: None,
                value: None,
                result: None,
                sha256: Vec::new(),
                return_pc: self.registers[1],
                output_address: self.registers[12],
                output_capacity,
            });
        } else {
            observer.error = Some("FUNCTION request capture failed".into());
        }
    }

    pub(crate) fn observe_function_sha256(&mut self, message: &[u8], digest: &[u8]) {
        let Some(observer) = self.workload_observation.as_mut() else {
            return;
        };
        let Some(index) = observer.active_function else {
            return;
        };
        let image = observer.function_calls[index].image;
        if !(image.start..image.end).contains(&self.pc) {
            return;
        }
        if observer.function_calls[index].sha256.len() >= MAX_CALLS {
            observer.error = Some("FUNCTION HCALL observation capacity exceeded".into());
            return;
        }
        if observer.reserve(message.len() + digest.len()) {
            observer.function_calls[index].sha256.push((
                self.registers[17],
                message.to_vec(),
                digest.to_vec(),
            ));
        }
    }

    pub fn enable_workload_observation(&mut self) {
        self.workload_observation = Some(WorkloadObservation::default());
    }

    pub fn enable_workload_counts(&mut self) {
        self.enable_workload_observation();
        self.workload_observation.as_mut().unwrap().counts_only = true;
    }

    pub fn enable_workload_security_observation(&mut self) {
        self.enable_workload_observation();
        self.workload_observation.as_mut().unwrap().trace_scope = WorkloadTraceScope::SecurityOnly;
    }

    pub(crate) fn workload_observation_timing_enabled(&self) -> bool {
        self.workload_observation
            .as_ref()
            .is_some_and(|o| o.trace_scope == WorkloadTraceScope::Full)
    }

    pub fn workload_observation(&self) -> Option<&WorkloadObservation> {
        self.workload_observation.as_ref()
    }

    pub(crate) fn observe_coin_bind_start(&mut self) {
        // Record only the fixed basic Bind ABI. A malformed request is left to
        // normal execution, and cannot become a successful VIEW observation.
        if self.workload_observation.as_ref().unwrap().counts_only
            || self.registers[11] != 36
            || self.registers[13] != 24
        {
            return;
        }
        let request = self.observation_bytes(self.registers[10], 36);
        let observer = self.workload_observation.as_mut().unwrap();
        if let Some(request) = request {
            observer.coin_bind_pending = Some((request, self.registers[12]));
        } else {
            observer.error = Some("Coin Bind request capture failed".into());
        }
    }

    fn observation_bytes(&self, address: u32, length: usize) -> Option<Vec<u8>> {
        let _cost_pause = super::host_cost::suspend();
        (0..length)
            .map(|i| {
                self.load_byte(address.checked_add(i as u32)?)
                    .ok()
                    .map(|v| v as u8)
            })
            .collect()
    }

    fn observe_candidate(
        &mut self,
        input: &[u8],
        header: &SecurityHookInputHeaderV1,
    ) -> Option<CandidateObservation> {
        let _cost_pause = super::host_cost::suspend();
        use txplane_abi::suite::stable_v1::{
            effect::validate_effect_stage_request, hook::TxEffectCheckPayloadV1,
        };
        let start = header.payload_offset as usize;
        let payload =
            TxEffectCheckPayloadV1::from_le_bytes(input.get(start..start.checked_add(32)?)?)?;
        let start = payload.effect_material_offset as usize;
        let end = start.checked_add(payload.effect_material_length as usize)?;
        let stage = input.get(start..end)?.to_vec();
        let request = validate_effect_stage_request(&stage).ok()?;
        let mut objects = Vec::new();
        let mut events = Vec::new();
        if !self.workload_observation.as_mut()?.reserve(stage.len()) {
            return None;
        }
        for object in request.object_materials() {
            if object.materialization_ref == 0 {
                objects.push((0, Vec::new()));
                continue;
            }
            let (page, count) = self
                .memory_views
                .span_backend_page(object.materialization_ref)?;
            if object.logical_length > count.checked_mul(4096)?
                || !self
                    .workload_observation
                    .as_mut()?
                    .reserve(object.logical_length as usize)
            {
                return None;
            }
            let base = page.checked_mul(4096)?;
            objects.push((
                base,
                self.memory
                    .read_bytes(base, object.logical_length as usize)
                    .ok()?,
            ));
        }
        for event in request.event_materials() {
            let size = event.topics_length.checked_add(event.payload_length)? as usize;
            if !self.workload_observation.as_mut()?.reserve(size) {
                return None;
            }
            events.push((
                self.observation_bytes(event.topics_address, event.topics_length as usize)?,
                self.observation_bytes(event.payload_address, event.payload_length as usize)?,
            ));
        }
        Some(CandidateObservation {
            stage,
            objects,
            events,
        })
    }

    pub(crate) fn observe_security_enter(&mut self, image_start: u32, entry_pc: u32) {
        if self
            .workload_observation
            .as_ref()
            .is_some_and(|o| o.counts_only)
        {
            return;
        }
        if self.workload_observation.is_none() {
            return;
        }
        let capture = (|| {
            let abi = self.workload_observation.as_ref()?.module_abis.get(&image_start).copied()?;
            if abi == 4 { return self.observe_security_v4(image_start, entry_pc); }
            if abi != 3 { return None; }
            let header =
                self.observation_bytes(self.registers[10], SecurityHookInputHeaderV1::BYTE_LEN)?;
            let header = SecurityHookInputHeaderV1::from_le_bytes(&header)?;
            let length = usize::try_from(header.total_length).ok()?;
            let config_length = usize::try_from(header.config_length).ok()?;
            if length < SecurityHookInputHeaderV1::BYTE_LEN || config_length > MAX_CONFIG {
                return None;
            }
            // Include the read counters in the memory bound, not only captured bytes.
            if !self.workload_observation.as_mut()?.reserve(
                length
                    .checked_add(config_length.checked_mul(9)?)?
                    .checked_add(8)?,
            ) {
                return None;
            }
            let config_address = header.metadata_base.checked_add(header.config_ref)?;
            let input = self.observation_bytes(self.registers[10], length)?;
            let candidate = if header.event_kind
                == txplane_abi::suite::stable_v1::hook::SECURITY_EVENT_TX_EFFECT_CHECK
            {
                Some(self.observe_candidate(&input, &header)?)
            } else {
                None
            };
            Some(SecurityInvocation {
                invocation_abi: 3, borrowed_descriptor: None, borrowed_ranges: Vec::new(),
                module_id: self
                    .workload_observation
                    .as_ref()?
                    .modules
                    .iter()
                    .find(|(base, _)| *base == image_start)
                    .map(|(_, id)| *id),
                image_start,
                entry_pc,
                input,
                candidate,
                config_address,
                config: self.observation_bytes(config_address, config_length)?,
                config_byte_reads: vec![0; config_length],
                abi_status: None,
                output: None,
                output_address: self.registers[11],
            })
        })();
        let observer = self.workload_observation.as_mut().unwrap();
        if let Some(call) = capture {
            observer.active = Some(observer.security_calls.len());
            observer.security_calls.push(call);
        } else {
            observer
                .error
                .get_or_insert_with(|| "SECURITY invocation capture failed".into());
        }
    }

    /// Diagnostic snapshots of borrowed spans; these bytes are not module transport.
    fn observe_security_v4(&mut self, image_start: u32, entry_pc: u32) -> Option<SecurityInvocation> {
        use txplane_abi::suite::stable_v1::hook::borrowed::*;
        let descriptor = self.observation_bytes(self.registers[10], BorrowedHookHeaderV4::BYTE_LEN)?;
        let h = BorrowedHookHeaderV4::from_le_bytes(&descriptor)?;
        if !h.valid_geometry() || h.config.byte_len as usize > MAX_CONFIG { return None; }
        let facts = self.observation_bytes(h.facts.guest_va, h.facts.byte_len as usize)?;
        let mut spans: Vec<(&'static str, ByteSpanV4)> = vec![("facts_descriptor", h.facts)];
        let mut add_table = |name, table: RecordSpanV4, stride, version| -> Option<()> {
            if !table.is_valid(stride, version, MAX_BYTES as u32 / stride) { return None; }
            spans.push((name, ByteSpanV4 { guest_va: table.guest_va, byte_len: table.count.checked_mul(stride)? }));
            Some(())
        };
        match h.event_kind {
            1 => {
                let f = if h.fact_mask & FACT_OBJECT_BODIES != 0 {
                    let extension = CallObjectFactsV1::from_le_bytes(&facts)?;
                    // Record the body descriptors, not a second MiB-sized
                    // snapshot. Content/rollback have independent ledger hashes.
                    add_table("object_bodies", extension.objects, 16, 1)?;
                    extension.call
                } else { CallFactsV4::from_le_bytes(&facts)? };
                if h.fact_mask & FACT_ARGUMENTS != 0 { add_table("argument_masks", f.arguments.object_ranges, 8, 1)?; }
                if h.fact_mask & FACT_ANCESTORS != 0 { add_table("ancestors", f.ancestors, ANCESTOR_STRIDE_V4, 1)?; }
                if h.fact_mask & FACT_PROPOSED_GRANTS != 0 { add_table("proposed_grants", f.proposed_grants, PROPOSED_GRANT_STRIDE_V4, 2)?; }
                if h.fact_mask & FACT_ARGUMENTS != 0 { spans.push(("arguments_raw", f.arguments.raw)); }
                if h.fact_mask & FACT_ENTRY_ABI != 0 { spans.push(("entry_abi", f.entry_abi)); }
            }
            2 => {
                let f = KCallFactsV4::from_le_bytes(&facts)?;
                if h.fact_mask & FACT_KCALL_ABI != 0 { spans.push(("kcall_abi", f.kcall_abi)); }
                if h.fact_mask & FACT_KCALL_INPUT != 0 { spans.push(("kcall_input", f.input)); }
                if h.fact_mask & FACT_KCALL_CANDIDATE != 0 { spans.push(("kcall_candidate", f.candidate)); }
            }
            3 => {
                let f = EffectFactsV4::from_le_bytes(&facts)?;
                if f.reserved != 0 { return None; }
                if h.fact_mask & FACT_FRAME_HISTORY != 0 { add_table("frame_history", f.frame_history, FRAME_HISTORY_STRIDE_V4, 1)?; }
                if h.fact_mask & FACT_GRANT_HISTORY != 0 { add_table("grant_history", f.grant_history, GRANT_HISTORY_STRIDE_V4, 1)?; }
                if h.fact_mask & FACT_EFFECT_MATERIAL != 0 { spans.push(("effect_material", f.material)); }
            }
            _ => return None,
        }
        let mut total = descriptor.len().checked_add((h.config.byte_len as usize).checked_mul(9)?)?.checked_add(8)?;
        for (_, span) in &spans {
            if !span.is_valid() { return None; }
            total = total.checked_add(span.byte_len as usize)?;
        }
        if !self.workload_observation.as_mut()?.reserve(total) { return None; }
        let mut borrowed_ranges = Vec::new();
        for (kind, span) in spans {
            borrowed_ranges.push(BorrowedObservationRange { kind, address: span.guest_va,
                bytes: self.observation_bytes(span.guest_va, span.byte_len as usize)? });
        }
        Some(SecurityInvocation {
            invocation_abi: 4, borrowed_descriptor: Some(descriptor), borrowed_ranges,
            module_id: self.workload_observation.as_ref()?.modules.iter().find(|(base, _)| *base == image_start).map(|(_, id)| *id),
            image_start, entry_pc, input: Vec::new(), candidate: None,
            config_address: h.config.guest_va,
            config: self.observation_bytes(h.config.guest_va, h.config.byte_len as usize)?,
            config_byte_reads: vec![0; h.config.byte_len as usize],
            abi_status: None, output: None, output_address: self.registers[11],
        })
    }

    pub(crate) fn observe_security_return(&mut self) {
        let Some(index) = self.workload_observation.as_ref().and_then(|o| o.active) else {
            return;
        };
        let address =
            self.workload_observation.as_ref().unwrap().security_calls[index].output_address;
        let output = self.observation_bytes(address, 8);
        let observer = self.workload_observation.as_mut().unwrap();
        if output.is_none() {
            observer.error = Some("SECURITY output capture failed".into());
        }
        observer.security_calls[index].output = output;
        observer.security_calls[index].abi_status = Some(self.registers[10]);
        observer.active = None;
    }

    pub(crate) fn observe_security_read(&mut self, address: u32, width: u32) {
        // Helpers execute in Kernel text, not in the module: don't relabel their
        // reads (or our own snapshots) as module configuration consumption.
        if self.security_module_is_executing()
            && let Some(observer) = self.workload_observation.as_mut()
        {
            observer.read(address, width);
        }
    }
}

/// The very same atomic implementation called by COMPUTE_SHA256. Excludes the
/// CallGate, guest memory transport, protocol Gas and ledger atomicity.
pub fn host_path_sha256(input: &[u8]) -> Result<Vec<u8>, String> {
    host_call::compute::host_call_sha256_impl(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn r05_module_capture_retains_179_calls_and_still_rejects_overflow() {
        // Exercise capture admission and completed transitions. These synthetic
        // transitions are a collector test, not guest execution evidence.
        let mut state = VMState::new(4096);
        state.install_private_state(super::super::call_gate::VmPrivateStateV1::new(100, 1));
        state.enable_workload_observation();
        let observer = state.workload_observation.as_mut().unwrap();
        observer.function_images.push(FunctionImage {
            module_id: 32, start: 0x400, end: 0x500, entry: 0x400,
        });
        observer.last_user_kcall = Some(0x434f0104);
        for index in 0..256 {
            state.registers[1] = 0x84;
            state.registers[10] = 0x100;
            state.registers[11] = 0;
            state.registers[12] = 0;
            state.registers[13] = 0;
            state.observe_function_transition(0x80, 0x400);
            state.registers[10] = 0;
            state.registers[11] = 0;
            state.observe_function_transition(0x440, 0x84);
            let observer = state.workload_observation().unwrap();
            assert!(observer.error.is_none(), "call {index}: {:?}", observer.error);
            assert_eq!(observer.function_calls.len(), index + 1);
            assert_eq!(observer.function_calls[index].status, Some(0));
            assert_eq!(observer.function_calls[index].value, Some(0));
        }
        state.registers[10] = 0x100;
        state.registers[11] = 0;
        state.observe_function_transition(0x80, 0x400);
        let observer = state.workload_observation().unwrap();
        assert_eq!(observer.function_calls.len(), 256);
        assert_eq!(observer.error.as_deref(), Some("module observation capacity exceeded"));
        let mut bytes = WorkloadObservation::default();
        assert!(bytes.reserve(1 << 20));
        assert!(!bytes.reserve(1));
    }

    #[test]
    fn transfer_evidence_is_lazy_bounded_and_retains_repeated_edges_at_capacity() {
        let mut state = VMState::new(4096);
        state.enable_workload_counts();
        state.install_private_state(super::super::call_gate::VmPrivateStateV1::new(100, 1));
        state.private_state_mut().unwrap().enter_user_mode();
        let observer = state.workload_observation.as_mut().unwrap();
        assert!(observer.user_transfers.is_empty());
        observer.user.views.insert(
            1,
            super::super::workload_user::UserView {
                id: 1,
                slot_id: 0,
                slot_base: 0,
                load_handle: 7,
                epoch: 0,
                initial_pte_count: 0,
            },
        );
        for index in 0..MAX_USER_TRANSFERS {
            state.observe_user_transfer(0x6f, index as u32 * 4, 0x1000);
        }
        state.observe_user_transfer(0x6f, 0, 0x1000);
        let observer = state.workload_observation().unwrap();
        assert!(observer.error.is_none());
        assert_eq!(observer.user_transfers.len(), MAX_USER_TRANSFERS);
        assert_eq!(observer.user_transfers[&(1, 0, 0x1000, 0)], 2);
        state.observe_user_transfer(0x6f, MAX_USER_TRANSFERS as u32 * 4, 0x1000);
        let observer = state.workload_observation().unwrap();
        assert_eq!(observer.user_transfers.len(), MAX_USER_TRANSFERS);
        assert_eq!(
            observer.error.as_deref(),
            Some("USER control transfer capacity exceeded")
        );
    }

    #[test]
    fn count_probe_does_not_enable_e06_guest_symbols_or_timing_samples() {
        let mut state = VMState::new(4096);
        state.enable_workload_counts();
        state
            .configure_guest_cost_observation(b"not an ELF")
            .unwrap();
        state.observe_stage_span(stages::COPY_MATERIALIZE, 100, true, 32, 1);
        let observer = state.workload_observation().unwrap();
        assert!(!observer.guest.enabled);
        let stages = observer.stages.borrow();
        let row = &stages.records[stages::COPY_MATERIALIZE];
        assert_eq!(row.calls, 1);
        assert_eq!(row.completed, 1);
        assert_eq!(row.span_samples, 0);
        assert_eq!(row.total_ns, 0);
    }

    fn security_scope_retains_material_capacity_checks_without_memory_stream() {
        let mut state = VMState::new(4096);
        state.enable_workload_security_observation();
        assert!(!state.workload_observation_timing_enabled());
        let observer = state.workload_observation.as_mut().unwrap();
        assert!(!observer.counts_only);
        assert_eq!(observer.trace_scope, WorkloadTraceScope::SecurityOnly);
        assert!(observer.reserve(MAX_BYTES));
        assert!(!observer.reserve(1));
        assert!(observer.error.is_some());
        state.observe_user_memory(0, 4, false, 0);
        assert_eq!(state.workload_observation().unwrap().user.rows, 0);
    }
    #[test]
    fn handler_counts_distinguish_origins_errors_capacity_and_actual_output() {
        let mut state = VMState::new(4096);
        state.observe_hcall_handler(1, "function", 64, 64, Some((0, 32)), false, 10);
        assert!(state.workload_observation().is_none());
        state.enable_workload_observation();
        state.observe_hcall_handler(1, "function", 64, 64, Some((0, 32)), false, 10);
        state.observe_hcall_handler(1, "function", 256, 64, Some((1, 0)), false, 11);
        state.observe_hcall_handler(1, "kernel", 4, 32, None, true, 12);
        let o = state.workload_observation().unwrap();
        let function = &o.hcall_handlers[&(1, "function")];
        assert_eq!(
            (
                function.calls,
                function.successful_returns,
                function.input_bytes,
                function.output_bytes,
                function.output_capacity,
                function.handler_ns
            ),
            (2, 1, 320, 32, 128, 21)
        );
        assert_eq!(o.hcall_handlers[&(1, "kernel")].handler_errors, 1);
        state.observe_hcall_handler(1, "function", 0, 4, Some((0, 5)), false, 1);
        assert!(state.workload_observation().unwrap().error.is_some());
    }

    #[test]
    fn sha_observer_counts_only_successful_calls_from_the_active_function_image() {
        let mut state = VMState::new(4096);
        state.enable_workload_observation();
        state.observe_function_sha256(&[1; 64], &[2; 32]);
        assert!(
            state
                .workload_observation()
                .unwrap()
                .function_calls
                .is_empty()
        );
        let observer = state.workload_observation.as_mut().unwrap();
        observer.active_function = Some(0);
        observer.function_calls.push(FunctionInvocation {
            module_id: 32,
            kcall_id: Some(0x830),
            entry_pc: 0x400,
            image: FunctionImage {
                module_id: 32,
                start: 0x400,
                end: 0x500,
                entry: 0x400,
            },
            request: vec![],
            status: None,
            value: None,
            result: None,
            sha256: Vec::new(),
            return_pc: 0x80,
            output_address: 0x100,
            output_capacity: 1,
        });
        state.pc = 0x100;
        state.observe_function_sha256(&[1; 64], &[2; 32]);
        assert!(
            state.workload_observation().unwrap().function_calls[0]
                .sha256
                .is_empty()
        );
        state.pc = 0x440;
        state.registers[17] = txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256;
        state.observe_function_sha256(&[1; 64], &[2; 32]);
        let calls = &state.workload_observation().unwrap().function_calls[0].sha256;
        assert_eq!(
            calls,
            &vec![(state.registers[17], vec![1; 64], vec![2; 32])]
        );
    }

    #[test]
    fn only_validated_pic_transitions_and_instruction_loads_are_observed() {
        let mut state = VMState::new(8192);
        state.enable_workload_observation();
        state.workload_observation.as_mut().unwrap().module_abis.insert(0x400, 3);
        state
            .configure_security_module_cfi(vec![(0x400, 0x500, 256)], [0x600, 0x604, 0x608, 0x60c])
            .unwrap();
        let header = SecurityHookInputHeaderV1 {
            total_length: 44,
            metadata_base: 0x200,
            config_ref: 4,
            config_length: 4,
            ..Default::default()
        };
        for (index, byte) in header.to_le_bytes().iter().enumerate() {
            state.store_byte(0x100 + index as u32, *byte).unwrap();
        }
        state.store_word(0x204, 77).unwrap();
        state.store_word(0x300, 1).unwrap();
        state.store_word(0x304, 0).unwrap();
        state.registers[1] = 0x84;
        state.registers[2] = 0x1800;
        state.registers[10] = 0x100;
        state.registers[11] = 0x300;
        assert!(state.validate_security_control_flow(0x70, 0x400).is_err());
        assert!(
            state
                .workload_observation()
                .unwrap()
                .security_calls
                .is_empty()
        );
        state.validate_security_control_flow(0x80, 0x400).unwrap();
        state.pc = 0x400;
        // Observer snapshots use load_byte too, but must not count themselves.
        state.load_word(0x204).unwrap();
        assert_eq!(
            state.workload_observation().unwrap().security_calls[0].config_byte_reads,
            vec![0; 4]
        );
        state.observe_security_read(0x204, 4);
        state.registers[10] = 0;
        state.validate_security_control_flow(0x440, 0x84).unwrap();
        let call = &state.workload_observation().unwrap().security_calls[0];
        assert_eq!(call.config, 77_u32.to_le_bytes());
        assert_eq!(call.config_byte_reads, vec![1; 4]);
        assert_eq!(call.abi_status, Some(0));
        assert_eq!(call.output, Some(vec![1, 0, 0, 0, 0, 0, 0, 0]));
        state.observe_security_read(0x204, 4);
        assert_eq!(
            state.workload_observation().unwrap().security_calls[0].config_byte_reads,
            vec![1; 4]
        );
    }

    #[test]
    fn observations_are_bounded_and_count_actual_overlapping_bytes() {
        let mut o = WorkloadObservation::default();
        assert!(o.reserve(32));
        o.security_calls.push(SecurityInvocation {
            invocation_abi: 3, borrowed_descriptor: None, borrowed_ranges: Vec::new(),
            module_id: Some(1),
            image_start: 0,
            entry_pc: 0,
            input: vec![],
            config_address: 100,
            config: vec![0; 4],
            config_byte_reads: vec![0; 4],
            abi_status: None,
            output: None,
            output_address: 0,
            candidate: None,
        });
        o.active = Some(0);
        o.read(98, 4);
        o.read(102, 2);
        o.read(u32::MAX, 4);
        assert_eq!(o.security_calls[0].config_byte_reads, vec![1, 1, 1, 1]);
        assert!(!o.reserve(MAX_BYTES));
        assert!(o.error.is_some());
        assert!(!o.reserve(0));
    }
    #[test]
    fn borrowed_v4_capture_uses_admitted_abi_and_separate_ranges() {
        use txplane_abi::suite::stable_v1::hook::borrowed::*;
        let mut state = VMState::new(8192);
        state.enable_workload_observation();
        state.workload_observation.as_mut().unwrap().module_abis.insert(0x400, 4);
        let header = BorrowedHookHeaderV4 {
            abi_version: 4, descriptor_size: 48, event_kind: 1,
            facts: ByteSpanV4 { guest_va: 0x200, byte_len: 88 },
            config: ByteSpanV4 { guest_va: 0x300, byte_len: 4 },
            ..Default::default()
        };
        for (index, byte) in header.to_le_bytes().iter().enumerate() {
            state.store_byte(0x100 + index as u32, *byte).unwrap();
        }
        for (index, byte) in CallFactsV4::default().to_le_bytes().iter().enumerate() {
            state.store_byte(0x200 + index as u32, *byte).unwrap();
        }
        state.registers[10] = 0x100;
        state.registers[11] = 0x350;
        state.observe_security_enter(0x400, 0x400);
        let o = state.workload_observation.as_ref().unwrap();
        assert!(o.error.is_none());
        let call = &o.security_calls[0];
        assert_eq!(call.invocation_abi, 4);
        assert!(call.input.is_empty());
        assert_eq!(call.borrowed_descriptor.as_ref().unwrap().len(), 48);
        assert_eq!(call.borrowed_ranges.len(), 1);
        assert_eq!(call.borrowed_ranges[0].kind, "facts_descriptor");
        assert_eq!(call.borrowed_ranges[0].bytes.len(), 88);
        // Descriptor contents cannot select a decoder for an unregistered image.
        state.observe_security_enter(0x500, 0x500);
        assert!(state.workload_observation.as_ref().unwrap().error.is_some());
        assert_eq!(state.workload_observation.as_ref().unwrap().security_calls.len(), 1);
    }

}
