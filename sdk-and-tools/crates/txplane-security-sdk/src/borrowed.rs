//! Explicit SECURITY ABI V4 borrowed consumer. V3 keeps its historical entry macro.
//!
//! The caller supplies immutable, invocation-scoped mappings from an admitted
//! producer. The checked view API validates geometry through InvocationMemory;
//! the admitted raw entry dereferences only Kernel-published immutable ranges.
//! Neither API authenticates USER-supplied addresses. There is no allocation,
//! whole-packet copy or retained cross-invocation reference.
pub use txplane_abi::suite::stable_v1::hook::borrowed::*;
use txplane_abi::suite::stable_v1::hook::*;

/// Implement only over the producer's readable invocation regions. Returned
/// bytes must refer to the requested range, not an independently supplied copy.
/// The borrow prevents dropping/mutating the backing owner while a view lives.
pub trait InvocationMemory {
    fn resolve(&self, span: ByteSpanV4) -> Option<&[u8]>;
}

/// Borrow aligned little-endian words from an existing immutable body view.
/// This does not copy or resolve guest memory again. Check geometry once per
/// range, then consumers can use ordinary word loads in their scan loop.
#[inline]
pub fn aligned_words(bytes: &[u8]) -> Option<&[u32]> {
    if bytes.is_empty() { return Some(&[]); }
    if bytes.as_ptr().align_offset(core::mem::align_of::<u32>()) != 0 || bytes.len() % 4 != 0 {
        return None;
    }
    // SAFETY: a valid immutable byte slice is valid for u32 after the alignment
    // and extent check; u32 has no invalid bit patterns. Lifetime is unchanged.
    Some(unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast::<u32>(), bytes.len() / 4) })
}

/// Limits come from the admitted Profile, never from an untrusted descriptor.
#[derive(Clone, Copy)]
pub struct Limits {
    pub bytes: u32,
    pub config_bytes: u32,
    pub objects: u32,
    pub ancestors: u32,
    pub candidates: u32,
    pub frames: u32,
    pub grants: u32,
}

fn bytes(memory: &impl InvocationMemory, span: ByteSpanV4, limit: u32) -> Option<&[u8]> {
    if !span.is_valid() || span.byte_len > limit {
        return None;
    }
    if span.byte_len == 0 {
        return Some(&[]);
    }
    let value = memory.resolve(span)?;
    (value.len() == span.byte_len as usize).then_some(value)
}
fn optional_bytes(
    memory: &impl InvocationMemory,
    span: ByteSpanV4,
    present: bool,
    limit: u32,
) -> Option<Option<&[u8]>> {
    if present {
        Some(Some(bytes(memory, span, limit)?))
    } else {
        span.is_absent().then_some(None)
    }
}
fn rows(
    memory: &impl InvocationMemory,
    span: RecordSpanV4,
    present: bool,
    stride: u32,
    version: u32,
    limit: u32,
) -> Option<Option<&[u8]>> {
    if !present {
        return span.is_absent().then_some(None);
    }
    if !span.is_valid(stride, version, limit) {
        return None;
    }
    Some(Some(bytes(
        memory,
        ByteSpanV4 {
            guest_va: span.guest_va,
            byte_len: span.count.checked_mul(stride)?,
        },
        u32::MAX,
    )?))
}

/// Canonical parameter bytes: ordinary ranges borrow the original storage;
/// object descriptor ranges are logical zeros. Raw descriptors are not exposed.
pub struct Arguments<'a> {
    raw: &'a [u8],
    ranges: &'a [u8],
}
pub enum ArgumentSegment<'a> {
    Bytes(&'a [u8]),
    Zeros(usize),
}
pub struct ArgumentSegments<'a> {
    args: &'a Arguments<'a>,
    position: usize,
    row: usize,
}
fn word(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        b[offset..offset + 4]
            .try_into()
            .expect("validated descriptor"),
    )
}
impl<'a> Arguments<'a> {
    fn prepare<const CHECK_RANGES: bool>(
        memory: &'a impl InvocationMemory,
        view: ArgumentViewV4,
        limits: Limits,
    ) -> Option<Self> {
        let raw = bytes(memory, view.raw, limits.bytes)?;
        let ranges = rows(memory, view.object_ranges, true, 8, 1, limits.objects)??;
        let mut end = 0u32;
        for row in ranges
            .chunks_exact(8)
            .take(if CHECK_RANGES { usize::MAX } else { 0 })
        {
            let offset = word(row, 0);
            let length = word(row, 4);
            if length == 0 || offset < end {
                return None;
            }
            end = offset.checked_add(length)?;
            if end as usize > raw.len() {
                return None;
            }
        }
        Some(Self { raw, ranges })
    }
    pub fn segments(&'a self) -> ArgumentSegments<'a> {
        ArgumentSegments {
            args: self,
            position: 0,
            row: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.raw.len()
    }
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}
impl<'a> Iterator for ArgumentSegments<'a> {
    type Item = ArgumentSegment<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.row < self.args.ranges.len() {
            let offset = word(self.args.ranges, self.row) as usize;
            let length = word(self.args.ranges, self.row + 4) as usize;
            if self.position < offset {
                let start = self.position;
                self.position = offset;
                return Some(ArgumentSegment::Bytes(&self.args.raw[start..offset]));
            }
            self.position = offset + length;
            self.row += 8;
            return Some(ArgumentSegment::Zeros(length));
        }
        if self.position < self.args.raw.len() {
            let start = self.position;
            self.position = self.args.raw.len();
            return Some(ArgumentSegment::Bytes(&self.args.raw[start..]));
        }
        None
    }
}

pub struct Call<'a, M: InvocationMemory = RawInvocationMemory> {
    pub source_domain: u32,
    pub destination_domain: u32,
    pub caller: u32,
    pub callee: u32,
    pub entry_id: u32,
    pub visibility: u32,
    pub entry_abi: Option<&'a [u8]>,
    pub arguments: Option<Arguments<'a>>,
    ancestors: Option<&'a [u8]>,
    candidates: Option<&'a [u8]>,
    /// On-demand extension. Bodies borrow the current object plane, not the ledger.
    pub object_bodies: Option<ObjectBodies<'a, M>>,
}
pub struct ObjectBody<'a> {
    pub object_id: u32,
    pub object_type_id: u32,
    pub bytes: &'a [u8],
}
pub struct ObjectBodies<'a, M: InvocationMemory = RawInvocationMemory> {
    rows: &'a [u8],
    memory: &'a M,
}
impl<'a, M: InvocationMemory> ObjectBodies<'a, M> {
    pub fn len(&self) -> usize { self.rows.len() / ObjectBodyViewV1::BYTE_LEN }
    pub fn is_empty(&self) -> bool { self.rows.is_empty() }
    pub fn get(&self, i: usize) -> Option<ObjectBody<'a>> {
        let start = i.checked_mul(ObjectBodyViewV1::BYTE_LEN)?;
        let row = ObjectBodyViewV1::from_le_bytes(self.rows.get(start..start.checked_add(16)?)?)?;
        if !row.body.is_valid() { return None; }
        let bytes = if row.body.byte_len == 0 { &[] } else { self.memory.resolve(row.body)? };
        if bytes.len() != row.body.byte_len as usize { return None; }
        Some(ObjectBody { object_id: row.object_id, object_type_id: row.object_type_id, bytes })
    }
}
impl<M: InvocationMemory> Call<'_, M> {
    /// Borrow already-produced public rows. Useful to codecs without redundant
    /// per-field reconstruction; these are versioned ABI bytes, not Kernel structs.
    pub fn ancestor_bytes(&self) -> Option<&[u8]> { self.ancestors }
    pub fn candidate_bytes(&self) -> Option<&[u8]> { self.candidates }
    pub fn candidate_count(&self) -> Option<u32> {
        Some((self.candidates?.len() / PROPOSED_GRANT_STRIDE_V4 as usize) as u32)
    }
    pub fn ancestors(&self) -> Option<impl Iterator<Item = CallAncestorViewV1> + '_> {
        Some(
            self.ancestors?
                .chunks_exact(ANCESTOR_STRIDE_V4 as usize)
                .map(|b| CallAncestorViewV1::from_le_bytes(b).expect("fixed public row")),
        )
    }
    pub fn candidates(&self) -> Option<impl Iterator<Item = Option<ProposedGrantViewV2>> + '_> {
        Some(
            self.candidates?
                .chunks_exact(PROPOSED_GRANT_STRIDE_V4 as usize)
                .map(ProposedGrantViewV2::from_le_bytes),
        )
    }
}
pub struct KCall<'a> {
    pub caller_domain: u32,
    pub caller: u32,
    pub kcall_id: u32,
    pub output_capacity: u32,
    pub abi: Option<&'a [u8]>,
    pub input: Option<&'a [u8]>,
    pub candidate: Option<&'a [u8]>,
}
pub struct Effect<'a> {
    pub material: Option<&'a [u8]>,
    frames: Option<&'a [u8]>,
    grants: Option<&'a [u8]>,
}
impl Effect<'_> {
    pub fn frames(&self) -> Option<impl Iterator<Item = FrameHistoryViewV1> + '_> {
        Some(
            self.frames?
                .chunks_exact(FRAME_HISTORY_STRIDE_V4 as usize)
                .map(|b| FrameHistoryViewV1::from_le_bytes(b).expect("fixed public row")),
        )
    }
    pub fn grants(&self) -> Option<impl Iterator<Item = GrantHistoryViewV1> + '_> {
        Some(
            self.grants?
                .chunks_exact(GRANT_HISTORY_STRIDE_V4 as usize)
                .map(|b| GrantHistoryViewV1::from_le_bytes(b).expect("fixed public row")),
        )
    }
}
pub enum Facts<'a, M: InvocationMemory = RawInvocationMemory> {
    Call(Call<'a, M>),
    KCall(KCall<'a>),
    Effect(Effect<'a>),
}
/// Views cannot outlive their invocation memory owner.
///
/// ```compile_fail,E0515
/// use txplane_security_sdk::borrowed::{Context, InvocationMemory, Limits};
/// use txplane_abi::suite::stable_v1::hook::borrowed::{ByteSpanV4, BorrowedHookHeaderV4};
/// struct Memory(Vec<u8>);
/// impl InvocationMemory for Memory {
///     fn resolve(&self, _: ByteSpanV4) -> Option<&[u8]> { Some(&self.0) }
/// }
/// fn escape(h: BorrowedHookHeaderV4, limits: Limits) -> Context<'static, Memory> {
///     let memory = Memory(vec![0; 88]);
///     Context::prepare(&memory, h, 1, 0, limits).unwrap()
/// }
/// ```
pub struct Context<'a, M: InvocationMemory = RawInvocationMemory> {
    pub binding_id: u32,
    pub current_frame: u32,
    pub scope_root: u32,
    pub config: &'a [u8],
    pub facts: Facts<'a, M>,
}
impl<'a, M: InvocationMemory> Context<'a, M> {
    /// Checks event/required facts before reading any event-specific region.
    /// All returned views are scoped to `memory`; no per-row memory resolving.
    pub fn prepare(
        memory: &'a M,
        h: BorrowedHookHeaderV4,
        expected_event: u32,
        required: u32,
        limits: Limits,
    ) -> Option<Self> {
        Self::prepare_impl::<true>(memory, h, expected_event, required, limits)
    }
    fn prepare_impl<const CHECK_RANGES: bool>(
        memory: &'a M,
        h: BorrowedHookHeaderV4,
        expected_event: u32,
        required: u32,
        limits: Limits,
    ) -> Option<Self> {
        if h.event_kind != expected_event || !h.supplies(required) {
            return None;
        }
        let b = bytes(memory, h.facts, u32::MAX)?;
        let config = bytes(memory, h.config, limits.config_bytes)?;
        let has = |flag| h.fact_mask & flag != 0;
        let facts = match h.event_kind {
            SECURITY_EVENT_CALL_ENTER => {
                let (f, object_bodies) = if has(FACT_OBJECT_BODIES) {
                    let extended = CallObjectFactsV1::from_le_bytes(b)?;
                    let table = rows(memory, extended.objects, true, 16, 1, limits.candidates)??;
                    (extended.call, Some(ObjectBodies { rows: table, memory }))
                } else { (CallFactsV4::from_le_bytes(b)?, None) };
                let view = f.arguments;
                let arguments = if has(FACT_ARGUMENTS) {
                    Some(Arguments::prepare::<CHECK_RANGES>(memory, view, limits)?)
                } else {
                    if !view.is_absent() {
                        return None;
                    }
                    None
                };
                Facts::Call(Call {
                    source_domain: f.source_domain_id,
                    destination_domain: f.destination_domain_id,
                    caller: f.caller_contract_handle,
                    callee: f.callee_contract_handle,
                    entry_id: f.entry_id,
                    visibility: f.entry_visibility,
                    entry_abi: optional_bytes(
                        memory,
                        f.entry_abi,
                        has(FACT_ENTRY_ABI),
                        limits.bytes,
                    )?,
                    arguments,
                    object_bodies,
                    ancestors: rows(
                        memory,
                        f.ancestors,
                        has(FACT_ANCESTORS),
                        ANCESTOR_STRIDE_V4,
                        1,
                        limits.ancestors,
                    )?,
                    candidates: rows(
                        memory,
                        f.proposed_grants,
                        has(FACT_PROPOSED_GRANTS) || has(FACT_OBJECT_BODIES),
                        PROPOSED_GRANT_STRIDE_V4,
                        2,
                        limits.candidates,
                    )?,
                })
            }
            SECURITY_EVENT_KCALL_REQUEST => {
                let f = KCallFactsV4::from_le_bytes(b)?;
                Facts::KCall(KCall {
                    caller_domain: f.caller_domain_id,
                    caller: f.caller_contract_handle,
                    kcall_id: f.kcall_id,
                    output_capacity: f.output_capacity,
                    abi: optional_bytes(memory, f.kcall_abi, has(FACT_KCALL_ABI), limits.bytes)?,
                    input: optional_bytes(memory, f.input, has(FACT_KCALL_INPUT), limits.bytes)?,
                    candidate: optional_bytes(
                        memory,
                        f.candidate,
                        has(FACT_KCALL_CANDIDATE),
                        limits.bytes,
                    )?,
                })
            }
            SECURITY_EVENT_TX_EFFECT_CHECK => {
                let f = EffectFactsV4::from_le_bytes(b)?;
                if f.flags != 0 || f.reserved != 0 {
                    return None;
                }
                Facts::Effect(Effect {
                    material: optional_bytes(
                        memory,
                        f.material,
                        has(FACT_EFFECT_MATERIAL),
                        limits.bytes,
                    )?,
                    frames: rows(
                        memory,
                        f.frame_history,
                        has(FACT_FRAME_HISTORY),
                        FRAME_HISTORY_STRIDE_V4,
                        1,
                        limits.frames,
                    )?,
                    grants: rows(
                        memory,
                        f.grant_history,
                        has(FACT_GRANT_HISTORY),
                        GRANT_HISTORY_STRIDE_V4,
                        1,
                        limits.grants,
                    )?,
                })
            }
            _ => return None,
        };
        Some(Self {
            binding_id: h.binding_id,
            current_frame: h.current_frame_id,
            scope_root: h.scope_root_frame_id,
            config,
            facts,
        })
    }
}

/// Statically dispatched raw reader: keeping a trait object here would emit a
/// relocated vtable into a SECURITY ELF and add an indirect call per body.
/// Its private constructor is used only by the trusted raw entry below.
pub struct RawInvocationMemory(());
impl InvocationMemory for RawInvocationMemory {
    fn resolve(&self, span: ByteSpanV4) -> Option<&[u8]> {
        if !span.is_valid() { return None; }
        if span.byte_len == 0 { return Some(&[]); }
        // SAFETY: constructed exclusively by with_raw_context for a producer-
        // owned synchronous invocation. References are scoped to this owner.
        Some(unsafe {core::slice::from_raw_parts(span.guest_va as *const u8,span.byte_len as usize)})
    }
}
/// Enter a trusted synchronous module invocation without reconstructing a packet.
///
/// # Safety
/// `input` names the Kernel-produced V4 descriptor. Its spans are immutable,
/// readable and live for the callback; masks and table geometry were validated
/// by the producer. Never pass USER addresses or user-authored descriptors.
pub unsafe fn with_raw_context<R>(
    input: *const u8,
    expected_event: u32,
    required: u32,
    handler: impl FnOnce(&Context<'_>) -> R,
) -> Option<R> {
    if input.is_null() {
        return None;
    }
    // All fields are u32 and the packed input may be unaligned.
    let header = unsafe { core::ptr::read_unaligned(input.cast::<BorrowedHookHeaderV4>()) };
    let memory = RawInvocationMemory(());
    use txplane_abi::suite::stable_v1::resource_budget as budget;
    let context = {
        let _stage = crate::measurement::StageGuard::<4>::enter();
        Context::prepare_impl::<false>(
            &memory,
            header,
            expected_event,
            required,
            Limits {
                bytes: budget::EXECUTION_INPUT_BYTES,
                config_bytes: budget::MODULE_CONFIG_BYTES,
                objects: budget::OBJECT_POSITIONS_PER_DIRECTION,
                ancestors: budget::FRAME_HISTORY_ROWS,
                candidates: budget::TYPED_CANDIDATE_GRANTS,
                frames: budget::FRAME_HISTORY_ROWS,
                grants: budget::GRANT_HISTORY_ROWS,
            },
        )?
    };
    Some(handler(&context))
}
