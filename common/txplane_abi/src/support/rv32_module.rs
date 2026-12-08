//! Host-side module machine-code analysis, outside the guest wire ABI.
//!
//! This analysis is not yet wired into production admission. Reject unknown targets, unmodeled call or memory
//! effects, and resource limit violations. The caller supplies the final immutable RX/R mapping. Section names,
//! self-reported targets and declared stack budgets cannot establish that mapping. External stores require trusted
//! entry regions. Module HCALLs model explicitly selected synchronous SHA256. The separate kernel closure may model
//! EFFECT_OBSERVE under production host bindings. Guest helper summaries borrow the selected image and propagate
//! caller write invalidation and stack peaks. Production entry provenance, installed image and dispatcher identity
//! still need binding. These results alone cannot authorize removal of runtime checks or establish full S2
//! acceptance.

use super::rv32_verify::{self, ExecutableRegion, Isa, ScanSummary, direct_offset, is_terminal};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec,
    vec::Vec,
};

const MAX_WORDS: usize = 32_768;
const MAX_KERNEL_WORDS: usize = 262_144;
const MAX_FUNCTIONS: usize = 128;
const MAX_STATES: usize = 8_192;
// Initial/current/refined-branch/disjunct-or-callee-outcome/return-summary
// for each active frame, in addition to its visited states. Units, not bytes.
const FRAME_STATE_UNITS: usize = 5;
const MAX_STEPS: usize = 262_144;
const MAX_EDGES: usize = 65_536;
const MAX_VALUES: usize = 8;
// Merge numeric paths earlier within module partitions of the same origin and capacity, bounding value sets at
// eight. Keep eight branches in kernel closures to capture actual helper capacity correlations. Both use the same
// conservative merge and rejection rules within existing resource limits.
const MAX_MODULE_DISJUNCTS: usize = 2;
// Global steps already include every root pass. A processed state produces at
// most 2*MAX_VALUES enqueues: two branch disjunctions, or callee seed plus one
// joined return per finite call target. input.entries <= MAX_FUNCTIONS and
// roots strictly grow between passes, so external seeds add at most F*F.
// This intentionally replaces (and relaxes) the old 65,536 attempt limit.
const MAX_ENQUEUE_ATTEMPTS: usize = MAX_STEPS * (2 * MAX_VALUES) + MAX_FUNCTIONS * MAX_FUNCTIONS;
const MAX_QUEUED_IDS: usize = MAX_STATES;
const MAX_STACK: u32 = 1024;
// A callee cannot clobber gp/tp while the caller retains old address facts.
const SAVED: [usize; 14] = [3, 4, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];

#[derive(Clone, Copy, Debug)]
pub struct ReadOnlyRegion<'a> {
    pub address: u32,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct ModuleInput<'a> {
    pub executable: &'a [ExecutableRegion<'a>],
    pub readonly: &'a [ReadOnlyRegion<'a>],
    pub entries: &'a [u32],
    pub declared_stack: u32,
}

/// Selected Kernel PT_LOAD memory, not a module-supplied permission. The
/// adapter must establish that these ranges exclude module stack/context and
/// every immutable region for the entire invocation. Contents stay unknown.
#[derive(Clone, Copy, Debug)]
pub struct KernelWritableRegion {
    pub address: u32,
    pub memory_size: u32,
}

/// Separate diagnostic result: does not carry a module admission proof and
/// cannot certify mutable-global invariants or selected-Kernel identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelClosureAnalysis {
    pub analysis: ModuleAnalysis,
}

#[cfg(feature = "stable-v1")]
mod helpers;
#[cfg(feature = "stable-v1")]
pub use helpers::{
    ConditionalHelperProof, ConditionalHelperSet, prove_security_helper, prove_security_helpers,
};

#[cfg(feature = "stable-v1")]
mod stable_abi;
#[cfg(feature = "stable-v1")]
pub use stable_abi::{StableHelperBinding, StableModuleRole, analyze_stable_module};

#[derive(Clone, Debug)]
struct HelperSummary {
    entry: u32,
    output: usize,
    bytes: u32,
    capacity: Option<usize>,
    peak: u32,
    hcalls: Vec<u32>,
}

mod memo;
use memo::FunctionMemo;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelHostProfile {
    Unbound,
    /// Canonical production call gate with NO non-HCALL capture handlers and
    /// no replaced/custom HCALL handlers (including EFFECT_OBSERVE).
    /// The prelink diagnostic mini-kernel does not satisfy this premise.
    /// Host-established binding, never a guest manifest option.
    StableV1Production,
}

/// Trusted adapter premise, not a declaration accepted from module bytes. The
/// complete region must be disjoint from RX, immutable R, and the tracked
/// stack. For module entry this excludes its entire stack. A conditional
/// Kernel helper probe may instead describe an older caller-owned buffer,
/// proven disjoint from all newly allocated helper frames; it does not prove
/// that writes preserve the caller's saved slots. Integration must invalidate
/// those caller facts, and reject output overlapping a live helper frame.
/// Regions may alias each other; their contents
/// are never treated as immutable instruction/target provenance.
/// `bytes` is a guaranteed accessible length, never a maximum capacity.
#[derive(Clone, Copy, Debug)]
pub struct EntryRegion {
    pub register: u8,
    pub bytes: u32,
    pub writable: bool,
}

/// Preconditions apply only to this externally invoked entry. Internal calls
/// carry their actual abstract arguments, never a fresh copy of these premises.
#[derive(Clone, Copy, Debug)]
pub struct EntryContract<'a> {
    pub entry: u32,
    pub regions: &'a [EntryRegion],
    /// Selected host profile must bind these IDs to the canonical handlers.
    /// This is not an untrusted manifest's dependency declaration.
    pub host_hcalls: &'a [u32],
    pub lengths: &'a [EntryLength],
    /// Bind to canonical stable-v1 assignment and invalid-ID trap rules.
    pub stable_v1_host: bool,
    /// In production FUNCTION calls, regions 0 and 1 bind the current KCALL USER input and output. Host SHA256 may
    /// write only to authorized output. Other services do not accept USER outputs. Nonempty regions are isolated
    /// from kernel memory including the module stack. Zero-length pointers yield no address proof. Only the
    /// production call boundary establishes these facts.
    pub function_user_buffers: bool,
    /// Host-established immutable bytes, disjoint from every writable input,
    /// module stack and helper output for the entire invocation. Merely naming
    /// a readonly section or an artifact-provided table is not this premise.
    pub constants: &'a [EntryBytes<'a>],
}

#[derive(Clone, Copy, Debug)]
pub struct EntryBytes<'a> {
    pub region: u8,
    pub offset: u32,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct EntryLength {
    pub register: u8,
    pub region: u8,
}

pub const HOST_SHA256: u32 = 0x8300_0001;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleError {
    Code(rv32_verify::VerificationError),
    Limit,
    TransferLimit {
        entry: u32,
        steps: usize,
        edges: usize,
        enqueue_attempts: usize,
        contexts: u32,
        leaf_cache_hits: usize,
        call_cache_hits: usize,
        functions: Vec<(u32, usize, usize, usize)>,
    },
    CfgLimit {
        edges: usize,
    },
    QueueLimit {
        queued_ids: usize,
    },
    StateLimit {
        pc: u32,
        states: usize,
        live_state_units: usize,
        peak_state_units: usize,
        local_states: usize,
        variants_at_pc: usize,
        contexts: u32,
        steps: usize,
        /// (entry, invocation count, admitted states, transfer steps).
        functions: Vec<(u32, usize, usize, usize)>,
    },
    Layout,
    UnknownTarget {
        pc: u32,
    },
    Target {
        pc: u32,
        target: u32,
    },
    UnsupportedLinkRegister {
        pc: u32,
    },
    UnsupportedMemory {
        pc: u32,
    },
    UnsupportedEcall {
        pc: u32,
    },
    Stack {
        pc: u32,
    },
    Return {
        pc: u32,
    },
    Recursion {
        entry: u32,
    },
    Budget {
        entry: u32,
        required: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallEdge {
    pub caller: u32,
    pub pc: u32,
    pub target: u32,
    pub retained_stack: u32,
    pub tail: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionProof {
    pub entry: u32,
    pub local_stack: u32,
    pub peak_stack: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleAnalysis {
    pub scan: ScanSummary,
    pub functions: Vec<FunctionProof>,
    pub calls: Vec<CallEdge>,
    /// Unique classified structural analysis edges (not dynamic transitions).
    /// Continuation and ReturnToContext are explicit summary relations; a
    /// callsite->next edge is never presented as an actual return instruction.
    pub cfg_edges: usize,
    pub cfg_edge_counts: Vec<(AnalysisEdgeKind, usize)>,
    pub enqueue_attempts: usize,
    pub peak_queued_ids: usize,
    pub transfer_steps: usize,
    pub required_hcalls: Vec<u32>,
    /// Services used inside proved guest helpers, not direct module imports.
    pub helper_hcalls: Vec<u32>,
    pub required_services: Vec<u32>,
    pub leaf_cache_hits: usize,
    pub call_cache_hits: usize,
    pub allocated_states: usize,
    pub peak_state_units: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AnalysisEdgeKind {
    Entry,
    Local,
    Call,
    Continuation,
    /// The return instruction's validated token protocol, not an enumeration
    /// of concrete caller return addresses. Target None denotes that context.
    ReturnToContext,
    HelperSummary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct AnalysisEdge {
    kind: AnalysisEdgeKind,
    // None is an explicit external entry/return context, never a guessed PC.
    source: Option<u32>,
    target: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Atom {
    Number(u32),
    Stack(i32),
    External { region: u8, offset: i32 },
    Length(u8),
    Return(u32),
    Saved(u32, u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Value {
    Unknown,
    Set(Vec<Atom>),
    /// Sound lower-bound implications of a boolean result.
    Condition {
        when_true: u8,
        when_false: u8,
    },
}

impl Value {
    fn atom(atom: Atom) -> Self {
        Self::Set(vec![atom])
    }
    fn number(n: u32) -> Self {
        Self::atom(Atom::Number(n))
    }
    fn singleton(&self) -> Option<Atom> {
        match self {
            Self::Set(v) if v.len() == 1 => Some(v[0]),
            _ => None,
        }
    }
    fn join(&self, other: &Self) -> Self {
        if self == other {
            return self.clone();
        }
        match (self, other) {
            (Self::Set(a), Self::Set(b)) => {
                let set: BTreeSet<_> = a.iter().chain(b).copied().collect();
                if set.len() > MAX_VALUES {
                    Self::Unknown
                } else {
                    Self::Set(set.into_iter().collect())
                }
            }
            _ => Self::Unknown,
        }
    }
    /// Exactly `self.join(other) == *self`, without constructing a joined value.
    fn covers(&self, other: &Self) -> bool {
        #[cfg(test)]
        if tests::reference_coverage_enabled() {
            return self.join(other) == *self;
        }
        // join returns an unchanged clone before checking the set bound. Keep
        // that behavior even for equal, noncanonical test/internal values.
        if self == other {
            return true;
        }
        match (self, other) {
            (Self::Unknown, _) => true,
            (Self::Set(a), Self::Set(b)) => {
                a.len() <= MAX_VALUES
                    && a.windows(2).all(|pair| pair[0] < pair[1])
                    && b.iter().all(|atom| a.binary_search(atom).is_ok())
            }
            _ => false,
        }
    }
    fn numbers(&self) -> Option<Vec<u32>> {
        match self {
            Self::Set(values) => values
                .iter()
                .map(|v| match v {
                    Atom::Number(n) => Some(*n),
                    _ => None,
                })
                .collect(),
            _ => None,
        }
    }
    fn offset(&self, offset: i32) -> Self {
        if offset == 0 {
            return self.clone();
        }
        match self {
            Self::Set(values) => {
                let mut result = Vec::new();
                for value in values {
                    result.push(match value {
                        Atom::Number(n) => Atom::Number(n.wrapping_add_signed(offset)),
                        Atom::Stack(n) => match n.checked_add(offset) {
                            Some(n) => Atom::Stack(n),
                            None => return Self::Unknown,
                        },
                        Atom::External { region, offset: at } => match at.checked_add(offset) {
                            Some(offset) => Atom::External {
                                region: *region,
                                offset,
                            },
                            None => return Self::Unknown,
                        },
                        other if offset == 0 => *other,
                        _ => return Self::Unknown,
                    });
                }
                result.sort_unstable();
                result.dedup();
                Self::Set(result)
            }
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct State {
    registers: [Value; 32],
    // Aligned word slot relative to SP at function entry. Partial overlap invalidates the previous word fact.
    slots: BTreeMap<i32, Value>,
    // Concrete bytes originating from immutable host premises or numeric
    // machine values. Unknown/partial stores erase just their covered bytes.
    bytes: BTreeMap<i32, u8>,
    minimum: [u32; 8],
    maximum: [u32; 8],
}

impl State {
    fn same_provenance_partition(&self, other: &Self) -> bool {
        let provenance = |value: &Value| {
            matches!(value, Value::Set(atoms) if
            atoms.iter().any(|atom| !matches!(atom, Atom::Number(_))))
        };
        self.minimum == other.minimum
            && self.maximum == other.maximum
            && self
                .registers
                .iter()
                .zip(&other.registers)
                .all(|(a, b)| (!provenance(a) && !provenance(b)) || a == b)
            && self
                .slots
                .iter()
                .all(|(at, value)| !provenance(value) || other.slots.get(at) == Some(value))
            && other
                .slots
                .iter()
                .all(|(at, value)| !provenance(value) || self.slots.get(at) == Some(value))
    }
    fn subsumes(&self, other: &Self) -> bool {
        self.registers
            .iter()
            .zip(&other.registers)
            .all(|(left, right)| left.covers(right))
            && self.slots.iter().all(|(at, value)| {
                *value == Value::Unknown
                    || other.slots.get(at).is_some_and(|other| value.covers(other))
            })
            && self
                .bytes
                .iter()
                .all(|(at, byte)| other.bytes.get(at) == Some(byte))
            && self
                .minimum
                .iter()
                .zip(other.minimum)
                .all(|(left, right)| *left <= right)
            && self
                .maximum
                .iter()
                .zip(other.maximum)
                .all(|(left, right)| *left >= right)
    }
    fn entry() -> Self {
        let mut registers = core::array::from_fn(|_| Value::Unknown);
        registers[0] = Value::number(0);
        registers[1] = Value::atom(Atom::Return(0));
        registers[2] = Value::atom(Atom::Stack(0));
        for r in SAVED {
            registers[r] = Value::atom(Atom::Saved(0, r as u8));
        }
        Self {
            registers,
            slots: BTreeMap::new(),
            bytes: BTreeMap::new(),
            minimum: [0; 8],
            maximum: [u32::MAX; 8],
        }
    }
    fn sp(&self, pc: u32) -> Result<i32, ModuleError> {
        match self.registers[2].singleton() {
            Some(Atom::Stack(n)) if n <= 0 && n >= -(MAX_STACK as i32) => Ok(n),
            _ => Err(ModuleError::Stack { pc }),
        }
    }
    fn restored(&self, pc: u32, initial: &Self, link: usize) -> Result<(), ModuleError> {
        if self.sp(pc)? != initial.sp(pc)?
            || self.registers[link] != initial.registers[link]
            || (link == 1
                && SAVED
                    .iter()
                    .any(|&r| self.registers[r] != initial.registers[r]))
        {
            return Err(ModuleError::Return { pc });
        }
        Ok(())
    }
    fn join(&mut self, other: &Self, pc: u32) -> Result<bool, ModuleError> {
        // Do not approve a loop by widening its changing SP to an arbitrary range.
        if self.sp(pc)? != other.sp(pc)? {
            return Err(ModuleError::Stack { pc });
        }
        let mut changed = false;
        for (a, b) in self.registers.iter_mut().zip(&other.registers) {
            let joined = a.join(b);
            changed |= *a != joined;
            *a = joined;
        }
        self.slots.retain(|offset, value| {
            let Some(other) = other.slots.get(offset) else {
                changed = true;
                return false;
            };
            let joined = value.join(other);
            changed |= *value != joined || joined == Value::Unknown;
            *value = joined;
            *value != Value::Unknown
        });
        self.bytes.retain(|at, byte| {
            let keep = other.bytes.get(at) == Some(byte);
            changed |= !keep;
            keep
        });
        for (left, right) in self.minimum.iter_mut().zip(other.minimum) {
            changed |= right < *left;
            *left = (*left).min(right);
        }
        for (left, right) in self.maximum.iter_mut().zip(other.maximum) {
            changed |= right > *left;
            *left = (*left).max(right);
        }
        Ok(changed)
    }
}

#[derive(Default)]
struct Work {
    steps: usize,
    cfg: BTreeSet<AnalysisEdge>,
    enqueue_attempts: usize,
    queued_ids: usize,
    peak_queued_ids: usize,
    contexts: u32,
    states: usize,
    live_state_units: usize,
    peak_state_units: usize,
    current: u32,
    functions: BTreeMap<u32, (usize, usize, usize)>,
    kernel: bool,
    production_kernel_host: bool,
    kernel_writable: Vec<KernelWritableRegion>,
    checked_words: BTreeSet<u32>,
    reachable_scan: ScanSummary,
    helpers: Vec<HelperSummary>,
    helper_hcalls: BTreeSet<u32>,
    required_services: BTreeSet<u32>,
    function_memo: VecDeque<FunctionMemo>,
    leaf_cache_hits: usize,
    call_cache_hits: usize,
    disable_memo: bool,
    dead_temporaries: BTreeMap<u32, u32>,
}

impl Work {
    fn check_kernel_word(
        &mut self,
        pc: u32,
        word: u32,
        words: &BTreeMap<u32, u32>,
    ) -> Result<(), ModuleError> {
        if !self.kernel || !self.checked_words.insert(pc) {
            return Ok(());
        }
        self.reachable_scan.bytes += 4;
        if is_terminal(word) {
            return Ok(());
        }
        if !rv32_verify::is_instruction(word, Isa::Rv32im) {
            return Err(ModuleError::Code(
                rv32_verify::VerificationError::Instruction { pc, word },
            ));
        }
        self.reachable_scan.instructions += 1;
        if let Some(offset) = direct_offset(word) {
            let target = pc.wrapping_add_signed(offset);
            if pc.checked_add_signed(offset).is_none()
                || words.get(&target).is_none_or(|word| *word == 0)
            {
                return Err(ModuleError::Code(
                    rv32_verify::VerificationError::DirectEdge { pc, target },
                ));
            }
            self.reachable_scan.edges += 1;
        }
        if rv32_verify::has_continuation(word) {
            if pc.checked_add(4).and_then(|pc| words.get(&pc)).is_none() {
                return Err(ModuleError::Code(
                    rv32_verify::VerificationError::Continuation { pc },
                ));
            }
            self.reachable_scan.edges += 1;
        }
        Ok(())
    }

    fn kernel_store(&self, address: &Value, width: u32) -> bool {
        self.kernel
            && address.numbers().is_some_and(|addresses| {
                !addresses.is_empty()
                    && addresses.iter().all(|address| {
                        address % width == 0
                            && address.checked_add(width).is_some_and(|end| {
                                self.kernel_writable.iter().any(|region| {
                                    *address >= region.address
                                        && end <= region.address + region.memory_size
                                })
                            })
                    })
            })
    }

    fn step(&mut self) -> Result<(), ModuleError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            Err(self.transfer_limit())
        } else {
            Ok(())
        }
    }
    fn attempt(&mut self) -> Result<(), ModuleError> {
        self.enqueue_attempts = self
            .enqueue_attempts
            .checked_add(1)
            .ok_or(ModuleError::Limit)?;
        if self.enqueue_attempts > MAX_ENQUEUE_ATTEMPTS {
            Err(self.transfer_limit())
        } else {
            Ok(())
        }
    }
    fn edge(
        &mut self,
        kind: AnalysisEdgeKind,
        source: Option<u32>,
        target: Option<u32>,
    ) -> Result<(), ModuleError> {
        let edge = AnalysisEdge {
            kind,
            source,
            target,
        };
        if self.cfg.contains(&edge) {
            return Ok(());
        }
        if self.cfg.len() >= MAX_EDGES {
            return Err(ModuleError::CfgLimit {
                edges: self.cfg.len(),
            });
        }
        self.cfg.insert(edge);
        Ok(())
    }
    fn transfer_limit(&self) -> ModuleError {
        ModuleError::TransferLimit {
            entry: self.current,
            steps: self.steps,
            edges: self.cfg.len(),
            enqueue_attempts: self.enqueue_attempts,
            contexts: self.contexts,
            leaf_cache_hits: self.leaf_cache_hits,
            call_cache_hits: self.call_cache_hits,
            functions: self
                .functions
                .iter()
                .map(|(entry, (calls, states, steps))| (*entry, *calls, *states, *steps))
                .collect(),
        }
    }
}

/// Derive control flow from the final immutable layout. External ABI adaptation and publication are outside this
/// pass.
pub fn analyze_module(input: ModuleInput<'_>) -> Result<ModuleAnalysis, ModuleError> {
    analyze_with_entry_contract(input, None)
}

/// Analyze under host-established entry premises. This does not establish the
/// premises itself and must not be exposed as an artifact-controlled option.
pub fn analyze_with_entry_contract(
    input: ModuleInput<'_>,
    contract: Option<EntryContract<'_>>,
) -> Result<ModuleAnalysis, ModuleError> {
    analyze_with_entry_contracts(input, contract.as_slice())
}

/// Analyze all entries within one work budget. Use only the trusted ABI assumptions for each entry. Analyze entries
/// lacking assumptions without inheriting another entry's privileges or host assumptions. Export provenance and
/// production admission require separate checks.
pub fn analyze_with_entry_contracts(
    input: ModuleInput<'_>,
    contracts: &[EntryContract<'_>],
) -> Result<ModuleAnalysis, ModuleError> {
    analyze_image(input, contracts, None, KernelHostProfile::Unbound, &[])
}

/// Diagnostic selected-Kernel closure analysis, NOT a module proof or helper
/// certificate. Uses the same dataflow/return/stack rules, but validates only
/// reachable Kernel instructions (unrelated Kernel code may use other ISA).
/// All candidate direct edges are structurally checked even on untaken paths.
/// No module may use this entry point to widen its executable member domain.
/// Caller must bind final Kernel bytes/layout/profile; no cache is published.
pub fn analyze_kernel_closure(
    input: ModuleInput<'_>,
    writable: &[KernelWritableRegion],
    contract: Option<EntryContract<'_>>,
    host: KernelHostProfile,
) -> Result<KernelClosureAnalysis, ModuleError> {
    analyze_image(input, contract.as_slice(), Some(writable), host, &[])
        .map(|analysis| KernelClosureAnalysis { analysis })
}

fn analyze_image(
    input: ModuleInput<'_>,
    contracts: &[EntryContract<'_>],
    kernel: Option<&[KernelWritableRegion]>,
    host: KernelHostProfile,
    helpers: &[HelperSummary],
) -> Result<ModuleAnalysis, ModuleError> {
    analyze_image_with_memo(input, contracts, kernel, host, helpers, false)
}

// Private comparison entry. Production always enables caching and uses identical acceptance criteria.
fn analyze_image_with_memo(
    input: ModuleInput<'_>,
    contracts: &[EntryContract<'_>],
    kernel: Option<&[KernelWritableRegion]>,
    host: KernelHostProfile,
    helpers: &[HelperSummary],
    disable_memo: bool,
) -> Result<ModuleAnalysis, ModuleError> {
    if contracts.len() > MAX_FUNCTIONS {
        return Err(ModuleError::Limit);
    }
    let mut contracted_entries = BTreeSet::new();
    for c in contracts {
        if !contracted_entries.insert(c.entry)
            || !input.entries.contains(&c.entry)
            || c.regions.len() > 8
            || c.host_hcalls.len() > 2
            || c.host_hcalls.iter().any(|id| {
                *id != HOST_SHA256
                    && !(kernel.is_some()
                        && host == KernelHostProfile::StableV1Production
                        && stable_effect_observe(*id).is_some())
            })
        {
            return Err(ModuleError::Layout);
        }
        if c.function_user_buffers
            && (kernel.is_some()
                || !c.stable_v1_host
                || c.regions.len() != 2
                || c.regions[0].register != 10
                || c.regions[0].writable
                || c.regions[1].register != 12
                || !c.regions[1].writable
                || c.lengths.len() != 2
                || c.lengths[0].register != 11
                || c.lengths[0].region != 0
                || c.lengths[1].register != 13
                || c.lengths[1].region != 1)
        {
            return Err(ModuleError::Layout);
        }
        let mut registers = BTreeSet::new();
        for region in c.regions {
            if !(10..=17).contains(&region.register)
                || region.bytes > i32::MAX as u32
                || !registers.insert(region.register)
            {
                return Err(ModuleError::Layout);
            }
        }
        if c.lengths.len() > 8 {
            return Err(ModuleError::Limit);
        }
        for length in c.lengths {
            if !(10..=17).contains(&length.register)
                || length.region as usize >= c.regions.len()
                || !registers.insert(length.register)
            {
                return Err(ModuleError::Layout);
            }
        }
        if c.constants.len() > 8 || c.constants.iter().map(|c| c.bytes.len()).sum::<usize>() > 4096
        {
            return Err(ModuleError::Limit);
        }
        for (index, constant) in c.constants.iter().enumerate() {
            let region = c
                .regions
                .get(constant.region as usize)
                .ok_or(ModuleError::Layout)?;
            let end = constant
                .offset
                .checked_add(u32::try_from(constant.bytes.len()).map_err(|_| ModuleError::Limit)?)
                .ok_or(ModuleError::Layout)?;
            if region.writable
                || end > region.bytes
                || c.constants[..index].iter().any(|old| {
                    old.region == constant.region
                        && old.offset < end
                        && constant.offset < old.offset + old.bytes.len() as u32
                })
            {
                return Err(ModuleError::Layout);
            }
        }
    }
    if input.entries.is_empty()
        || input.entries.len() > MAX_FUNCTIONS
        || input.executable.len() > rv32_verify::MAX_EXECUTABLE_REGIONS
        || input.declared_stack == 0
        || input.declared_stack > MAX_STACK
        || input.readonly.len() > rv32_verify::MAX_EXECUTABLE_REGIONS
    {
        return Err(ModuleError::Limit);
    }
    let count = input
        .executable
        .iter()
        .try_fold(0usize, |n, r| n.checked_add(r.memory_size as usize / 4))
        .ok_or(ModuleError::Limit)?;
    if count
        > if kernel.is_some() {
            MAX_KERNEL_WORDS
        } else {
            MAX_WORDS
        }
    {
        return Err(ModuleError::Limit);
    }
    let scan = if kernel.is_none() {
        rv32_verify::verify_regions(input.executable, input.entries, Isa::Rv32im, true)
            .map_err(ModuleError::Code)?
    } else {
        ScanSummary::default()
    };
    let mut spans = Vec::new();
    let mut readonly_bytes = 0usize;
    for region in input.executable {
        if region.address % 4 != 0
            || region.memory_size % 4 != 0
            || region.bytes.len() > region.memory_size as usize
        {
            return Err(ModuleError::Layout);
        }
        spans.push((
            region.address,
            region
                .address
                .checked_add(region.memory_size)
                .ok_or(ModuleError::Layout)?,
        ));
    }
    if let Some(writable) = kernel {
        if writable.len() > rv32_verify::MAX_EXECUTABLE_REGIONS {
            return Err(ModuleError::Limit);
        }
        let mut total = 0u32;
        for region in writable {
            total = total
                .checked_add(region.memory_size)
                .ok_or(ModuleError::Limit)?;
            if total > rv32_verify::MAX_EXECUTABLE_BYTES {
                return Err(ModuleError::Limit);
            }
            spans.push((
                region.address,
                region
                    .address
                    .checked_add(region.memory_size)
                    .ok_or(ModuleError::Layout)?,
            ));
        }
    }
    for region in input.readonly {
        readonly_bytes = readonly_bytes
            .checked_add(region.bytes.len())
            .ok_or(ModuleError::Limit)?;
        if readonly_bytes > rv32_verify::MAX_EXECUTABLE_BYTES as usize {
            return Err(ModuleError::Limit);
        }
        let len = u32::try_from(region.bytes.len()).map_err(|_| ModuleError::Layout)?;
        spans.push((
            region.address,
            region.address.checked_add(len).ok_or(ModuleError::Layout)?,
        ));
    }
    spans.sort_unstable();
    if spans.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(ModuleError::Layout);
    }
    let mut words = BTreeMap::new();
    let mut roots: BTreeSet<u32> = input.entries.iter().copied().collect();
    for region in input.executable {
        for offset in (0..region.memory_size).step_by(4) {
            let pc = region.address + offset;
            let word = region.word_at(pc).ok_or(ModuleError::Layout)?;
            words.insert(pc, word);
            if kernel.is_none() && word & 0x7f == 0x6f && (word >> 7) & 31 != 0 {
                if !matches!((word >> 7) & 31, 1 | 5) {
                    return Err(ModuleError::UnsupportedLinkRegister { pc });
                }
                roots.insert(
                    pc.checked_add_signed(direct_offset(word).unwrap())
                        .ok_or(ModuleError::Target { pc, target: pc })?,
                );
            }
        }
    }
    if kernel.is_none() {
        seed_pic_call_roots(&words, &mut roots);
    }
    let mut work = Work {
        kernel: kernel.is_some(),
        production_kernel_host: host == KernelHostProfile::StableV1Production,
        kernel_writable: kernel.unwrap_or(&[]).to_vec(),
        helpers: helpers.to_vec(),
        disable_memo,
        ..Work::default()
    };
    // Discovering PIC or finite indirect call targets can reclassify tail calls. Solve again with the new roots.
    // Bound rounds, function count and total propagation steps.
    loop {
        if roots.len() > MAX_FUNCTIONS {
            return Err(ModuleError::Limit);
        }
        work.dead_temporaries = definite_dead_temporaries(&words, &roots);
        let mut discovered = roots.clone();
        let mut functions = Vec::new();
        let mut calls = Vec::new();
        let mut hcalls = BTreeSet::new();
        for &entry in input.entries {
            // Summaries depend on the entry contract and this round's complete graph, HCALLs and function proofs.
            // Clear them on entry changes or before rebuilding these sets. Keep the cumulative work count.
            while let Some(old) = work.function_memo.pop_front() {
                let units = old.units();
                drop(old);
                work.live_state_units -= units;
            }
            let contract = contracts.iter().find(|c| c.entry == entry).copied();
            work.edge(AnalysisEdgeKind::Entry, None, Some(entry))?;
            if words.get(&entry).is_none_or(|w| is_terminal(*w)) {
                return Err(ModuleError::Target {
                    pc: entry,
                    target: entry,
                });
            }
            let mut initial = State::entry();
            if let Some(c) = contract {
                for (index, region) in c.regions.iter().enumerate() {
                    initial.registers[region.register as usize] = Value::atom(Atom::External {
                        region: index as u8,
                        offset: 0,
                    });
                    initial.minimum[index] = region.bytes;
                }
                for length in c.lengths {
                    initial.registers[length.register as usize] =
                        Value::atom(Atom::Length(length.region));
                }
            }
            analyze_function(
                entry,
                &words,
                &input,
                &roots,
                &mut discovered,
                &mut calls,
                &mut work,
                contract,
                &mut hcalls,
                initial,
                &mut Vec::new(),
                &mut functions,
                1,
            )?;
        }
        if discovered != roots {
            // A newly discovered root can reclassify a local jump as a tail
            // call. Never reuse a summary proved under the previous roots.
            while let Some(old) = work.function_memo.pop_front() {
                let units = old.units();
                drop(old);
                work.live_state_units -= units;
            }
            roots = discovered;
            continue;
        }
        functions.sort_unstable_by_key(|function| function.entry);
        finish_graph(&mut functions, &calls, input.declared_stack)?;
        return Ok(ModuleAnalysis {
            scan: if work.kernel {
                work.reachable_scan
            } else {
                scan
            },
            functions,
            calls,
            cfg_edges: work.cfg.len(),
            cfg_edge_counts: [
                AnalysisEdgeKind::Entry,
                AnalysisEdgeKind::Local,
                AnalysisEdgeKind::Call,
                AnalysisEdgeKind::Continuation,
                AnalysisEdgeKind::ReturnToContext,
                AnalysisEdgeKind::HelperSummary,
            ]
            .into_iter()
            .map(|kind| {
                (
                    kind,
                    work.cfg.iter().filter(|edge| edge.kind == kind).count(),
                )
            })
            .collect(),
            enqueue_attempts: work.enqueue_attempts,
            peak_queued_ids: work.peak_queued_ids,
            transfer_steps: work.steps,
            required_hcalls: hcalls.into_iter().collect(),
            helper_hcalls: work.helper_hcalls.into_iter().collect(),
            required_services: work.required_services.into_iter().collect(),
            leaf_cache_hits: work.leaf_cache_hits,
            call_cache_hits: work.call_cache_hits,
            allocated_states: work.states,
            peak_state_units: work.peak_state_units,
        });
    }
}

fn enqueue(
    source: Option<u32>,
    pc: u32,
    mut state: State,
    states: &mut BTreeMap<usize, (u32, State)>,
    queue: &mut VecDeque<usize>,
    work: &mut Work,
) -> Result<(), ModuleError> {
    work.attempt()?;
    if source.is_some() {
        work.edge(AnalysisEdgeKind::Local, source, Some(pc))?;
    }
    if let Some(mask) = work.dead_temporaries.get(&pc) {
        for register in 0..32 {
            if mask & (1 << register) != 0 {
                state.registers[register] = Value::Unknown;
            }
        }
    }
    if states
        .values()
        .any(|(at, old)| *at == pc && old.registers[2] != state.registers[2])
    {
        return Err(ModuleError::Stack { pc });
    }
    // Preserve small relational disjunctions (e.g. length/capacity guards),
    // but do not let independent forward diamonds form an unbounded product.
    // At the fixed disjunct cap, join EVERY existing same-partition alternative
    // with the new one. No path is selected or discarded. Lost target/RA/pointer
    // facts still fail closed when consumed; SP disagreement was rejected
    // above. The covering state is enqueued and old covered IDs retired below.
    if !states
        .values()
        .any(|(at, old)| *at == pc && old.subsumes(&state))
        && states
            .values()
            .filter(|(at, old)| *at == pc && state.same_provenance_partition(old))
            .count()
            >= if work.kernel {
                MAX_VALUES
            } else {
                MAX_MODULE_DISJUNCTS
            }
    {
        // Different copy positions or return/target provenance are separate
        // partitions, never merged merely because they share an instruction.
        // Capacity bounds are partition keys too, retaining length relations.
        for (at, old) in states.values() {
            if *at == pc && state.same_provenance_partition(old) {
                state.join(old, pc)?;
            }
        }
    }
    // Bounded path sensitivity retains counter/pointer relationships in real
    // compiler copy loops. No finite prefix stands in for unexplored paths:
    // every distinct state is visited or the whole proof fails with Limit.
    if !states
        .values()
        .any(|(at, old)| *at == pc && old.subsumes(&state))
    {
        // A wider state replaces only same-PC states it fully covers. IDs
        // never repeat, so queued references to dropped states cannot alias
        // later allocations; the covering state is always scheduled below.
        let before = states.len();
        states.retain(|_, (at, old)| *at != pc || !state.subsumes(old));
        work.live_state_units -= before - states.len();
        if work.live_state_units >= MAX_STATES {
            return Err(ModuleError::StateLimit {
                pc,
                states: work.states,
                live_state_units: work.live_state_units,
                peak_state_units: work.peak_state_units,
                local_states: states.len(),
                variants_at_pc: states.values().filter(|(at, _)| *at == pc).count(),
                contexts: work.contexts,
                steps: work.steps,
                functions: work
                    .functions
                    .iter()
                    .map(|(&entry, &(calls, states, steps))| (entry, calls, states, steps))
                    .collect(),
            });
        }
        let id = work.states;
        if work.queued_ids >= MAX_QUEUED_IDS {
            return Err(ModuleError::QueueLimit {
                queued_ids: work.queued_ids,
            });
        }
        work.states += 1;
        work.live_state_units += 1;
        work.peak_state_units = work.peak_state_units.max(work.live_state_units);
        work.functions.entry(work.current).or_default().1 += 1;
        queue.push_back(id);
        work.queued_ids += 1;
        work.peak_queued_ids = work.peak_queued_ids.max(work.queued_ids);
        states.insert(id, (pc, state));
    }
    Ok(())
}

/// Prove on the local static CFG that an old temporary must be overwritten before any read. Intersect facts at
/// branches and compute the least fixed point monotonically from the empty set, without relying on loop unrolling.
/// Calls, indirect jumps, returns and function roots are barriers. Exclude SP, return links and preserved
/// registers. Each node adds at most 14 bits and has at most two successors. A deduplicating queue bounds space and
/// iterations by the final instruction count.
fn definite_dead_temporaries(
    words: &BTreeMap<u32, u32>,
    roots: &BTreeSet<u32>,
) -> BTreeMap<u32, u32> {
    // Preserve both supported return-link registers (ra and t0), including
    // LLVM alternate-link outline calls; the mask is shared across contexts.
    let temporary_mask = [6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31]
        .into_iter()
        .fold(0u32, |mask, register| mask | (1 << register));
    let mut nodes = BTreeMap::new();
    let mut predecessors: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pc, &word) in words {
        if roots.contains(&pc) || is_terminal(word) {
            continue;
        }
        let rd = (word >> 7) & 31;
        let rs1 = (word >> 15) & 31;
        let rs2 = (word >> 20) & 31;
        let next = pc.checked_add(4);
        let target = direct_offset(word).and_then(|offset| pc.checked_add_signed(offset));
        let (read, write, successors) = match word & 0x7f {
            0x37 | 0x17 => (0, 1 << rd, [next, None]),
            0x13 | 0x03 => (1 << rs1, 1 << rd, [next, None]),
            0x33 => ((1 << rs1) | (1 << rs2), 1 << rd, [next, None]),
            0x23 => ((1 << rs1) | (1 << rs2), 0, [next, None]),
            0x0f => (0, 0, [next, None]),
            0x63 => ((1 << rs1) | (1 << rs2), 0, [next, target]),
            0x6f if rd == 0 => (0, 0, [target, None]),
            _ => continue,
        };
        for successor in successors.into_iter().flatten() {
            predecessors.entry(successor).or_default().push(pc);
        }
        nodes.insert(pc, (read, write, successors));
    }
    let mut result = BTreeMap::new();
    let mut queue: VecDeque<_> = nodes.keys().rev().copied().collect();
    let mut pending: BTreeSet<_> = nodes.keys().copied().collect();
    while let Some(pc) = queue.pop_front() {
        pending.remove(&pc);
        let (read, write, successors) = nodes[&pc];
        let mut after = successors[0]
            .and_then(|next| result.get(&next))
            .copied()
            .unwrap_or(0);
        if let Some(next) = successors[1] {
            after &= result.get(&next).copied().unwrap_or(0);
        } else if words[&pc] & 0x7f == 0x63 {
            // An unrepresentable branch target supplies no successor assumptions.
            after = 0;
        }
        let dead = ((after | write) & !read) & temporary_mask;
        let old = result.get(&pc).copied().unwrap_or(0);
        debug_assert_eq!(old & !dead, 0);
        if dead == old {
            continue;
        }
        result.insert(pc, dead);
        if let Some(parents) = predecessors.get(&pc) {
            for &parent in parents {
                if pending.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
    }
    result
}

/// Seed roots for potential calls at adjacent AUIPC/JALR pairs to reduce whole-graph recomputation. This only
/// partitions function boundaries, like direct JAL roots. Full dataflow still verifies entry at JALR, register
/// origins and all actual edges. Other finite indirect targets require discovery and recomputation. This hint
/// creates no call edge or successful summary.
fn seed_pic_call_roots(words: &BTreeMap<u32, u32>, roots: &mut BTreeSet<u32>) {
    for (&pc, &word) in words {
        if word & 0x707f != 0x67 || !matches!((word >> 7) & 31, 1 | 5) {
            continue;
        }
        let Some(previous_pc) = pc.checked_sub(4) else {
            continue;
        };
        let Some(&previous) = words.get(&previous_pc) else {
            continue;
        };
        let source = (word >> 15) & 31;
        if source == 0 || previous & 0x7f != 0x17 || (previous >> 7) & 31 != source {
            continue;
        }
        let target = previous_pc
            .wrapping_add(previous & 0xffff_f000)
            .wrapping_add((word as i32 >> 20) as u32)
            & !1;
        if target % 4 == 0 && words.get(&target).is_some_and(|word| !is_terminal(*word)) {
            roots.insert(target);
        }
    }
}

/// A genuinely unknown loop bound cannot be proved by enumerating a finite
/// prefix. Join its back-edge states instead; the bounded value-set lattice
/// eventually reaches Unknown. Every successor is then checked with that
/// over-approximation, so lost pointer/return facts reject rather than pass.
fn enqueue_unknown_backedge(
    source: u32,
    pc: u32,
    mut state: State,
    states: &mut BTreeMap<usize, (u32, State)>,
    queue: &mut VecDeque<usize>,
    work: &mut Work,
) -> Result<(), ModuleError> {
    for (at, old) in states.values().filter(|(at, _)| *at == pc) {
        state.join(old, *at)?;
    }
    enqueue(Some(source), pc, state, states, queue, work)
}

fn analyze_function(
    entry: u32,
    words: &BTreeMap<u32, u32>,
    input: &ModuleInput<'_>,
    roots: &BTreeSet<u32>,
    discovered: &mut BTreeSet<u32>,
    calls: &mut Vec<CallEdge>,
    work: &mut Work,
    contract: Option<EntryContract<'_>>,
    hcalls: &mut BTreeSet<u32>,
    initial: State,
    active: &mut Vec<u32>,
    functions: &mut Vec<FunctionProof>,
    link: usize,
) -> Result<Vec<State>, ModuleError> {
    if active.contains(&entry) {
        return Err(ModuleError::Recursion { entry });
    }
    if active.len() >= MAX_FUNCTIONS {
        return Err(ModuleError::Limit);
    }
    active.push(entry);
    if work.live_state_units > MAX_STATES - FRAME_STATE_UNITS {
        return Err(ModuleError::Limit);
    }
    work.live_state_units += FRAME_STATE_UNITS;
    work.peak_state_units = work.peak_state_units.max(work.live_state_units);
    work.current = entry;
    work.functions.entry(entry).or_default().0 += 1;
    let base = initial.sp(entry)?;
    if let Some((outcomes, peak, leaf)) = work.reuse_function(entry, link, &initial) {
        work.step()?;
        if let Some(proof) = functions.iter_mut().find(|proof| proof.entry == entry) {
            proof.local_stack = proof.local_stack.max(peak);
        } else {
            // Reuse non-leaf results only with the full call graph retained from this round. A local peak alone
            // cannot reproduce a function proof. The final SCC check still rejects every cycle.
            if !leaf {
                return Err(ModuleError::Layout);
            }
            if functions.len() >= MAX_FUNCTIONS {
                return Err(ModuleError::Limit);
            }
            functions.push(FunctionProof {
                entry,
                local_stack: peak,
                peak_stack: peak,
            });
        }
        active.pop();
        work.current = active.last().copied().unwrap_or(entry);
        work.live_state_units -= FRAME_STATE_UNITS;
        return Ok(outcomes);
    }
    let mut leaf = true;
    let mut states = BTreeMap::new();
    let mut queue = VecDeque::new();
    enqueue(None, entry, initial.clone(), &mut states, &mut queue, work)?;
    let mut peak = 0;
    let mut returns = None;
    while let Some(index) = queue.pop_front() {
        work.queued_ids -= 1;
        work.current = entry;
        work.functions.entry(entry).or_default().2 += 1;
        work.step()?;
        let Some((pc, mut state)) = states.get(&index).cloned() else {
            continue;
        };
        let word = *words
            .get(&pc)
            .ok_or(ModuleError::Target { pc, target: pc })?;
        work.check_kernel_word(pc, word, words)?;
        peak = peak.max((base - state.sp(pc)?) as u32);
        if pc != entry && roots.contains(&pc) {
            leaf = false;
            state.restored(pc, &initial, link)?;
            if calls.len() >= MAX_EDGES {
                return Err(ModuleError::Limit);
            }
            let edge = CallEdge {
                caller: entry,
                pc,
                target: pc,
                retained_stack: 0,
                tail: true,
            };
            if !calls.contains(&edge) {
                calls.push(edge);
            }
            for outcome in analyze_function(
                pc, words, input, roots, discovered, calls, work, contract, hcalls, state, active,
                functions, link,
            )? {
                merge_return(&mut returns, outcome, entry)?;
            }
            continue;
        }
        if is_terminal(word) {
            continue;
        }
        let opcode = word & 0x7f;
        let rd = ((word >> 7) & 31) as usize;
        let rs1 = ((word >> 15) & 31) as usize;
        let rs2 = ((word >> 20) & 31) as usize;
        let f3 = (word >> 12) & 7;
        let imm = (word as i32) >> 20;
        let next = pc
            .checked_add(4)
            .ok_or(ModuleError::Target { pc, target: pc })?;
        match opcode {
            0x6f | 0x67 => {
                if !matches!(rd, 0 | 1 | 5) {
                    return Err(ModuleError::UnsupportedLinkRegister { pc });
                }
                if opcode == 0x67 && rd == 0 && imm == 0 && rs1 == link {
                    // A return encoding cannot become a local jump merely
                    // because its dynamic return token was destroyed.
                    if link == 5 {
                        // An LLVM t0 shared prologue can allocate its caller's frame. Return the precise SP and
                        // stack slots in the outcome. The caller must restore the state required for an ordinary ra
                        // return. Never release preexisting caller frames. Tail calls still require strict
                        // restoration.
                        if state.sp(pc)? > initial.sp(pc)?
                            || state.registers[link] != initial.registers[link]
                        {
                            return Err(ModuleError::Return { pc });
                        }
                    } else {
                        state.restored(pc, &initial, link)?;
                    }
                    work.edge(AnalysisEdgeKind::ReturnToContext, Some(pc), None)?;
                    merge_return(&mut returns, state, entry)?;
                    continue;
                }
                let targets = if opcode == 0x6f {
                    vec![
                        pc.checked_add_signed(direct_offset(word).unwrap())
                            .ok_or(ModuleError::Target { pc, target: pc })?,
                    ]
                } else {
                    state.registers[rs1]
                        .offset(imm)
                        .numbers()
                        .ok_or(ModuleError::UnknownTarget { pc })?
                        .into_iter()
                        .map(|n| n & !1)
                        .collect()
                };
                for target in targets {
                    if let Some(helper) = work.helpers.iter().find(|h| h.entry == target).cloned() {
                        leaf = false;
                        // Only ordinary indirect ABI calls may cross the member
                        // boundary. Direct edges still fail the module scan.
                        if opcode != 0x67 || rd != 1 || state.sp(pc)? % 16 != 0 {
                            return Err(ModuleError::UnsupportedLinkRegister { pc });
                        }
                        if [
                            crate::suite::stable_v1::context::object_services::GATE_OFFSET,
                            crate::suite::stable_v1::context::object_services::TYPED_GATE_OFFSET,
                        ]
                        .into_iter()
                        .any(|offset| {
                            helper.entry
                                == crate::suite::stable_v1::layout::POOL_KERNEL_BASE + offset
                        }) {
                            let imports = state.registers[10]
                                .numbers()
                                .ok_or(ModuleError::UnknownTarget { pc })?;
                            if imports.iter().any(|id| *id == 0 || *id > 16) {
                                return Err(ModuleError::UnknownTarget { pc });
                            }
                            work.required_services.extend(imports);
                        }
                        let mut outcome = state.clone();
                        apply_helper_effect(&mut outcome, &helper, contract, pc)?;
                        work.edge(AnalysisEdgeKind::HelperSummary, Some(pc), Some(target))?;
                        work.edge(AnalysisEdgeKind::Continuation, Some(pc), Some(next))?;
                        let edge = CallEdge {
                            caller: entry,
                            pc,
                            target,
                            retained_stack: (base - state.sp(pc)?) as u32,
                            tail: false,
                        };
                        if !calls.contains(&edge) {
                            if calls.len() >= MAX_EDGES {
                                return Err(ModuleError::Limit);
                            }
                            calls.push(edge);
                        }
                        if !functions.iter().any(|f| f.entry == target) {
                            if functions.len() >= MAX_FUNCTIONS {
                                return Err(ModuleError::Limit);
                            }
                            functions.push(FunctionProof {
                                entry: target,
                                local_stack: helper.peak,
                                peak_stack: helper.peak,
                            });
                        }
                        work.helper_hcalls.extend(helper.hcalls.iter().copied());
                        outcome.registers[1] = Value::number(next);
                        enqueue(None, next, outcome, &mut states, &mut queue, work)?;
                        continue;
                    }
                    if target % 4 != 0 || words.get(&target).is_none_or(|w| *w == 0) {
                        return Err(ModuleError::Target { pc, target });
                    }
                    let tail = rd == 0 && roots.contains(&target);
                    if rd != 0 || tail {
                        leaf = false;
                        work.edge(AnalysisEdgeKind::Call, Some(pc), Some(target))?;
                        if words.get(&target).is_some_and(|w| is_terminal(*w)) {
                            return Err(ModuleError::Target { pc, target });
                        }
                        if tail {
                            state.restored(pc, &initial, link)?;
                        }
                        if state.sp(pc)? % 16 != 0 {
                            return Err(ModuleError::Stack { pc });
                        }
                        discovered.insert(target);
                        if discovered.len() > MAX_FUNCTIONS || calls.len() >= MAX_EDGES {
                            return Err(ModuleError::Limit);
                        }
                        let edge = CallEdge {
                            caller: entry,
                            pc,
                            target,
                            retained_stack: (base - state.sp(pc)?) as u32,
                            tail,
                        };
                        if !calls.contains(&edge) {
                            calls.push(edge);
                        }
                        work.contexts = work.contexts.checked_add(1).ok_or(ModuleError::Limit)?;
                        if work.contexts > MAX_STEPS as u32 {
                            return Err(ModuleError::Limit);
                        }
                        let context = work.contexts;
                        let mut callee = state.clone();
                        if !tail {
                            callee.registers[rd] = Value::atom(Atom::Return(context));
                            if rd == 1 {
                                for r in SAVED {
                                    callee.registers[r] =
                                        Value::atom(Atom::Saved(context, r as u8));
                                }
                            }
                        }
                        let outcomes = analyze_function(
                            target,
                            words,
                            input,
                            roots,
                            discovered,
                            calls,
                            work,
                            contract,
                            hcalls,
                            callee,
                            active,
                            functions,
                            if tail { link } else { rd },
                        )?;
                        for mut outcome in outcomes {
                            if tail {
                                merge_return(&mut returns, outcome, entry)?;
                            } else {
                                work.edge(AnalysisEdgeKind::Continuation, Some(pc), Some(next))?;
                                // Tokens represent the concrete caller values;
                                // substitute them in every escaped register/slot,
                                // not just in callee-saved register positions.
                                for value in outcome
                                    .registers
                                    .iter_mut()
                                    .chain(outcome.slots.values_mut())
                                {
                                    *value = substitute_return(value, context, next, &state);
                                }
                                enqueue(None, next, outcome, &mut states, &mut queue, work)?;
                            }
                        }
                    } else {
                        // LLVM soft arithmetic loops also use a forward exit
                        // test followed by an unconditional backward jump.
                        // They require the same sound loop invariant, rather
                        // than enumerating arbitrary input-dependent counts.
                        if target <= pc {
                            enqueue_unknown_backedge(
                                pc,
                                target,
                                state.clone(),
                                &mut states,
                                &mut queue,
                                work,
                            )?;
                        } else {
                            enqueue(
                                Some(pc),
                                target,
                                state.clone(),
                                &mut states,
                                &mut queue,
                                work,
                            )?;
                        }
                    }
                }
                continue;
            }
            0x63 => {
                let target = pc
                    .checked_add_signed(direct_offset(word).unwrap())
                    .ok_or(ModuleError::Target { pc, target: pc })?;
                let condition = branch_condition(&state.registers[rs1], &state.registers[rs2], f3);
                for taken in [true, false] {
                    if condition.is_some_and(|value| value != taken) {
                        continue;
                    }
                    let mut refined = state.clone();
                    if !refine_branch(&mut refined, rs1, rs2, f3, taken) {
                        continue;
                    }
                    // Retain capacity/scalar correlation for a bounded guard.
                    // Enumerate the complete small numeric set, never a sample.
                    let split = [(rs1, rs2), (rs2, rs1)]
                        .into_iter()
                        .find_map(|(reg, other)| {
                            let numbers = refined.registers[reg].numbers()?;
                            (numbers.len() > 1
                                && (matches!(state.registers[reg], Value::Unknown)
                                    || matches!(
                                        state.registers[other].singleton(),
                                        Some(Atom::Length(_))
                                    )))
                            .then_some((reg, numbers))
                        });
                    let destination = if taken { target } else { next };
                    let choices = split.as_ref().map_or(1, |(_, values)| values.len());
                    for index in 0..choices {
                        let mut disjunct = refined.clone();
                        if let Some((reg, values)) = &split {
                            disjunct.registers[*reg] = Value::number(values[index]);
                            if !refine_branch(&mut disjunct, rs1, rs2, f3, taken) {
                                continue;
                            }
                        }
                        if taken && condition.is_none() && target <= pc {
                            enqueue_unknown_backedge(
                                pc,
                                destination,
                                disjunct,
                                &mut states,
                                &mut queue,
                                work,
                            )?;
                        } else {
                            enqueue(
                                Some(pc),
                                destination,
                                disjunct,
                                &mut states,
                                &mut queue,
                                work,
                            )?;
                        }
                    }
                }
                continue;
            }
            0x37 => state.registers[rd] = Value::number(word & 0xfffff000),
            0x17 => state.registers[rd] = Value::number(pc.wrapping_add(word & 0xfffff000)),
            0x13 => {
                state.registers[rd] = if f3 == 0 {
                    state.registers[rs1].offset(imm)
                } else {
                    arithmetic(
                        &state.registers[rs1],
                        &Value::number(imm as u32),
                        f3,
                        word >> 25,
                        true,
                    )
                };
            }
            0x33 => {
                state.registers[rd] = arithmetic(
                    &state.registers[rs1],
                    &state.registers[rs2],
                    f3,
                    word >> 25,
                    false,
                )
            }
            0x03 => {
                let address = state.registers[rs1].offset(imm);
                state.registers[rd] = load(&state, &address, f3, input, contract, pc)?;
            }
            0x23 => {
                let offset = ((((word >> 25) << 5) | ((word >> 7) & 31)) as i32) << 20 >> 20;
                let address = state.registers[rs1].offset(offset);
                let width = 1i32 << f3;
                if work.kernel_store(&address, width as u32) {
                    // Selected writable PT_LOAD is disjoint from module
                    // stack/immutable bytes. Never remember its contents as
                    // constant target or global-state invariant evidence.
                } else if let Some(Atom::External { region, offset }) = address.singleton() {
                    let descriptor = contract
                        .and_then(|c| c.regions.get(region as usize))
                        .ok_or(ModuleError::UnsupportedMemory { pc })?;
                    if !descriptor.writable
                        || offset < 0
                        || offset
                            .checked_add(width)
                            .is_none_or(|end| end as u32 > state.minimum[region as usize])
                    {
                        return Err(ModuleError::UnsupportedMemory { pc });
                    }
                    // The entry premise proves disjointness from every saved
                    // stack slot. No external contents become code provenance.
                } else {
                    let Some(Atom::Stack(at)) = address.singleton() else {
                        // An unknown alias could overwrite RA or the target. Invalidate the stack fact before
                        // continuing.
                        return Err(ModuleError::UnsupportedMemory { pc });
                    };
                    if at < state.sp(pc)?
                        || at.checked_add(width).is_none_or(|end| end > 0)
                        || at % width != 0
                    {
                        return Err(ModuleError::Stack { pc });
                    }
                    state
                        .slots
                        .retain(|start, _| *start + 4 <= at || *start >= at + width);
                    state
                        .bytes
                        .retain(|start, _| *start < at || *start >= at + width);
                    if let Some(Atom::Number(value)) = state.registers[rs2].singleton() {
                        for (index, byte) in
                            value.to_le_bytes().iter().enumerate().take(width as usize)
                        {
                            state.bytes.insert(at + index as i32, *byte);
                        }
                    }
                    if width == 4 {
                        state.slots.insert(at, state.registers[rs2].clone());
                    }
                }
            }
            0x73 => {
                leaf = false;
                let ids = state.registers[17]
                    .numbers()
                    .ok_or(ModuleError::UnsupportedEcall { pc })?;
                // Model each ID in a bounded service union. Reject any unproved member. Terminating branches
                // contribute no successor. Conservatively merge memory invalidation and registers from returning
                // branches.
                let mut continuation: Option<State> = None;
                for id in ids {
                    let mut alternative = state.clone();
                    alternative.registers[17] = Value::number(id);
                    if apply_host_call(&mut alternative, id, pc, contract, work, hcalls)? {
                        if let Some(joined) = &mut continuation {
                            joined.join(&alternative, pc)?;
                        } else {
                            continuation = Some(alternative);
                        }
                    }
                }
                let Some(continuation) = continuation else {
                    continue;
                };
                state = continuation;
            }
            0x0f => {}
            _ => {
                return Err(ModuleError::Code(
                    rv32_verify::VerificationError::Instruction { pc, word },
                ));
            }
        }
        state.registers[0] = Value::number(0);
        let sp = state.sp(pc)?;
        // After a frame is released, its former slots cannot prove facts about a new allocation.
        state.slots.retain(|offset, _| *offset >= sp);
        state.bytes.retain(|offset, _| *offset >= sp);
        if sp > base {
            return Err(ModuleError::Stack { pc });
        }
        peak = peak.max((base - sp) as u32);
        enqueue(Some(pc), next, state, &mut states, &mut queue, work)?;
    }
    active.pop();
    work.current = active.last().copied().unwrap_or(entry);
    if let Some(proof) = functions.iter_mut().find(|proof| proof.entry == entry) {
        proof.local_stack = proof.local_stack.max(peak);
    } else {
        if functions.len() >= MAX_FUNCTIONS {
            return Err(ModuleError::Limit);
        }
        functions.push(FunctionProof {
            entry,
            local_stack: peak,
            peak_stack: peak,
        });
    }
    // A call site consumes a sound return summary, not the Cartesian product
    // of every callee exit with every subsequent caller branch. Intersection
    // of byte/slot/capacity facts is essential: one destructive exit suffices
    // to invalidate the caller's saved return/target provenance.
    let result: Vec<_> = returns.into_iter().collect();
    work.remember_function(entry, link, &initial, &result, peak, leaf);
    let released = states.len() + FRAME_STATE_UNITS;
    let queued = queue.len();
    drop(queue);
    work.queued_ids -= queued;
    drop(states);
    drop(initial);
    // The single result now occupies the caller's reserved outcome unit;
    // roots discard it before the next root/pass starts. Parent state storage
    // remains charged throughout the recursive analysis.
    work.live_state_units -= released;
    Ok(result)
}

fn apply_helper_effect(
    state: &mut State,
    helper: &HelperSummary,
    contract: Option<EntryContract<'_>>,
    pc: u32,
) -> Result<(), ModuleError> {
    // The proof's external output does not alias its newly allocated frames.
    // Discharge this at each call, then forget *all* possibly written caller
    // bytes, including partial-word intersections with saved RA/target slots.
    let width = if let Some(register) = helper.capacity {
        let capacities = state.registers[register]
            .numbers()
            .ok_or(ModuleError::UnsupportedMemory { pc })?;
        if capacities.iter().any(|capacity| *capacity > helper.bytes) {
            return Err(ModuleError::UnsupportedMemory { pc });
        }
        capacities.into_iter().max().unwrap_or(0)
    } else {
        helper.bytes
    };
    match state.registers[helper.output].singleton() {
        Some(Atom::Number(0)) if width == 0 => {}
        Some(Atom::Stack(at))
            if at >= state.sp(pc)? && at.checked_add(width as i32).is_some_and(|end| end <= 0) =>
        {
            let end = at + width as i32;
            if width != 0 {
                state
                    .slots
                    .retain(|start, _| *start + 4 <= at || *start >= end);
                state.bytes.retain(|start, _| *start < at || *start >= end);
            }
        }
        Some(Atom::External { region, offset }) => {
            if !contract
                .and_then(|c| c.regions.get(region as usize))
                .is_some_and(|r| r.writable)
                || offset < 0
                || offset
                    .checked_add(width as i32)
                    .is_none_or(|end| end as u32 > state.minimum[region as usize])
            {
                return Err(ModuleError::UnsupportedMemory { pc });
            }
        }
        _ => return Err(ModuleError::UnsupportedMemory { pc }),
    }
    // The closure proves standard ABI restoration. Caller-saved values are
    // not an ABI promise, even if this particular helper seems to retain them.
    for r in [1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31] {
        state.registers[r] = Value::Unknown;
    }
    Ok(())
}

fn merge_return(summary: &mut Option<State>, state: State, entry: u32) -> Result<(), ModuleError> {
    if let Some(summary) = summary {
        summary.join(&state, entry)?;
    } else {
        *summary = Some(state);
    }
    Ok(())
}

fn branch_condition(a: &Value, b: &Value, kind: u32) -> Option<bool> {
    let (a, b) = (a.singleton()?, b.singleton()?);
    match (a, b) {
        (Atom::Number(a), Atom::Number(b)) => Some(match kind {
            0 => a == b,
            1 => a != b,
            4 => (a as i32) < (b as i32),
            5 => (a as i32) >= (b as i32),
            6 => a < b,
            7 => a >= b,
            _ => return None,
        }),
        (Atom::Stack(a), Atom::Stack(b)) if kind <= 1 => Some((a == b) == (kind == 0)),
        (
            Atom::External {
                region: a,
                offset: x,
            },
            Atom::External {
                region: b,
                offset: y,
            },
        ) if a == b && kind <= 1 => Some((x == y) == (kind == 0)),
        _ => None,
    }
}

fn substitute_return(value: &Value, context: u32, next: u32, caller: &State) -> Value {
    let Value::Set(atoms) = value else {
        return value.clone();
    };
    let mut result: Option<Value> = None;
    for atom in atoms {
        let item = match *atom {
            Atom::Return(id) if id == context => Value::number(next),
            Atom::Saved(id, r) if id == context => caller.registers[r as usize].clone(),
            other => Value::atom(other),
        };
        result = Some(result.map_or(item.clone(), |old| old.join(&item)));
    }
    result.unwrap_or(Value::Unknown)
}

fn apply_host_call(
    state: &mut State,
    id: u32,
    pc: u32,
    contract: Option<EntryContract<'_>>,
    work: &Work,
    hcalls: &mut BTreeSet<u32>,
) -> Result<bool, ModuleError> {
    // handle_kernel_ecall: absent diagnostic capture handlers,
    // non-HCALL IDs either Halt (93/94) or KernelFault. Never
    // apply this to USER KCALLs or ordinary module analysis.
    if work.kernel && work.production_kernel_host && stable_v1_non_hcall(id) {
        return Ok(false);
    }
    // Assigned-but-disabled services are not statically terminal.
    if contract.is_some_and(|c| c.stable_v1_host) && stable_v1_unassigned(id) {
        return Ok(false);
    }
    // All three audited services first validate a nonempty kernel-only output. Failure terminates before invoking
    // the handler or writing output. Special services such as CONTEXT require separate analysis.
    if stable_function_kernel_output_service(id)
        && function_user_pointer(&state, &state.registers[12], contract, false)
        && unsigned_bounds(&state, 13).0 > 0
    {
        return Ok(false);
    }
    let observe_width = if work.kernel && work.production_kernel_host {
        stable_effect_observe(id)
    } else {
        None
    };
    if (id != HOST_SHA256 && observe_width.is_none())
        || !contract.is_some_and(|c| c.host_hcalls.contains(&id))
    {
        return Err(ModuleError::UnsupportedEcall { pc });
    }
    // call_gate::SynchronousHcallState restores all GPRs except
    // a0/a1. ecall::sha256_with_output executes on the host, writes
    // exactly 32 guest bytes at a2, and never executes guest code.
    // Thus additional *guest* stack is zero for this audited
    // service, not a default assumption for guest helpers.
    let width = if let Some(maximum) = observe_width {
        // default_hcall_effect_observe validates count <= the
        // frozen limit and output_len <= a3 before any write.
        // Failure writes nothing; success writes at most this
        // many bytes. Mutable Kernel object_count is NOT assumed
        // to satisfy the limit. An unknown count may fail.
        state.registers[13]
            .numbers()
            .and_then(|v| v.into_iter().max())
            .map_or(maximum, |capacity| capacity.min(maximum))
    } else {
        // Canonical SHA256 rejects capacity < 32 before writing
        // any output. Buffer validation may reject even earlier,
        // also without writing. For a joined set, retain the full
        // success effect if any alternative can hold the digest.
        // Treat unknown capacity as potentially allowing a 32-byte write. The output address still needs proof. A
        // capacity check can only reduce the write width.
        if unsigned_bounds(&state, 13).1 >= 32 {
            32
        } else {
            0
        }
    } as i32;
    match state.registers[12].singleton() {
        _ if width == 0 => {}
        _ if observe_width.is_none()
            && function_user_pointer(&state, &state.registers[12], contract, true) =>
        {
            // The pointer already lies in a nonempty USER output region. The host validates the full capacity and
            // writes only within that authorized region on success. Out-of-range, overlapping or short buffers
            // receive no write. No kernel-only fast path can treat the pointer as a module stack address.
        }
        Some(Atom::Stack(at))
            if at >= state.sp(pc)? && at.checked_add(width).is_some_and(|end| end <= 0) =>
        {
            state
                .slots
                .retain(|start, _| *start + 4 <= at || *start >= at + width);
            state
                .bytes
                .retain(|start, _| *start < at || *start >= at + width);
        }
        Some(Atom::External { region, offset }) => {
            let descriptor = contract
                .and_then(|c| c.regions.get(region as usize))
                .ok_or(ModuleError::UnsupportedMemory { pc })?;
            if !descriptor.writable
                || offset < 0
                || offset
                    .checked_add(width)
                    .is_none_or(|end| end as u32 > state.minimum[region as usize])
            {
                return Err(ModuleError::UnsupportedMemory { pc });
            }
        }
        Some(Atom::Number(address))
            if observe_width.is_some()
                && address.checked_add(width as u32).is_some_and(|end| {
                    work.kernel_writable.iter().any(|region| {
                        address >= region.address && end <= region.address + region.memory_size
                    })
                }) => {}
        _ => return Err(ModuleError::UnsupportedMemory { pc }),
    }
    state.registers[10] = Value::Unknown;
    state.registers[11] = if observe_width.is_some() {
        Value::Set((0..=width as u32).map(Atom::Number).collect())
    } else {
        Value::Unknown
    };
    hcalls.insert(id);
    Ok(true)
}

fn function_user_pointer(
    state: &State,
    pointer: &Value,
    contract: Option<EntryContract<'_>>,
    output_only: bool,
) -> bool {
    if !contract.is_some_and(|c| c.function_user_buffers) {
        return false;
    }
    matches!(pointer.singleton(), Some(Atom::External { region, offset })
        if region < 2 && (!output_only || region == 1)
            && offset >= 0 && (offset as u32) < state.minimum[region as usize])
}

fn stable_function_kernel_output_service(id: u32) -> bool {
    #[cfg(feature = "stable-v1")]
    {
        use crate::suite::stable_v1::hcall::{
            HCALL_EFFECT_STAGE, HCALL_MEMORY_BATCH, HCALL_STATE_IMPORT_TX,
        };
        matches!(
            id,
            HCALL_EFFECT_STAGE | HCALL_MEMORY_BATCH | HCALL_STATE_IMPORT_TX
        )
    }
    #[cfg(not(feature = "stable-v1"))]
    {
        let _ = id;
        false
    }
}

fn stable_v1_unassigned(id: u32) -> bool {
    #[cfg(feature = "stable-v1")]
    {
        id & crate::suite::stable_v1::call_id::HCALL_BIT != 0
            && !crate::suite::stable_v1::hcall::is_assigned_hcall(id)
    }
    #[cfg(not(feature = "stable-v1"))]
    {
        let _ = id;
        false
    }
}

fn stable_v1_non_hcall(id: u32) -> bool {
    #[cfg(feature = "stable-v1")]
    {
        id & crate::suite::stable_v1::call_id::HCALL_BIT == 0
    }
    #[cfg(not(feature = "stable-v1"))]
    {
        let _ = id;
        false
    }
}

fn stable_effect_observe(id: u32) -> Option<u32> {
    #[cfg(feature = "stable-v1")]
    {
        use crate::suite::stable_v1::{
            hcall::HCALL_EFFECT_OBSERVE, ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1,
        };
        (id == HCALL_EFFECT_OBSERVE).then_some(EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8))
    }
    #[cfg(not(feature = "stable-v1"))]
    {
        let _ = id;
        None
    }
}

fn unsigned_bounds(state: &State, register: usize) -> (u32, u32) {
    let value = &state.registers[register];
    if let Some(Atom::Length(region)) = value.singleton() {
        (
            state.minimum[region as usize],
            state.maximum[region as usize],
        )
    } else if let Some(numbers) = value.numbers() {
        (
            numbers.iter().copied().min().unwrap_or(1),
            numbers.iter().copied().max().unwrap_or(0),
        )
    } else {
        (0, u32::MAX)
    }
}

fn constrain_unsigned(state: &mut State, register: usize, lower: u32, upper: u32) -> bool {
    if lower > upper {
        return false;
    }
    let value = &mut state.registers[register];
    if let Some(Atom::Length(region)) = value.singleton() {
        let region = region as usize;
        state.minimum[region] = state.minimum[region].max(lower);
        state.maximum[region] = state.maximum[region].min(upper);
        return state.minimum[region] <= state.maximum[region];
    }
    if let Some(numbers) = value.numbers() {
        let values: Vec<_> = numbers
            .into_iter()
            .filter(|n| *n >= lower && *n <= upper)
            .map(Atom::Number)
            .collect();
        if values.is_empty() {
            return false;
        }
        *value = Value::Set(values);
    } else if *value == Value::Unknown && upper - lower < MAX_VALUES as u32 {
        *value = Value::Set((lower..=upper).map(Atom::Number).collect());
    }
    true
}

fn refine_branch(state: &mut State, lhs: usize, rhs: usize, kind: u32, taken: bool) -> bool {
    let a = state.registers[lhs].clone();
    let b = state.registers[rhs].clone();
    let equal = if kind == 0 {
        taken
    } else if kind == 1 {
        !taken
    } else {
        false
    };
    for (value, other) in [(&a, &b), (&b, &a)] {
        if let Some(Atom::Number(n)) = other.singleton() {
            if let Some(Atom::Length(region)) = value.singleton() {
                let lower = if (kind == 0 || kind == 1) && equal {
                    n
                } else if (kind == 0 || kind == 1) && n == 0 {
                    1
                } else {
                    0
                };
                state.minimum[region as usize] = state.minimum[region as usize].max(lower);
            }
            if n == 0 && (kind == 0 || kind == 1) {
                if let Value::Condition {
                    when_true,
                    when_false,
                } = value
                {
                    let mask = if equal { *when_false } else { *when_true };
                    for index in 0..8 {
                        if mask & (1 << index) != 0 {
                            state.minimum[index] = state.minimum[index].max(1);
                        }
                    }
                }
            }
        }
    }
    // Unsigned range guards: a length on the proven >= side supplies a lower
    // bound. Signed comparisons cannot establish this unsigned capacity fact.
    if kind == 6 || kind == 7 {
        let less = if kind == 6 { taken } else { !taken };
        match (a.singleton(), b.singleton()) {
            (Some(Atom::Length(region)), Some(Atom::Number(n))) if !less => {
                state.minimum[region as usize] = state.minimum[region as usize].max(n);
            }
            (Some(Atom::Number(n)), Some(Atom::Length(region))) if less && n < u32::MAX => {
                state.minimum[region as usize] = state.minimum[region as usize].max(n + 1);
            }
            _ => {}
        }
        let (left, right, strict) = if less {
            (lhs, rhs, true)
        } else {
            (rhs, lhs, false)
        };
        let (left_lower, _) = unsigned_bounds(state, left);
        let (_, right_upper) = unsigned_bounds(state, right);
        let Some(upper) = right_upper.checked_sub(u32::from(strict)) else {
            return false;
        };
        let Some(lower) = left_lower.checked_add(u32::from(strict)) else {
            return false;
        };
        if !constrain_unsigned(state, left, 0, upper)
            || !constrain_unsigned(state, right, lower, u32::MAX)
        {
            return false;
        }
    }
    if (kind == 0 || kind == 1) && equal {
        let (al, ah) = unsigned_bounds(state, lhs);
        let (bl, bh) = unsigned_bounds(state, rhs);
        if !constrain_unsigned(state, lhs, al.max(bl), ah.min(bh))
            || !constrain_unsigned(state, rhs, al.max(bl), ah.min(bh))
        {
            return false;
        }
    } else if kind == 0 || kind == 1 {
        for (reg, other) in [(lhs, rhs), (rhs, lhs)] {
            if let Some(Atom::Number(number)) = state.registers[other].singleton() {
                if let Some(Atom::Length(region)) = state.registers[reg].singleton() {
                    let region = region as usize;
                    let (lower, upper) = (state.minimum[region], state.maximum[region]);
                    if lower > upper || (lower == upper && lower == number) {
                        return false;
                    }
                    // Excluding an interval endpoint tightens its hull. An
                    // interior exclusion cannot be represented by one interval
                    // and must not discard either side. This also recognizes
                    // LLVM's >= n followed by != n capacity-guard sequence.
                    if number == lower {
                        state.minimum[region] = lower + 1; // lower < upper
                    } else if number == upper {
                        state.maximum[region] = upper - 1; // lower < upper
                    }
                }
                if let Some(values) = state.registers[reg].numbers() {
                    let values: Vec<_> = values
                        .into_iter()
                        .filter(|n| *n != number)
                        .map(Atom::Number)
                        .collect();
                    if values.is_empty() {
                        return false;
                    }
                    state.registers[reg] = Value::Set(values);
                }
            }
        }
    }
    true
}

fn boolean_facts(value: &Value) -> Option<(u8, u8)> {
    match value {
        Value::Condition {
            when_true,
            when_false,
        } => Some((*when_true, *when_false)),
        _ => None,
    }
}

fn arithmetic(a: &Value, b: &Value, f3: u32, f7: u32, immediate: bool) -> Value {
    if f3 == 3 && (immediate || f7 == 0) {
        if b.singleton() == Some(Atom::Number(1)) && a.numbers().is_none() {
            let when_false = match a.singleton() {
                Some(Atom::Length(region)) => 1 << region,
                _ => 0,
            };
            return Value::Condition {
                when_true: 0,
                when_false,
            };
        }
        if a.singleton() == Some(Atom::Number(0)) && b.numbers().is_none() {
            let when_true = match b.singleton() {
                Some(Atom::Length(region)) => 1 << region,
                _ => 0,
            };
            return Value::Condition {
                when_true,
                when_false: 0,
            };
        }
    }
    if immediate || f7 == 0 {
        if let (Some((at, af)), Some((bt, bf))) = (boolean_facts(a), boolean_facts(b)) {
            if f3 == 6 {
                return Value::Condition {
                    when_true: at & bt,
                    when_false: af | bf,
                };
            }
            if f3 == 7 {
                return Value::Condition {
                    when_true: at | bt,
                    when_false: af & bf,
                };
            }
        }
        if f3 == 4 && b.singleton() == Some(Atom::Number(1)) {
            if let Some((when_false, when_true)) = boolean_facts(a) {
                return Value::Condition {
                    when_true,
                    when_false,
                };
            }
        }
    }
    // Masking an unknown input with a small mask yields a complete finite set suitable for indexing a bounded
    // read-only table.
    if f3 == 7 && (immediate || f7 == 0) && matches!(a, Value::Unknown) {
        if let Some(Atom::Number(mask)) = b.singleton() {
            if mask < MAX_VALUES as u32 {
                return Value::Set(
                    (0..=mask)
                        .filter(|n| n & !mask == 0)
                        .map(Atom::Number)
                        .collect(),
                );
            }
        }
    }
    if f3 == 0 && f7 == 0 && !immediate {
        if let Some(Atom::Number(n)) = b.singleton() {
            return a.offset(n as i32);
        }
        if let Some(Atom::Number(n)) = a.singleton() {
            return b.offset(n as i32);
        }
    }
    let (Some(a), Some(b)) = (a.numbers(), b.numbers()) else {
        return Value::Unknown;
    };
    let mut result = BTreeSet::new();
    for a in a {
        for &b in &b {
            let n = if !immediate && f7 == 1 {
                match f3 {
                    0 => a.wrapping_mul(b),
                    1 => (((a as i32 as i64) * (b as i32 as i64)) >> 32) as u32,
                    2 => (((a as i32 as i64) * (b as i64)) >> 32) as u32,
                    3 => (((a as u64) * (b as u64)) >> 32) as u32,
                    4 => {
                        if b == 0 {
                            u32::MAX
                        } else {
                            (a as i32).wrapping_div(b as i32) as u32
                        }
                    }
                    5 => {
                        if b == 0 {
                            u32::MAX
                        } else {
                            a / b
                        }
                    }
                    6 => {
                        if b == 0 {
                            a
                        } else {
                            (a as i32).wrapping_rem(b as i32) as u32
                        }
                    }
                    _ => {
                        if b == 0 {
                            a
                        } else {
                            a % b
                        }
                    }
                }
            } else {
                match f3 {
                    0 => {
                        if !immediate && f7 == 0x20 {
                            a.wrapping_sub(b)
                        } else {
                            a.wrapping_add(b)
                        }
                    }
                    1 => a.wrapping_shl(b & 31),
                    2 => u32::from((a as i32) < (b as i32)),
                    3 => u32::from(a < b),
                    4 => a ^ b,
                    5 => {
                        if f7 == 0x20 {
                            ((a as i32) >> (b & 31)) as u32
                        } else {
                            a >> (b & 31)
                        }
                    }
                    6 => a | b,
                    _ => a & b,
                }
            };
            result.insert(Atom::Number(n));
            if result.len() > MAX_VALUES {
                return Value::Unknown;
            }
        }
    }
    Value::Set(result.into_iter().collect())
}

fn load(
    state: &State,
    address: &Value,
    f3: u32,
    input: &ModuleInput<'_>,
    contract: Option<EntryContract<'_>>,
    pc: u32,
) -> Result<Value, ModuleError> {
    let width = match f3 {
        0 | 4 => 1,
        1 | 5 => 2,
        _ => 4,
    };
    if let Some(Atom::Stack(at)) = address.singleton() {
        if at < state.sp(pc)?
            || at.checked_add(width as i32).is_none_or(|end| end > 0)
            || at % width as i32 != 0
        {
            return Err(ModuleError::Stack { pc });
        }
        if width == 4 {
            if let Some(value) = state.slots.get(&at) {
                return Ok(value.clone());
            }
        }
        let mut bytes = [0; 4];
        for index in 0..width {
            let Some(byte) = state.bytes.get(&(at + index as i32)) else {
                return Ok(Value::Unknown);
            };
            bytes[index as usize] = *byte;
        }
        return Ok(decode_load(bytes, f3));
    }
    if let Some(Atom::External { region, offset }) = address.singleton() {
        if offset < 0 {
            return Ok(Value::Unknown);
        }
        let bytes = contract.and_then(|c| {
            c.constants.iter().find_map(|constant| {
                if constant.region != region {
                    return None;
                }
                let start = (offset as u32).checked_sub(constant.offset)? as usize;
                constant
                    .bytes
                    .get(start..start.checked_add(width as usize)?)
            })
        });
        if let Some(bytes) = bytes {
            let mut data = [0; 4];
            data[..bytes.len()].copy_from_slice(bytes);
            return Ok(decode_load(data, f3));
        }
        return Ok(Value::Unknown);
    }
    let Some(addresses) = address.numbers() else {
        return Ok(Value::Unknown);
    };
    let mut result: Option<Value> = None;
    for address in addresses {
        if address % width != 0 {
            return Err(ModuleError::UnsupportedMemory { pc });
        }
        let bytes = input.readonly.iter().find_map(|r| {
            let offset = address.checked_sub(r.address)? as usize;
            r.bytes.get(offset..offset.checked_add(width as usize)?)
        });
        let Some(bytes) = bytes else {
            return Ok(Value::Unknown);
        };
        let mut data = [0; 4];
        data[..bytes.len()].copy_from_slice(bytes);
        let n = match f3 {
            0 => (data[0] as i8 as i32) as u32,
            1 => (u16::from_le_bytes([data[0], data[1]]) as i16 as i32) as u32,
            _ => u32::from_le_bytes(data),
        };
        let value = Value::number(n);
        result = Some(match result {
            None => value,
            Some(old) => old.join(&value),
        });
    }
    Ok(result.unwrap_or(Value::Unknown))
}

fn decode_load(bytes: [u8; 4], f3: u32) -> Value {
    Value::number(match f3 {
        0 => (bytes[0] as i8 as i32) as u32,
        1 => (u16::from_le_bytes([bytes[0], bytes[1]]) as i16 as i32) as u32,
        _ => u32::from_le_bytes(bytes),
    })
}

fn finish_graph(
    functions: &mut [FunctionProof],
    calls: &[CallEdge],
    budget: u32,
) -> Result<(), ModuleError> {
    let ids: BTreeMap<_, _> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.entry, i))
        .collect();
    let n = functions.len();
    let mut graph = vec![Vec::new(); n];
    let mut reverse = vec![Vec::new(); n];
    for edge in calls {
        let a = ids[&edge.caller];
        let b = ids[&edge.target];
        graph[a].push(b);
        reverse[b].push(a);
    }
    // Use iterative Kosaraju traversal to keep long untrusted call chains off the host stack.
    let mut seen = vec![false; n];
    let mut order = Vec::new();
    for root in 0..n {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut dfs = vec![(root, 0)];
        while let Some((node, next)) = dfs.last_mut() {
            if *next < graph[*node].len() {
                let child = graph[*node][*next];
                *next += 1;
                if !seen[child] {
                    seen[child] = true;
                    dfs.push((child, 0));
                }
            } else {
                let (node, _) = dfs.pop().unwrap();
                order.push(node);
            }
        }
    }
    seen.fill(false);
    for &root in order.iter().rev() {
        if seen[root] {
            continue;
        }
        let mut component = Vec::new();
        let mut todo = vec![root];
        seen[root] = true;
        while let Some(node) = todo.pop() {
            component.push(node);
            for &parent in &reverse[node] {
                if !seen[parent] {
                    seen[parent] = true;
                    todo.push(parent);
                }
            }
        }
        if component.len() > 1 || graph[root].contains(&root) {
            return Err(ModuleError::Recursion {
                entry: functions[root].entry,
            });
        }
    }
    // DFS finish order places callees before callers. Each call site retains its own live frame depth.
    for node in order {
        let mut peak = functions[node].local_stack;
        for edge in calls.iter().filter(|e| e.caller == functions[node].entry) {
            peak = peak.max(
                edge.retained_stack
                    .checked_add(functions[ids[&edge.target]].peak_stack)
                    .ok_or(ModuleError::Limit)?,
            );
        }
        functions[node].peak_stack = peak;
        if peak > budget || peak > MAX_STACK {
            return Err(ModuleError::Budget {
                entry: functions[node].entry,
                required: peak,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
