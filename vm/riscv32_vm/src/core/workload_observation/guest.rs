//! Executed Kernel instruction bodies, classified by same-build ELF symbols.
//! Counts are exclusive PC ranges, not inclusive call trees, retired instructions,
//! cycles, or inferred wall time. Inlined callees belong to their emitted caller.
pub(crate) mod caller;
mod families;
pub mod lookup;

use super::super::workload_stage::ExecutionIdentity;
use std::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    rc::Rc,
    sync::Arc,
};

const MAX_FUNCTIONS: usize = 4096;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolMetadata {
    pub id: u16,
    pub start: u32,
    pub end: u32,
    pub symbol: String,
}

pub const STAGES: [&str; 7] = [
    "startup",
    "profile",
    "directory",
    "enter",
    "user",
    "service",
    "return",
];
const ROOT_ANCHORS: [&str; 4] = [
    "minikernel::execution_profile::bind_for_transaction",
    "minikernel::boot::txplane::prepare_root_directories",
    "minikernel::boot::txplane::enter_root",
    "minikernel::hcall::effect::stage_root_success",
];

#[derive(Clone, Debug, Default)]
pub struct StageCount {
    pub steps: u64,
    pub entries: u64,
    pub loads: u64,
    pub stores: u64,
}

/// Root-transaction intervals, not function-inclusive call trees. All callees
/// inherit the current interval. In particular Profile includes the short
/// caller glue up to directory preparation, and final return begins only at
/// stage_root_success; earlier trap/KCALL dispatch is service work.
#[derive(Debug, Default)]
pub struct Lifecycle {
    pub phases: [StageCount; 7],
    pub anchors: Vec<(String, u32, u32)>,
    pub missing_anchors: Vec<&'static str>,
    pub error: Option<&'static str>,
    pub unclassified_steps_by_stage: [u64; 7],
    stage: usize,
    entered_user: bool,
}
#[derive(Clone, Debug)]
pub struct Region {
    pub start: u32,
    pub end: u32,
    pub symbol: String,
    pub family: &'static str,
    pub steps: u64,
    /// Symbol-entry PC hits, not reconstructed calls (tail calls may enter too).
    pub entries: u64,
    pub steps_by_stage: [u64; 7],
}

#[derive(Debug, Default)]
pub struct GuestObservation {
    pub lookup: lookup::LookupIntervals,
    pub regions: Vec<Region>,
    pub enabled: bool,
    pub unclassified_steps: u64,
    pub lifecycle: Lifecycle,
}

#[derive(PartialEq, Debug)]
struct Load {
    address: u32,
    memory_size: u32,
    flags: u32,
    bytes: Vec<u8>,
}
struct Image {
    #[cfg(feature = "transaction-breakdown")]
    slot_frames: Option<u32>,
    entry: u32,
    loads: Vec<Load>,
    regions: Vec<Region>,
    // Parallel to the canonical count regions. Aliases with different mechanism
    // ownership remain unknown even when count reporting selects one name.
    execution_families: Vec<Option<&'static str>>,
    symbols: Option<Vec<SymbolMetadata>>,
    caller_helpers: Vec<u16>,
}
thread_local! {
    static SYMBOLS: RefCell<Option<Arc<Image>>> = const { RefCell::new(None) };
}

/// Host-only measurement scope; never an environment override or guest ABI.
pub struct SymbolSession {
    image: Arc<Image>,
    _thread: PhantomData<Rc<()>>,
}
impl SymbolSession {
    /// Opt in to a bounded complete RX function registry for direct diagnostic
    /// timing. Generic symbols retain their unknown mechanism classification.
    pub fn start_with_symbol_timing(bytes: &[u8]) -> Result<Self, String> {
        Self::install(parse_image(bytes, true)?)
    }

    /// Copy metadata outside execution timing; IDs are stable ascending ranges
    /// in this frozen image. Legacy family-only sessions have no diagnostic IDs.
    pub fn symbols(&self) -> Vec<SymbolMetadata> {
        self.image.symbols.clone().unwrap_or_default()
    }

    /// Exact source-reviewed shared helpers eligible for verified-calls-v1.
    /// Copy outside the execution window; IDs stay those of the frozen registry.
    pub fn caller_context_helper_ids(&self) -> Vec<u16> {
        self.image.caller_helpers.clone()
    }

    pub fn start(bytes: &[u8]) -> Result<Self, String> {
        Self::install(parse(bytes)?)
    }

    fn install(image: Image) -> Result<Self, String> {
        let image = Arc::new(image);
        SYMBOLS.with_borrow_mut(|slot| {
            if slot.is_some() {
                return Err("nested guest-symbol session".into());
            }
            *slot = Some(Arc::clone(&image));
            Ok(Self {
                image,
                _thread: PhantomData,
            })
        })
    }
}
impl Drop for SymbolSession {
    fn drop(&mut self) {
        SYMBOLS.with_borrow_mut(|slot| *slot = None);
    }
}

/// Immutable same-build PC classification for direct execution timing. This is
/// independent of instruction counters: no count can become a time estimate.
#[derive(Default)]
pub(crate) struct ExecutionClassifier {
    image: Option<Arc<Image>>,
    symbol_timing: bool,
    cached: Cell<Option<(u32, u64, ExecutionIdentity)>>,
}

/// Independent debugger symbols. Binding checks every PT_LOAD against the executing
/// image, including data, before any address is used for diagnostic reads.
#[cfg(feature = "transaction-breakdown")]
#[derive(Clone)]
pub struct BreakdownSymbols(Arc<Image>);

#[cfg(feature = "transaction-breakdown")]
impl BreakdownSymbols {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        Ok(Self(Arc::new(parse_image(bytes, true)?)))
    }

    pub fn registry(&self) -> &[SymbolMetadata] {
        self.0.symbols.as_deref().unwrap_or_default()
    }

    pub(crate) fn bind(&self, kernel: &[u8]) -> Result<(ExecutionClassifier, Option<u32>), String> {
        if word(kernel, 24)? != self.0.entry || loads(kernel)? != self.0.loads {
            return Err(
                "breakdown symbols do not match executing Kernel PT_LOAD bytes/layout".into(),
            );
        }
        Ok((
            ExecutionClassifier {
                image: Some(self.0.clone()),
                symbol_timing: true,
                cached: Cell::default(),
            },
            self.0.slot_frames,
        ))
    }
}

impl ExecutionClassifier {
    pub(crate) fn configure_callers(&mut self, kernel: &[u8]) -> Result<(), String> {
        self.configure_context(kernel)?;
        if self.image.is_none() {
            return Err(
                "verified caller context requires a complete diagnostic symbol session".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn symbol(&self, pc: u32) -> Option<caller::Symbol> {
        let identity = self.identity(pc);
        let id = identity.symbol_id?;
        let image = self.image.as_ref()?;
        let symbol = image.symbols.as_ref()?.get(usize::from(id))?;
        Some(caller::Symbol {
            id,
            start: symbol.start,
            end: symbol.end,
            family: identity.family,
            helper: image.caller_helpers.binary_search(&id).is_ok(),
        })
    }

    /// A call/return edge must also execute the frozen instruction word. This
    /// is checked only on control edges, never inferred from a live ra value.
    pub(crate) fn instruction_matches(&self, pc: u32, instruction: u32) -> bool {
        self.image.as_ref().is_some_and(|image| {
            image.loads.iter().any(|load| {
                let Some(offset) = pc.checked_sub(load.address).map(|n| n as usize) else {
                    return false;
                };
                load.flags & 1 != 0
                    && load.bytes.get(offset..offset.saturating_add(4))
                        == Some(instruction.to_le_bytes().as_slice())
            })
        })
    }

    pub(crate) fn configure_context(&mut self, kernel: &[u8]) -> Result<(), String> {
        self.configure_mode(kernel, true)
    }

    pub(crate) fn configure(&mut self, kernel: &[u8]) -> Result<(), String> {
        self.configure_mode(kernel, false)
    }

    fn configure_mode(&mut self, kernel: &[u8], symbol_timing: bool) -> Result<(), String> {
        // A failed rebinding must not keep evidence from a previous Kernel.
        self.image = None;
        self.symbol_timing = false;
        self.cached.set(None);
        SYMBOLS.with_borrow(|slot| {
            if let Some(image) = slot {
                if symbol_timing && image.symbols.is_none() {
                    return Err(
                        "symbol timing requires a complete diagnostic symbol session".into(),
                    );
                }
                if word(kernel, 24)? != image.entry || loads(kernel)? != image.loads {
                    return Err(
                        "phase symbols do not match executing Kernel PT_LOAD bytes/layout".into(),
                    );
                }
                self.image = Some(Arc::clone(image));
                self.symbol_timing = symbol_timing;
            }
            Ok(())
        })
    }

    pub(crate) fn classify(&self, pc: u32) -> &'static str {
        self.identity(pc).family
    }

    pub(crate) fn identity(&self, pc: u32) -> ExecutionIdentity {
        if let Some((start, end, identity)) = self.cached.get() {
            if start <= pc && u64::from(pc) < end {
                return identity;
            }
        }
        let Some(image) = &self.image else {
            return ExecutionIdentity {
                family: "kernel.unclassified",
                symbol_id: None,
            };
        };
        if self.symbol_timing {
            let symbols = image
                .symbols
                .as_ref()
                .expect("bound diagnostic symbol registry");
            let index = symbols.partition_point(|symbol| symbol.start <= pc);
            let previous = index.checked_sub(1).and_then(|i| symbols.get(i));
            let (start, end, identity) =
                if let Some(symbol) = previous.filter(|symbol| pc < symbol.end) {
                    (
                        symbol.start,
                        u64::from(symbol.end),
                        ExecutionIdentity {
                            family: phase_family(family(&symbol.symbol)),
                            symbol_id: Some(symbol.id),
                        },
                    )
                } else {
                    (
                        previous.map_or(0, |symbol| symbol.end),
                        symbols
                            .get(index)
                            .map_or(u64::from(u32::MAX) + 1, |symbol| u64::from(symbol.start)),
                        ExecutionIdentity {
                            family: "kernel.unclassified",
                            symbol_id: None,
                        },
                    )
                };
            self.cached.set(Some((start, end, identity)));
            return identity;
        }
        let index = image.regions.partition_point(|r| r.start <= pc);
        let previous = index.checked_sub(1).and_then(|i| image.regions.get(i));
        let region = previous.filter(|r| pc < r.end);
        let identity = ExecutionIdentity {
            family: phase_family(region.and_then(|_| image.execution_families[index - 1])),
            symbol_id: None,
        };
        if let Some(region) = region {
            // A hot instruction in the same symbol needs no binary search.
            self.cached
                .set(Some((region.start, u64::from(region.end), identity)));
        } else {
            // Cache the exact immutable gap as unknown too. Never extend a
            // known family through padding, an unlisted function or PT_LOAD.
            let start = previous.map_or(0, |r| r.end);
            let end = image
                .regions
                .get(index)
                .map_or(u64::from(u32::MAX) + 1, |r| u64::from(r.start));
            self.cached.set(Some((start, end, identity)));
        }
        identity
    }
}

fn phase_family(family: Option<&str>) -> &'static str {
    match family {
        Some("entry") => "kernel.entry",
        Some("domain/frame") => "kernel.domain/frame",
        Some("auth") => "kernel.auth",
        Some("ipc/transport") => "kernel.ipc/transport",
        Some("copy/materialize") => "kernel.copy/materialize",
        Some("view/map") => "kernel.view/map",
        Some("effect") => "kernel.effect",
        Some("load") => "kernel.load",
        _ => "kernel.unclassified",
    }
}

impl GuestObservation {
    pub fn configure(&mut self, kernel: &[u8]) -> Result<(), String> {
        SYMBOLS.with_borrow(|slot| {
            if let Some(image) = slot {
                if word(kernel, 24)? != image.entry || loads(kernel)? != image.loads {
                    return Err(
                        "guest symbols do not match executing Kernel PT_LOAD bytes/layout".into(),
                    );
                }
                self.regions = image.regions.clone();
                self.enabled = true;
                self.unclassified_steps = 0;
                self.lifecycle = Lifecycle::default();
                for name in ROOT_ANCHORS {
                    if let Some(r) = self.regions.iter().find(|r| r.symbol == name) {
                        self.lifecycle.anchors.push((name.into(), r.start, r.end));
                    } else {
                        self.lifecycle.missing_anchors.push(name);
                    }
                }
                if !self.lifecycle.missing_anchors.is_empty() {
                    self.lifecycle.error = Some("required lifecycle anchor missing or inlined");
                }
                self.lifecycle.phases[0].entries = 1;
            }
            Ok(())
        })
    }

    pub(super) fn observe(&mut self, pc: u32, instruction: u32, user: bool) {
        if !self.enabled {
            return;
        }
        let lifecycle = &mut self.lifecycle;
        let mut stage = lifecycle.stage;
        if user {
            if stage == 6 {
                lifecycle
                    .error
                    .get_or_insert("USER resumed after final return anchor");
            }
            if !lifecycle.entered_user && stage != 3 {
                lifecycle
                    .error
                    .get_or_insert("first USER instruction did not follow root enter");
            }
            lifecycle.entered_user = true;
            stage = 4;
        } else if lifecycle.entered_user {
            if stage == 4 {
                stage = 5;
            }
            if lifecycle
                .anchors
                .iter()
                .any(|(name, start, _)| name == ROOT_ANCHORS[3] && *start == pc)
            {
                stage = 6;
            }
        } else {
            for (name, start, _) in &lifecycle.anchors {
                if *start == pc {
                    let next = match name.as_str() {
                        name if name == ROOT_ANCHORS[0] => Some(1),
                        name if name == ROOT_ANCHORS[1] => Some(2),
                        name if name == ROOT_ANCHORS[2] => Some(3),
                        _ => None,
                    };
                    if let Some(next) = next {
                        if next != stage + 1 {
                            lifecycle
                                .error
                                .get_or_insert("root lifecycle anchors out of order");
                        }
                        stage = next;
                    }
                }
            }
        }
        if stage != lifecycle.stage {
            lifecycle.phases[stage].entries += 1;
            lifecycle.stage = stage;
        }
        let count = &mut lifecycle.phases[stage];
        count.steps += 1;
        match instruction & 0x7f {
            0x03 => count.loads += 1,
            0x23 => count.stores += 1,
            _ => {}
        }
        if user {
            return;
        }
        let index = self.regions.partition_point(|r| r.start <= pc);
        if let Some(r) = index.checked_sub(1).and_then(|i| self.regions.get_mut(i)) {
            if pc < r.end {
                r.steps += 1;
                r.entries += u64::from(pc == r.start);
                r.steps_by_stage[stage] += 1;
                return;
            }
        }
        self.unclassified_steps += 1;
        lifecycle.unclassified_steps_by_stage[stage] += 1;
    }
}

// Deliberately narrow, versioned source namespaces. No substring/PC guessing.
fn family(name: &str) -> Option<&'static str> {
    if let Some(family) = families::reviewed_family(name) {
        return Some(family);
    }
    // Exact frozen functions for trap/parameter-boundary decoding and checks.
    // Inherent-method type delimiters do not justify widening a namespace.
    match name {
        "<minikernel::softtrap::trap::SoftTrapView>::capture"
        | "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiRecordV1>::from_le_bytes"
        | "txplane_abi::protocol::stable_v1::records::entry_abi::validate_entry_metadata_bundle_v2" =>
        {
            return Some("entry");
        }
        _ => {}
    }
    for (prefix, family) in [
        ("minikernel::softtrap::", "entry"),
        ("minikernel::frame_table::", "domain/frame"),
        ("minikernel::slot_context::", "domain/frame"),
        ("minikernel::domain::", "domain/frame"),
        ("minikernel::grant::", "auth"),
        ("minikernel::policy::", "auth"),
        ("minikernel::ipc::", "ipc/transport"),
        ("gkostd::mm::guest::", "copy/materialize"),
        ("minikernel::hcall::memory::", "view/map"),
        ("minikernel::hcall::effect::", "effect"),
        ("minikernel::write_epoch::", "effect"),
        ("minikernel::loader::", "load"),
    ] {
        if name.starts_with(prefix) {
            return Some(family);
        }
    }
    None
}

// Exact source prefixes are function families, not execution phases. Shared
// ABI/runtime functions retain their actual name and inherit a lifecycle
// interval only from observed root anchors and USER transitions.
fn observation_family(name: &str) -> Option<&'static str> {
    for (prefix, family) in [
        ("minikernel::boot::txplane::enter_root", "enter"),
        (
            "minikernel::boot::txplane::prepare_root_directories",
            "directory",
        ),
        (
            "minikernel::boot::txplane::import_root_entry_metadata",
            "directory",
        ),
        (
            "minikernel::boot::txplane::publish_root_directories",
            "directory",
        ),
        ("minikernel::execution_profile::", "profile"),
        ("minikernel::boot::", "startup"),
        ("minikernel::contract_table::", "directory"),
        ("minikernel::entry_abi::", "directory"),
        ("minikernel::hcall::effect::stage_root_success", "return"),
        ("minikernel::softtrap::", "entry"),
        ("minikernel::frame_table::", "domain/frame"),
        ("minikernel::slot_context::", "domain/frame"),
        ("minikernel::domain::", "domain/frame"),
        ("minikernel::grant::", "auth"),
        ("minikernel::policy::", "auth"),
        ("minikernel::ipc::", "ipc/transport"),
        ("gkostd::mm::guest::", "copy/materialize"),
        ("minikernel::hcall::memory::", "view/map"),
        ("minikernel::hcall::effect::", "effect"),
        ("minikernel::write_epoch::", "effect"),
        ("minikernel::loader::", "load"),
        ("minikernel::abi_suite::", "abi"),
        ("txplane_abi::", "abi"),
        ("kernel_abi::", "abi"),
        ("txplane_kernel_abi::", "abi"),
        ("rbpf_abi::", "abi"),
        ("<txplane_abi::", "abi"),
        ("<kernel_abi::", "abi"),
        ("<txplane_kernel_abi::", "abi"),
        ("<rbpf_abi::", "abi"),
        ("minikernel::", "kernel-other"),
        ("<minikernel::", "kernel-other"),
    ] {
        if name.starts_with(prefix) {
            return Some(family);
        }
    }
    None
}

// gkostd/src/rt/mem.rs implements only byte copying/filling; sha2 0.11.0
// src/sha256.rs exposes raw compression. These helpers have no mechanism of
// their own. Do not broaden to a namespace, aliases, generic digest wrappers,
// allocator, or mixed profile orchestration without a separate source review.
fn reviewed_caller_helper(name: &str) -> bool {
    matches!(name, "memcpy" | "memset" | "sha2::sha256::compress256")
}

fn range(bytes: &[u8], at: usize, len: usize) -> Result<&[u8], String> {
    bytes
        .get(at..at.checked_add(len).ok_or("ELF overflow")?)
        .ok_or("truncated ELF".into())
}
fn word(bytes: &[u8], at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(range(bytes, at, 4)?.try_into().unwrap()))
}
fn half(bytes: &[u8], at: usize) -> Result<usize, String> {
    Ok(usize::from(u16::from_le_bytes(
        range(bytes, at, 2)?.try_into().unwrap(),
    )))
}
fn header(bytes: &[u8]) -> Result<(), String> {
    if range(bytes, 0, 6)? != b"\x7fELF\x01\x01" || half(bytes, 18)? != 243 || half(bytes, 16)? != 2
    {
        return Err("expected RV32 little-endian ET_EXEC Kernel symbols".into());
    }
    Ok(())
}
fn loads(bytes: &[u8]) -> Result<Vec<Load>, String> {
    header(bytes)?;
    let (base, size, count) = (
        word(bytes, 28)? as usize,
        half(bytes, 42)?,
        half(bytes, 44)?,
    );
    if size < 32 || count == 0 || count > 128 {
        return Err("bad ELF program table".into());
    }
    let mut result = Vec::new();
    for i in 0..count {
        let h = range(
            bytes,
            base.checked_add(i * size).ok_or("ELF overflow")?,
            size,
        )?;
        if word(h, 0)? != 1 {
            continue;
        }
        let (address, file_size, memory_size) = (word(h, 8)?, word(h, 16)?, word(h, 20)?);
        if file_size > memory_size || address.checked_add(memory_size).is_none() {
            return Err("bad ELF load range".into());
        }
        result.push(Load {
            address,
            memory_size,
            flags: word(h, 24)?,
            bytes: range(bytes, word(h, 4)? as usize, file_size as usize)?.to_vec(),
        });
    }
    if result.is_empty() {
        return Err("no Kernel loads".into());
    }
    Ok(result)
}
fn parse(bytes: &[u8]) -> Result<Image, String> {
    parse_image(bytes, false)
}

fn parse_image(bytes: &[u8], symbol_timing: bool) -> Result<Image, String> {
    let loads = loads(bytes)?;
    let (base, size, count) = (
        word(bytes, 32)? as usize,
        half(bytes, 46)?,
        half(bytes, 48)?,
    );
    if size < 40 || count > 4096 {
        return Err("bad ELF section table".into());
    }
    let section = |i: usize| -> Result<&[u8], String> {
        if i >= count {
            return Err("bad ELF section index".into());
        }
        range(
            bytes,
            base.checked_add(i * size).ok_or("ELF overflow")?,
            size,
        )
    };
    let payload = |h: &[u8]| range(bytes, word(h, 16)? as usize, word(h, 20)? as usize);
    let mut regions = Vec::new();
    let mut all_symbols = Vec::new();
    #[cfg(feature = "transaction-breakdown")]
    let mut slot_frames = None;
    for i in 0..count {
        let h = section(i)?;
        if word(h, 4)? != 2 {
            continue;
        }
        let strings_header = section(word(h, 24)? as usize)?;
        if word(strings_header, 4)? != 3 {
            return Err("bad ELF string table".into());
        }
        let strings = payload(strings_header)?;
        let symbols = payload(h)?;
        let stride = word(h, 36)? as usize;
        if stride < 16 || symbols.len() % stride != 0 || symbols.len() / stride > 65536 {
            return Err("bad ELF symbol table".into());
        }
        for symbol in symbols.chunks_exact(stride) {
            #[cfg(feature = "transaction-breakdown")]
            if symbol_timing && symbol[12] & 15 == 1 && half(symbol, 14)? != 0 {
                let name = strings
                    .get(word(symbol, 0)? as usize..)
                    .and_then(|tail| tail.split(|b| *b == 0).next())
                    .and_then(|s| std::str::from_utf8(s).ok());
                if name.is_some_and(|name| {
                    name.contains("SLOT_FRAME")
                        && format!("{:#}", rustc_demangle::demangle(name))
                            == "minikernel::frame_table::SLOT_FRAME"
                }) {
                    use txplane_abi::suite::stable_v1::frame_history::FRAME_HISTORY_SLOT_CAP;
                    let addr = word(symbol, 4)?;
                    let len = word(symbol, 8)?;
                    if len == (FRAME_HISTORY_SLOT_CAP * 4) as u32
                        && addr.is_multiple_of(4)
                        && loads.iter().any(|load| {
                            load.flags & 2 != 0
                                && addr >= load.address
                                && u64::from(addr) + u64::from(len)
                                    <= u64::from(load.address) + u64::from(load.memory_size)
                        })
                    {
                        slot_frames = Some(addr);
                    }
                }
            }
            if symbol[12] & 15 != 2 || half(symbol, 14)? == 0 {
                continue;
            }
            let tail = strings
                .get(word(symbol, 0)? as usize..)
                .ok_or("bad ELF symbol name")?;
            let end = tail
                .iter()
                .position(|b| *b == 0)
                .ok_or("unterminated ELF symbol")?;
            let raw = std::str::from_utf8(&tail[..end]).map_err(|_| "invalid ELF symbol UTF8")?;
            let name = format!("{:#}", rustc_demangle::demangle(raw));
            let family = observation_family(&name).unwrap_or("runtime");
            let start = word(symbol, 4)?;
            let end = start
                .checked_add(word(symbol, 8)?)
                .ok_or("symbol range overflow")?;
            let target = section(half(symbol, 14)?)?;
            // Linker/compiler labels may use STT_FUNC with an empty range.
            // They cannot classify instructions; retain those PCs as unknown.
            if end == start && !symbol_timing {
                continue;
            }
            if word(target, 8)? & 6 != 6
                || end <= start
                || start % 4 != 0
                || end % 4 != 0
                || !loads.iter().any(|p| {
                    p.flags & 7 == 5
                        && start >= p.address
                        && u64::from(end) <= u64::from(p.address) + p.bytes.len() as u64
                })
            {
                return Err("guest cost symbol is not a nonempty RV32 RX function".into());
            }
            if symbol_timing {
                let section_start = word(target, 12)?;
                let section_end = section_start
                    .checked_add(word(target, 20)?)
                    .ok_or("diagnostic symbol section overflow")?;
                if start < section_start || end > section_end {
                    return Err("diagnostic symbol lies outside its RX section".into());
                }
                all_symbols.push(SymbolMetadata {
                    id: 0,
                    start,
                    end,
                    symbol: name.clone(),
                });
            }
            regions.push(Region {
                start,
                end,
                symbol: name,
                family,
                steps: 0,
                entries: 0,
                steps_by_stage: [0; 7],
            });
            if regions.len() > MAX_FUNCTIONS || all_symbols.len() > MAX_FUNCTIONS {
                return Err("guest symbol capacity exceeded".into());
            }
        }
    }
    // Identical-range aliases describe the same instructions, not overlap.
    // Prefer a source-qualified name over a runtime alias deterministically.
    regions.sort_by(|a, b| {
        (a.start, a.end, a.family == "runtime", &a.symbol).cmp(&(
            b.start,
            b.end,
            b.family == "runtime",
            &b.symbol,
        ))
    });
    // Counter aliases share one instruction range, but selecting an emitted
    // name cannot prove E06 mechanism ownership. Require every alias to agree.
    let mut execution_families = Vec::new();
    let mut index = 0;
    while index < regions.len() {
        let region = &regions[index];
        let mut mechanism = family(&region.symbol);
        let mut next = index + 1;
        while next < regions.len()
            && regions[next].start == region.start
            && regions[next].end == region.end
        {
            if family(&regions[next].symbol) != mechanism {
                mechanism = None;
            }
            next += 1;
        }
        execution_families.push(mechanism);
        index = next;
    }
    regions.dedup_by(|a, b| a.start == b.start && a.end == b.end);
    if regions.is_empty() || regions.windows(2).any(|r| r[0].end > r[1].start) {
        return Err("missing or overlapping guest cost symbols".into());
    }
    if symbol_timing {
        all_symbols.sort_by_key(|symbol| (symbol.start, symbol.end));
        if all_symbols.is_empty()
            || all_symbols
                .windows(2)
                .any(|pair| pair[0].end > pair[1].start)
        {
            return Err("missing or overlapping diagnostic symbols (including aliases)".into());
        }
        for (index, symbol) in all_symbols.iter_mut().enumerate() {
            symbol.id = index as u16;
        }
    }
    Ok(Image {
        #[cfg(feature = "transaction-breakdown")]
        slot_frames,
        entry: word(bytes, 24)?,
        loads,
        regions,
        execution_families,
        caller_helpers: all_symbols
            .iter()
            .filter(|symbol| reviewed_caller_helper(&symbol.symbol))
            .map(|symbol| symbol.id)
            .collect(),
        symbols: symbol_timing.then_some(all_symbols),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 768];
        bytes[..6].copy_from_slice(b"\x7fELF\x01\x01");
        for (at, value) in [
            (24, 0x1000u32),
            (28, 64),
            (32, 128),
            (64, 1),
            (68, 512),
            (72, 0x1000),
            (80, 64),
            (84, 64),
            (88, 5),
            (172, 2),
            (184, 320),
            (188, 16),
            (192, 2),
            (204, 16),
            (212, 3),
            (224, 352),
            (228, 96),
            (256, 6),
            (320, 0),
            (324, 0x1010),
            (328, 16),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (16, 2u16),
            (18, 243),
            (42, 32),
            (44, 1),
            (46, 40),
            (48, 4),
            (334, 3),
        ] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[332] = 2;
        // Use an unmangled fully qualified name: demangle leaves it unchanged.
        let name = b"minikernel::grant::f\0";
        bytes[352..352 + name.len()].copy_from_slice(name);
        bytes
    }

    pub(crate) fn symbol_fixture(entries: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut bytes = fixture();
        let symbols = 512;
        let strings = symbols + entries.len() * 16;
        let string_len = entries
            .iter()
            .map(|(name, _, _)| name.len() + 1)
            .sum::<usize>();
        let code = (strings + string_len + 127) & !127;
        let code_len = entries
            .iter()
            .map(|(_, start, size)| start + size - 0x1000)
            .max()
            .unwrap_or(64) as usize;
        bytes.resize(code + code_len, 0);
        for (at, value) in [
            (68, code),
            (80, code_len),
            (84, code_len),
            (184, symbols),
            (188, entries.len() * 16),
            (224, strings),
            (228, string_len),
            (260, 0x1000),
            (264, code),
            (268, code_len),
        ] {
            bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        let mut name_offset = 0;
        for (index, (name, start, size)) in entries.iter().enumerate() {
            let at = symbols + index * 16;
            bytes[at..at + 4].copy_from_slice(&(name_offset as u32).to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&start.to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&size.to_le_bytes());
            bytes[at + 12] = 2;
            bytes[at + 14..at + 16].copy_from_slice(&3u16.to_le_bytes());
            bytes[strings + name_offset..strings + name_offset + name.len()]
                .copy_from_slice(name.as_bytes());
            name_offset += name.len() + 1;
        }
        bytes
    }

    #[test]
    fn verified_calls_registry_requires_same_image_and_exact_reviewed_helpers() {
        let bytes = symbol_fixture(&[
            ("minikernel::grant::f", 0x1000, 4),
            ("memcpy", 0x1010, 4),
            ("memcpy_extra", 0x1020, 4),
            ("memset", 0x1030, 4),
            ("sha2::sha256::compress256", 0x1040, 4),
            ("sha2::sha256::compress256_extra", 0x1050, 4),
        ]);
        let mut classifier = ExecutionClassifier::default();
        assert!(classifier.configure_callers(&bytes).is_err());
        {
            let session = SymbolSession::start(&bytes).unwrap();
            assert!(session.caller_context_helper_ids().is_empty());
            assert!(classifier.configure_callers(&bytes).is_err());
        }
        let session = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        assert_eq!(session.caller_context_helper_ids(), vec![1, 3, 4]);
        classifier.configure_callers(&bytes).unwrap();
        assert!(classifier.symbol(0x1010).unwrap().helper);
        assert!(!classifier.symbol(0x1020).unwrap().helper);
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
        assert!(classifier.symbol(0x1014).is_none());
        assert!(classifier.instruction_matches(0x1010, 0));
        assert!(!classifier.instruction_matches(0x1010, 0x13));
        let mut changed = bytes.clone();
        let code = word(&bytes, 68).unwrap() as usize;
        changed[code] ^= 1;
        assert!(classifier.configure_callers(&changed).is_err());
        assert!(classifier.symbol(0x1010).is_none());
    }

    #[test]
    fn entry_abi_exact_symbols_keep_shared_helpers_and_similar_names_unknown() {
        let decode = "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiRecordV1>::from_le_bytes";
        let validate = "txplane_abi::protocol::stable_v1::records::entry_abi::validate_entry_metadata_bundle_v2";
        assert_eq!(family(decode), Some("entry"));
        assert_eq!(family(validate), Some("entry"));
        for unknown in [
            "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiRecordV1>::from_le_bytes_extra",
            "<txplane_abi::protocol::stable_v1::records::entry_abi::OtherRecordV1>::from_le_bytes",
            "txplane_abi::protocol::stable_v1::records::entry_abi::validate_entry_metadata_bundle_v2_extra",
            "txplane_abi::protocol::stable_v1::records::entry_abi::other",
            "memcpy",
            "sha2::sha256::compress256",
        ] {
            assert_eq!(family(unknown), None, "{unknown}");
        }
        let bytes = symbol_fixture(&[(decode, 0x1010, 8), (validate, 0x1020, 8)]);
        let _session = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        let mut classifier = ExecutionClassifier::default();
        classifier.configure_context(&bytes).unwrap();
        for (pc, id) in [(0x1010, 0), (0x1014, 0), (0x1020, 1), (0x1024, 1)] {
            assert_eq!(
                classifier.identity(pc),
                ExecutionIdentity {
                    family: "kernel.entry",
                    symbol_id: Some(id)
                }
            );
        }
        assert_eq!(classifier.classify(0x1018), "kernel.unclassified");
        assert_eq!(classifier.classify(0x1028), "kernel.unclassified");
    }

    #[test]
    fn symbol_context_metadata_is_sorted_bounded_and_family_neutral() {
        let bytes = symbol_fixture(&[
            ("generic::second", 0x1030, 4),
            ("minikernel::grant::f", 0x1010, 8),
            ("generic::first", 0x1020, 8),
        ]);
        let session = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        let symbols = session.symbols();
        assert_eq!(
            symbols
                .iter()
                .map(|s| (s.id, s.start, s.end, s.symbol.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (0, 0x1010, 0x1018, "minikernel::grant::f"),
                (1, 0x1020, 0x1028, "generic::first"),
                (2, 0x1030, 0x1034, "generic::second"),
            ]
        );
        let mut counts = GuestObservation::default();
        counts.configure(&bytes).unwrap();
        assert_eq!(counts.regions.len(), 3);
        assert_eq!(
            counts.regions.iter().map(|r| r.family).collect::<Vec<_>>(),
            vec!["auth", "runtime", "runtime"]
        );
        let mut classifier = ExecutionClassifier::default();
        classifier.configure_context(&bytes).unwrap();
        for (pc, family, symbol_id) in [
            (0x100c, "kernel.unclassified", None),
            (0x1010, "kernel.auth", Some(0)),
            (0x1014, "kernel.auth", Some(0)),
            (0x1018, "kernel.unclassified", None),
            (0x1020, "kernel.unclassified", Some(1)),
            (0x1024, "kernel.unclassified", Some(1)),
            (0x1028, "kernel.unclassified", None),
            (0x1030, "kernel.unclassified", Some(2)),
            (0x1034, "kernel.unclassified", None),
        ] {
            assert_eq!(
                classifier.identity(pc),
                super::super::super::workload_stage::ExecutionIdentity { family, symbol_id }
            );
        }
        classifier.configure(&bytes).unwrap();
        assert_eq!(classifier.identity(0x1010).symbol_id, None);
        assert_eq!(classifier.identity(0x1020).symbol_id, None);
        classifier.configure_context(&bytes).unwrap();
        let mut mismatch = bytes.clone();
        *mismatch.last_mut().unwrap() ^= 1;
        assert!(classifier.configure_context(&mismatch).is_err());
        assert_eq!(classifier.identity(0x1010).symbol_id, None);
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
        drop(session);
        let legacy = SymbolSession::start(&bytes).unwrap();
        assert!(legacy.symbols().is_empty());
        assert!(classifier.configure_context(&bytes).is_err());
    }

    #[test]
    fn lifecycle_count_families_do_not_override_e06_mechanism_ownership() {
        let entries = [
            (ROOT_ANCHORS[0], 0x1000, 4),
            (ROOT_ANCHORS[1], 0x1010, 4),
            (ROOT_ANCHORS[2], 0x1020, 4),
            (ROOT_ANCHORS[3], 0x1030, 4),
            (
                "minikernel::execution_profile::validate_profile_for_binding",
                0x1040,
                4,
            ),
            (
                "minikernel::entry_abi::materialize_policy_configs",
                0x1050,
                4,
            ),
            ("minikernel::entry_abi::import_from_tx_input", 0x1060, 4),
            ("txplane_abi::unreviewed", 0x1070, 4),
            ("memcpy", 0x1080, 4),
        ];
        let expected_mechanisms = [
            "kernel.unclassified",
            "kernel.unclassified",
            "kernel.unclassified",
            "kernel.effect",
            "kernel.auth",
            "kernel.copy/materialize",
            "kernel.unclassified",
            "kernel.unclassified",
            "kernel.unclassified",
        ];
        let bytes = symbol_fixture(&entries);
        for timing in [false, true] {
            let _session = if timing {
                SymbolSession::start_with_symbol_timing(&bytes).unwrap()
            } else {
                SymbolSession::start(&bytes).unwrap()
            };
            let mut counts = GuestObservation::default();
            counts.configure(&bytes).unwrap();
            assert!(counts.lifecycle.missing_anchors.is_empty());
            assert_eq!(counts.lifecycle.anchors.len(), ROOT_ANCHORS.len());
            assert_eq!(
                counts.regions.iter().map(|r| r.family).collect::<Vec<_>>(),
                vec![
                    "profile",
                    "directory",
                    "enter",
                    "return",
                    "profile",
                    "directory",
                    "directory",
                    "abi",
                    "runtime"
                ]
            );
            let mut classifier = ExecutionClassifier::default();
            classifier.configure_mode(&bytes, timing).unwrap();
            for (index, ((_, pc, _), expected)) in
                entries.iter().zip(expected_mechanisms).enumerate()
            {
                assert_eq!(classifier.classify(*pc), expected);
                assert_eq!(
                    classifier.identity(*pc).symbol_id,
                    timing.then_some(index as u16)
                );
                assert_eq!(classifier.classify(pc + 4), "kernel.unclassified");
            }
            // Runtime count coverage is observable without claiming that its
            // body belongs to the caller's E06 mechanism or to USER code.
            for pc in [0x1000, 0x1010, 0x1020] {
                counts.observe(pc, 0, false);
            }
            counts.observe(0x1080, 0, true);
            counts.observe(0x1080, 0, false);
            counts.observe(0x1030, 0, false);
            assert_eq!(counts.lifecycle.error, None);
            assert_eq!(counts.regions[8].steps, 1);
            assert_eq!(counts.regions[8].steps_by_stage[5], 1);
            assert_eq!(counts.lifecycle.phases[4].steps, 1);
        }
    }

    #[test]
    fn count_alias_deduplication_cannot_invent_e06_mechanism_ownership() {
        for (alias, expected) in [
            ("minikernel::grant::alias", "kernel.auth"),
            ("minikernel::policy::alias", "kernel.auth"),
            ("minikernel::ipc::alias", "kernel.unclassified"),
            ("generic::alias", "kernel.unclassified"),
        ] {
            let bytes = symbol_fixture(&[("minikernel::grant::f", 0x1010, 8), (alias, 0x1010, 8)]);
            assert!(SymbolSession::start_with_symbol_timing(&bytes).is_err());
            let _session = SymbolSession::start(&bytes).unwrap();
            let mut counts = GuestObservation::default();
            counts.configure(&bytes).unwrap();
            assert_eq!(counts.regions.len(), 1);
            let mut classifier = ExecutionClassifier::default();
            classifier.configure(&bytes).unwrap();
            assert_eq!(classifier.classify(0x1010), expected, "{alias}");
            assert_eq!(classifier.classify(0x1014), expected, "{alias}");
            assert_eq!(classifier.classify(0x1018), "kernel.unclassified");
            counts.observe(0x1010, 0, false);
            counts.observe(0x1014, 0, false);
            assert_eq!(counts.regions[0].steps, 2);
            assert_eq!(counts.regions[0].entries, 1);
        }
    }

    #[test]
    fn symbol_context_rejects_unknown_overlaps_aliases_and_malformed_ranges() {
        for (entries, ordinary_session_valid) in [
            (
                vec![
                    ("minikernel::grant::f", 0x1010, 8),
                    ("generic::overlap", 0x1014, 8),
                ],
                false,
            ),
            (
                vec![
                    ("minikernel::grant::f", 0x1010, 8),
                    ("generic::alias", 0x1010, 8),
                ],
                true,
            ),
            (
                vec![
                    ("minikernel::grant::f", 0x1010, 8),
                    ("generic::empty", 0x1020, 0),
                ],
                true,
            ),
            (
                vec![
                    ("minikernel::grant::f", 0x1010, 8),
                    ("generic::unaligned", 0x1021, 4),
                ],
                false,
            ),
        ] {
            let bytes = symbol_fixture(&entries);
            assert!(SymbolSession::start_with_symbol_timing(&bytes).is_err());
            // The complete count registry also rejects unknown malformed or
            // overlapping bodies; only exact aliases and empty labels are
            // accepted outside the stricter diagnostic timing registry.
            let legacy = SymbolSession::start(&bytes);
            assert_eq!(legacy.is_ok(), ordinary_session_valid);
            if let Ok(legacy) = legacy {
                assert!(legacy.symbols().is_empty());
            }
        }
        let entries = (0..=MAX_FUNCTIONS)
            .map(|index| ("generic::f", 0x1000 + index as u32 * 4, 4))
            .collect::<Vec<_>>();
        let bytes = symbol_fixture(&entries);
        assert!(SymbolSession::start_with_symbol_timing(&bytes).is_err());
        let bytes = symbol_fixture(&entries[..MAX_FUNCTIONS]);
        let session = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        assert_eq!(session.symbols().len(), MAX_FUNCTIONS);
    }
    #[test]
    fn symbols_must_match_all_loaded_bytes_and_session_is_scoped() {
        let bytes = fixture();
        let session = SymbolSession::start(&bytes).unwrap();
        assert!(SymbolSession::start(&bytes).is_err());
        let mut o = GuestObservation::default();
        o.configure(&bytes).unwrap();
        assert_eq!(o.regions.len(), 1);
        assert_eq!(o.lifecycle.missing_anchors.len(), ROOT_ANCHORS.len());
        assert!(o.lifecycle.error.is_some());
        let mut mismatch = bytes.clone();
        mismatch[512] = 1;
        assert!(GuestObservation::default().configure(&mismatch).is_err());
        drop(session);
        assert!(GuestObservation::default().configure(&[]).is_ok());
        for (at, value) in [
            (88, 6u32),
            (328, 0),
            (328, u32::MAX),
            (192, 20),
            (324, 0x1011),
        ] {
            let mut bad = bytes.clone();
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(parse(&bad).is_err());
        }
        for n in 0..bytes.len() {
            let _ = parse(&bytes[..n]);
        }
    }
    #[test]
    fn exclusive_ranges_and_holes_are_not_inclusive_call_time() {
        let mut o = GuestObservation {
            enabled: true,
            unclassified_steps: 0,
            lookup: lookup::LookupIntervals::default(),
            lifecycle: Lifecycle::default(),
            regions: vec![
                Region {
                    start: 16,
                    end: 24,
                    symbol: "test".into(),
                    family: "auth",
                    steps: 0,
                    entries: 0,
                    steps_by_stage: [0; 7],
                },
                Region {
                    start: 28,
                    end: 32,
                    symbol: "test2".into(),
                    family: "entry",
                    steps: 0,
                    entries: 0,
                    steps_by_stage: [0; 7],
                },
            ],
        };
        for pc in [0, 16, 20, 24, 28, 32] {
            o.observe(pc, 0, false);
        }
        assert_eq!(
            (o.regions[0].steps, o.regions[1].steps, o.unclassified_steps),
            (2, 1, 3)
        );
        o.enabled = false;
        o.observe(16, 0, false);
        assert_eq!(o.regions[0].steps, 2);
    }
    #[test]
    fn malformed_images_and_ambiguous_names_do_not_create_evidence() {
        for n in 0..256 {
            assert!(parse(&vec![0; n]).is_err());
        }
        assert_eq!(
            family("minikernel::grant::publish_grant_projection"),
            Some("auth")
        );
        assert_eq!(family("not_minikernel::grant::publish"), None);
        assert_eq!(family("minikernel::grant_other::f"), None);
        assert_eq!(
            observation_family("minikernel::grant_other::f"),
            Some("kernel-other")
        );
        let mut aliases = fixture();
        aliases[188..192].copy_from_slice(&32u32.to_le_bytes());
        let first_symbol = aliases[320..336].to_vec();
        aliases[336..352].copy_from_slice(&first_symbol);
        assert_eq!(parse(&aliases).unwrap().regions.len(), 1);
        // Same instructions with identical bounds may be aliases. Different
        // overlapping bounds have ambiguous ownership and must be rejected.
        aliases[340..344].copy_from_slice(&0x1014u32.to_le_bytes());
        assert!(parse(&aliases).is_err());
    }

    fn lifecycle_observer() -> GuestObservation {
        let mut lifecycle = Lifecycle::default();
        lifecycle.anchors = ROOT_ANCHORS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                (
                    (*name).into(),
                    (i as u32 + 1) * 100,
                    (i as u32 + 1) * 100 + 4,
                )
            })
            .collect();
        lifecycle.phases[0].entries = 1;
        GuestObservation {
            enabled: true,
            lifecycle,
            regions: vec![Region {
                start: 500,
                end: 508,
                symbol: "shared ABI helper".into(),
                family: "abi",
                steps: 0,
                entries: 0,
                steps_by_stage: [0; 7],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn lifecycle_partitions_bodies_and_attributes_shared_helpers_to_observed_interval() {
        let mut o = lifecycle_observer();
        for (pc, instruction, user) in [
            (0, 0, false),
            (100, 0, false),
            (500, 0x03, false),
            (200, 0, false),
            (500, 0x23, false),
            (300, 0, false),
            (42, 0x03, true),
            (60, 0, true),
            (500, 0x03, false),
            (400, 0, false),
            (500, 0x23, false),
        ] {
            o.observe(pc, instruction, user);
        }
        assert_eq!(o.lifecycle.error, None);
        assert_eq!(
            o.lifecycle.phases.each_ref().map(|p| p.steps),
            [1, 2, 2, 1, 2, 1, 2]
        );
        assert_eq!(o.regions[0].steps_by_stage, [0, 1, 1, 0, 0, 1, 1]);
        assert_eq!(o.regions[0].entries, 4);
        assert_eq!(o.lifecycle.phases[1].loads, 1);
        assert_eq!(o.lifecycle.phases[2].stores, 1);
        assert_eq!(o.lifecycle.phases[4].loads, 1);
        let kernel = o
            .lifecycle
            .phases
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 4)
            .map(|(_, p)| p.steps)
            .sum::<u64>();
        assert_eq!(
            kernel,
            o.regions.iter().map(|r| r.steps).sum::<u64>() + o.unclassified_steps
        );
        assert_eq!(
            o.unclassified_steps,
            o.lifecycle.unclassified_steps_by_stage.iter().sum::<u64>()
        );
    }

    #[test]
    fn lifecycle_rejects_missing_order_and_post_return_user_resumption() {
        let mut o = lifecycle_observer();
        o.observe(200, 0, false);
        assert_eq!(
            o.lifecycle.error,
            Some("root lifecycle anchors out of order")
        );
        let mut o = lifecycle_observer();
        o.observe(0, 0, true);
        assert_eq!(
            o.lifecycle.error,
            Some("first USER instruction did not follow root enter")
        );
        let mut o = lifecycle_observer();
        for pc in [100, 200, 300] {
            o.observe(pc, 0, false);
        }
        o.observe(0, 0, true);
        o.observe(400, 0, false);
        o.observe(0, 0, true);
        assert_eq!(
            o.lifecycle.error,
            Some("USER resumed after final return anchor")
        );
    }

    #[test]
    fn softtrap_capture_demangled_method_is_exact_and_image_bound() {
        let name = "<minikernel::softtrap::trap::SoftTrapView>::capture";
        assert_eq!(family(name), Some("entry"));
        for unknown in [
            "<minikernel::softtrap::trap::SoftTrapView>::capture_other",
            "<minikernel::softtrap::trap::SoftTrapView>::other",
            "<minikernel::softtrap::trap::OtherView>::capture",
            "<not_minikernel::softtrap::trap::SoftTrapView>::capture",
            "<sha2::Sha256>::capture",
        ] {
            assert_eq!(family(unknown), None, "{unknown}");
        }
        let mut bytes = fixture();
        bytes[352..448].fill(0);
        bytes[352..352 + name.len()].copy_from_slice(name.as_bytes());
        let _session = SymbolSession::start(&bytes).unwrap();
        let mut classifier = ExecutionClassifier::default();
        classifier.configure(&bytes).unwrap();
        assert_eq!(classifier.classify(0x1010), "kernel.entry");
        assert_eq!(classifier.classify(0x101c), "kernel.entry");
        assert_eq!(classifier.classify(0x1020), "kernel.unclassified");
        bytes[512] = 1;
        assert!(classifier.configure(&bytes).is_err());
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
    }

    #[test]
    fn execution_classifier_is_bound_to_loaded_bytes_and_keeps_holes_unknown() {
        let bytes = fixture();
        let mut classifier = ExecutionClassifier::default();
        classifier.configure(&bytes).unwrap();
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
        let session = SymbolSession::start(&bytes).unwrap();
        classifier.configure(&bytes).unwrap();
        assert_eq!(classifier.classify(0x1010), "kernel.auth");
        assert_eq!(classifier.classify(0x101c), "kernel.auth");
        assert_eq!(classifier.classify(0x1020), "kernel.unclassified");
        assert_eq!(classifier.classify(0x100c), "kernel.unclassified");
        let mut mismatch = bytes.clone();
        mismatch[512] = 1;
        assert!(classifier.configure(&mismatch).is_err());
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
        classifier.configure(&bytes).unwrap();
        drop(session);
        // The already bound VM owns the verified immutable image; another
        // symbol session cannot alter that VM's classification.
        assert_eq!(classifier.classify(0x1010), "kernel.auth");
        classifier.configure(&[]).unwrap();
        assert_eq!(classifier.classify(0x1010), "kernel.unclassified");
    }
}
