//! Prelinked-`.so` loader and dynamic-link preparation for the TxPlane Call Gate.
//!
//! [`run_prelinked_so_from_memory_with_abi`] is the host entry for the ABI path:
//! prelinked libraries and a link map arrive as bytes, arguments arrive as an
//! [`AbiCallInput`], and the result carries whatever the guest wrote back through
//! the ABI image.
//!
//! Boundaries of this path, matching the reference implementation:
//!
//! - `init_array` runs (non-metering `run_init_array_n`)
//! - block metering is never enabled; [`PrelinkedExecution::block_metering`] is `None`
//! - the ABI image is only injected when `TXPLANE_ENABLE_ABI_PARALLEL` is set;
//!   otherwise the auxv ABI fields stay zero and `abi_readback` is `None`
//!
//! ```no_run
//! use riscv32_vm::core::prelink::{
//!     abi::{AbiCallArgument, AbiCallInput},
//!     run_prelinked_so_from_memory_with_abi,
//! };
//!
//! let libraries = vec![("app.so".to_string(), std::fs::read("app.so").unwrap(), 0x7000_0000)];
//! let abi_input = AbiCallInput::new(vec![AbiCallArgument::value(0, 42u32.to_le_bytes().to_vec())]);
//! let execution = run_prelinked_so_from_memory_with_abi(libraries, Vec::new(), abi_input).unwrap();
//! println!("exit={} readback={:?}", execution.exit_code, execution.abi_readback);
//! ```

pub mod abi;
mod boot_stamp;
pub mod bpa;
pub mod contract_abi;
mod final_code;
pub mod init_array;
pub mod layout;
pub mod link;
pub mod minikernel;
pub mod rv32;
pub mod stack;
pub mod symbol_norm;

#[cfg(test)]
mod contract_fixtures;
#[cfg(test)]
mod minikernel_contract_tests;
#[cfg(test)]
pub(crate) mod test_elf;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};

use crate::core::base_vm::{BaseVM, BaseVMImpl};
use crate::core::ecall::EcallOutcome;
use crate::core::elf_loader::{
    ElfFile, ElfParser, load_pt_load_at_base, pt_load_spans, resolve_entry_at_base,
};
use crate::core::guest_memory::GuestMemory;
use crate::core::instruction_executor::ExecutionStrategy;
use crate::core::vm_state::VMState;

use abi::{
    ABI_IMAGE_VERSION, AbiCallInput, AbiImageLayout, AbiReadback, abi_parallel_enabled,
    build_image_layout_v1, collect_guest_readback_v1, populate_abi_image_layout_v1,
    populate_parallel_abi_v1_stub,
};
use init_array::{PreparedLaunch, TRAMPOLINE_BASE, collect_init_functions};
pub use layout::{
    FIXED_PRELINK_BASES, PrelinkBaseLayout, assign_library_bases, assign_library_bases_from,
    mapped_high_water, parse_prelink_base_layout,
};
use link::{DynamicLink, LinkReport, Unresolved, link_libraries};
use rv32::{REG_A0, REG_A1, REG_RA, REG_SP};
use stack::{AbiAuxv, build_stack};

/// Guest address the app link map is written to.
pub const LINK_MAP_BASE: u32 = 0x7210_0000;
/// Guest address space size; sparse pages back the 4 GiB map.
pub const PRELINK_MEMORY_BYTES: usize = 1usize << 32;
/// Slot 0 of the user library range (entry package), for callers building `libraries`.
pub const USER_LIB_BASE_0: u32 = 0x7000_0000;
/// Step ceiling for one prelinked call.
pub const DEFAULT_MAX_STEPS: u32 = 100_000_000;

/// Guest memory handed back with a finished execution.
pub type VectorMemoryImpl = GuestMemory;

/// A parsed library plus the base it is mapped at.
#[derive(Debug, Clone)]
pub struct LoadedLib {
    pub name: String,
    pub base: u32,
    pub elf: Arc<ElfFile>,
}

/// How a library set reaches a runnable state.
///
/// Prelinked images need nothing; SDK contract artifacts need their relocations
/// applied and their entry located by symbol name, since `e_entry` is 0.
#[derive(Debug, Clone, Default)]
pub struct LinkPlan {
    /// Resolve cross-library symbols and apply relocations before running.
    pub dynamic_link: bool,
    /// Start at this exported symbol instead of `e_entry`.
    pub entry_symbol: Option<String>,
    /// How to treat symbols no library in the set defines.
    pub unresolved: Unresolved,
    /// Arguments for the contract ABI v1 image when entering a parameterized contract.
    pub contract_abi_args: Vec<contract_abi::ContractAbiArgument>,
}

impl LinkPlan {
    /// Link the set, then enter at `symbol`.
    pub fn dynamic(symbol: impl Into<String>) -> Self {
        Self {
            dynamic_link: true,
            entry_symbol: Some(symbol.into()),
            unresolved: Unresolved::Reject,
            contract_abi_args: Vec::new(),
        }
    }

    /// Tolerate symbols the host is expected to provide (`riscv_host_sha3_256`,
    /// the libgcc `__atomic_load_*` helpers): leave them null rather than failing
    /// the link, so a call path that never touches them still runs.
    pub fn tolerating_host_symbols(mut self) -> Self {
        self.unresolved = Unresolved::LeaveNull;
        self
    }

    /// Stage business arguments in the contract ABI image handed to the contract entry.
    pub fn with_contract_abi_args(mut self, args: Vec<contract_abi::ContractAbiArgument>) -> Self {
        self.contract_abi_args = args;
        self
    }
}

/// Placeholder for the metering summary; always `None` on the ABI path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockMetering {
    pub blocks: u64,
    pub cycles: u64,
}

/// Result of a prelinked call.
#[derive(Debug)]
pub struct PrelinkedExecution<M> {
    pub memory: M,
    pub memory_logical_len: usize,
    pub exit_code: u32,
    pub guest_cycles: u64,
    /// USER-originated KCALLs observed by CallGate during this run.
    pub user_kcalls: u64,
    /// KCALL_CALL subset of [`Self::user_kcalls`].
    pub cross_domain_calls: u64,
    /// Absolute entry PC of `libraries[0]`.
    pub entry_point: u32,
    /// Where execution actually started: the init stub, or `entry_point` when no
    /// init functions were found.
    pub start_pc: u32,
    /// `sp` handed to the guest; auxv sits just above it.
    pub initial_sp: u32,
    pub init_functions: Vec<u32>,
    /// `None` when the ABI parallel gate is off.
    pub abi_layout: Option<AbiImageLayout>,
    /// `None` when the ABI parallel gate is off.
    pub abi_readback: Option<AbiReadback>,
    /// Always `None`: this entry runs the non-metering init chain.
    pub block_metering: Option<BlockMetering>,
    /// `None` unless the run went through the dynamic linker.
    pub link_report: Option<LinkReport>,
    /// The contract ABI v1 image handed to a linked SDK contract.
    pub contract_abi_image: Option<contract_abi::ContractAbiImage>,
    /// ABI return bytes read before VM teardown.
    pub contract_return: Vec<u8>,
    /// Typed trusted-kernel terminal diagnostic, when one was published.
    pub kernel_fail_stop: Option<txplane_abi::suite::stable_v1::term::TermSummaryV1>,
    /// Kernel-authenticated T7 diagnostics read from the kernel-owned control
    /// page after halt. It is not part of transaction effects or consensus.
    pub security_execution_evidence:
        Option<txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1>,
    /// Bytes the guest wrote to stdout/stderr through `SYS_WRITE`.
    pub guest_stdout: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PrelinkedRunError {
    #[error("prelink: no libraries provided")]
    NoLibraries,
    #[error(
        "prelink: library `{name}` base 0x{base:X} does not fit the 32-bit guest address space"
    )]
    LibraryBaseOutOfRange { name: String, base: u64 },
    #[error("prelink: failed to parse `{name}`: {reason}")]
    ElfParse { name: String, reason: String },
    #[error("prelink: `{name}` has no usable entry point")]
    NoEntryPoint { name: String },
    #[error("prelink: `{name}` has a malformed dynamic section: {reason}")]
    DynamicSection { name: String, reason: String },
    #[error("prelink: `{name}` uses unsupported relocation type {kind} at offset 0x{offset:08X}")]
    UnsupportedRelocation {
        name: String,
        kind: u32,
        offset: u32,
    },
    #[error("prelink: `{name}` references undefined symbol `{symbol}`")]
    UnresolvedSymbol { name: String, symbol: String },
    #[error("prelink: entry symbol `{symbol}` is not exported by the library set")]
    EntrySymbolNotFound { symbol: String },
    #[error("prelink: memory error: {0}")]
    Memory(String),
    #[error("prelink: ABI image needs {needed} bytes, reservation holds {available}")]
    AbiImageTooLarge { needed: u32, available: u32 },
    #[error("prelink: ABI readback: {0}")]
    AbiReadback(String),
    #[error("prelink: execution trap: {0}")]
    ExecutionTrap(String),
    #[error("prelink: guest halted at PC=0x{pc:08X} without an exit ecall")]
    NoExit { pc: u32 },
}

/// Run a prelinked library set with an ABI parallel call image.
///
/// `libraries` is `(name, elf_bytes, base)`; `libraries[0]` is the entry package and
/// its `e_entry` provides the guest entry PC. Later entries are loaded first so the
/// app image wins on overlap.
pub fn run_prelinked_so_from_memory_with_abi(
    libraries: Vec<(String, Vec<u8>, u64)>,
    link_map_data: Vec<u8>,
    abi_input: AbiCallInput,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    let libs = parse_libraries(libraries)?;
    run_prelinked_so_inner(
        libs,
        link_map_data,
        Some(abi_input),
        abi_parallel_enabled(),
        DEFAULT_MAX_STEPS,
    )
}

/// Run a library set that still needs linking, entering at an exported symbol.
///
/// This is the path for SDK contract artifacts: ORIGIN-0 `DYN` objects whose
/// `e_entry` is 0 and whose GOT/PLT slots are still empty. `libraries[0]` is the
/// entry package, and later entries are its dependencies in resolution order.
///
/// The ABI image is only injected when `TXPLANE_ENABLE_ABI_PARALLEL` is set and
/// `abi_input` is `Some`; a contract entry taking no arguments runs fine without it.
pub fn run_linked_so_from_memory_with_abi(
    libraries: Vec<(String, Vec<u8>, u64)>,
    plan: LinkPlan,
    abi_input: Option<AbiCallInput>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    let libs = parse_libraries(libraries)?;
    run_linked_from_parsed_with_abi(libs, plan, abi_input)
}

/// Run a library set that was parsed (or cache-resolved) elsewhere.
pub fn run_linked_from_parsed_with_abi(
    libs: Vec<LoadedLib>,
    plan: LinkPlan,
    abi_input: Option<AbiCallInput>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    run_prelinked_so_planned(
        libs,
        Vec::new(),
        abi_input,
        abi_parallel_enabled(),
        DEFAULT_MAX_STEPS,
        plan,
    )
}

/// Parse `(name, bytes, base)` triples into [`LoadedLib`]s without touching memory.
pub fn parse_libraries(
    libraries: Vec<(String, Vec<u8>, u64)>,
) -> Result<Vec<LoadedLib>, PrelinkedRunError> {
    if libraries.is_empty() {
        return Err(PrelinkedRunError::NoLibraries);
    }
    libraries
        .into_iter()
        .map(|(name, bytes, base)| {
            let base =
                u32::try_from(base).map_err(|_| PrelinkedRunError::LibraryBaseOutOfRange {
                    name: name.clone(),
                    base,
                })?;
            let elf = cached_elf(bytes).map_err(|e| PrelinkedRunError::ElfParse {
                name: name.clone(),
                reason: e.to_string(),
            })?;
            Ok(LoadedLib { name, base, elf })
        })
        .collect()
}

fn elf_parse_cache() -> &'static Mutex<HashMap<u64, Arc<ElfFile>>> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Arc<ElfFile>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_elf(bytes: Vec<u8>) -> Result<Arc<ElfFile>, crate::core::elf_loader::ElfParseError> {
    let key = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        bytes.hash(&mut hasher);
        hasher.finish()
    };
    let mut cache = elf_parse_cache()
        .lock()
        .expect("prelink ELF parse cache poisoned");
    if let Some(elf) = cache.get(&key) {
        return Ok(Arc::clone(elf));
    }
    let elf = Arc::new(ElfParser::parse_data_owned(bytes)?);
    cache.insert(key, Arc::clone(&elf));
    Ok(elf)
}

/// Shared loader body. The public entry always passes `Some(abi_input)` and never
/// enables block metering.
pub(crate) fn run_prelinked_so_inner(
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    abi_input: Option<AbiCallInput>,
    abi_parallel: bool,
    max_steps: u32,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    run_prelinked_so_planned(
        libs,
        link_map_data,
        abi_input,
        abi_parallel,
        max_steps,
        LinkPlan::default(),
    )
}

/// A library set's post-link guest image, reusable across runs.
///
/// Mapping `PT_LOAD` segments and applying relocations depends only on the ELFs and the
/// bases they sit at, never on the arguments of a particular call. The resulting bytes
/// can therefore be produced once — at publish time — and replayed into every later run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LinkedCodePages {
    pages: std::collections::BTreeMap<u32, crate::core::guest_memory::SharedPage>,
}

struct BakedLink {
    /// Strong refs behind the pointer identities in [`BakeKey`]. While this entry lives
    /// those allocations cannot be freed, so their addresses cannot be reused by a
    /// different ELF and a key match always means the same library set.
    _elfs: Vec<Arc<ElfFile>>,
    /// `(guest address, bytes)` in the order they must be replayed.
    images: Vec<(u32, Vec<u8>)>,
    link: DynamicLink,
    /// Cold-build evidence, reused with the exact relocated image and layout.
    _static_scans: Vec<txplane_abi::support::rv32_verify::ScanSummary>,
    /// Immutable executable pages bound to the final scan, excluding writable data templates.
    code_pages: Arc<LinkedCodePages>,
    // Keep the actual immutable launch images alongside their final member
    // layout. Switching entries must not discard an already verified version.
    launches: Mutex<HashMap<u32, HashMap<Vec<u32>, Arc<PreparedLaunch>>>>,
}

impl BakedLink {
    fn install_code_pages(&self, state: &mut VMState) -> Result<(), PrelinkedRunError> {
        // Executable images require immutable shared pages.
        if state.memory.is_dense() {
            return Err(PrelinkedRunError::Memory("linked code requires immutable sparse backing".into()));
        }
        for (index, page) in &self.code_pages.pages {
            if let Some(current) = state.memory.shared_page(*index) {
                if Arc::ptr_eq(&current, page) {
                    continue;
                }
                return Err(PrelinkedRunError::Memory(
                    "linked code overlaps another immutable page".into(),
                ));
            }
            state.memory.release_page(*index);
            state
                .memory
                .adopt_shared_page(*index, Arc::clone(page))
                .map_err(PrelinkedRunError::Memory)?;
        }
        Ok(())
    }

    fn launch(&self, inits: &[u32], entry: u32) -> Result<Arc<PreparedLaunch>, PrelinkedRunError> {
        let mut cached = self.launches.lock().expect("linked launch cache poisoned");
        if let Some(launch) = cached.get(&entry).and_then(|versions| versions.get(inits))
        {
            return Ok(Arc::clone(launch));
        }
        let launch = Arc::new(PreparedLaunch::new(inits, entry)?);
        if self
            .images
            .iter()
            .any(|(start, bytes)| launch.overlaps(*start, bytes.len()))
        {
            return Err(PrelinkedRunError::Memory(
                "generated launch overlaps a linked member".into(),
            ));
        }
        cached.entry(entry).or_default().insert(inits.to_vec(), Arc::clone(&launch));
        Ok(launch)
    }
}

#[derive(PartialEq, Eq, Hash)]
struct BakeKey {
    libs: Vec<(usize, u32)>,
    leave_null: bool,
    dynamic_link: bool,
}

fn bake_key(libs: &[LoadedLib], unresolved: Unresolved) -> BakeKey {
    BakeKey {
        libs: libs
            .iter()
            .map(|lib| (Arc::as_ptr(&lib.elf) as usize, lib.base))
            .collect(),
        leave_null: matches!(unresolved, Unresolved::LeaveNull),
        dynamic_link: true,
    }
}

fn baked_link_cache() -> &'static Mutex<HashMap<BakeKey, Arc<BakedLink>>> {
    static CACHE: OnceLock<Mutex<HashMap<BakeKey, Arc<BakedLink>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Bring `libs` into `state` fully linked, replaying a baked image when one exists.
fn load_and_link(
    state: &mut VMState,
    libs: &[LoadedLib],
    unresolved: Unresolved,
) -> Result<Arc<BakedLink>, PrelinkedRunError> {
    load_final_code(state, libs, unresolved, true)
}

fn load_final_code(
    state: &mut VMState,
    libs: &[LoadedLib],
    unresolved: Unresolved,
    dynamic_link: bool,
) -> Result<Arc<BakedLink>, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::load_and_link")
        .map_err(PrelinkedRunError::Memory)?;
    if state.memory.is_dense() {
        return Err(PrelinkedRunError::Memory("linked code requires immutable sparse backing".into()));
    }
    let mut key = bake_key(libs, unresolved);
    key.dynamic_link = dynamic_link;
    let hit = baked_link_cache()
        .lock()
        .expect("prelink baked link cache poisoned")
        .get(&key)
        .map(Arc::clone);
    if let Some(baked) = hit {
        for (addr, bytes) in &baked.images {
            if baked.code_pages.pages.contains_key(&(*addr / 4096)) {
                continue;
            }
            state.memory.write_bytes(*addr, bytes).map_err(|e| {
                PrelinkedRunError::Memory(format!("replay baked image at 0x{addr:08X}: {e}"))
            })?;
        }
        baked.install_code_pages(state)?;
        return Ok(baked);
    }

    final_code::validate_layout(libs)?;
    // Load order determines symbol interposition; memory overlays are rejected.
    for lib in libs.iter().rev() {
        load_pt_load_at_base(state, &lib.elf, lib.base).map_err(|e| {
            PrelinkedRunError::Memory(format!("load `{}` at 0x{:08X}: {e}", lib.name, lib.base))
        })?;
    }
    let link = if dynamic_link {
        link_libraries(state, libs, unresolved)?
    } else {
        DynamicLink::default()
    };
    let static_scans = final_code::verify_loaded(state, libs)?;
    let code_pages = final_code::snapshot_code_pages(state, libs)?;

    let mut images = Vec::new();
    for lib in libs.iter().rev() {
        for (addr, len) in pt_load_spans(&lib.elf, lib.base) {
            let bytes = state.memory.read_bytes(addr, len).map_err(|e| {
                PrelinkedRunError::Memory(format!("snapshot `{}` at 0x{addr:08X}: {e}", lib.name))
            })?;
            images.push((addr, bytes));
        }
    }
    let baked = Arc::new(BakedLink {
        _elfs: libs.iter().map(|lib| Arc::clone(&lib.elf)).collect(),
        images,
        link,
        _static_scans: static_scans,
        code_pages: Arc::new(LinkedCodePages { pages: code_pages }),
        launches: Mutex::new(HashMap::new()),
    });
    baked.install_code_pages(state)?;
    baked_link_cache()
        .lock()
        .expect("prelink baked link cache poisoned")
        .insert(key, Arc::clone(&baked));
    Ok(baked)
}

/// Test-only: drop invoke-time link cache entries between benchmark runs.
#[cfg(test)]
pub fn clear_baked_link_cache_for_test() {
    baked_link_cache()
        .lock()
        .expect("prelink baked link cache poisoned")
        .clear();
}

/// Link a library set ahead of time so later runs replay it instead of relinking.
///
/// Meant to be called once when a contract package is published: every invoke of the
/// same `(ELF, base)` set then skips segment loading and relocation entirely. Calling
/// it again for an already baked set is a no-op.
pub fn bake_dynamic_link(
    libs: &[LoadedLib],
    unresolved: Unresolved,
) -> Result<(), PrelinkedRunError> {
    if libs.is_empty() {
        return Err(PrelinkedRunError::NoLibraries);
    }
    if baked_link_cache()
        .lock()
        .expect("prelink baked link cache poisoned")
        .contains_key(&bake_key(libs, unresolved))
    {
        return Ok(());
    }
    let mut vm = BaseVMImpl::new(
        "prelink-bake".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
        "publish-time linker for SDK contract sets".to_string(),
        ExecutionStrategy::PerformanceOptimized,
        PRELINK_MEMORY_BYTES,
    );
    load_and_link(vm.get_state_mut(), libs, unresolved)?;
    Ok(())
}

/// Guest state prepared for a dynamically linked SDK contract.
pub(crate) struct PreparedDynamicContract {
    pub entry_point: u32,
    pub start_pc: u32,
    pub sp: u32,
    pub auxv: AbiAuxv,
    pub init_functions: Vec<u32>,
    pub contract_image: Option<contract_abi::ContractAbiImage>,
    pub link_report: Option<LinkReport>,
}

/// Load, link, inject the contract ABI image, and build the init chain.
pub(crate) fn prepare_dynamic_contract(
    state: &mut VMState,
    libs: &[LoadedLib],
    link_map_data: &[u8],
    plan: &LinkPlan,
    contract_abi_base: u32,
) -> Result<PreparedDynamicContract, PrelinkedRunError> {
    prepare_dynamic_contract_inner(state, libs, link_map_data, plan, Some(contract_abi_base))
}

/// Link a Suite 4 contract closure without constructing the standalone ABI1
/// fixed-stack/AuxV launch image. Suite 4 always enters through the Kernel and
/// receives its arguments in the frame-private `CallEnvelopeV1` packet.
pub(crate) fn prepare_suite4_dynamic_contract(
    state: &mut VMState,
    libs: &[LoadedLib],
    link_map_data: &[u8],
    plan: &LinkPlan,
) -> Result<PreparedDynamicContract, PrelinkedRunError> {
    prepare_dynamic_contract_inner(state, libs, link_map_data, plan, None)
}

fn prepare_dynamic_contract_inner(
    state: &mut VMState,
    libs: &[LoadedLib],
    link_map_data: &[u8],
    plan: &LinkPlan,
    standalone_abi_base: Option<u32>,
) -> Result<PreparedDynamicContract, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::prepare_dynamic_contract_inner")
        .map_err(PrelinkedRunError::Memory)?;
    if !plan.dynamic_link {
        return Err(PrelinkedRunError::Memory(
            "prepare_dynamic_contract requires dynamic_link".into(),
        ));
    }

    let baked = load_and_link(state, libs, plan.unresolved)?;

    if !link_map_data.is_empty() {
        final_code::validate_host_write(libs, LINK_MAP_BASE, link_map_data.len())?;
        state
            .memory
            .write_bytes(LINK_MAP_BASE, link_map_data)
            .map_err(|e| PrelinkedRunError::Memory(format!("link map write: {e}")))?;
    }

    let entry_point = if let Some(symbol) = &plan.entry_symbol {
        baked
            .link
            .address_of(symbol)
            .ok_or_else(|| PrelinkedRunError::EntrySymbolNotFound {
                symbol: symbol.clone(),
            })?
    } else {
        resolve_entry_at_base(&libs[0].elf, libs[0].base)
    };
    let link_report = Some(baked.link.report.clone());

    let mut init_functions = Vec::new();
    for lib in libs.iter().rev() {
        init_functions.extend(collect_init_functions(state, &lib.elf, lib.base)?);
    }
    for pc in std::iter::once(&entry_point).chain(&init_functions) {
        final_code::verify_entry(state, libs, *pc)?;
    }
    let (start_pc, sp, auxv, contract_image) = if let Some(contract_abi_base) = standalone_abi_base
    {
        let image = contract_abi::write_abi_image_checked(
            state,
            contract_abi_base,
            &plan.contract_abi_args,
            |base, length| final_code::validate_host_write(libs, base, length),
        )?;
        final_code::validate_host_write(
            libs,
            contract_abi::USER_STACK_TOP,
            (contract_abi::SYNTHETIC_AUXV_START + 40 - contract_abi::USER_STACK_TOP) as usize,
        )?;
        let sp = contract_abi::build_boot_stack(state, &image)?;
        let auxv = AbiAuxv {
            base: image.base,
            size: image.total_size,
            version: contract_abi::ABI_V1_VERSION,
            flags: 0,
        };
        let start_pc = baked.launch(&init_functions, entry_point)?.install(state)?;
        (start_pc, sp, auxv, Some(image))
    } else {
        (
            entry_point,
            0,
            AbiAuxv {
                base: 0,
                size: 0,
                version: 0,
                flags: 0,
            },
            None,
        )
    };

    Ok(PreparedDynamicContract {
        entry_point,
        start_pc,
        sp,
        auxv,
        init_functions,
        contract_image,
        link_report,
    })
}

/// Loader body shared by the prelinked and the dynamically linked entries.
pub(crate) fn run_prelinked_so_planned(
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    abi_input: Option<AbiCallInput>,
    abi_parallel: bool,
    max_steps: u32,
    plan: LinkPlan,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    let app = libs.first().ok_or(PrelinkedRunError::NoLibraries)?;
    // A dynamically linked set resolves its entry from the symbol table below.
    if plan.entry_symbol.is_none() && resolve_entry_at_base(&app.elf, app.base) == 0 {
        return Err(PrelinkedRunError::NoEntryPoint {
            name: app.name.clone(),
        });
    }

    let mut vm = BaseVMImpl::new(
        "prelink-abi".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
        "prelinked .so runner with ABI parallel image".to_string(),
        ExecutionStrategy::PerformanceOptimized,
        PRELINK_MEMORY_BYTES,
    );

    // Standalone execution is retained only as a linker diagnostic. Production
    // execution goes through `minikernel` and the Call Gate.
    vm.register_ecall(
        txplane_abi::suite::stable_v1::kcall::KCALL_RETURN,
        |state| {
            state.exit_code = Some(state.get_register(REG_A0 as usize));
            state.pc = state.halt_pc();
            Ok(EcallOutcome::Halt)
        },
    )
    .expect("standalone diagnostic dispatcher must remain mutable during construction");

    let guest_stdout_buf = Rc::new(RefCell::new(Vec::new()));
    install_capturing_write_handlers(&mut vm, guest_stdout_buf.clone());

    let state = vm.get_state_mut();

    let (entry_point, start_pc, sp, init_functions, abi_layout, contract_image, link_report, auxv) =
        if plan.dynamic_link {
            let prepared = prepare_dynamic_contract(
                state,
                &libs,
                &link_map_data,
                &plan,
                contract_abi::ABI_IMAGE_BASE,
            )?;
            (
                prepared.entry_point,
                prepared.start_pc,
                prepared.sp,
                prepared.init_functions,
                None,
                prepared.contract_image,
                prepared.link_report,
                prepared.auxv,
            )
        } else {
            let baked = load_final_code(state, &libs, plan.unresolved, false)?;

            if !link_map_data.is_empty() {
                final_code::validate_host_write(&libs, LINK_MAP_BASE, link_map_data.len())?;
                state
                    .memory
                    .write_bytes(LINK_MAP_BASE, &link_map_data)
                    .map_err(|e| PrelinkedRunError::Memory(format!("link map write: {e}")))?;
            }

            let entry_point = resolve_entry_at_base(&app.elf, app.base);
            let abi_layout = if abi_parallel {
                match &abi_input {
                    Some(input) => {
                        let layout = build_image_layout_v1(input)?;
                        final_code::validate_host_write(
                            &libs,
                            layout.base,
                            layout.total_size as usize,
                        )?;
                        populate_abi_image_layout_v1(state, &layout, input)?;
                        Some(layout)
                    }
                    None => {
                        final_code::validate_host_write(
                            &libs,
                            abi::ABI_RESERVATION_BASE,
                            abi::ABI_RESERVATION_SIZE as usize,
                        )?;
                        Some(populate_parallel_abi_v1_stub(state)?)
                    }
                }
            } else {
                None
            };
            let auxv = match &abi_layout {
                Some(layout) => AbiAuxv {
                    base: layout.base,
                    size: layout.total_size,
                    version: ABI_IMAGE_VERSION,
                    flags: u32::from(abi_input.is_some()),
                },
                None => AbiAuxv::default(),
            };
            final_code::validate_host_write(&libs, stack::STACK_TOP - 64, 64)?;
            let sp = build_stack(state, auxv)?;
            let mut init_functions = Vec::new();
            for lib in libs.iter().rev() {
                init_functions.extend(collect_init_functions(state, &lib.elf, lib.base)?);
            }
            for pc in std::iter::once(&entry_point).chain(&init_functions) {
                final_code::verify_entry(state, &libs, *pc)?;
            }
            let start_pc = baked.launch(&init_functions, entry_point)?.install(state)?;
            (
                entry_point,
                start_pc,
                sp,
                init_functions,
                abi_layout,
                None,
                None,
                auxv,
            )
        };

    state.set_register(REG_SP as usize, sp);
    state.set_register(REG_RA as usize, TRAMPOLINE_BASE);
    state.set_register(REG_A0 as usize, auxv.base);
    state.set_register(REG_A1 as usize, auxv.size);
    state.preserve_guest_sp = true;
    state.pc = start_pc;

    vm.run_execution_loop_quiet(max_steps)
        .map_err(PrelinkedRunError::ExecutionTrap)?;

    let final_pc = vm.get_state().pc;
    let exit_code = vm
        .exit_code()
        .ok_or(PrelinkedRunError::NoExit { pc: final_pc })?;

    let abi_readback = match &abi_layout {
        Some(layout) if abi_input.is_some() => {
            Some(collect_guest_readback_v1(vm.get_state(), layout)?)
        }
        _ => None,
    };

    let guest_cycles = vm.get_metrics().performance.base.instructions_executed;
    let user_kcalls = vm.get_state().user_kcalls();
    let cross_domain_calls = vm.get_state().cross_domain_calls();
    let memory_logical_len = vm.get_state().memory.logical_len();
    let contract_return = contract_image
        .as_ref()
        .map(|image| image.read_return_bytes(&vm.get_state().memory))
        .transpose()?
        .unwrap_or_default();
    let memory = std::mem::replace(&mut vm.get_state_mut().memory, GuestMemory::new(0));
    let guest_stdout = String::from_utf8_lossy(&guest_stdout_buf.borrow()).into_owned();

    Ok(PrelinkedExecution {
        memory,
        memory_logical_len,
        exit_code,
        guest_cycles,
        user_kcalls,
        cross_domain_calls,
        entry_point,
        start_pc,
        initial_sp: sp,
        init_functions,
        abi_layout,
        abi_readback,
        block_metering: None,
        link_report,
        contract_abi_image: contract_image,
        contract_return,
        kernel_fail_stop: vm.get_state().kernel_fail_stop,
        security_execution_evidence: None,
        guest_stdout,
    })
}

pub(crate) fn install_capturing_write_handlers(vm: &mut BaseVMImpl, buffer: Rc<RefCell<Vec<u8>>>) {
    let stdout = buffer.clone();
    vm.register_ecall(64, move |state| capture_guest_write(state, stdout.clone()))
        .expect("prelink dispatcher must remain mutable during construction");
    vm.register_ecall(0xF00, move |state| {
        capture_guest_write_debug(state, buffer.clone())
    })
    .expect("prelink dispatcher must remain mutable during construction");
}

fn capture_guest_write(
    state: &mut crate::core::vm_state::VMState,
    buffer: Rc<RefCell<Vec<u8>>>,
) -> Result<EcallOutcome, String> {
    let fd = state.get_register(10);
    if fd != 1 && fd != 2 {
        state.set_register(10, u32::MAX);
        return Ok(EcallOutcome::Continue);
    }
    let address = state.get_register(11);
    let length = state.get_register(12) as usize;
    let mut bytes = Vec::with_capacity(length);
    state.load_bytes(&mut bytes, address, length as u32)?;
    buffer.borrow_mut().extend_from_slice(&bytes);
    state.set_register(10, length as u32);
    Ok(EcallOutcome::Continue)
}

fn capture_guest_write_debug(
    state: &mut crate::core::vm_state::VMState,
    buffer: Rc<RefCell<Vec<u8>>>,
) -> Result<EcallOutcome, String> {
    let address = state.get_register(10);
    let length = state.get_register(11) as usize;
    if length == 0 {
        state.set_register(10, 0);
        return Ok(EcallOutcome::Continue);
    }
    let mut bytes = Vec::with_capacity(length);
    state.load_bytes(&mut bytes, address, length as u32)?;
    buffer.borrow_mut().extend_from_slice(&bytes);
    state.set_register(10, length as u32);
    Ok(EcallOutcome::Continue)
}
