//! Run a dynamically linked SDK contract through the mini-kernel / pool-chain path.
//!
//! Host flow:
//! 1. load `kernel.elf` @ `POOL_KERNEL_BASE`
//! 2. seal OPH0
//! 3. dynamic link + contract ABI + init chain (same as [`super::run_prelinked_so_planned`])
//! 4. stamp OPD0/OPC0 with the init stub / entry PC
//! 5. boot kernel → hand off to the linked contract user slice

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};

use ledger_interface::LedgerPort;

use super::boot_stamp::{
    POOL_ABI_BASE, POOL_MEMORY_SIZE, apply_pool_chain_seal_bytes, stamp_sdk_contract_user_slice,
};
use crate::core::base_vm::{BaseVM, BaseVMImpl};
use crate::core::call_gate::{CallGateConfig, MemoryRange};
use crate::core::domain_image::PreparedDomainLoad;
use crate::core::ecall::EcallOutcome;
use crate::core::elf_loader::{ElfFile, ElfParser, executable_text_end, loadable_va_mappings};
use crate::core::guest_memory::GuestMemory;
use crate::core::instruction_executor::ExecutionStrategy;
use crate::core::memory_view::{
    MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages,
};
use crate::core::module_runtime::{
    RuntimeImageRef, MODULE_IMAGE_POOL_ADDRESS, MODULE_IMAGE_POOL_SIZE,
    publish_runtime,
};
use crate::core::t7_reservation::{self, SecurityHookStamp};
use crate::core::vm_state::VMState;
use txplane_abi::suite::stable_v1::core::{
    PAGE_R, PAGE_U, PAGE_W, PAGE_X, PagePermV1, is_valid_page_perm,
};
use txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1;
use txplane_abi::suite::stable_v1::layout::shared::{POOL_ABI_RESERVATION_BASE, POOL_KERNEL_BASE};
use txplane_abi::suite::stable_v1::layout::{
    KERNEL_IMAGE_LAYOUT_V1, KERNEL_METADATA_PAGE_SIZE, KERNEL_METADATA_PAGE_VA, KERNEL_STATE_SIZE,
    KERNEL_STATE_VA,
};
use txplane_abi::suite::stable_v1::ledger::{TX_EXECUTION_INPUT_CAPACITY, TX_EXECUTION_INPUT_VA};
use txplane_abi::suite::stable_v1::pool::pool_process::PoolProcessPcb;

use super::{
    LinkPlan, LoadedLib, PrelinkedExecution, PrelinkedRunError, VectorMemoryImpl,
    init_array::TRAMPOLINE_BASE,
    install_capturing_write_handlers, prepare_dynamic_contract, prepare_suite4_dynamic_contract,
    rv32::{REG_A0, REG_A1, REG_RA, REG_SP},
};

/// Contract ABI image base for the mini-kernel path.
///
/// Must not overlap the GkSpawn boot table (`OPH0` @ `POOL_ABI_BASE + 0x40`, etc.).
pub const MINIKERNEL_CONTRACT_ABI_BASE: u32 = POOL_ABI_BASE + 0x8000;

/// Upper guest VA of the independent SDK prelink window: linked libs + fixed
/// boot stack/auxv @ [`contract_abi::USER_STACK_TOP`]. Formal Stable V1 process
/// slots use the shared ASP's 16 MiB span and member-relative stacks instead.
pub const MINIKERNEL_CONTRACT_MEMORY_HI: u32 = 0x7800_0000;

/// The prelink boot path only consumes the fixed ABI tables and transaction-input
/// window.  The rest of the 19 MiB reservation belongs to features not installed
/// by this runner and must not cost thousands of page bindings per invocation.
const PRELINK_ABI_END: u32 = crate::core::module_runtime::image_seal::ADDRESS + MEMORY_PAGE_SIZE;

/// Host-private description of a Suite 4 BPA closure prepared before Kernel
/// entry. Wire authority remains the Ledger V4 `DomainLoadHandle`; this value
/// only connects that handle to the already-relocated root-slot backing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite4PrelinkedBoot {
    pub domain_load_handle: u32,
    pub domain_load_key: [u8; 32],
    /// `(member_index, envelope_base)` in ascending member order.
    pub member_envelopes: Vec<(u32, u32)>,
}

fn pool_err(msg: String) -> PrelinkedRunError {
    PrelinkedRunError::Memory(msg)
}

/// Configure the memory backend and create the kernel boot view.
fn init_minikernel_memory_views(
    state: &mut VMState,
    memory_lo: u32,
    memory_hi: u32,
) -> Result<u32, String> {
    let backend_page_count =
        u32::try_from(state.memory.logical_len() / MEMORY_PAGE_SIZE as usize).unwrap_or(u32::MAX);
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count,
        alloc_base_page: memory_hi / MEMORY_PAGE_SIZE,
        alloc_limit_page: POOL_KERNEL_BASE / MEMORY_PAGE_SIZE,
        user_arena_base: memory_lo.saturating_sub(memory_hi.saturating_sub(memory_lo)),
        slot_span: memory_hi.saturating_sub(memory_lo),
        max_slots: 2,
    });
    state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .map_err(|error| format!("kernel boot memory view: {error:?}"))
}

/// Host-side identity map for OPD prelink: libs live outside the GkSpawn slot but
/// the kernel still brings up a User view via SET_VIEW_PERM over GlobalMap bindings.
fn bootstrap_available_pages(
    state: &mut VMState,
    va: u32,
    end: u32,
    perm: PagePermV1,
) -> Result<(), String> {
    if end <= va {
        return Ok(());
    }
    if va % MEMORY_PAGE_SIZE != 0 || (end - va) % MEMORY_PAGE_SIZE != 0 {
        return Err(format!(
            "identity bootstrap misaligned @0x{va:08X}..0x{end:08X}"
        ));
    }
    for page_va in (va..end).step_by(MEMORY_PAGE_SIZE as usize) {
        if state.memory_views.global_binding(page_va).is_some() {
            continue;
        }
        bootstrap_identity_pages(&mut state.memory_views, page_va, 1, perm, None)
            .map_err(|error| format!("identity bootstrap @0x{page_va:08X}: {error:?}"))?;
    }
    Ok(())
}

// Boot reservations must respect planned segment permissions. Reject conflicts before creating or publishing the
// view.
fn reserve_user_page(
    pages: &mut BTreeMap<u32, PagePermV1>,
    address: u32,
    permission: PagePermV1,
    role: &str,
) -> Result<(), String> {
    if address % MEMORY_PAGE_SIZE != 0 {
        return Err(format!("unaligned prelink {role} page @0x{address:08X}"));
    }
    if pages.get(&address).is_some_and(|old| *old != permission) {
        return Err(format!(
            "prelink {role} page permission conflict @0x{address:08X}"
        ));
    }
    pages.insert(address, permission);
    Ok(())
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    #[test]
    fn page_reservations_preserve_existing_permissions_on_conflict() {
        for role in ["entry", "stack", "envelope"] {
            for old in [PAGE_R, PAGE_R | PAGE_W, PAGE_R | PAGE_X] {
                for requested in [PAGE_R, PAGE_R | PAGE_W, PAGE_R | PAGE_X] {
                    let mut pages = BTreeMap::from([(0x1000, old)]);
                    let before = pages.clone();
                    let result = reserve_user_page(&mut pages, 0x1000, requested, role);
                    assert_eq!(result.is_ok(), old == requested);
                    assert_eq!(pages, before);
                }
            }
        }
        let mut pages = BTreeMap::new();
        assert!(reserve_user_page(&mut pages, 0x1001, PAGE_R | PAGE_W, "envelope").is_err());
        assert!(pages.is_empty());
        reserve_user_page(&mut pages, 0x1000, PAGE_R | PAGE_W, "envelope").unwrap();
    }

    #[test]
    fn entry_stack_and_envelope_conflicts_fail_before_view_creation() {
        let mut state = VMState::new(0x30000);
        state.memory.store_word(0x1000, 0x00008067).unwrap();
        // With no MemoryView backend configured, the failure must come from pre-publication permission planning
        // before create_view.
        let error =
            bootstrap_minikernel_user_pages(&mut state, &[], 0, 0x10000, 0x1000, 0, false, None)
                .unwrap_err();
        assert!(error.contains("stack page permission conflict"), "{error}");
        let boot = Suite4PrelinkedBoot {
            domain_load_handle: 1,
            domain_load_key: [0; 32],
            member_envelopes: vec![(0, 0x1000)],
        };
        let error = bootstrap_minikernel_user_pages(
            &mut state,
            &[],
            0,
            0x30000,
            0x1000,
            0,
            false,
            Some(&boot),
        )
        .unwrap_err();
        assert!(
            error.contains("envelope page permission conflict"),
            "{error}"
        );
        assert_eq!(state.memory.load_word(0x1000).unwrap(), 0x00008067);
    }
}

fn bootstrap_minikernel_user_pages(
    state: &mut VMState,
    libs: &[LoadedLib],
    memory_lo: u32,
    memory_hi: u32,
    entry_pc: u32,
    contract_abi_len: usize,
    suite4_modules_present: bool,
    suite4_boot: Option<&Suite4PrelinkedBoot>,
) -> Result<u32, String> {
    let entry_page = entry_pc & !(MEMORY_PAGE_SIZE - 1);
    let entry_page_end = entry_page.saturating_add(MEMORY_PAGE_SIZE);
    if entry_page < memory_lo || entry_page_end > memory_hi {
        return Err(format!(
            "prelink entry page @0x{entry_page:08X} outside external user window"
        ));
    }

    let mut user_pages = BTreeMap::<u32, PagePermV1>::new();
    for lib in libs {
        for (start, end, flags) in loadable_va_mappings(&lib.elf, lib.base) {
            let raw = PagePermV1::try_from(flags).unwrap_or(0);
            let perm = if raw & PAGE_W != 0 {
                PAGE_R | PAGE_W
            } else if raw & PAGE_X != 0 {
                PAGE_R | PAGE_X
            } else {
                PAGE_R
            };
            for va in (start.max(memory_lo)..end.min(memory_hi)).step_by(MEMORY_PAGE_SIZE as usize)
            {
                user_pages
                    .entry(va)
                    .and_modify(|existing| {
                        *existing = if *existing & PAGE_W != 0 || perm & PAGE_W != 0 {
                            PAGE_R | PAGE_W
                        } else {
                            *existing | perm
                        };
                    })
                    .or_insert(perm);
            }
        }
    }
    reserve_user_page(&mut user_pages, entry_page, PAGE_R | PAGE_X, "entry")?;
    // The SDK stack/auxv lives in the final 64 KiB.  Do not eagerly map the
    // entire user window: that is hundreds of thousands of pages per invoke,
    // while gaps between ELF segments are intentionally inaccessible.
    for va in (memory_hi.saturating_sub(0x1_0000)..memory_hi).step_by(MEMORY_PAGE_SIZE as usize) {
        reserve_user_page(&mut user_pages, va, PAGE_R | PAGE_W, "stack")?;
    }
    if let Some(boot) = suite4_boot {
        for (_, envelope_base) in &boot.member_envelopes {
            reserve_user_page(&mut user_pages, *envelope_base, PAGE_R | PAGE_W, "envelope")?;
        }
    }

    let owner_slot = if suite4_boot.is_some() { 0 } else { 1 };
    let user_view = state
        .memory_views
        .create_view(MemoryViewMetadata::user_slot(
            owner_slot,
            memory_lo,
            memory_hi.saturating_sub(0x1_0000),
            memory_hi,
        ))
        .map_err(|error| format!("prelink user memory view: {error:?}"))?;
    let mut runs = Vec::new();
    let mut current: Option<(u32, u32, PagePermV1)> = None;
    for (&va, &perm) in &user_pages {
        match current {
            Some((start, end, run_perm)) if va == end && perm == run_perm => {
                current = Some((start, end + MEMORY_PAGE_SIZE, run_perm));
            }
            Some(run) => {
                runs.push(run);
                current = Some((va, va + MEMORY_PAGE_SIZE, perm));
            }
            None => {
                current = Some((va, va + MEMORY_PAGE_SIZE, perm));
            }
        }
    }
    if let Some(run) = current {
        runs.push(run);
    }
    for &(start, end, perm) in &runs {
        bootstrap_available_pages(state, start, end, perm)?;
        state
            .memory_views
            .set_view_perm(
                user_view,
                start,
                (end - start) / MEMORY_PAGE_SIZE,
                PAGE_U | perm,
            )
            .map_err(|error| format!("project prelink user pages @0x{start:08X}: {error:?}"))?;
    }
    if suite4_modules_present {
        let image_base = MODULE_IMAGE_POOL_ADDRESS;
        let image_end = image_base + MODULE_IMAGE_POOL_SIZE;
        bootstrap_available_pages(
            state,
            POOL_ABI_RESERVATION_BASE,
            image_base,
            PAGE_R | PAGE_W,
        )?;
        // The Suite4 stable module installer (freeze_installed_kernel) owns precise RX/R page classification.
        // Stable ABI V1 load_minikernel rejects legacy security_hook whole-pool PAGE_R|PAGE_X mappings. Avoid the
        // coarse mapping that previously included rodata in PF_X.
        bootstrap_available_pages(state, image_end, PRELINK_ABI_END, PAGE_R | PAGE_W)?;
    } else {
        bootstrap_available_pages(
            state,
            POOL_ABI_RESERVATION_BASE,
            PRELINK_ABI_END,
            PAGE_R | PAGE_W,
        )?;
    }
    state
        .memory_views
        .mark_kernel_only(
            TX_EXECUTION_INPUT_VA,
            TX_EXECUTION_INPUT_CAPACITY / MEMORY_PAGE_SIZE,
        )
        .map_err(|error| format!("mark tx input window kernel-only: {error:?}"))?;
    let abi_bytes = u32::try_from(contract_abi_len)
        .map_err(|_| "prelink contract ABI image too large".to_string())?;
    let abi_pages = abi_bytes.saturating_add(MEMORY_PAGE_SIZE - 1) / MEMORY_PAGE_SIZE;
    if abi_pages != 0 {
        state
            .memory_views
            .set_view_perm(
                user_view,
                MINIKERNEL_CONTRACT_ABI_BASE,
                abi_pages,
                PAGE_U | PAGE_R | PAGE_W,
            )
            .map_err(|error| format!("project prelink contract ABI: {error:?}"))?;
    }
    Ok(user_view)
}

fn enable_minikernel_call_gate(
    vm: &mut BaseVMImpl,
    boot_view: u32,
    memory_lo: u32,
    memory_hi: u32,
    max_steps: u32,
) -> Result<(), String> {
    let user_slot_span = memory_hi
        .checked_sub(memory_lo)
        .ok_or_else(|| "minikernel user slot span underflow".to_string())?;
    vm.enable_call_gate(CallGateConfig {
        kernel_entry: KernelEntryConfigV1::from_frozen_layout(),
        initial_memory_view: boot_view,
        user_slot_span,
        user_range: MemoryRange::new(memory_lo, memory_hi),
        kernel_range: MemoryRange::new(POOL_KERNEL_BASE, u32::MAX),
        initial_gas: u64::from(max_steps).saturating_mul(2),
    })
}

fn kernel_elf_cache() -> &'static Mutex<HashMap<u64, Arc<ElfFile>>> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Arc<ElfFile>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn parse_kernel_elf(kernel: &[u8]) -> Result<Arc<ElfFile>, String> {
    let key = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        kernel.hash(&mut hasher);
        hasher.finish()
    };
    let mut cache = kernel_elf_cache()
        .lock()
        .expect("mini-kernel ELF cache poisoned");
    if let Some(elf) = cache.get(&key) {
        return Ok(Arc::clone(elf));
    }
    let elf = Arc::new(
        ElfParser::parse_data(kernel).map_err(|e| format!("Failed to parse kernel ELF: {e}"))?,
    );
    cache.insert(key, Arc::clone(&elf));
    Ok(elf)
}

fn elf_page_perm_from_flags(flags: u32) -> Option<PagePermV1> {
    let perm = PagePermV1::try_from(flags).ok()?;
    if perm == 0 {
        return None;
    }
    let safe_perm = if perm & PAGE_W != 0 && perm & PAGE_X != 0 {
        (perm & !PAGE_W) | PAGE_R
    } else {
        perm
    };
    is_valid_page_perm(safe_perm).then_some(safe_perm)
}

fn merge_kernel_page_perm(first: PagePermV1, second: PagePermV1) -> PagePermV1 {
    let read = (first | second) & PAGE_R != 0;
    let write = (first | second) & PAGE_W != 0;
    let exec = (first | second) & PAGE_X != 0;
    if write {
        read.then_some(PAGE_R).unwrap_or(0) | PAGE_W
    } else if exec {
        read.then_some(PAGE_R).unwrap_or(0) | PAGE_X
    } else if read {
        PAGE_R
    } else {
        0
    }
}

fn aligned_kernel_pages(base: u32, size: u32) -> impl Iterator<Item = u32> {
    let lo = base & !(MEMORY_PAGE_SIZE - 1);
    let end = base.saturating_add(size);
    let hi = end.saturating_add(MEMORY_PAGE_SIZE - 1) & !(MEMORY_PAGE_SIZE - 1);
    (lo..hi).step_by(MEMORY_PAGE_SIZE as usize)
}

fn bind_kernel_elf_global_map(state: &mut VMState, elf: &ElfFile) -> Result<(), String> {
    let layout = &KERNEL_IMAGE_LAYOUT_V1;
    let kernel_base = POOL_KERNEL_BASE;
    let kernel_end = kernel_base.saturating_add(layout.kernel_span);
    let mut pages: BTreeMap<u32, PagePermV1> = BTreeMap::new();

    let mut note_page = |va: u32, perm: PagePermV1| -> Result<(), String> {
        if va < kernel_base || va >= kernel_end {
            return Err(format!("kernel page @0x{va:08X} outside kernel span"));
        }
        pages
            .entry(va)
            .and_modify(|existing| *existing = merge_kernel_page_perm(*existing, perm))
            .or_insert(perm);
        Ok(())
    };

    for (start, end, flags) in loadable_va_mappings(elf, 0) {
        let perm = elf_page_perm_from_flags(flags)
            .ok_or_else(|| format!("invalid kernel ELF page perm @0x{start:08X}"))?;
        for va in (start..end).step_by(MEMORY_PAGE_SIZE as usize) {
            note_page(va, perm)?;
        }
    }
    drop(note_page);

    let stack_base = kernel_base.saturating_add(layout.stack_base_offset);
    let control_page = kernel_base.saturating_add(layout.control_page_offset);
    for (base, size, perm) in [
        (stack_base, layout.stack_size, PAGE_R | PAGE_W),
        // Versioned entry/domain directories no longer alias the transaction input window.
        (
            POOL_ABI_RESERVATION_BASE + txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_TABLE_OFFSET,
            txplane_abi::suite::stable_v1::domain::DOMAIN_LAYOUT_TABLE_OFFSET
                + txplane_abi::suite::stable_v1::domain::DomainLayoutTableV1::BYTE_LEN
                - txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_TABLE_OFFSET,
            PAGE_R | PAGE_W,
        ),

        (control_page, layout.control_page_size, PAGE_R),
        (
            KERNEL_METADATA_PAGE_VA,
            KERNEL_METADATA_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (
            txplane_abi::suite::stable_v1::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_VA,
            txplane_abi::suite::stable_v1::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (KERNEL_STATE_VA, KERNEL_STATE_SIZE, PAGE_R | PAGE_W),
    ] {
        for va in aligned_kernel_pages(base, size) {
            if va < kernel_base || va >= kernel_end {
                return Err(format!("kernel page @0x{va:08X} outside kernel span"));
            }
            pages
                .entry(va)
                .and_modify(|existing| *existing = merge_kernel_page_perm(*existing, perm))
                .or_insert(perm);
        }
    }

    for (va, perm) in pages {
        bootstrap_identity_pages(&mut state.memory_views, va, 1, perm, None)
            .map_err(|error| format!("bind kernel page @0x{va:08X}: {error:?}"))?;
        if perm & PAGE_X != 0 {
            state
                .memory_views
                .mark_kernel_code(va, 1)
                .map_err(|error| format!("mark kernel-code @0x{va:08X}: {error:?}"))?;
        } else {
            state
                .memory_views
                .mark_kernel_only(va, 1)
                .map_err(|error| format!("mark kernel-only @0x{va:08X}: {error:?}"))?;
        }
    }
    Ok(())
}

fn load_and_bind_kernel_elf(elf: &ElfFile, state: &mut VMState) -> Result<(), String> {
    ElfParser::load_into_memory(elf, state)
        .map_err(|error| format!("Failed to load kernel ELF into memory: {error}"))?;
    bind_kernel_elf_global_map(state, elf)
}

/// Dedicated stack for a nested pool-native service ELF. The handler image is linked
/// near 0x0001_0000; this stack stays below the pool ABI reservation.
const KCALL_HANDLER_STACK_TOP: u32 = 0x0002_0000;

fn load_kcall_handler_elf(handler: &[u8], state: &mut VMState) -> Result<(ElfFile, u32), String> {
    let elf = ElfParser::parse_data(handler)
        .map_err(|error| format!("Failed to parse kcall_handler ELF: {error}"))?;
    let entry = elf.header.entry;
    if entry == 0 {
        return Err("kcall_handler ELF has zero entry point".into());
    }
    // `load_into_memory` is also an executable loader and assigns `state.pc` to
    // this ELF's entry. Here the mini-kernel remains the boot authority, so only
    // retain the mapped bytes and restore its control state afterwards.
    let kernel_pc = state.pc;
    ElfParser::load_into_memory(&elf, state)
        .map_err(|error| format!("Failed to load kcall_handler ELF: {error}"))?;
    state.pc = kernel_pc;
    Ok((elf, entry))
}

fn project_kcall_handler_user_pages(
    state: &mut VMState,
    user_view: u32,
    elf: &ElfFile,
) -> Result<(), String> {
    let mut pages = BTreeMap::<u32, PagePermV1>::new();
    for (start, end, flags) in loadable_va_mappings(elf, 0) {
        if end > POOL_ABI_RESERVATION_BASE {
            return Err(format!(
                "kcall_handler mapping 0x{start:08X}..0x{end:08X} overlaps pool ABI"
            ));
        }
        let raw = PagePermV1::try_from(flags).unwrap_or(0);
        let perm = if raw & PAGE_W != 0 {
            PAGE_R | PAGE_W
        } else if raw & PAGE_X != 0 {
            PAGE_R | PAGE_X
        } else {
            PAGE_R
        };
        for va in (start..end).step_by(MEMORY_PAGE_SIZE as usize) {
            pages
                .entry(va)
                .and_modify(|existing| *existing |= perm)
                .or_insert(perm);
        }
    }
    pages.insert(KCALL_HANDLER_STACK_TOP - MEMORY_PAGE_SIZE, PAGE_R | PAGE_W);

    for (va, perm) in pages {
        if perm & PAGE_W != 0 && perm & PAGE_X != 0 {
            return Err(format!("kcall_handler page @0x{va:08X} would be W+X"));
        }
        bootstrap_available_pages(state, va, va + MEMORY_PAGE_SIZE, perm)?;
        state
            .memory_views
            .set_view_perm(user_view, va, 1, PAGE_U | perm)
            .map_err(|error| format!("project kcall_handler page @0x{va:08X}: {error:?}"))?;
    }
    Ok(())
}

fn install_pool_native_handlers(
    vm: &mut BaseVMImpl,
    handler_entry: u32,
    execution_range: MemoryRange,
) -> Result<(), String> {
    vm.configure_nested_service_range(execution_range)?;
    let resume_pc = Rc::new(RefCell::new(None::<u32>));
    let saved_sp = Rc::new(RefCell::new(None::<u32>));
    let enter = {
        let resume_pc = Rc::clone(&resume_pc);
        let saved_sp = Rc::clone(&saved_sp);
        Rc::new(RefCell::new(move |state: &mut VMState| {
            if resume_pc.borrow().is_some() {
                return Err("nested service re-entry is not supported".to_owned());
            }
            *resume_pc.borrow_mut() = Some(state.pc.wrapping_add(4));
            *saved_sp.borrow_mut() = Some(state.get_register(2));
            state.set_register(2, KCALL_HANDLER_STACK_TOP);
            state
                .private_state_mut()
                .ok_or_else(|| "service requires an enabled CallGate".to_owned())?
                .set_nested_service_active(true);
            state.pc = handler_entry;
            Ok(EcallOutcome::Redirect)
        }))
    };
    for id in 0xF20..=0xF3E {
        let enter = Rc::clone(&enter);
        vm.register_ecall(id, move |state| enter.borrow_mut()(state))
            .expect("service handler must register before CallGate enable");
    }
    vm.register_ecall(0xF1E, move |state| {
        let resume = resume_pc
            .borrow_mut()
            .take()
            .ok_or_else(|| "service return without resume PC".to_owned())?;
        let sp = saved_sp
            .borrow_mut()
            .take()
            .ok_or_else(|| "service return without saved SP".to_owned())?;
        state.set_register(2, sp);
        state
            .private_state_mut()
            .ok_or_else(|| "service return requires an enabled CallGate".to_owned())?
            .set_nested_service_active(false);
        state.pc = resume;
        Ok(EcallOutcome::Redirect)
    })
    .expect("service return must register before CallGate enable");
    Ok(())
}

/// Run a linked SDK contract after booting through `kernel.elf`.
pub fn run_minikernel_contract_planned(
    kernel: &[u8],
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    max_steps: u32,
    plan: LinkPlan,
    memory_lo: u32,
    memory_hi: u32,
    kcall_handler: Option<&[u8]>,
    security_hook: Option<&SecurityHookStamp>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    let kernel_elf = parse_kernel_elf(kernel).map_err(pool_err)?;
    run_minikernel_contract_prepared(
        kernel,
        kernel_elf,
        libs,
        link_map_data,
        max_steps,
        plan,
        memory_lo,
        memory_hi,
        kcall_handler,
        security_hook,
    )
}

/// Run a linked SDK contract with a deployment-verified, parsed kernel image.
///
/// The parsed ELF is immutable and may be shared by multiple transactions. All
/// VM state, mappings, process slots and private pages are still constructed by
/// this function for exactly one invocation.
#[allow(clippy::too_many_arguments)]
pub fn run_minikernel_contract_prepared(
    kernel: &[u8],
    kernel_elf: Arc<ElfFile>,
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    max_steps: u32,
    plan: LinkPlan,
    memory_lo: u32,
    memory_hi: u32,
    kcall_handler: Option<&[u8]>,
    security_hook: Option<&SecurityHookStamp>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    run_minikernel_contract_prepared_inner(
        kernel,
        kernel_elf,
        libs,
        link_map_data,
        max_steps,
        plan,
        memory_lo,
        memory_hi,
        kcall_handler,
        security_hook,
        &[],
        None,
        #[cfg(feature = "test-support")]
        None,
        None,
        None,
    )
}

/// Run a linked SDK contract through the mini-kernel with a transaction ledger.
///
/// Profile-prelink execution still uses the dynamic linker, but terminal effects
/// must cross the same ledger port as the normal TxPlane interpreter.  Keeping a
/// separate entry point preserves the existing no-ledger prelink API used by ELF
/// tests while preventing a profile transaction from silently running without an
/// effect sink.
#[allow(clippy::too_many_arguments)]
pub fn run_minikernel_contract_prepared_with_ledger(
    kernel: &[u8],
    kernel_elf: Arc<ElfFile>,
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    max_steps: u32,
    plan: LinkPlan,
    memory_lo: u32,
    memory_hi: u32,
    kcall_handler: Option<&[u8]>,
    security_hook: Option<&SecurityHookStamp>,
    kcall_request_hooks: &[t7_reservation::RuntimeKCallRequestHook],
    module_runtime: Option<RuntimeImageRef<'_>>,
    suite4_boot: Option<&Suite4PrelinkedBoot>,
    ledger: Box<dyn LedgerPort>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    run_minikernel_contract_prepared_inner(
        kernel,
        kernel_elf,
        libs,
        link_map_data,
        max_steps,
        plan,
        memory_lo,
        memory_hi,
        kcall_handler,
        security_hook,
        kcall_request_hooks,
        module_runtime,
        suite4_boot,
        Some(ledger),
        #[cfg(feature = "test-support")]
        None,
    )
}

/// Test-support variant of [`run_minikernel_contract_prepared_with_ledger`].
///
/// The observer is detached and read-only; the controller only supplies exact
/// Kernel instruction watchpoints selected by the acceptance harness.
#[cfg(feature = "test-support")]
#[allow(clippy::too_many_arguments)]
pub fn run_minikernel_contract_prepared_with_ledger_and_test_support(
    kernel: &[u8],
    kernel_elf: Arc<ElfFile>,
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    max_steps: u32,
    plan: LinkPlan,
    memory_lo: u32,
    memory_hi: u32,
    kcall_handler: Option<&[u8]>,
    security_hook: Option<&SecurityHookStamp>,
    kcall_request_hooks: &[t7_reservation::RuntimeKCallRequestHook],
    module_runtime: Option<RuntimeImageRef<'_>>,
    suite4_boot: Option<&Suite4PrelinkedBoot>,
    ledger: Box<dyn LedgerPort>,
    transaction_id: u64,
    observer: super::super::test_support::TxPlaneExecutionObserver,
    controller: super::super::test_support::TxPlaneTestController,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    run_minikernel_contract_prepared_inner(
        kernel,
        kernel_elf,
        libs,
        link_map_data,
        max_steps,
        plan,
        memory_lo,
        memory_hi,
        kcall_handler,
        security_hook,
        kcall_request_hooks,
        module_runtime,
        suite4_boot,
        Some(ledger),
        Some((transaction_id, observer, controller)),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_minikernel_contract_prepared_inner(
    kernel: &[u8],
    kernel_elf: Arc<ElfFile>,
    libs: Vec<LoadedLib>,
    link_map_data: Vec<u8>,
    max_steps: u32,
    plan: LinkPlan,
    memory_lo: u32,
    memory_hi: u32,
    kcall_handler: Option<&[u8]>,
    security_hook: Option<&SecurityHookStamp>,
    kcall_request_hooks: &[t7_reservation::RuntimeKCallRequestHook],
    module_runtime: Option<RuntimeImageRef<'_>>,
    suite4_boot: Option<&Suite4PrelinkedBoot>,
    ledger: Option<Box<dyn LedgerPort>>,
    #[cfg(feature = "test-support")] test_support: Option<(
        u64,
        super::super::test_support::TxPlaneExecutionObserver,
        super::super::test_support::TxPlaneTestController,
    )>,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    if let Some(runtime) = module_runtime {
        // The prelinked path publishes the runtime later, so perform the same
        // concrete-Kernel security proof as the normal boot path up front.
        // Suite-name validation alone is insufficient for SECURITY modules.
        runtime
            .validate_for_boot_kernel(&kernel_elf)
            .map_err(pool_err)?;
    }
    let mut vm = BaseVMImpl::new(
        "minikernel-contract".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
        "mini-kernel runner for linked SDK contracts".to_string(),
        ExecutionStrategy::PerformanceOptimized,
        POOL_MEMORY_SIZE,
    );
    #[cfg(feature = "test-support")]
    if let Some((transaction_id, observer, controller)) = test_support {
        vm.attach_test_support(transaction_id, observer, controller);
    }
    vm.get_state_mut().ledger = ledger;
    vm.get_state_mut()
        .install_kcall_request_hooks(kcall_request_hooks.to_vec());

    // An OPD prelink invocation has no outer OPRT frame. Returning from the root
    // user slice therefore completes this transaction-local run directly.
    vm.register_ecall(0xF0A, |state| {
        state.exit_code = Some(state.get_register(10));
        state.pc = state.halt_pc();
        Ok(EcallOutcome::Halt)
    })
    .expect("prelink exit handler must register before CallGate enable");

    let guest_stdout_buf = Rc::new(RefCell::new(Vec::new()));
    install_capturing_write_handlers(&mut vm, guest_stdout_buf.clone());

    let boot_view = {
        let state = vm.get_state_mut();
        init_minikernel_memory_views(state, memory_lo, memory_hi).map_err(pool_err)?
    };
    {
        let state = vm.get_state_mut();
        load_and_bind_kernel_elf(&kernel_elf, state).map_err(pool_err)?;
        apply_pool_chain_seal_bytes(state, kernel).map_err(pool_err)?;
        if let Some(RuntimeImageRef::Validated(runtime)) = module_runtime {
            runtime.freeze_installed_kernel(state).map_err(pool_err)?;
        }
    }

    let kcall_handler = if let Some(bytes) = kcall_handler {
        Some(load_kcall_handler_elf(bytes, vm.get_state_mut()).map_err(pool_err)?)
    } else {
        None
    };

    if security_hook.is_some() {
        return Err(pool_err(
            "Stable ABI V1 rejects legacy reservation hooks; use the sealed Profile".into(),
        ));
    }

    let prepared = {
        let state = vm.get_state_mut();
        if suite4_boot.is_some() {
            prepare_suite4_dynamic_contract(state, &libs, &link_map_data, &plan)?
        } else {
            prepare_dynamic_contract(
                state,
                &libs,
                &link_map_data,
                &plan,
                MINIKERNEL_CONTRACT_ABI_BASE,
            )?
        }
    };
    let executable_end = libs
        .iter()
        .filter_map(|lib| executable_text_end(&lib.elf, lib.base))
        .max()
        .unwrap_or(memory_hi);
    let text_end = executable_end & !(MEMORY_PAGE_SIZE - 1);
    let text_end = text_end.min(memory_hi);
    let user_view = {
        let state = vm.get_state_mut();
        let projected_entry = if suite4_boot.is_some() {
            prepared.entry_point
        } else {
            prepared.start_pc
        };
        bootstrap_minikernel_user_pages(
            state,
            &libs,
            memory_lo,
            memory_hi,
            projected_entry,
            prepared
                .contract_image
                .as_ref()
                .map_or(0, |image| image.total_size as usize),
            module_runtime.is_some_and(|runtime| !runtime.modules().is_empty()),
            suite4_boot,
        )
        .map_err(pool_err)?
    };
    // ABI backing is allocated while the USER view is prepared. Stamp the
    // selected profile afterwards so page initialization cannot erase it.
    if let Some(runtime) = module_runtime {
        stamp_module_runtime(vm.get_state_mut(), runtime).map_err(pool_err)?;
    }
    if let Some((handler_elf, _)) = &kcall_handler {
        project_kcall_handler_user_pages(vm.get_state_mut(), user_view, handler_elf)
            .map_err(pool_err)?;
    }
    if let Some(boot) = suite4_boot {
        let state = vm.get_state_mut();
        state
            .memory_views
            .publish_cold_backing_for_load(
                0,
                boot.domain_load_handle,
                boot.domain_load_key,
                user_view,
            )
            .map_err(|error| pool_err(format!("publish user backing: {error:?}")))?;
        // Dynamic linking, relocations and ABI staging construct the immutable
        // baseline. None of those deployment-time writes are transaction dirt.
        state
            .memory_views
            .reset_dirty_for_owner(0, &mut state.memory);
        state
            .memory_views
            .retire_view_backing(user_view, &mut state.memory)
            .map_err(|error| pool_err(format!("seal user backing: {error:?}")))?;
        state
            .domain_images
            .register_prepared_load(
                PreparedDomainLoad {
                    domain_load_handle: boot.domain_load_handle,
                    domain_load_key: boot.domain_load_key,
                    member_envelopes: boot.member_envelopes.clone(),
                },
                memory_hi.saturating_sub(memory_lo),
            )
            .map_err(|error| pool_err(format!("register load backing: {error}")))?;
    } else {
        vm.get_state_mut()
            .memory_views
            .publish_cold_backing(1, 2, user_view)
            .map_err(|error| pool_err(format!("publish active user backing: {error:?}")))?;
    }
    if let Some((handler_elf, entry)) = &kcall_handler {
        let mappings = loadable_va_mappings(handler_elf, 0);
        let start = mappings
            .iter()
            .map(|(start, _, _)| *start)
            .min()
            .unwrap_or(*entry);
        let end = mappings
            .iter()
            .map(|(_, end, _)| *end)
            .max()
            .unwrap_or(*entry);
        install_pool_native_handlers(&mut vm, *entry, MemoryRange::new(start, end))
            .map_err(pool_err)?;
    }
    enable_minikernel_call_gate(&mut vm, boot_view, memory_lo, memory_hi, max_steps)
        .map_err(pool_err)?;
    if suite4_boot.is_some() {
        let state = vm.get_state_mut();
        state.pc = kernel_elf.header.entry;
        state.preserve_guest_sp = true;
    } else {
        let state = vm.get_state_mut();
        stamp_sdk_contract_user_slice(
            state,
            prepared.start_pc,
            prepared.sp,
            text_end,
            memory_lo,
            memory_hi,
        )
        .map_err(pool_err)?;
        let host_view_offset = core::mem::offset_of!(PoolProcessPcb, reserved) as u32;
        state
            .store_word(
                PoolProcessPcb::slot_address(1) + host_view_offset,
                user_view,
            )
            .map_err(pool_err)?;
        state.set_register(REG_SP as usize, prepared.sp);
        state.set_register(REG_RA as usize, TRAMPOLINE_BASE);
        state.set_register(REG_A0 as usize, prepared.auxv.base);
        state.set_register(REG_A1 as usize, prepared.auxv.size);
        state.pc = prepared.start_pc;
        let private = state
            .private_state_mut()
            .ok_or_else(|| pool_err("enabled CallGate did not publish VM-private state".into()))?;
        private.install_active_memory_view(user_view);
        private.enter_user_mode();
        state.preserve_guest_sp = true;
    }

    if let Err(trap) = vm.run_execution_loop_quiet(max_steps) {
        return Err(PrelinkedRunError::ExecutionTrap(trap));
    }

    let final_pc = vm.get_state().pc;
    let exit_code = vm
        .exit_code()
        .ok_or(PrelinkedRunError::NoExit { pc: final_pc })?;

    let guest_cycles = vm.get_metrics().performance.base.instructions_executed;
    let user_kcalls = vm.get_state().user_kcalls();
    let cross_domain_calls = vm.get_state().cross_domain_calls();
    let memory_logical_len = vm.get_state().memory.logical_len();
    let kernel_fail_stop = vm.get_state().kernel_fail_stop;
    let contract_return = prepared
        .contract_image
        .as_ref()
        .map(|image| image.read_return_bytes(&vm.get_state().memory))
        .transpose()?
        .unwrap_or_default();
    let security_execution_evidence = {
        use txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1;
        let mut bytes = Vec::with_capacity(SecurityExecutionEvidenceV1::BYTE_LEN);
        vm.get_state_mut()
            .load_bytes(
                &mut bytes,
                SecurityExecutionEvidenceV1::metadata_page_address(),
                SecurityExecutionEvidenceV1::BYTE_LEN as u32,
            )
            .ok()
            .and_then(|()| SecurityExecutionEvidenceV1::from_le_bytes(&bytes))
    };
    let has_ledger = vm.get_state().ledger.is_some();
    let memory = if has_ledger {
        // Material resolution has already copied every borrowed range, and the
        // ABI return was read above. Do not clone the sparse 4 GiB guest memory
        // just to carry an already-collected return value back to the chain.
        vm.get_state_mut()
            .reclaim()
            .map_err(|error| pool_err(format!("profile VM reclaim: {error}")))?;
        GuestMemory::new(0)
    } else {
        std::mem::replace(&mut vm.get_state_mut().memory, GuestMemory::new(0))
    };
    let guest_stdout = String::from_utf8_lossy(&guest_stdout_buf.borrow()).into_owned();

    Ok(PrelinkedExecution {
        memory,
        memory_logical_len,
        exit_code,
        guest_cycles,
        user_kcalls,
        cross_domain_calls,
        entry_point: prepared.entry_point,
        start_pc: prepared.start_pc,
        initial_sp: prepared.sp,
        init_functions: prepared.init_functions,
        abi_layout: None,
        abi_readback: None,
        block_metering: None,
        link_report: prepared.link_report,
        contract_abi_image: prepared.contract_image,
        contract_return,
        kernel_fail_stop,
        security_execution_evidence,
        guest_stdout,
    })
}

fn stamp_module_runtime(state: &mut VMState, runtime: RuntimeImageRef<'_>) -> Result<(), String> {
    use txplane_abi::suite::stable_v1::service_cap::ServiceCapTableV1;

    let service_caps = ServiceCapTableV1::empty_active();
    let mut service_header = [0u8; 16];
    for (index, word) in [
        service_caps.magic,
        service_caps.version,
        service_caps.entry_count,
        service_caps.dispatch_count,
    ]
    .into_iter()
    .enumerate()
    {
        service_header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    state
        .write_backend_bytes(ServiceCapTableV1::reservation_address(), &service_header)
        .map_err(|error| format!("write service-cap directory: {error}"))?;
    publish_runtime(state, runtime)
}
