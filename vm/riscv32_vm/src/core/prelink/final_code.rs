//! Verification of the bytes actually produced by loading and relocation.
//! Each scan is member-local; a neighboring library is never a direct target.

use super::{LoadedLib, PrelinkedRunError};
use crate::core::vm_state::VMState;
use txplane_abi::support::rv32_verify::{
    ExecutableRegion, Isa, MAX_EXECUTABLE_BYTES, MAX_EXECUTABLE_REGIONS, ScanSummary,
    verify_regions,
};

#[cfg(test)]
thread_local! {
    static FINAL_CODE_SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn error(lib: &LoadedLib, reason: impl std::fmt::Debug) -> PrelinkedRunError {
    PrelinkedRunError::Memory(format!("final linked code `{}`: {reason:?}", lib.name))
}

/// Match the loader's RVA/absolute convention, but reject arithmetic wrap.
fn address(base: u32, raw: u32) -> Option<u32> {
    if raw >= base {
        Some(raw)
    } else {
        base.checked_add(raw)
    }
}

/// Reject overlays before loading: otherwise a writable/data segment from one
/// member could replace executable bytes attributed to another member.
pub(super) fn validate_layout(libs: &[LoadedLib]) -> Result<(), PrelinkedRunError> {
    const MAX_LAYOUT_BYTES: u64 = 64 * 1024 * 1024;
    if libs.is_empty()
        || libs.len() > txplane_abi::suite::stable_v1::domain_table::DOMAIN_TABLE_MAX_MEMBERS
    {
        return Err(PrelinkedRunError::Memory(
            "final link member limit exceeded".into(),
        ));
    }
    let mut total_bytes = 0u64;
    let mut total_headers = 0usize;
    let mut spans = Vec::new();
    let mut page_spans = Vec::new();
    for lib in libs {
        total_headers = total_headers
            .checked_add(lib.elf.program_headers().len())
            .ok_or_else(|| error(lib, "segment limit"))?;
        if total_headers > MAX_EXECUTABLE_REGIONS {
            return Err(error(lib, "segment limit"));
        }
        if lib.elf.header_flags() & 1 != 0 {
            return Err(error(lib, "compressed ISA flag"));
        }
        let mut bytes = 0u32;
        let mut executable_count = 0;
        for ph in lib
            .elf
            .program_headers()
            .iter()
            .filter(|ph| ph.r#type == 1 && ph.memsz != 0)
        {
            total_bytes += u64::from(ph.memsz);
            if total_bytes > MAX_LAYOUT_BYTES {
                return Err(error(lib, "total layout capacity exceeded"));
            }
            let start = address(lib.base, ph.vaddr).ok_or_else(|| error(lib, "address wraps"))?;
            let end = start
                .checked_add(ph.memsz)
                .ok_or_else(|| error(lib, "extent wraps"))?;
            if ph.filesz > ph.memsz || ph.flags & 3 == 3 {
                return Err(error(lib, "invalid or writable executable segment"));
            }
            if spans.iter().any(|&(a, b)| start < b && a < end) {
                return Err(error(lib, "overlapping loaded members/segments"));
            }
            spans.push((start, end));
            // Non-overlapping bytes can still require incompatible page permissions. Reject promotion of unscanned
            // R/RW data to executable or an RW merge that would turn verified code NX.
            let page = u64::from(crate::core::memory_view::MEMORY_PAGE_SIZE);
            let first_page = u64::from(start) / page;
            let end_page = u64::from(end).div_ceil(page);
            let executable = ph.flags & 1 != 0;
            if page_spans.iter().any(|&(first, last, exec)| {
                first_page < last && first < end_page && executable != exec
            }) {
                return Err(error(
                    lib,
                    "executable and non-executable segments share a page",
                ));
            }
            page_spans.push((first_page, end_page, executable));
            if ph.flags & 1 != 0 {
                bytes = bytes
                    .checked_add(ph.memsz)
                    .ok_or_else(|| error(lib, "scan limit"))?;
                executable_count += 1;
                if bytes > MAX_EXECUTABLE_BYTES || executable_count > MAX_EXECUTABLE_REGIONS {
                    return Err(error(lib, "scan limit"));
                }
            }
        }
    }
    Ok(())
}

/// Called only while building an immutable BakedLink, after the last relocation.
pub(super) fn verify_loaded(
    state: &VMState,
    libs: &[LoadedLib],
) -> Result<Vec<ScanSummary>, PrelinkedRunError> {
    let mut summaries = Vec::with_capacity(libs.len());
    for lib in libs {
        let mut contents = Vec::new();
        for ph in lib
            .elf
            .program_headers()
            .iter()
            .filter(|ph| ph.r#type == 1 && ph.flags & 1 != 0 && ph.memsz != 0)
        {
            let start = address(lib.base, ph.vaddr).ok_or_else(|| error(lib, "address wraps"))?;
            let bytes = state
                .memory
                .read_bytes(start, ph.memsz as usize)
                .map_err(|reason| error(lib, reason))?;
            contents.push((start, bytes));
        }
        let regions: Vec<_> = contents
            .iter()
            .map(|(address, bytes)| ExecutableRegion {
                address: *address,
                bytes,
                memory_size: bytes.len() as u32,
            })
            .collect();
        // Shared DSOs commonly have e_entry=0 and use an exported symbol. The
        // selected entry is checked separately against these final code bytes.
        #[cfg(test)]
        FINAL_CODE_SCANS.with(|count| count.set(count.get() + 1));
        summaries.push(
            verify_regions(&regions, &[], Isa::Rv32im, true)
                .map_err(|reason| error(lib, reason))?,
        );
    }
    Ok(summaries)
}

pub(super) fn verify_generated(address: u32, words: &[u32]) -> Result<(), PrelinkedRunError> {
    #[cfg(test)]
    FINAL_CODE_SCANS.with(|count| count.set(count.get() + 1));
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    verify_regions(
        &[ExecutableRegion {
            address,
            bytes: &bytes,
            memory_size: bytes.len() as u32,
        }],
        &[address],
        Isa::Rv32im,
        true,
    )
    .map(|_| ())
    .map_err(|reason| PrelinkedRunError::Memory(format!("generated code: {reason:?}")))
}

/// Construct only after the final scan succeeds. Bytes outside RX segments on executable pages must remain zero
/// barriers.
pub(super) fn snapshot_code_pages(
    state: &VMState,
    libs: &[LoadedLib],
) -> Result<std::collections::BTreeMap<u32, crate::core::guest_memory::SharedPage>, PrelinkedRunError>
{
    let mut pages = std::collections::BTreeMap::new();
    for lib in libs {
        for ph in lib
            .elf
            .program_headers()
            .iter()
            .filter(|ph| ph.r#type == 1 && ph.flags & 1 != 0 && ph.memsz != 0)
        {
            let start = address(lib.base, ph.vaddr).ok_or_else(|| error(lib, "address wraps"))?;
            let bytes = state
                .memory
                .read_bytes(start, ph.memsz as usize)
                .map_err(|e| error(lib, e))?;
            let mut offset = 0;
            while offset < bytes.len() {
                let at = u64::from(start) + offset as u64;
                let in_page = at as usize % 4096;
                let length = (4096 - in_page).min(bytes.len() - offset);
                let page = pages
                    .entry((at / 4096) as u32)
                    .or_insert_with(|| std::sync::Arc::new([0u8; 4096]));
                std::sync::Arc::get_mut(page).expect("unpublished code page must have unique ownership")[in_page..in_page + length]
                    .copy_from_slice(&bytes[offset..offset + length]);
                offset += length;
            }
        }
    }
    for (index, page) in &pages {
        if state.memory.copy_page(*index).as_ref() != page.as_ref() {
            return Err(PrelinkedRunError::Memory(
                "unverified bytes in executable page padding".into(),
            ));
        }
    }
    Ok(pages)
}

/// Bind the selected entry/init function to a real final instruction. This is
/// a constant-size boundary read, not another complete code scan.
pub(super) fn verify_entry(
    state: &VMState,
    libs: &[LoadedLib],
    pc: u32,
) -> Result<(), PrelinkedRunError> {
    use txplane_abi::support::rv32_verify::{is_instruction, is_terminal};
    let mapped = pc % 4 == 0
        && libs.iter().any(|lib| {
            lib.elf.program_headers().iter().any(|ph| {
                ph.r#type == 1
                    && ph.flags & 3 == 1
                    && address(lib.base, ph.vaddr).is_some_and(|start| {
                        start <= pc
                            && start
                                .checked_add(ph.memsz)
                                .zip(pc.checked_add(4))
                                .is_some_and(|(end, next)| next <= end)
                    })
            })
        });
    if !mapped {
        return Err(PrelinkedRunError::Memory(format!(
            "final entry 0x{pc:08x} outside executable member"
        )));
    }
    let bytes = state
        .memory
        .read_bytes(pc, 4)
        .map_err(PrelinkedRunError::Memory)?;
    let word = u32::from_le_bytes(bytes.try_into().expect("four-byte read"));
    if is_terminal(word) || !is_instruction(word, Isa::Rv32im) {
        return Err(PrelinkedRunError::Memory(format!(
            "final entry 0x{pc:08x} is not an instruction"
        )));
    }
    Ok(())
}

/// Initialization writes must not replace any already verified member bytes.
/// Execute permissions apply to whole pages. Initialization must not fill gaps on an RX page with new code.
pub(super) fn validate_host_write(
    libs: &[LoadedLib],
    start: u32,
    length: usize,
) -> Result<(), PrelinkedRunError> {
    let end = u64::from(start)
        .checked_add(length as u64)
        .filter(|end| *end <= u64::from(u32::MAX) + 1)
        .ok_or_else(|| PrelinkedRunError::Memory("host initialization extent wraps".into()))?;
    for lib in libs {
        for ph in lib
            .elf
            .program_headers()
            .iter()
            .filter(|ph| ph.r#type == 1 && ph.memsz != 0)
        {
            let member_start =
                address(lib.base, ph.vaddr).ok_or_else(|| error(lib, "address wraps"))?;
            let member_end = u64::from(member_start) + u64::from(ph.memsz);
            let (protected_start, protected_end) = if ph.flags & 1 != 0 {
                let page = u64::from(crate::core::memory_view::MEMORY_PAGE_SIZE);
                (
                    u64::from(member_start) / page * page,
                    member_end.div_ceil(page) * page,
                )
            } else {
                (u64::from(member_start), member_end)
            };
            if length != 0 && u64::from(start) < protected_end && protected_start < end {
                return Err(error(lib, "host initialization overlaps linked member"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{
        bake_key, baked_link_cache,
        link::Unresolved,
        load_and_link,
        test_elf::{DynEntry, ElfBuilder},
    };
    use super::*;
    use crate::core::elf_loader::{ElfParser, load_pt_load_at_base};
    use std::sync::Arc;

    fn library(final_word: Option<u32>, code_address: u32) -> LoadedLib {
        let mut builder = ElfBuilder::new(code_address).with_code(&[0x00008067]);
        if let Some(word) = final_word {
            let relocation: Vec<_> = [code_address, 3, word]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
            builder = builder
                .with_segment(0x2000, relocation)
                .with_dynamic(&[DynEntry::new(7, 0x2000), DynEntry::new(8, 12)]);
        }
        let mut elf = ElfParser::parse_data(&builder.build()).unwrap();
        for ph in &mut elf.program_headers {
            ph.flags = if ph.vaddr == code_address { 5 } else { 6 };
        }
        LoadedLib {
            name: "final-code-test".into(),
            base: 0,
            elf: Arc::new(elf),
        }
    }

    #[test]
    fn final_relocation_is_scanned_before_cache_publication() {
        let lib = library(Some(0x13), 0x1000);
        let mut state = VMState::new(1usize << 32);
        load_pt_load_at_base(&mut state, &lib.elf, lib.base).unwrap();
        verify_loaded(&state, std::slice::from_ref(&lib)).unwrap(); // original ret is valid
        let libs = [lib];
        let error = load_and_link(&mut state, &libs, Unresolved::Reject)
            .err()
            .unwrap();
        assert!(error.to_string().contains("Continuation"));
        assert!(
            !baked_link_cache()
                .lock()
                .unwrap()
                .contains_key(&bake_key(&libs, Unresolved::Reject))
        );
    }

    #[test]
    fn cache_reuses_final_scan_and_exact_relocated_bytes() {
        let libs = [library(Some(0x0000006f), 0x1000), library(None, 0x3000)]; // Two independent members
        let mut first_state = VMState::new(1usize << 32);
        let first = load_and_link(&mut first_state, &libs, Unresolved::Reject).unwrap();
        let scans = FINAL_CODE_SCANS.with(std::cell::Cell::get);
        let mut next_state = VMState::new(1usize << 32);
        let next = load_and_link(&mut next_state, &libs, Unresolved::Reject).unwrap();
        assert!(Arc::ptr_eq(&first, &next));
        assert_eq!(first._static_scans[0].instructions, 1);
        let template = &first.code_pages.pages[&1];
        for state in [&mut first_state, &mut next_state] {
            assert!(Arc::ptr_eq(&state.memory.shared_page(1).unwrap(), template));
            assert!(state.memory.store_word(0x1000, 0x13).is_err());
            assert!(state.memory.store_word(0x1004, 0x13).is_err());
        }
        assert_eq!(
            next_state.memory.read_bytes(0x1000, 4).unwrap(),
            0x6fu32.to_le_bytes()
        );
        verify_entry(&next_state, &libs, 0x1000).unwrap();
        assert!(verify_entry(&next_state, &libs, 0x2000).is_err());
        // Reloading in the same VM must not write to shared code pages. Reuse the same template.
        load_and_link(&mut next_state, &libs, Unresolved::Reject).unwrap();
        assert!(Arc::ptr_eq(
            &next_state.memory.shared_page(1).unwrap(),
            template
        ));
        {
            use crate::core::memory_view::{MemoryBackendConfig, bootstrap_identity_pages};
            use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_X};
            let tables = &mut next_state.memory_views;
            tables.configure(MemoryBackendConfig {
                backend_page_count: 0x100000,
                alloc_base_page: 8,
                alloc_limit_page: 0x100000,
                user_arena_base: 0x1000,
                slot_span: 0x10000,
                max_slots: 1,
            });
            bootstrap_identity_pages(tables, 0x1000, 2, PAGE_R | PAGE_X, None).unwrap();
            bootstrap_identity_pages(tables, 0x3000, 1, PAGE_R | PAGE_X, None).unwrap();
            let view = tables.create_slot_view(0).unwrap();
            tables
                .set_view_perm(view, 0x1000, 1, PAGE_R | PAGE_U | PAGE_X)
                .unwrap();
            tables
                .set_view_perm(view, 0x3000, 1, PAGE_R | PAGE_U | PAGE_X)
                .unwrap();
            next_state
                .domain_images
                .register_prepared_load(
                    crate::core::domain_image::PreparedDomainLoad {
                        domain_load_handle: 7,
                        domain_load_key: [7; 32],
                        member_envelopes: vec![(0, 0x4000), (1, 0x5000)],
                    },
                    0x10000,
                )
                .unwrap();
            // This code-only fixture publishes no private pages. Explicitly establish the identity needed to group
            // retired dirty pages.
            tables.backing_id_for_slot(0).unwrap();
            tables
                .publish_cold_backing_for_load(0, 7, [7; 32], view)
                .unwrap();
            use host_call::memory::MemoryTransactionOps;
            let mut tx = crate::core::memory_txn::MemoryTransaction::begin(tables);
            tx.clear_view_perm(view, 0x3000, 1).unwrap();
            tx.set_view_perm(view, 0x1000, 1, PAGE_R | PAGE_U).unwrap();
            assert!(
                tx.set_view_perm(view, 0x2000, 1, PAGE_R | PAGE_U | PAGE_X)
                    .is_err()
            );
            assert!(Arc::ptr_eq(
                &next_state.memory.shared_page(1).unwrap(),
                template
            ));
            tables
                .retire_view_backing(view, &mut next_state.memory)
                .unwrap();
            assert!(!tables.contains_view(view));
            let restored = tables.create_slot_view(0).unwrap();
            #[cfg(not(feature = "e07-lifetime-retain"))]
            tables
                .restore_retired_backing_for_load(0, [7; 32], restored)
                .unwrap();
            #[cfg(feature = "e07-lifetime-retain")]
            tables.test_cold_reactivate_retained(&mut next_state.memory, 0, restored, None);
            assert_ne!(view, restored);
            assert!(Arc::ptr_eq(
                &next_state.memory.shared_page(1).unwrap(),
                template
            ));
            assert!(next_state.memory.store_word(0x1000, 0x13).is_err());
            assert_eq!(FINAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        }
        let poisoned_libs = [library(None, 0x1000)];
        let mut poisoned = VMState::new(1usize << 32);
        poisoned.memory.store_word(0x1004, 0x13).unwrap();
        let error = load_and_link(&mut poisoned, &poisoned_libs, Unresolved::Reject)
            .err()
            .unwrap();
        assert!(error.to_string().contains("padding"));
        assert!(
            !baked_link_cache()
                .lock()
                .unwrap()
                .contains_key(&bake_key(&poisoned_libs, Unresolved::Reject))
        );
    }

    #[test]
    fn neighboring_member_is_not_a_legal_direct_target() {
        let libs = [library(Some(0x0080006f), 0x1000), library(None, 0x1008)];
        let mut state = VMState::new(1usize << 32);
        let error = load_and_link(&mut state, &libs, Unresolved::Reject)
            .err()
            .unwrap();
        assert!(error.to_string().contains("DirectEdge"));
        let overlap = [library(None, 0x1000), library(None, 0x1000)];
        assert!(validate_layout(&overlap).is_err());
    }

    #[test]
    fn generated_stubs_use_the_same_edge_and_terminal_rules() {
        verify_generated(0x1000, &[0x13, 0x00008067]).unwrap();
        assert!(verify_generated(0x1000, &[0x13]).is_err());
        assert!(verify_generated(0x1000, &[0x0080006f, 0x00008067]).is_err());
    }

    #[test]
    fn host_initialization_cannot_add_code_in_executable_page_gaps() {
        let libs = [library(None, 0x1004)];
        // Both ranges avoid the original four instruction bytes but share their RX page.
        for (start, length) in [(0x1000, 4), (0x1008, 4), (0x1fff, 1), (0xfff, 2)] {
            assert!(validate_host_write(&libs, start, length).is_err());
        }
        for (start, length) in [(0xffc, 4), (0x2000, 4), (0x1004, 0)] {
            validate_host_write(&libs, start, length).unwrap();
        }
        // Enforce byte-level protection for non-executable segments without prohibiting writes across entire data
        // pages.
        let mut data = library(None, 0x1004);
        Arc::make_mut(&mut data.elf).program_headers[0].flags = 6;
        validate_host_write(&[data], 0x1008, 4).unwrap();
    }

    #[test]
    fn mixed_execute_pages_reject_before_publication_in_either_member_order() {
        for flags in [4, 6] {
            let code = library(None, 0x1000);
            let mut data = library(None, 0x1008);
            Arc::make_mut(&mut data.elf).program_headers[0].flags = flags;
            for libs in [[code.clone(), data.clone()], [data.clone(), code.clone()]] {
                let mut state = VMState::new(1usize << 32);
                state.memory.store_word(0x1000, 0x12345678).unwrap();
                let error = load_and_link(&mut state, &libs, Unresolved::Reject)
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("share a page"), "{error}");
                assert_eq!(state.memory.load_word(0x1000).unwrap(), 0x12345678);
                assert!(
                    !baked_link_cache()
                        .lock()
                        .unwrap()
                        .contains_key(&bake_key(&libs, Unresolved::Reject))
                );
            }
            let mut adjacent = library(None, 0x2000);
            Arc::make_mut(&mut adjacent.elf).program_headers[0].flags = flags;
            validate_layout(&[code, adjacent]).unwrap();

            let mut same_member = library(None, 0x1000);
            let headers = &mut Arc::make_mut(&mut same_member.elf).program_headers;
            let mut data_header = headers[0].clone();
            data_header.vaddr = 0x1008;
            data_header.flags = flags;
            headers.push(data_header);
            for reverse in [false, true] {
                if reverse {
                    Arc::make_mut(&mut same_member.elf)
                        .program_headers
                        .reverse();
                }
                assert!(
                    validate_layout(std::slice::from_ref(&same_member))
                        .unwrap_err()
                        .to_string()
                        .contains("share a page")
                );
            }
        }
    }

    #[test]
    fn layout_limits_apply_before_loading_non_executable_bss() {
        let mut lib = library(None, 0x1000);
        let elf = Arc::make_mut(&mut lib.elf);
        elf.program_headers[0].flags = 6;
        elf.program_headers[0].memsz = 65 * 1024 * 1024;
        assert!(
            validate_layout(&[lib])
                .unwrap_err()
                .to_string()
                .contains("capacity")
        );
        let mut lib = library(None, 0x1000);
        let elf = Arc::make_mut(&mut lib.elf);
        let mut empty = elf.program_headers[0].clone();
        empty.memsz = 0;
        elf.program_headers = vec![empty; MAX_EXECUTABLE_REGIONS + 1];
        assert!(
            validate_layout(&[lib])
                .unwrap_err()
                .to_string()
                .contains("segment limit")
        );
        let libs = vec![
            library(None, 0x1000);
            txplane_abi::suite::stable_v1::domain_table::DOMAIN_TABLE_MAX_MEMBERS + 1
        ];
        assert!(
            validate_layout(&libs)
                .unwrap_err()
                .to_string()
                .contains("member limit")
        );
    }

    #[test]
    fn prelinked_and_generated_launches_reuse_their_immutable_cache_entries() {
        let libs = [library(Some(0x13), 0x1000), library(None, 0x3000)];
        let mut state = VMState::new(1usize << 32);
        // A prelinked input is scanned as installed, without applying its relocation.
        let first =
            super::super::load_final_code(&mut state, &libs, Unresolved::Reject, false).unwrap();
        let next =
            super::super::load_final_code(&mut state, &libs, Unresolved::Reject, false).unwrap();
        assert!(Arc::ptr_eq(&first, &next));
        assert!(load_and_link(&mut state, &libs, Unresolved::Reject).is_err());
        let first_launch = first.launch(&[0x1000], 0x1000).unwrap();
        let next_launch = first.launch(&[0x1000], 0x1000).unwrap();
        assert!(Arc::ptr_eq(&first_launch, &next_launch));
        let other_launch = first.launch(&[], 0x1000).unwrap();
        let other_entry = first.launch(&[0x1000], 0x3000).unwrap();
        assert!(!Arc::ptr_eq(&first_launch, &other_launch));
        assert!(!Arc::ptr_eq(&first_launch, &other_entry));
        let scans = FINAL_CODE_SCANS.with(std::cell::Cell::get);
        for _ in 0..3 {
            assert!(Arc::ptr_eq(&first_launch, &first.launch(&[0x1000], 0x1000).unwrap()));
            assert!(Arc::ptr_eq(&other_launch, &first.launch(&[], 0x1000).unwrap()));
            assert!(Arc::ptr_eq(&other_entry, &first.launch(&[0x1000], 0x3000).unwrap()));
            assert_eq!(FINAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        }
    }

    #[test]
    fn generated_launch_page_padding_cannot_replace_read_only_member_data() {
        let data_address = super::super::init_array::TRAMPOLINE_BASE + 0x800;
        let builder = ElfBuilder::new(0x1000)
            .with_code(&[0x00008067])
            .with_segment(data_address, vec![0x5a; 4]);
        let mut elf = ElfParser::parse_data(&builder.build()).unwrap();
        for ph in &mut elf.program_headers {
            ph.flags = if ph.vaddr == 0x1000 { 5 } else { 4 };
        }
        let libs = [LoadedLib {
            name: "launch-padding-data".into(),
            base: 0,
            elf: Arc::new(elf),
        }];
        let mut state = VMState::new(1usize << 32);
        let baked = load_and_link(&mut state, &libs, Unresolved::Reject).unwrap();
        assert!(baked.launch(&[], 0x1000).is_err());
        assert_eq!(state.memory.read_bytes(data_address, 4).unwrap(), [0x5a; 4]);
        let launch = super::super::init_array::PreparedLaunch::new(&[], 0x1000).unwrap();
        assert!(launch.overlaps(data_address, 4));
        assert!(!launch.overlaps(data_address, 0));
        assert!(!launch.overlaps(super::super::init_array::TRAMPOLINE_BASE + 4096, 4));
    }

    #[test]
    fn generated_launch_installs_immutable_pages_and_reuses_the_final_version() {
        let launch = super::super::init_array::PreparedLaunch::new(&[0x1000], 0x2000).unwrap();
        let mut state = VMState::new(1usize << 32);
        let start = launch.install(&mut state).unwrap();
        let page = state.memory.shared_page(start / 4096).unwrap();
        assert!(state.memory.store_word(start, 0x13).is_err());
        assert!(state.memory.store_word(start + 100, 0x13).is_err());
        launch.install(&mut state).unwrap();
        assert!(Arc::ptr_eq(
            &page,
            &state.memory.shared_page(start / 4096).unwrap()
        ));
        let changed = super::super::init_array::PreparedLaunch::new(&[0x1004], 0x2000).unwrap();
        assert!(changed.install(&mut state).is_err());
        assert!(Arc::ptr_eq(
            &page,
            &state.memory.shared_page(start / 4096).unwrap()
        ));
    }

    #[test]
    fn generated_and_metadata_writes_cannot_replace_verified_code() {
        for pc in [
            super::super::init_array::TRAMPOLINE_BASE,
            super::super::init_array::INIT_STUB_BASE,
        ] {
            let libs = [library(None, pc)];
            let mut state = VMState::new(1usize << 32);
            let baked = load_and_link(&mut state, &libs, Unresolved::Reject).unwrap();
            assert!(baked.launch(&[pc], pc).is_err());
        }
        for pc in [
            super::super::LINK_MAP_BASE,
            super::super::abi::ABI_RESERVATION_BASE,
        ] {
            let libs = [library(None, pc)];
            assert!(validate_host_write(&libs, pc, 4).is_err());
            // The location after the segment end is still on the RX page and cannot be initialized.
            assert!(validate_host_write(&libs, pc + 4, 4).is_err());
            validate_host_write(&libs, pc + crate::core::memory_view::MEMORY_PAGE_SIZE, 4).unwrap();
        }
    }
}
