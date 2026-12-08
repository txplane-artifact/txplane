//! `DT_INIT_ARRAY` discovery and the synthesized init chain.
//!
//! Mirrors `run_init_array_n`: for every loaded library (libc first, app last)
//! the `DT_INIT_ARRAY` entries are collected, a stub that calls each of them and
//! then jumps to the entry point is written at [`INIT_STUB_BASE`], and the guest
//! runs that stub with `ra` pointing at the host [`TRAMPOLINE_BASE`].
//!
//! Block metering is not part of this path: this is the non-metering
//! `run_init_array_n`, never `run_init_array_n_with_block_metering`.

use crate::core::elf_loader::{ElfFile, runtime_va_for_dso};
use crate::core::vm_state::VMState;
use txplane_abi::suite::stable_v1::kcall::KCALL_RETURN;

use super::PrelinkedRunError;
use super::rv32::{ECALL, REG_A7, REG_RA, REG_T0, REG_ZERO, addi, jalr, li};

/// Return address handed to guest code; executing it exits the VM.
pub const TRAMPOLINE_BASE: u32 = 0x7214_0000;
/// Synthesized "call every init, then the entry point" stub.
pub const INIT_STUB_BASE: u32 = 0x7214_0400;

/// Immutable generated launch code, owned by the existing linked-image cache.
pub(super) struct PreparedLaunch {
    start_pc: u32,
    pages: std::collections::BTreeMap<u32, crate::core::guest_memory::SharedPage>,
}

impl PreparedLaunch {
    pub fn overlaps(&self, start: u32, length: usize) -> bool {
        let end = u64::from(start) + length as u64;
        length != 0
            && self.pages.keys().any(|index| {
                let page_start = u64::from(*index) * 4096;
                u64::from(start) < page_start + 4096 && page_start < end
            })
    }
    pub fn new(inits: &[u32], entry: u32) -> Result<Self, PrelinkedRunError> {
        let trampoline = vec![addi(REG_A7, REG_ZERO, KCALL_RETURN as i32), ECALL, 0];
        super::final_code::verify_generated(TRAMPOLINE_BASE, &trampoline)?;
        let chain = init_chain_words(inits, entry)?;
        if !chain.is_empty() {
            super::final_code::verify_generated(INIT_STUB_BASE, &chain)?;
        }
        let mut pages = std::collections::BTreeMap::new();
        for (base, words) in [(TRAMPOLINE_BASE, &trampoline), (INIT_STUB_BASE, &chain)] {
            for (i, word) in words.iter().enumerate() {
                let address = base + i as u32 * 4;
                let page = pages
                    .entry(address / 4096)
                    .or_insert_with(|| std::sync::Arc::new([0u8; 4096]));
                let offset = (address % 4096) as usize;
                std::sync::Arc::get_mut(page).expect("unpublished launch page")[offset..offset + 4]
                    .copy_from_slice(&word.to_le_bytes());
            }
        }
        Ok(Self {
            start_pc: if chain.is_empty() {
                entry
            } else {
                INIT_STUB_BASE
            },
            pages,
        })
    }

    pub fn install(&self, state: &mut VMState) -> Result<u32, PrelinkedRunError> {
        for (index, page) in &self.pages {
            if let Some(current) = state.memory.shared_page(*index) {
                if std::sync::Arc::ptr_eq(&current, page) {
                    continue;
                }
                return Err(PrelinkedRunError::Memory(
                    "launch overlaps another immutable page".into(),
                ));
            }
            state.memory.release_page(*index);
            state
                .memory
                .adopt_shared_page(*index, std::sync::Arc::clone(page))
                .map_err(PrelinkedRunError::Memory)?;
        }
        Ok(self.start_pc)
    }
}

const PT_DYNAMIC: u32 = 2;
const DT_NULL: u32 = 0;
const DT_INIT: u32 = 12;
const DT_INIT_ARRAY: u32 = 25;
const DT_INIT_ARRAYSZ: u32 = 27;

fn mem_err(what: &str, addr: u32, e: String) -> PrelinkedRunError {
    PrelinkedRunError::Memory(format!("{what} at 0x{addr:08X}: {e}"))
}

/// Write the trampoline: `li a7, KCALL_RETURN; ecall`, keeping `a0` as the result pointer.
#[cfg(any(test, feature = "test-support"))]
pub fn write_trampoline(state: &mut VMState) -> Result<(), PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::write_trampoline")
        .map_err(PrelinkedRunError::Memory)?;
    let words = [addi(REG_A7, REG_ZERO, KCALL_RETURN as i32), ECALL, 0];
    super::final_code::verify_generated(TRAMPOLINE_BASE, &words)?;
    for (i, w) in words.iter().enumerate() {
        let addr = TRAMPOLINE_BASE + (i as u32) * 4;
        state
            .store_word(addr, *w)
            .map_err(|e| mem_err("trampoline write", addr, e))?;
    }
    Ok(())
}

/// `(d_tag, d_val)` pairs of the first `PT_DYNAMIC` segment, read from the ELF image.
pub(crate) fn dynamic_entries(elf: &ElfFile) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for ph in &elf.program_headers {
        if ph.r#type != PT_DYNAMIC {
            continue;
        }
        let start = ph.offset as usize;
        let end = start.saturating_add(ph.filesz as usize);
        let data = elf.data();
        if end > data.len() {
            break;
        }
        for chunk in data[start..end].chunks_exact(8) {
            let tag = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let val = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            if tag == DT_NULL {
                return out;
            }
            out.push((tag, val));
        }
        break;
    }
    out
}

/// Absolute addresses of one library's init functions (`DT_INIT` then `DT_INIT_ARRAY`).
///
/// The array itself lives in guest memory, so segments must already be loaded.
pub fn collect_init_functions(
    state: &VMState,
    elf: &ElfFile,
    base: u32,
) -> Result<Vec<u32>, PrelinkedRunError> {
    let mut init = None;
    let mut array = None;
    let mut array_size = 0u32;
    for (tag, val) in dynamic_entries(elf) {
        match tag {
            DT_INIT => init = Some(val),
            DT_INIT_ARRAY => array = Some(val),
            DT_INIT_ARRAYSZ => array_size = val,
            _ => {}
        }
    }

    let mut out = Vec::new();
    if let Some(raw) = init {
        push_init(&mut out, base, raw);
    }
    if let (Some(raw), true) = (array, array_size >= 4) {
        let array_va = runtime_va_for_dso(base, raw);
        for i in 0..(array_size / 4) {
            let slot = array_va.wrapping_add(i.wrapping_mul(4));
            let entry = state
                .load_word(slot)
                .map_err(|e| mem_err("init_array read", slot, e))?;
            push_init(&mut out, base, entry);
        }
    }
    Ok(out)
}

/// Null slots must be detected on the raw value: relocating first would turn a
/// null pointer into the library base.
fn push_init(out: &mut Vec<u32>, base: u32, raw: u32) {
    if raw == 0 || raw == u32::MAX {
        return;
    }
    out.push(runtime_va_for_dso(base, raw));
}

/// Write the init chain stub and return the PC to start execution at.
///
/// With no init functions the entry point is used directly, matching
/// `run_init_chain_from_inits`.
#[cfg(any(test, feature = "test-support"))]
pub fn build_init_chain(
    state: &mut VMState,
    inits: &[u32],
    entry_point: u32,
) -> Result<u32, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::build_init_chain")
        .map_err(PrelinkedRunError::Memory)?;
    let words = init_chain_words(inits, entry_point)?;
    if words.is_empty() {
        return Ok(entry_point);
    }
    super::final_code::verify_generated(INIT_STUB_BASE, &words)?;
    for (i, w) in words.iter().enumerate() {
        let addr = INIT_STUB_BASE + (i as u32) * 4;
        state
            .store_word(addr, *w)
            .map_err(|e| mem_err("init stub write", addr, e))?;
    }
    Ok(INIT_STUB_BASE)
}

fn init_chain_words(inits: &[u32], entry_point: u32) -> Result<Vec<u32>, PrelinkedRunError> {
    if inits.len() > 1024 || entry_point % 4 != 0 || inits.iter().any(|pc| pc % 4 != 0) {
        return Err(PrelinkedRunError::Memory(
            "invalid or oversized init chain".into(),
        ));
    }
    if inits.is_empty() {
        return Ok(Vec::new());
    }
    let mut words = Vec::with_capacity(inits.len() * 3 + 5);
    for &init in inits {
        words.extend_from_slice(&li(REG_T0, init));
        words.push(jalr(REG_RA, REG_T0, 0));
    }
    // Init functions clobber ra, so re-arm the trampoline before the entry call.
    words.extend_from_slice(&li(REG_RA, TRAMPOLINE_BASE));
    words.extend_from_slice(&li(REG_T0, entry_point));
    words.push(jalr(REG_ZERO, REG_T0, 0));
    Ok(words)
}

#[cfg(test)]
mod bootstrap_admission_tests {
    use super::*;

    #[test]
    fn fresh_software_bootstrap_still_writes_trampoline_and_init_chain() {
        let mut state = VMState::new(1usize << 32);
        let entry = 0x7000_1234;
        state.pc = entry;
        write_trampoline(&mut state).unwrap();
        assert_eq!(
            state.load_word(TRAMPOLINE_BASE).unwrap(),
            addi(REG_A7, REG_ZERO, KCALL_RETURN as i32)
        );
        assert_eq!(state.load_word(TRAMPOLINE_BASE + 4).unwrap(), ECALL);
        assert_eq!(build_init_chain(&mut state, &[], entry).unwrap(), entry);

        let init = 0x7100_1000;
        assert_eq!(
            build_init_chain(&mut state, &[init], entry).unwrap(),
            INIT_STUB_BASE
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(&li(REG_T0, init));
        expected.push(jalr(REG_RA, REG_T0, 0));
        expected.extend_from_slice(&li(REG_RA, TRAMPOLINE_BASE));
        expected.extend_from_slice(&li(REG_T0, entry));
        expected.push(jalr(REG_ZERO, REG_T0, 0));
        for (index, word) in expected.into_iter().enumerate() {
            assert_eq!(
                state.load_word(INIT_STUB_BASE + index as u32 * 4).unwrap(),
                word
            );
        }
        assert_eq!(state.pc, entry, "preparation does not execute the stub");
    }
}

#[cfg(any())]
mod tests {
    use super::*;
    use crate::core::base_vm::{BaseVM, BaseVMImpl};
    use crate::core::elf_loader::ElfParser;
    use crate::core::instruction_executor::ExecutionStrategy;
    use crate::core::prelink::rv32::{REG_A0, REG_SP, lw, sw};
    use crate::core::prelink::test_elf::{DynEntry, ElfBuilder};

    fn vm() -> BaseVMImpl {
        BaseVMImpl::new(
            "init-array".into(),
            "0".into(),
            "init array test".into(),
            ExecutionStrategy::PerformanceOptimized,
            1usize << 32,
        )
    }

    #[test]
    fn no_inits_starts_at_entry_point() {
        let mut state = VMState::new(1usize << 32);
        assert_eq!(
            build_init_chain(&mut state, &[], 0x7000_1234).unwrap(),
            0x7000_1234
        );
    }

    #[test]
    fn collect_reads_init_array_from_guest_memory() {
        let elf = ElfBuilder::new(0x1000)
            .with_code(&[ECALL])
            .with_dynamic(&[
                DynEntry::new(DT_INIT_ARRAY, 0x2000),
                DynEntry::new(DT_INIT_ARRAYSZ, 8),
            ])
            .build();
        let parsed = ElfParser::parse_data(&elf).unwrap();

        let base = 0x7000_0000;
        let mut state = VMState::new(1usize << 32);
        state.store_word(base + 0x2000, 0x3000).unwrap();
        state.store_word(base + 0x2004, 0).unwrap();

        let inits = collect_init_functions(&state, &parsed, base).unwrap();
        assert_eq!(inits, vec![base + 0x3000], "null slots are skipped");
    }

    #[test]
    fn init_chain_runs_every_init_then_entry() {
        const COUNTER: u32 = 0x5000_0000;
        let mut vm = vm();

        // Two inits, each incrementing the counter; entry returns it in a0.
        let init_a = 0x7100_0000u32;
        let init_b = 0x7100_0100u32;
        let entry = 0x7100_0200u32;
        let bump = |addr: u32| {
            let mut w = Vec::new();
            w.extend_from_slice(&li(REG_T0, COUNTER));
            w.push(lw(REG_A0, REG_T0, 0));
            w.push(addi(REG_A0, REG_A0, 1));
            w.push(sw(REG_A0, REG_T0, 0));
            w.push(jalr(REG_ZERO, REG_RA, 0));
            (addr, w)
        };
        let entry_code = {
            let mut w = Vec::new();
            w.extend_from_slice(&li(REG_T0, COUNTER));
            w.push(lw(REG_A0, REG_T0, 0));
            w.push(jalr(REG_ZERO, REG_RA, 0));
            (entry, w)
        };

        let start = {
            let state = vm.get_state_mut();
            for (addr, words) in [bump(init_a), bump(init_b), entry_code] {
                for (i, w) in words.iter().enumerate() {
                    state.store_word(addr + (i as u32) * 4, *w).unwrap();
                }
            }
            write_trampoline(state).unwrap();
            let start = build_init_chain(state, &[init_a, init_b], entry).unwrap();
            state.set_register(REG_RA as usize, TRAMPOLINE_BASE);
            state.set_register(REG_SP as usize, 0x6FF0_0000);
            state.preserve_guest_sp = true;
            state.pc = start;
            start
        };
        assert_eq!(start, INIT_STUB_BASE);

        vm.run_execution_loop_quiet(10_000).unwrap();
        assert_eq!(vm.exit_code(), Some(2), "both inits ran before the entry");
    }
}
