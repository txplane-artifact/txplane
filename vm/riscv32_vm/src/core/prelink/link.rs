//! Minimal dynamic linker for shared objects that arrive *without* prelinking.
//!
//! Prelinked images reach the loader with GOT/PLT slots already filled, so
//! [`super::run_prelinked_so_from_memory_with_abi`] can jump straight into them.
//! Contract artifacts produced by the Rust SDK are ordinary ORIGIN-0 `DYN` objects:
//! `e_entry` is 0, cross-library calls go through unresolved PLT slots, and even
//! `DT_INIT_ARRAY` holds unrelocated pointers.
//!
//! This module closes that gap for the three relocation forms those images use:
//!
//! | Type | Encoding | Value written |
//! | --- | --- | --- |
//! | `R_RISCV_RELATIVE` | 3 | `base + addend` |
//! | `R_RISCV_32` | 1 | `symbol + addend` |
//! | `R_RISCV_JUMP_SLOT` | 5 | `symbol` |
//!
//! Symbols are resolved against one flat table built from every library in load
//! order, so the entry package interposes over its dependencies. Rust v0 names
//! are also matched after stripping crate hashes / LLVM suffixes (see
//! [`super::symbol_norm`]), so a contract and `libtxplane_runtime.so` from
//! different SDK builds still bind. Undefined weak symbols resolve to 0, matching
//! what the guest's `if (ptr) ptr()` guards expect.
//!
//! Relocations must be applied *after* segments are loaded and *before*
//! `DT_INIT_ARRAY` is collected.

use std::collections::HashMap;

use crate::core::elf_loader::{ElfFile, runtime_va_for_dso};
use crate::core::vm_state::VMState;

use super::init_array::dynamic_entries;
use super::symbol_norm::normalize_symbol_name;
use super::{LoadedLib, PrelinkedRunError};

const DT_PLTRELSZ: u32 = 2;
const DT_STRTAB: u32 = 5;
const DT_SYMTAB: u32 = 6;
const DT_RELA: u32 = 7;
const DT_RELASZ: u32 = 8;
const DT_STRSZ: u32 = 10;
const DT_SYMENT: u32 = 11;
const DT_JMPREL: u32 = 23;

const R_RISCV_32: u32 = 1;
const R_RISCV_RELATIVE: u32 = 3;
const R_RISCV_JUMP_SLOT: u32 = 5;

const PT_LOAD: u32 = 1;
const SYM_ENTRY_SIZE: u32 = 16;
const RELA_ENTRY_SIZE: u32 = 12;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xFFF1;
const STB_WEAK: u8 = 2;

/// What to do with symbols that no library in the set defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Unresolved {
    /// Fail the link.
    #[default]
    Reject,
    /// Leave the slot null, the way lazy binding would defer the failure to the
    /// first call. Needed for host-provided symbols that live outside the set.
    LeaveNull,
}

/// Result of linking a library set.
#[derive(Debug, Clone, Default)]
pub struct DynamicLink {
    /// Absolute guest address of every defined dynamic symbol, first definition winning.
    pub symbols: HashMap<String, u32>,
    /// Same addresses keyed by [`normalize_symbol_name`], used after an exact miss.
    normalized: HashMap<String, u32>,
    pub report: LinkReport,
}

impl DynamicLink {
    pub fn address_of(&self, symbol: &str) -> Option<u32> {
        lookup_symbol(&self.symbols, &self.normalized, symbol)
    }
}

fn lookup_symbol(
    exact: &HashMap<String, u32>,
    normalized: &HashMap<String, u32>,
    name: &str,
) -> Option<u32> {
    exact
        .get(name)
        .copied()
        .or_else(|| normalized.get(&normalize_symbol_name(name)).copied())
}

/// Counters kept for diagnostics and test assertions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkReport {
    pub relocations: usize,
    pub defined_symbols: usize,
    /// Undefined weak symbols that were left at 0.
    pub weak_undefined: Vec<String>,
    /// Undefined non-weak symbols left at 0 under [`Unresolved::LeaveNull`].
    pub unresolved: Vec<String>,
}

/// One library's dynamic tables, as raw (ORIGIN-0) addresses.
#[derive(Debug, Clone, Copy)]
struct DynTables {
    symtab: u32,
    strtab: u32,
    strsz: u32,
    syment: u32,
    rela: u32,
    relasz: u32,
    jmprel: u32,
    pltrelsz: u32,
}

impl Default for DynTables {
    fn default() -> Self {
        Self {
            symtab: 0,
            strtab: 0,
            strsz: 0,
            syment: SYM_ENTRY_SIZE,
            rela: 0,
            relasz: 0,
            jmprel: 0,
            pltrelsz: 0,
        }
    }
}

/// A dynamic symbol; `value` is still relative to its own image.
#[derive(Debug, Clone)]
struct DynSym {
    name: String,
    value: u32,
    shndx: u16,
    bind: u8,
}

fn dyn_err(lib: &LoadedLib, reason: impl Into<String>) -> PrelinkedRunError {
    PrelinkedRunError::DynamicSection {
        name: lib.name.clone(),
        reason: reason.into(),
    }
}

/// Resolve cross-library symbols and apply relocations for the whole set.
///
/// Segments must already be loaded: relocation targets and the symbol values they
/// produce are guest addresses.
pub fn link_libraries(
    state: &mut VMState,
    libs: &[LoadedLib],
    unresolved: Unresolved,
) -> Result<DynamicLink, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::link_libraries")
        .map_err(PrelinkedRunError::Memory)?;
    let mut images = Vec::with_capacity(libs.len());
    for lib in libs {
        let tables = read_dyn_tables(&lib.elf);
        let symbols = read_symbols(lib, &tables)?;
        images.push((lib, tables, symbols));
    }

    // Load order decides interposition: the entry package wins over its deps.
    let mut symbols: HashMap<String, u32> = HashMap::new();
    let mut normalized: HashMap<String, u32> = HashMap::new();
    for (lib, _, syms) in &images {
        for sym in syms {
            if sym.shndx == SHN_UNDEF || sym.name.is_empty() {
                continue;
            }
            let addr = symbol_address(lib.base, sym);
            symbols.entry(sym.name.clone()).or_insert(addr);
            normalized
                .entry(normalize_symbol_name(&sym.name))
                .or_insert(addr);
        }
    }

    let mut report = LinkReport {
        defined_symbols: symbols.len(),
        ..Default::default()
    };
    for (lib, tables, syms) in &images {
        for (table, size) in [
            (tables.rela, tables.relasz),
            (tables.jmprel, tables.pltrelsz),
        ] {
            if table == 0 || size < RELA_ENTRY_SIZE {
                continue;
            }
            let raw = file_slice(&lib.elf, table, size)
                .ok_or_else(|| dyn_err(lib, "relocation table lies outside the file image"))?;
            for entry in raw.chunks_exact(RELA_ENTRY_SIZE as usize) {
                apply_relocation(
                    state,
                    lib,
                    syms,
                    &symbols,
                    &normalized,
                    entry,
                    unresolved,
                    &mut report,
                )?;
            }
        }
    }

    for list in [&mut report.weak_undefined, &mut report.unresolved] {
        list.sort_unstable();
        list.dedup();
    }
    Ok(DynamicLink {
        symbols,
        normalized,
        report,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_relocation(
    state: &mut VMState,
    lib: &LoadedLib,
    syms: &[DynSym],
    symbols: &HashMap<String, u32>,
    normalized: &HashMap<String, u32>,
    entry: &[u8],
    unresolved: Unresolved,
    report: &mut LinkReport,
) -> Result<(), PrelinkedRunError> {
    let offset = u32_le(entry, 0);
    let info = u32_le(entry, 4);
    let addend = u32_le(entry, 8);
    let kind = info & 0xFF;
    let sym_index = (info >> 8) as usize;

    let value = match kind {
        R_RISCV_RELATIVE => lib.base.wrapping_add(addend),
        R_RISCV_32 => resolve(
            lib, syms, symbols, normalized, sym_index, unresolved, report,
        )?
        .wrapping_add(addend),
        R_RISCV_JUMP_SLOT => resolve(
            lib, syms, symbols, normalized, sym_index, unresolved, report,
        )?,
        _ => {
            return Err(PrelinkedRunError::UnsupportedRelocation {
                name: lib.name.clone(),
                kind,
                offset,
            });
        }
    };

    let target = runtime_va_for_dso(lib.base, offset);
    state.store_word(target, value).map_err(|e| {
        PrelinkedRunError::Memory(format!(
            "relocation write for `{}` at 0x{target:08X}: {e}",
            lib.name
        ))
    })?;
    report.relocations += 1;
    Ok(())
}

/// Symbol value for a relocation, following the usual UND → global lookup rule.
fn resolve(
    lib: &LoadedLib,
    syms: &[DynSym],
    symbols: &HashMap<String, u32>,
    normalized: &HashMap<String, u32>,
    index: usize,
    unresolved: Unresolved,
    report: &mut LinkReport,
) -> Result<u32, PrelinkedRunError> {
    if index == 0 {
        return Ok(0);
    }
    let sym = syms.get(index).ok_or_else(|| {
        dyn_err(
            lib,
            format!("relocation references symbol #{index} past .dynsym"),
        )
    })?;

    // Section/local symbols carry no name and are never interposed.
    if sym.name.is_empty() {
        return Ok(symbol_address(lib.base, sym));
    }
    if let Some(addr) = lookup_symbol(symbols, normalized, &sym.name) {
        return Ok(addr);
    }
    if sym.bind == STB_WEAK {
        report.weak_undefined.push(sym.name.clone());
        return Ok(0);
    }
    match unresolved {
        Unresolved::LeaveNull => {
            report.unresolved.push(sym.name.clone());
            Ok(0)
        }
        Unresolved::Reject => Err(PrelinkedRunError::UnresolvedSymbol {
            name: lib.name.clone(),
            symbol: sym.name.clone(),
        }),
    }
}

fn symbol_address(base: u32, sym: &DynSym) -> u32 {
    if sym.shndx == SHN_ABS {
        sym.value
    } else {
        runtime_va_for_dso(base, sym.value)
    }
}

fn read_dyn_tables(elf: &ElfFile) -> DynTables {
    let mut t = DynTables::default();
    for (tag, val) in dynamic_entries(elf) {
        match tag {
            DT_SYMTAB => t.symtab = val,
            DT_STRTAB => t.strtab = val,
            DT_STRSZ => t.strsz = val,
            DT_SYMENT => t.syment = val,
            DT_RELA => t.rela = val,
            DT_RELASZ => t.relasz = val,
            DT_JMPREL => t.jmprel = val,
            DT_PLTRELSZ => t.pltrelsz = val,
            _ => {}
        }
    }
    if t.syment == 0 {
        t.syment = SYM_ENTRY_SIZE;
    }
    t
}

fn read_symbols(lib: &LoadedLib, t: &DynTables) -> Result<Vec<DynSym>, PrelinkedRunError> {
    if t.symtab == 0 || t.strtab == 0 {
        return Ok(Vec::new());
    }
    // `.dynstr` follows `.dynsym`, which is the only way to size the symbol table
    // without walking DT_GNU_HASH.
    if t.strtab <= t.symtab {
        return Err(dyn_err(lib, "DT_STRTAB does not follow DT_SYMTAB"));
    }
    let count = (t.strtab - t.symtab) / t.syment;
    let table = file_slice(&lib.elf, t.symtab, count * t.syment)
        .ok_or_else(|| dyn_err(lib, ".dynsym lies outside the file image"))?;
    let strings = file_slice(&lib.elf, t.strtab, t.strsz)
        .ok_or_else(|| dyn_err(lib, ".dynstr lies outside the file image"))?;

    Ok(table
        .chunks_exact(t.syment as usize)
        .map(|e| DynSym {
            name: c_string(strings, u32_le(e, 0)),
            value: u32_le(e, 4),
            shndx: u16::from_le_bytes([e[14], e[15]]),
            bind: e[12] >> 4,
        })
        .collect())
}

/// Bytes of a loaded range, addressed by its raw (ORIGIN-0) virtual address.
fn file_slice(elf: &ElfFile, vaddr: u32, len: u32) -> Option<&[u8]> {
    let end = u64::from(vaddr) + u64::from(len);
    for ph in &elf.program_headers {
        if ph.r#type != PT_LOAD {
            continue;
        }
        let seg_start = u64::from(ph.vaddr);
        let seg_end = seg_start + u64::from(ph.filesz);
        if u64::from(vaddr) >= seg_start && end <= seg_end {
            let start = (u64::from(ph.offset) + (u64::from(vaddr) - seg_start)) as usize;
            return elf.data().get(start..start + len as usize);
        }
    }
    None
}

fn c_string(strings: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start >= strings.len() {
        return String::new();
    }
    let len = strings[start..]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(strings.len() - start);
    String::from_utf8_lossy(&strings[start..start + len]).into_owned()
}

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::elf_loader::ElfParser;
    use crate::core::prelink::test_elf::{DynEntry, ElfBuilder};
    use std::sync::Arc;

    const APP_BASE: u32 = 0x7000_0000;
    const LIB_BASE: u32 = 0x7100_0000;

    /// `.dynsym` + `.dynstr` + one RELA table, laid out the way a linker emits them.
    struct DynImage {
        symbols: Vec<(String, u32, u16, u8)>,
        relocations: Vec<(u32, u32, u32)>,
    }

    impl DynImage {
        fn new() -> Self {
            Self {
                // Index 0 is the reserved null symbol.
                symbols: vec![(String::new(), 0, SHN_UNDEF, 0)],
                relocations: Vec::new(),
            }
        }

        fn symbol(mut self, name: &str, value: u32, shndx: u16, bind: u8) -> Self {
            self.symbols.push((name.to_string(), value, shndx, bind));
            self
        }

        fn relocation(mut self, offset: u32, kind: u32, sym: u32, addend: u32) -> Self {
            self.relocations.push((offset, (sym << 8) | kind, addend));
            self
        }

        /// Data segment holding the tables, plus the dynamic entries describing them.
        fn build(&self, data_vaddr: u32) -> (Vec<u8>, Vec<DynEntry>) {
            let symtab = data_vaddr;
            let symtab_len = self.symbols.len() as u32 * SYM_ENTRY_SIZE;
            let strtab = symtab + symtab_len;

            let mut strings = vec![0u8];
            let mut offsets = Vec::new();
            for (name, ..) in &self.symbols {
                if name.is_empty() {
                    offsets.push(0u32);
                    continue;
                }
                offsets.push(strings.len() as u32);
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }

            let mut bytes = Vec::new();
            for (i, (_, value, shndx, bind)) in self.symbols.iter().enumerate() {
                bytes.extend_from_slice(&offsets[i].to_le_bytes());
                bytes.extend_from_slice(&value.to_le_bytes());
                bytes.extend_from_slice(&0u32.to_le_bytes()); // st_size
                bytes.push(bind << 4); // st_info
                bytes.push(0); // st_other
                bytes.extend_from_slice(&shndx.to_le_bytes());
            }
            bytes.extend_from_slice(&strings);

            let rela = strtab + strings.len() as u32;
            for (offset, info, addend) in &self.relocations {
                bytes.extend_from_slice(&offset.to_le_bytes());
                bytes.extend_from_slice(&info.to_le_bytes());
                bytes.extend_from_slice(&addend.to_le_bytes());
            }

            let dynamic = vec![
                DynEntry::new(DT_SYMTAB, symtab),
                DynEntry::new(DT_STRTAB, strtab),
                DynEntry::new(DT_STRSZ, strings.len() as u32),
                DynEntry::new(DT_SYMENT, SYM_ENTRY_SIZE),
                DynEntry::new(DT_RELA, rela),
                DynEntry::new(DT_RELASZ, self.relocations.len() as u32 * RELA_ENTRY_SIZE),
            ];
            (bytes, dynamic)
        }
    }

    fn lib(name: &str, base: u32, image: &DynImage) -> LoadedLib {
        const DATA_VADDR: u32 = 0x2000;
        let (mut bytes, dynamic) = image.build(DATA_VADDR);
        // Relocation targets at +0x100 must be inside the loaded data segment,
        // including when a baked image snapshots and replays its PT_LOAD spans.
        bytes.resize(bytes.len().max(0x104), 0);
        let elf = ElfBuilder::new(0x1000)
            .with_code(&[0x0000_8067])
            .with_segment(DATA_VADDR, bytes)
            .with_dynamic(&dynamic)
            .build();
        LoadedLib {
            name: name.to_string(),
            base,
            elf: Arc::new(ElfParser::parse_data(&elf).unwrap()),
        }
    }

    fn state_with(libs: &[LoadedLib]) -> VMState {
        let mut state = VMState::new(1usize << 32);
        for l in libs {
            crate::core::elf_loader::load_pt_load_at_base(&mut state, &l.elf, l.base).unwrap();
        }
        state
    }

    #[test]
    fn baked_image_matches_fresh_link_with_relocations() {
        use crate::core::elf_loader::pt_load_spans;
        use crate::core::prelink::{bake_dynamic_link, load_and_link};

        let image = DynImage::new().relocation(0x2100, R_RISCV_RELATIVE, 0, 0x0d88);
        let libs = vec![lib("bake-equivalence.so", APP_BASE, &image)];
        let mut fresh = state_with(&libs);
        let link = link_libraries(&mut fresh, &libs, Unresolved::Reject).unwrap();
        bake_dynamic_link(&libs, Unresolved::Reject).unwrap();
        let mut replayed = VMState::new(1usize << 32);
        let baked = load_and_link(&mut replayed, &libs, Unresolved::Reject).unwrap();
        for lib in &libs {
            for (addr, len) in pt_load_spans(&lib.elf, lib.base) {
                assert_eq!(
                    replayed.memory.read_bytes(addr, len).unwrap(),
                    fresh.memory.read_bytes(addr, len).unwrap()
                );
            }
        }
        assert_eq!(baked.link.report.relocations, link.report.relocations);
        assert_eq!(
            replayed.load_word(APP_BASE + 0x2100).unwrap(),
            APP_BASE + 0x0d88
        );
    }

    #[test]
    fn relative_relocation_adds_the_library_base() {
        let image = DynImage::new().relocation(0x2100, R_RISCV_RELATIVE, 0, 0x0d88);
        let libs = vec![lib("app.so", APP_BASE, &image)];
        let mut state = state_with(&libs);

        let link = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(link.report.relocations, 1);
        assert_eq!(
            state.load_word(APP_BASE + 0x2100).unwrap(),
            APP_BASE + 0x0d88
        );
    }

    #[test]
    fn jump_slot_binds_across_rust_crate_hashes() {
        const UND: &str = "_RNvNtCs2bxM5mZlqNF_15txplane_runtime9abi_guest18load_abi_arguments";
        const DEF: &str = "_RNvNtCshjkf5Q5UbvP_15txplane_runtime9abi_guest18load_abi_arguments";
        let app = DynImage::new().symbol(UND, 0, SHN_UNDEF, 1).relocation(
            0x2100,
            R_RISCV_JUMP_SLOT,
            1,
            0,
        );
        let dep = DynImage::new().symbol(DEF, 0x0abc, 1, 1);
        let libs = vec![lib("app.so", APP_BASE, &app), lib("dep.so", LIB_BASE, &dep)];
        let mut state = state_with(&libs);

        let link = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(
            state.load_word(APP_BASE + 0x2100).unwrap(),
            LIB_BASE + 0x0abc
        );
        assert_eq!(link.address_of(UND), Some(LIB_BASE + 0x0abc));
        assert_eq!(link.address_of(DEF), Some(LIB_BASE + 0x0abc));
    }

    #[test]
    fn jump_slot_binds_to_a_definition_in_another_library() {
        let app = DynImage::new()
            .symbol("host_fn", 0, SHN_UNDEF, 1)
            .relocation(0x2100, R_RISCV_JUMP_SLOT, 1, 0);
        let dep = DynImage::new().symbol("host_fn", 0x0abc, 1, 1);
        let libs = vec![lib("app.so", APP_BASE, &app), lib("dep.so", LIB_BASE, &dep)];
        let mut state = state_with(&libs);

        let link = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(
            state.load_word(APP_BASE + 0x2100).unwrap(),
            LIB_BASE + 0x0abc
        );
        assert_eq!(link.address_of("host_fn"), Some(LIB_BASE + 0x0abc));
    }

    #[test]
    fn abs32_relocation_adds_the_addend() {
        let image = DynImage::new()
            .symbol("target", 0x0e30, 1, 1)
            .relocation(0x2100, R_RISCV_32, 1, 8);
        let libs = vec![lib("app.so", APP_BASE, &image)];
        let mut state = state_with(&libs);

        link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(
            state.load_word(APP_BASE + 0x2100).unwrap(),
            APP_BASE + 0x0e30 + 8
        );
    }

    #[test]
    fn the_entry_package_interposes_over_its_dependencies() {
        let app = DynImage::new().symbol("shared", 0x0100, 1, 1);
        let dep = DynImage::new().symbol("shared", 0x0200, 1, 1);
        let libs = vec![lib("app.so", APP_BASE, &app), lib("dep.so", LIB_BASE, &dep)];
        let mut state = state_with(&libs);

        let link = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(link.address_of("shared"), Some(APP_BASE + 0x0100));
    }

    #[test]
    fn undefined_weak_symbols_resolve_to_zero() {
        let image = DynImage::new()
            .symbol("__cxa_finalize", 0, SHN_UNDEF, STB_WEAK)
            .relocation(0x2100, R_RISCV_32, 1, 0);
        let libs = vec![lib("app.so", APP_BASE, &image)];
        let mut state = state_with(&libs);

        let link = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap();

        assert_eq!(state.load_word(APP_BASE + 0x2100).unwrap(), 0);
        assert_eq!(
            link.report.weak_undefined,
            vec!["__cxa_finalize".to_string()]
        );
    }

    #[test]
    fn undefined_global_symbols_are_an_error() {
        let image = DynImage::new()
            .symbol("missing_fn", 0, SHN_UNDEF, 1)
            .relocation(0x2100, R_RISCV_JUMP_SLOT, 1, 0);
        let libs = vec![lib("app.so", APP_BASE, &image)];
        let mut state = state_with(&libs);

        let err = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap_err();

        assert!(
            matches!(&err, PrelinkedRunError::UnresolvedSymbol { symbol, .. } if symbol == "missing_fn"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn unsupported_relocation_types_are_rejected() {
        const R_RISCV_TLS_DTPMOD32: u32 = 6;
        let image = DynImage::new().relocation(0x2100, R_RISCV_TLS_DTPMOD32, 0, 0);
        let libs = vec![lib("app.so", APP_BASE, &image)];
        let mut state = state_with(&libs);

        let err = link_libraries(&mut state, &libs, Unresolved::Reject).unwrap_err();

        assert!(
            matches!(err, PrelinkedRunError::UnsupportedRelocation { kind, .. } if kind == R_RISCV_TLS_DTPMOD32),
            "unexpected error: {err}"
        );
    }
}
