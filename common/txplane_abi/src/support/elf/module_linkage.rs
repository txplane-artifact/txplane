//! Check link metadata for frozen module profiles. USER DSO linking is handled separately.
//!
//! POLICY, SECURITY and FUNCTION TXARs declare no ELF symbol imports, so all symbols must already be resolved.
//! Machine code and installed bindings are checked separately for helper tables and HCALLs. This allocation-free
//! check bounds table and record counts, does not depend on section names and grants no execution rights.

const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 4096;
const MAX_SYMBOLS: usize = 65_536;
const MAX_DYNAMIC: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkageError {
    Layout,
    Limit,
    DynamicDependency { tag: u32 },
    Relocations,
    UndefinedSymbol { table: u32, index: u32 },
    UnsupportedSymbol { table: u32, index: u32 },
    DynamicSymbolTable,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinkageSummary {
    pub symbol_tables: usize,
    pub symbols: usize,
    pub dynamic_records: usize,
}

fn range(bytes: &[u8], at: usize, size: usize) -> Result<&[u8], LinkageError> {
    bytes
        .get(at..at.checked_add(size).ok_or(LinkageError::Layout)?)
        .ok_or(LinkageError::Layout)
}

fn word(bytes: &[u8], at: usize) -> Result<u32, LinkageError> {
    Ok(u32::from_le_bytes(range(bytes, at, 4)?.try_into().unwrap()))
}

fn half(bytes: &[u8], at: usize) -> Result<u16, LinkageError> {
    Ok(u16::from_le_bytes(range(bytes, at, 2)?.try_into().unwrap()))
}

fn set(slot: &mut Option<u32>, value: u32) -> Result<(), LinkageError> {
    if slot.replace(value).is_some() {
        return Err(LinkageError::Layout);
    }
    Ok(())
}

/// Validate an empty ELF import set and module metadata that needs no runtime linking. Dynamic symbol metadata
/// requires a complete SHT_DYNSYM and its string table. Never infer the symbol count without section headers. A
/// fully static stripped ELF may omit its symbol table.
pub fn verify_module_linkage(elf: &[u8]) -> Result<LinkageSummary, LinkageError> {
    if elf.len() > MAX_FILE {
        return Err(LinkageError::Limit);
    }
    if range(elf, 0, 7)? != b"\x7fELF\x01\x01\x01"
        || half(elf, 16)? != 3
        || half(elf, 18)? != 243
        || word(elf, 20)? != 1
        || half(elf, 40)? != 52
    {
        return Err(LinkageError::Layout);
    }
    let phoff = word(elf, 28)? as usize;
    let phnum = half(elf, 44)? as usize;
    let shoff = word(elf, 32)? as usize;
    let shnum = half(elf, 48)? as usize;
    if phnum > MAX_HEADERS || shnum > MAX_HEADERS {
        return Err(LinkageError::Limit);
    }
    if phnum == 0 || phoff < 52 || half(elf, 42)? != 32 {
        return Err(LinkageError::Layout);
    }
    range(elf, phoff, phnum * 32)?;
    if shnum == 0 {
        if shoff != 0 || half(elf, 50)? != 0 {
            return Err(LinkageError::Layout);
        }
    } else {
        if shoff < 52 || half(elf, 46)? != 40 {
            return Err(LinkageError::Layout);
        }
        range(elf, shoff, shnum * 40)?;
    }
    let mut summary = LinkageSummary::default();
    let (mut symtab, mut syment, mut strtab, mut strsz) = (None, None, None, None);
    let mut dynamic_seen = false;
    for index in 0..phnum {
        let ph = phoff + index * 32;
        if word(elf, ph)? != 2 {
            continue;
        }
        if dynamic_seen {
            return Err(LinkageError::Layout);
        }
        dynamic_seen = true;
        let at = word(elf, ph + 4)? as usize;
        let size = word(elf, ph + 16)? as usize;
        if size == 0 || size % 8 != 0 {
            return Err(LinkageError::Layout);
        }
        if size / 8 > MAX_DYNAMIC {
            return Err(LinkageError::Limit);
        }
        let mut terminated = false;
        for record in range(elf, at, size)?.chunks_exact(8) {
            summary.dynamic_records += 1;
            let tag = word(record, 0)?;
            let value = word(record, 4)?;
            match tag {
                0 => {
                    terminated = true;
                    break;
                }
                1 | 0x6ffffefb | 0x6ffffefc | 0x7ffffffd | 0x7fffffff => {
                    return Err(LinkageError::DynamicDependency { tag });
                }
                22 => return Err(LinkageError::Relocations),
                // Nonempty REL, RELA, PLT or RELR tables require more than static read-only loading.
                2 | 7 | 8 | 17 | 18 | 23 | 35 | 36 if value != 0 => {
                    return Err(LinkageError::Relocations);
                }
                5 => set(&mut strtab, value)?,
                6 => set(&mut symtab, value)?,
                10 => set(&mut strsz, value)?,
                11 => set(&mut syment, value)?,
                34 => return Err(LinkageError::DynamicSymbolTable),
                _ => {}
            }
        }
        if !terminated {
            return Err(LinkageError::Layout);
        }
    }

    let mut matched_dynamic = false;
    for index in 0..shnum {
        let sh = shoff + index * 40;
        let kind = word(elf, sh + 4)?;
        let size = word(elf, sh + 20)? as usize;
        // This loader does not apply relocations outside loadable regions. Relocations in loadable regions must be
        // empty.
        if matches!(kind, 4 | 9 | 19) && size != 0 && word(elf, sh + 8)? & 2 != 0 {
            return Err(LinkageError::Relocations);
        }
        if !matches!(kind, 2 | 11) {
            continue;
        }
        if size == 0 || size % 16 != 0 || word(elf, sh + 36)? != 16 {
            return Err(LinkageError::Layout);
        }
        summary.symbol_tables += 1;
        summary.symbols = summary
            .symbols
            .checked_add(size / 16)
            .ok_or(LinkageError::Limit)?;
        if summary.symbols > MAX_SYMBOLS {
            return Err(LinkageError::Limit);
        }
        let symbols = range(elf, word(elf, sh + 16)? as usize, size)?;
        if symbols[..16].iter().any(|byte| *byte != 0) {
            return Err(LinkageError::Layout);
        }
        let link = word(elf, sh + 24)? as usize;
        if link >= shnum {
            return Err(LinkageError::Layout);
        }
        let strings_sh = shoff + link * 40;
        if word(elf, strings_sh + 4)? != 3 {
            return Err(LinkageError::Layout);
        }
        let strings_size = word(elf, strings_sh + 20)?;
        let strings = range(
            elf,
            word(elf, strings_sh + 16)? as usize,
            strings_size as usize,
        )?;
        if strings.first() != Some(&0) || strings.last() != Some(&0) {
            return Err(LinkageError::Layout);
        }
        // Leading and trailing zeros and name < size ensure termination. Avoid rescanning long strings for every
        // symbol.
        for (symbol_index, symbol) in symbols.chunks_exact(16).enumerate().skip(1) {
            if word(symbol, 0)? >= strings_size {
                return Err(LinkageError::Layout);
            }
            let section = half(symbol, 14)?;
            if section == 0 {
                return Err(LinkageError::UndefinedSymbol {
                    table: index as u32,
                    index: symbol_index as u32,
                });
            }
            if section == 0xfff2
                || section == 0xffff
                || (section < 0xff00 && section as usize >= shnum)
            {
                return Err(LinkageError::UnsupportedSymbol {
                    table: index as u32,
                    index: symbol_index as u32,
                });
            }
        }
        if kind == 11 && dynamic_seen {
            // Both metadata descriptions must identify the same bytes in the file.
            if matched_dynamic
                || symtab != Some(word(elf, sh + 12)?)
                || syment != Some(16)
                || strtab != Some(word(elf, strings_sh + 12)?)
                || strsz != Some(strings_size)
            {
                return Err(LinkageError::DynamicSymbolTable);
            }
            for table in [sh, strings_sh] {
                let address = word(elf, table + 12)?;
                let length = word(elf, table + 20)?;
                let offset = word(elf, table + 16)?;
                let mut matches = 0;
                for load_index in 0..phnum {
                    let load = phoff + load_index * 32;
                    if word(elf, load)? != 1 {
                        continue;
                    }
                    let base = word(elf, load + 8)?;
                    let file_size = word(elf, load + 16)?;
                    if let Some(relative) = address.checked_sub(base) {
                        if relative
                            .checked_add(length)
                            .is_some_and(|end| end <= file_size)
                            && word(elf, load + 4)?.checked_add(relative) == Some(offset)
                        {
                            matches += 1;
                        }
                    }
                }
                if matches != 1 {
                    return Err(LinkageError::DynamicSymbolTable);
                }
            }
            matched_dynamic = true;
        }
    }
    if (symtab.is_some() || syment.is_some() || strtab.is_some() || strsz.is_some())
        && !matched_dynamic
    {
        return Err(LinkageError::DynamicSymbolTable);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests;
