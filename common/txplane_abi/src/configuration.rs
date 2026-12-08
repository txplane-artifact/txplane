//! Generated execution rules. Node-local settings never enter this module.
include!(concat!(env!("OUT_DIR"), "/abi_config.rs"));

/// Artifact metadata only, not a Guest wire record or a negotiation protocol.
/// Reject missing, truncated and duplicate notes, including a mixed identity.
fn execution_config_note_offset(bytes: &[u8]) -> Option<usize> {
    const PREFIX: &[u8] = b"TXPLANE_EXEC_CONFIG_";
    let mut found = None;
    for (offset, window) in bytes.windows(PREFIX.len()).enumerate() {
        if window != PREFIX { continue; }
        if found.is_some()
            || bytes.get(offset..offset.checked_add(EXECUTION_CONFIG_NOTE.len())?)
                != Some(EXECUTION_CONFIG_NOTE.as_slice())
        { return None; }
        found = Some(offset);
    }
    found
}

pub fn execution_config_note_matches(bytes: &[u8]) -> bool {
    execution_config_note_offset(bytes).is_some()
}

/// Shared static identity check for Chain admission and VM loading. Section
/// headers are deliberately unnecessary, so stripped production ELF is valid.
/// Full image layout and executable entry validation remain the loader's job.
pub fn kernel_execution_config_matches(bytes: &[u8]) -> bool {
    fn checked(bytes: &[u8]) -> Option<()> {
        let header = bytes.get(..52)?;
        if &header[..7] != b"\x7fELF\x01\x01\x01" { return None; }
        let u16_at = |at| u16::from_le_bytes(header[at..at+2].try_into().unwrap());
        let u32_at = |at| u32::from_le_bytes(header[at..at+4].try_into().unwrap());
        if u16_at(16) != 2 || u16_at(18) != 243 || u32_at(20) != 1
            || u16_at(40) != 52 || u16_at(42) != 32 || u16_at(44) == 0
        { return None; }
        let table_start = u32_at(28) as usize;
        if table_start < 52 { return None; }
        let table_end = table_start.checked_add(usize::from(u16_at(44)) * 32)?;
        let table = bytes.get(table_start..table_end)?;
        let offset = execution_config_note_offset(bytes)? as u64;
        let end = offset + EXECUTION_CONFIG_NOTE.len() as u64;
        let word = |ph: &[u8], at| u64::from(u32::from_le_bytes(ph[at..at+4].try_into().unwrap()));
        let mut carrier = None;
        for (index, ph) in table.chunks_exact(32).enumerate() {
            if word(ph, 0) != 1 { continue; }
            let (start, va, filesz, memsz, flags) =
                (word(ph, 4), word(ph, 8), word(ph, 16), word(ph, 20), word(ph, 24));
            if start + filesz > bytes.len() as u64 || filesz > memsz || va + memsz > 1 << 32 {
                return None;
            }
            if start < end && offset < start + filesz {
                if carrier.is_some() || start > offset || start + filesz < end
                    || flags & 4 == 0 || flags & 2 != 0
                { return None; }
                carrier = Some((index, va + offset - start));
            }
        }
        let (index, address) = carrier?;
        for (other, ph) in table.chunks_exact(32).enumerate() {
            if other == index || word(ph, 0) != 1 { continue; }
            let va = word(ph, 8);
            if va < address + EXECUTION_CONFIG_NOTE.len() as u64 && address < va + word(ph, 20) {
                return None;
            }
        }
        Some(())
    }
    checked(bytes).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn note_rejects_missing_truncated_mixed_and_duplicate_identities() {
        assert!(execution_config_note_matches(&EXECUTION_CONFIG_NOTE));
        assert!(!execution_config_note_matches(b"TXPLANE_ABI_SUITE_7"));
        assert!(!execution_config_note_matches(
            &EXECUTION_CONFIG_NOTE[..EXECUTION_CONFIG_NOTE.len() - 1]
        ));
        let mut wrong = EXECUTION_CONFIG_NOTE;
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        assert!(!execution_config_note_matches(&wrong));
        let mut duplicate = std::vec::Vec::from(EXECUTION_CONFIG_NOTE);
        duplicate.extend_from_slice(&EXECUTION_CONFIG_NOTE);
        assert!(!execution_config_note_matches(&duplicate));
    }

    #[test]
    fn kernel_identity_rejects_invalid_readonly_elf_carriers() {
        let mut good = std::vec![0u8; 128 + EXECUTION_CONFIG_NOTE.len()];
        good[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        for (at, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 1)] {
            good[at..at+2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [(20, 1u32), (28, 52), (52, 1), (56, 128), (60, 0xfc001000),
                            (68, EXECUTION_CONFIG_NOTE.len() as u32),
                            (72, EXECUTION_CONFIG_NOTE.len() as u32), (76, 4)] {
            good[at..at+4].copy_from_slice(&value.to_le_bytes());
        }
        good[128..].copy_from_slice(&EXECUTION_CONFIG_NOTE);
        assert!(kernel_execution_config_matches(&good)); // stripped ELF, no section table
        assert!(!kernel_execution_config_matches(&EXECUTION_CONFIG_NOTE));
        for end in 0..good.len() { assert!(!kernel_execution_config_matches(&good[..end])); }
        for (offset, value) in [(76, 6u32), (76, 0), (72, 1), (68, u32::MAX), (28, u32::MAX),
                                (60, u32::MAX), (52, 0), (56, 129)] {
            let mut bad = good.clone();
            bad[offset..offset+4].copy_from_slice(&value.to_le_bytes());
            assert!(!kernel_execution_config_matches(&bad), "offset={offset}, value={value}");
        }
        let mut duplicate = good.clone();
        duplicate.extend_from_slice(&EXECUTION_CONFIG_NOTE);
        assert!(!kernel_execution_config_matches(&duplicate));
        let mut overlay = good.clone();
        overlay[128..].fill(0);
        overlay.extend_from_slice(&EXECUTION_CONFIG_NOTE);
        assert!(!kernel_execution_config_matches(&overlay));
        for same_file in [false, true] {
            let mut alias = good.clone();
            alias[44..46].copy_from_slice(&2u16.to_le_bytes());
            alias.copy_within(52..84, 84);
            if !same_file { alias[88..92].copy_from_slice(&0u32.to_le_bytes()); }
            assert!(!kernel_execution_config_matches(&alias));
        }
    }
}
