//! Deterministic preflight for the immutable, relocation-free module
//! profile. Wire codecs remain separate. Actual RX bytes use the shared static
//! ISA and edge rules; module indirect-target, call-graph and stack proofs are
//! still separate obligations. This scan does not authorize runtime elision.

use crate::artifact::{validate_rv32_elf, SecurityArtifactError};
use txplane_abi::support::rv32_verify::{verify_regions, ExecutableRegion, Isa};

/// Validate a real module ELF and every published export before packaging.
/// No destination image is allocated from untrusted ELF lengths.
pub fn validate_suite4_module_elf(
    elf: &[u8],
    exports: &[u32],
) -> Result<u32, SecurityArtifactError> {
    use SecurityArtifactError::InvalidPayload as invalid;
    if exports.len() > txplane_abi::support::rv32_verify::MAX_ENTRIES {
        return Err(invalid("module export analysis limit exceeded"));
    }
    let entry = validate_rv32_elf(elf)?;
    let word = |offset| -> Result<u32, SecurityArtifactError> {
        let b = elf
            .get(offset..offset + 4)
            .ok_or(invalid("truncated ELF record"))?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    };
    if elf.len() < 52
        || elf[6] != 1
        || word(20)? != 1
        || u16::from_le_bytes([elf[40], elf[41]]) != 52
    {
        return Err(invalid("expected complete ELF32 V1 header"));
    }
    let phoff = word(28)? as usize;
    let size = u16::from_le_bytes([elf[42], elf[43]]) as usize;
    let count = u16::from_le_bytes([elf[44], elf[45]]) as usize;
    if size != 32
        || count == 0
        || phoff < 52
        || phoff
            .checked_add(count * size)
            .is_none_or(|end| end > elf.len())
    {
        return Err(invalid("invalid ELF32 program header table"));
    }
    let mut loads = Vec::new();
    txplane_abi::support::elf::module_linkage::verify_module_linkage(elf).map_err(|error| {
        if error == txplane_abi::support::elf::module_linkage::LinkageError::Relocations {
            invalid("module requires unsupported runtime relocations")
        } else {
            SecurityArtifactError::Protocol(format!("module linkage: {error:?}"))
        }
    })?;
    let mut executable = Vec::new();
    for i in 0..count {
        let start = phoff + i * size;
        let kind = word(start)?;
        if kind != 1 && kind != 2 {
            continue;
        }
        let offset = word(start + 4)?;
        let address = word(start + 8)?;
        let filesz = word(start + 16)?;
        let memsz = word(start + 20)?;
        let flags = word(start + 24)?;
        let end = offset
            .checked_add(filesz)
            .ok_or(invalid("ELF file range overflows"))? as usize;
        if end > elf.len() {
            return Err(invalid("ELF file range is out of bounds"));
        }
        if kind == 1 && memsz != 0 {
            if filesz > memsz {
                return Err(invalid("PT_LOAD filesz exceeds memsz"));
            }
            if flags & 2 != 0 {
                return Err(invalid("module PT_LOAD must not be writable"));
            }
            let limit = address
                .checked_add(memsz)
                .ok_or(invalid("PT_LOAD memory range overflows"))?;
            loads.push((address, limit, flags));
            if flags & 1 != 0 {
                executable.push(ExecutableRegion {
                    address,
                    bytes: &elf[offset as usize..end],
                    memory_size: memsz,
                });
            }
        }
    }
    loads.sort_unstable_by_key(|load| load.0);
    if loads.first().is_none_or(|load| load.0 != 0) {
        return Err(invalid("module must have PT_LOAD at origin zero"));
    }
    if loads.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(invalid("module PT_LOAD segments overlap"));
    }
    for offset in std::iter::once(&entry).chain(exports) {
        if offset % 4 != 0
            || !loads
                .iter()
                .any(|&(start, end, flags)| flags & 1 != 0 && *offset >= start && *offset < end)
        {
            return Err(invalid(
                "entry/export must be aligned and inside executable PT_LOAD",
            ));
        }
    }
    // All regions belong to this one immutable module. The shared validator
    // examines RX bytes regardless of section labels and validates every edge;
    // this scan is not a replacement for module call-graph/stack analysis.
    verify_regions(&executable, &[entry], Isa::Rv32im, true).map_err(|error| {
        SecurityArtifactError::Protocol(format!("module executable code: {error:?}"))
    })?;
    for &export in exports {
        if executable
            .iter()
            .find_map(|region| region.word_at(export))
            .is_none_or(|word| txplane_abi::support::rv32_verify::is_terminal(word))
        {
            return Err(invalid("module export names terminal padding"));
        }
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 160];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
        for (offset, value) in [
            (20, 1u32),
            (24, 4),
            (28, 52),
            (52, 1),
            (56, 128),
            (68, 32),
            (72, 32),
            (76, 5),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[40..46].copy_from_slice(&[52, 0, 32, 0, 1, 0]);
        for pc in [0, 4, 8] {
            bytes[128 + pc..132 + pc].copy_from_slice(&0x00008067u32.to_le_bytes());
        }
        bytes
    }
    #[test]
    fn policy_pack_uses_shared_wire_and_rejects_invalid_ids_and_elf() {
        use txplane_abi::suite::stable_v1::artifact as wire;
        let mut manifest = txplane_artifact::PolicyModuleArtifactManifestV1 {
            module_id: 700,
            policy_id: 16,
            primary_export_id: 0,
            abi_requirement: txplane_artifact::ModuleAbiRequirementV1 {
                txplane_abi: 0x10004,
                kcall_abi: 0x10004,
                hcall_abi: 0x10002,
                hook_abi: 0,
                kernel_module_abi: 0x10004,
            },
            stack_budget: 128,
            trace_requirement: 1,
            required_hcalls: vec![],
            error_codes: vec![],
        };
        let elf = fixture();
        let bytes = crate::encode_policy_artifact(&manifest, &elf).unwrap();
        let metadata = wire::validate_module_artifact(&bytes).unwrap();
        assert_eq!(metadata.module_kind, wire::MODULE_KIND_POLICY_V1);
        assert_eq!(metadata.policy_id, 16);
        assert_eq!(metadata.module_id, 700);
        assert_eq!(
            wire::primary_module_export(&bytes, metadata)
                .unwrap()
                .entry_offset,
            4
        );
        let header = wire::ArtifactObjectHeaderV1::from_le_bytes(&bytes).unwrap();
        assert_eq!(&bytes[header.payload_offset as usize..], &elf);
        let mut writable = elf.clone();
        writable[76..80].copy_from_slice(&7u32.to_le_bytes());
        assert!(crate::encode_policy_artifact(&manifest, &writable).is_err());
        manifest.policy_id = wire::ARTIFACT_INVALID_ID_V1;
        assert!(crate::encode_policy_artifact(&manifest, &elf).is_err());
        manifest.policy_id = 16;
        manifest.module_id = wire::ARTIFACT_INVALID_ID_V1;
        assert!(crate::encode_policy_artifact(&manifest, &elf).is_err());
    }

    #[test]
    fn preflight_rejects_undeclared_symbols_but_accepts_resolved_metadata() {
        let mut bytes = fixture();
        bytes.resize(352, 0);
        bytes[46..50].copy_from_slice(&[40, 0, 3, 0]);
        for (at, value) in [
            (32, 176u32),
            (220, 2),
            (232, 304),
            (236, 32),
            (240, 2),
            (252, 16),
            (260, 3),
            (272, 336),
            (276, 5),
            (320, 1),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[336..341].copy_from_slice(b"\0foo\0");
        let error = validate_suite4_module_elf(&bytes, &[]).unwrap_err();
        assert!(error.to_string().contains("UndefinedSymbol"));
        bytes[334..336].copy_from_slice(&0xfff1u16.to_le_bytes());
        validate_suite4_module_elf(&bytes, &[]).unwrap();
    }

    #[test]
    fn accepts_readonly_origin_zero_and_checks_every_export() {
        let bytes = fixture();
        assert_eq!(validate_suite4_module_elf(&bytes, &[0, 8]).unwrap(), 4);
        assert!(validate_suite4_module_elf(&bytes, &[32]).is_err());
        assert!(validate_suite4_module_elf(&bytes, &[2]).is_err());
    }
    #[test]
    fn validates_unlabelled_rx_words_edges_and_real_entries() {
        let bytes = fixture();
        validate_suite4_module_elf(&bytes, &[0, 8]).unwrap();
        for instruction in [0xffff_ffffu32, 0x0400006f, 0x04001063] {
            let mut bad = bytes.clone();
            // No section table exists; hidden code is still part of RX.
            bad[144..148].copy_from_slice(&instruction.to_le_bytes());
            assert!(validate_suite4_module_elf(&bad, &[]).is_err());
        }
        for instruction in [0u32, 0xc0001073] {
            let mut bad = bytes.clone();
            bad[132..136].copy_from_slice(&instruction.to_le_bytes());
            assert!(validate_suite4_module_elf(&bad, &[]).is_err());
            assert!(validate_suite4_module_elf(&bytes, &[16]).is_err());
        }
        let mut bad = bytes.clone();
        bad[156..160].copy_from_slice(&0x13u32.to_le_bytes());
        assert!(validate_suite4_module_elf(&bad, &[]).is_err());
        bad[156..160].copy_from_slice(&0x00008067u32.to_le_bytes());
        validate_suite4_module_elf(&bad, &[]).unwrap();
    }
    #[test]
    fn rejects_truncation_writable_non_executable_and_bad_ranges() {
        let bytes = fixture();
        for length in 0..bytes.len() {
            assert!(
                validate_suite4_module_elf(&bytes[..length], &[]).is_err(),
                "length={length}"
            );
        }
        for (offset, value) in [
            (76, 7u32),
            (76, 4),
            (60, 4),
            (68, 33),
            (56, u32::MAX),
            (28, u32::MAX),
        ] {
            let mut bad = bytes.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(
                validate_suite4_module_elf(&bad, &[]).is_err(),
                "offset={offset} value={value}"
            );
        }
    }
    #[test]
    fn rejects_dynamic_relocations_and_overlapping_segments() {
        let mut bytes = fixture();
        bytes[44] = 2;
        for (offset, value) in [(84, 2u32), (88, 144), (100, 16), (144, 8), (148, 12)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        assert!(validate_suite4_module_elf(&bytes, &[])
            .unwrap_err()
            .to_string()
            .contains("relocations"));
        for (offset, value) in [(84, 1u32), (92, 16), (100, 16), (104, 16), (108, 4)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        assert!(validate_suite4_module_elf(&bytes, &[])
            .unwrap_err()
            .to_string()
            .contains("overlap"));
    }
}
