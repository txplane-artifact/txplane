//! Allocation-free, deterministic static instruction rules shared by admission
//! tools and the VM. These are host implementation support, not a guest ABI.
//! Mapping immutability, module indirect targets and stack proofs are separate
//! obligations; a successful scan alone never authorizes runtime check elision.

pub const LLVM_ABORT_SENTINEL: u32 = 0xc000_1073;
pub const MAX_EXECUTABLE_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_EXECUTABLE_REGIONS: usize = 256;
pub const MAX_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Isa {
    Rv32i,
    Rv32im,
}

/// Match the frozen interpreter encoding policy, including its FENCE support.
pub const fn is_instruction(word: u32, isa: Isa) -> bool {
    let funct3 = (word >> 12) & 7;
    let funct7 = word >> 25;
    match word & 0x7f {
        0x37 | 0x17 | 0x6f => true,
        0x67 => funct3 == 0,
        0x63 => matches!(funct3, 0 | 1 | 4 | 5 | 6 | 7),
        0x03 => matches!(funct3, 0 | 1 | 2 | 4 | 5),
        0x23 => matches!(funct3, 0 | 1 | 2),
        0x13 => match funct3 {
            1 => funct7 == 0,
            5 => matches!(funct7, 0 | 0x20),
            _ => true,
        },
        0x33 => {
            (matches!(isa, Isa::Rv32im) && funct7 == 1)
                || match funct3 {
                    0 | 5 => matches!(funct7, 0 | 0x20),
                    _ => funct7 == 0,
                }
        }
        0x0f => funct3 == 0,
        0x73 => word == 0x73,
        _ => false,
    }
}

pub const fn direct_offset(word: u32) -> Option<i32> {
    match word & 0x7f {
        0x6f => Some(
            ((((word >> 31) << 20)
                | (((word >> 12) & 0xff) << 12)
                | (((word >> 20) & 1) << 11)
                | (((word >> 21) & 0x3ff) << 1))
                << 11) as i32
                >> 11,
        ),
        0x63 => Some(
            ((((word >> 31) << 12)
                | (((word >> 7) & 1) << 11)
                | (((word >> 25) & 0x3f) << 5)
                | (((word >> 8) & 0xf) << 1))
                << 19) as i32
                >> 19,
        ),
        _ => None,
    }
}

pub const fn is_terminal(word: u32) -> bool {
    word == 0 || word == LLVM_ABORT_SENTINEL
}

/// Calls also require a valid return continuation. ECALL may return and must
/// have a successor; neither Gas nor a particular service is a static barrier.
pub const fn has_continuation(word: u32) -> bool {
    !is_terminal(word) && (!matches!(word & 0x7f, 0x6f | 0x67) || (word >> 7) & 31 != 0)
}

#[derive(Clone, Copy, Debug)]
pub struct ExecutableRegion<'a> {
    pub address: u32,
    pub bytes: &'a [u8],
    pub memory_size: u32,
}

impl ExecutableRegion<'_> {
    pub fn word_at(&self, pc: u32) -> Option<u32> {
        let offset = pc.checked_sub(self.address)?;
        if pc % 4 != 0 || offset.checked_add(4)? > self.memory_size {
            return None;
        }
        let mut bytes = [0; 4];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = self.bytes.get(offset as usize + i).copied().unwrap_or(0);
        }
        Some(u32::from_le_bytes(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationError {
    Limit,
    Region { address: u32 },
    Overlap { address: u32 },
    Entry { pc: u32 },
    Instruction { pc: u32, word: u32 },
    System { pc: u32 },
    DirectEdge { pc: u32, target: u32 },
    Continuation { pc: u32 },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanSummary {
    pub bytes: u32,
    pub instructions: u32,
    pub edges: u32,
}

/// Scan every mapped word, including zero-initialized PT_LOAD tails. Input
/// bounds are checked before scanning. At most two edges per word are visited;
/// target lookup is bounded by MAX_EXECUTABLE_REGIONS and allocates nothing.
pub fn verify_regions(
    regions: &[ExecutableRegion<'_>],
    entries: &[u32],
    isa: Isa,
    allow_ecall: bool,
) -> Result<ScanSummary, VerificationError> {
    use VerificationError as E;
    if regions.is_empty() || regions.len() > MAX_EXECUTABLE_REGIONS || entries.len() > MAX_ENTRIES {
        return Err(E::Limit);
    }
    let mut summary = ScanSummary::default();
    for (i, region) in regions.iter().enumerate() {
        let end = region
            .address
            .checked_add(region.memory_size)
            .ok_or(E::Region {
                address: region.address,
            })?;
        if region.address % 4 != 0
            || region.memory_size % 4 != 0
            || region.bytes.len() > region.memory_size as usize
        {
            return Err(E::Region {
                address: region.address,
            });
        }
        summary.bytes = summary
            .bytes
            .checked_add(region.memory_size)
            .ok_or(E::Limit)?;
        if summary.bytes > MAX_EXECUTABLE_BYTES {
            return Err(E::Limit);
        }
        for other in &regions[..i] {
            if region.address < other.address + other.memory_size && other.address < end {
                return Err(E::Overlap {
                    address: region.address,
                });
            }
        }
    }
    let word_at = |pc| regions.iter().find_map(|region| region.word_at(pc));
    for &pc in entries {
        if word_at(pc).is_none_or(is_terminal) {
            return Err(E::Entry { pc });
        }
    }
    for region in regions {
        for offset in (0..region.memory_size).step_by(4) {
            let pc = region.address + offset;
            let word = region.word_at(pc).expect("validated aligned region");
            if is_terminal(word) {
                continue;
            }
            if !is_instruction(word, isa) {
                return Err(E::Instruction { pc, word });
            }
            if !allow_ecall && word == 0x73 {
                return Err(E::System { pc });
            }
            summary.instructions += 1;
            if let Some(offset) = direct_offset(word) {
                let target = pc.wrapping_add_signed(offset);
                if pc.checked_add_signed(offset).is_none()
                    || word_at(target).is_none_or(|word| word == 0)
                {
                    return Err(E::DirectEdge { pc, target });
                }
                summary.edges += 1;
            }
            if has_continuation(word) {
                if pc.checked_add(4).and_then(word_at).is_none() {
                    return Err(E::Continuation { pc });
                }
                summary.edges += 1;
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_encoding_vectors() {
        for word in [
            0x13, 0xfff00093, 0x800000b7, 0x00008067, 0xfe000ee3, 0x00002003, 0x00002023,
            0x40005013, 0x40000033, 0x73, 0x0230000f,
        ] {
            assert!(is_instruction(word, Isa::Rv32i), "{word:08x}");
        }
        for word in [
            0,
            0xffff_ffff,
            0x00001067,
            0x00002063,
            0x00003003,
            0x00003023,
            0x02001013,
            0x40001033,
            0x00100073,
            0x0000100f, // FENCE.I belongs to the disabled Zifencei extension.
            LLVM_ABORT_SENTINEL,
        ] {
            assert!(!is_instruction(word, Isa::Rv32im), "{word:08x}");
        }
        for funct3 in 0..8 {
            let word = 0x02000033 | funct3 << 12;
            assert!(is_instruction(word, Isa::Rv32im));
            assert!(!is_instruction(word, Isa::Rv32i));
        }
        assert_eq!(direct_offset(0xffdff06f), Some(-4));
        assert_eq!(direct_offset(0xfe000ee3), Some(-4));
        assert_eq!(direct_offset(0x0020006f), Some(2));
    }

    #[test]
    fn successor_entry_and_direct_edges_are_distinct() {
        let bytes = 0x13u32.to_le_bytes();
        let mut region = ExecutableRegion {
            address: 0,
            bytes: &bytes,
            memory_size: 4,
        };
        assert_eq!(
            verify_regions(&[region], &[0], Isa::Rv32im, true),
            Err(VerificationError::Continuation { pc: 0 })
        );
        region.memory_size = 8;
        assert_eq!(
            verify_regions(&[region], &[0], Isa::Rv32im, true)
                .unwrap()
                .edges,
            1
        );
        assert_eq!(
            verify_regions(&[region], &[4], Isa::Rv32im, true),
            Err(VerificationError::Entry { pc: 4 })
        );
        let jump = 0x0040006fu32.to_le_bytes();
        region.bytes = &jump;
        assert_eq!(
            verify_regions(&[region], &[0], Isa::Rv32im, true),
            Err(VerificationError::DirectEdge { pc: 0, target: 4 })
        );
        // An explicit unconditional trap sentinel may terminate a direct edge but cannot be a module entry.
        let terminated = [jump, 0xc0001073u32.to_le_bytes()].concat();
        region.bytes = &terminated;
        assert_eq!(
            verify_regions(&[region], &[0], Isa::Rv32im, true)
                .unwrap()
                .edges,
            1
        );
        assert_eq!(
            verify_regions(&[region], &[4], Isa::Rv32im, true),
            Err(VerificationError::Entry { pc: 4 })
        );
    }

    #[test]
    fn bounds_are_checked_before_scanning() {
        let region = ExecutableRegion {
            address: 0,
            bytes: &[],
            memory_size: MAX_EXECUTABLE_BYTES + 4,
        };
        assert_eq!(
            verify_regions(&[region], &[], Isa::Rv32im, true),
            Err(VerificationError::Limit)
        );
        let region = ExecutableRegion {
            address: 0xffff_fffc,
            bytes: &[],
            memory_size: 4,
        };
        assert_eq!(
            verify_regions(&[region], &[], Isa::Rv32im, true),
            Err(VerificationError::Region {
                address: 0xffff_fffc
            })
        );
        let region = ExecutableRegion {
            address: 0,
            bytes: &[],
            memory_size: 4,
        };
        assert_eq!(
            verify_regions(&[region, region], &[], Isa::Rv32im, true),
            Err(VerificationError::Overlap { address: 0 })
        );
        assert_eq!(
            verify_regions(&[region], &[0; MAX_ENTRIES + 1], Isa::Rv32im, true),
            Err(VerificationError::Limit)
        );
    }

    #[test]
    fn all_edges_include_untaken_branches_and_discontiguous_code() {
        let jump = 0x0080006fu32.to_le_bytes(); // jal x0, +8
        let ret = 0x00008067u32.to_le_bytes();
        let first = ExecutableRegion {
            address: 0,
            bytes: &jump,
            memory_size: 4,
        };
        let second = ExecutableRegion {
            address: 8,
            bytes: &ret,
            memory_size: 4,
        };
        assert!(verify_regions(&[first, second], &[0, 8], Isa::Rv32im, true).is_ok());
        // Supplying only this member must reject a target in another member.
        assert_eq!(
            verify_regions(&[first], &[0], Isa::Rv32im, true),
            Err(VerificationError::DirectEdge { pc: 0, target: 8 })
        );
        let nop = 0x13u32.to_le_bytes();
        let first = ExecutableRegion {
            bytes: &nop,
            ..first
        };
        assert_eq!(
            verify_regions(&[first, second], &[0], Isa::Rv32im, true),
            Err(VerificationError::Continuation { pc: 0 })
        );
        assert!(
            verify_regions(
                &[
                    first,
                    ExecutableRegion {
                        address: 4,
                        ..second
                    }
                ],
                &[0],
                Isa::Rv32im,
                true
            )
            .is_ok()
        );
        let never_taken = 0x00001463u32.to_le_bytes(); // bne x0,x0,+8
        let first = ExecutableRegion {
            bytes: &never_taken,
            memory_size: 8,
            ..first
        };
        assert_eq!(
            verify_regions(&[first], &[0], Isa::Rv32im, true),
            Err(VerificationError::DirectEdge { pc: 0, target: 8 })
        );
    }

    #[test]
    fn role_alignment_partial_file_and_terminal_entries() {
        let region = ExecutableRegion {
            address: 0,
            bytes: &[0x73, 0, 0],
            memory_size: 8,
        };
        assert_eq!(region.word_at(0), Some(0x73));
        assert_eq!(region.word_at(4), Some(0));
        assert!(verify_regions(&[region], &[0], Isa::Rv32im, true).is_ok());
        assert_eq!(
            verify_regions(&[region], &[0], Isa::Rv32im, false),
            Err(VerificationError::System { pc: 0 })
        );
        assert_eq!(
            verify_regions(&[region], &[2], Isa::Rv32im, true),
            Err(VerificationError::Entry { pc: 2 })
        );
        let sentinel = LLVM_ABORT_SENTINEL.to_le_bytes();
        let terminal = ExecutableRegion {
            bytes: &sentinel,
            ..region
        };
        assert!(verify_regions(&[terminal], &[], Isa::Rv32im, true).is_ok());
        assert_eq!(
            verify_regions(&[terminal], &[0], Isa::Rv32im, true),
            Err(VerificationError::Entry { pc: 0 })
        );
        assert_eq!(
            verify_regions(
                &[ExecutableRegion {
                    address: 2,
                    ..region
                }],
                &[],
                Isa::Rv32im,
                true
            ),
            Err(VerificationError::Region { address: 2 })
        );
    }
}
