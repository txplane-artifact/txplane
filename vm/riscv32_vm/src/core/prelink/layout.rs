//! Guest load-base assignment for SDK prelink library sets.
//!
//! **Case 1 (fixed):** entry / runtime / libc at predetermined slots
//! (`0x7000_0000`, `0x7010_0000`, `0x7040_0000`).
//!
//! **Case 2 (dynamic):** pack libraries back-to-back from `USER_LIB_BASE_0`, page-aligned,
//! using each ELF's `PT_LOAD` span at its assigned base.

use crate::core::elf_loader::{ElfFile, pt_load_spans};

use super::{PrelinkedRunError, USER_LIB_BASE_0};

/// Predetermined bases for a three-library SDK package (entry + runtime + libc).
pub const FIXED_PRELINK_BASES: [u32; 3] = [0x7000_0000, 0x7010_0000, 0x7040_0000];

const PAGE: u32 = 4096;

/// How dependency `.so` images are placed in guest memory before dynamic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrelinkBaseLayout {
    /// Case 1: fixed slots in [`FIXED_PRELINK_BASES`].
    #[default]
    Fixed,
    /// Case 2: sequential packing from [`USER_LIB_BASE_0`].
    Dynamic,
}

impl PrelinkBaseLayout {
    pub fn parse_env() -> Self {
        std::env::var("TXPLANE_PRELINK_BASE_LAYOUT")
            .ok()
            .and_then(|value| parse_prelink_base_layout(&value))
            .unwrap_or(Self::Fixed)
    }
}

/// Parse `fixed` / `dynamic` (also `case1` / `case2`, `1` / `2`).
pub fn parse_prelink_base_layout(value: &str) -> Option<PrelinkBaseLayout> {
    match value.trim().to_ascii_lowercase().as_str() {
        "fixed" | "case1" | "1" => Some(PrelinkBaseLayout::Fixed),
        "dynamic" | "case2" | "2" => Some(PrelinkBaseLayout::Dynamic),
        _ => None,
    }
}

fn align_up(value: u32, align: u32) -> u32 {
    value.div_ceil(align) * align
}

/// Highest guest byte touched when `elf` is mapped at `base` (PT_LOAD only).
pub fn mapped_high_water(elf: &ElfFile, base: u32) -> u32 {
    pt_load_spans(elf, base)
        .into_iter()
        .map(|(addr, len)| addr.saturating_add(len as u32))
        .max()
        .unwrap_or(base)
}

/// Assign a load base per library in `[entry, dep…]` order.
pub fn assign_library_bases(
    layout: PrelinkBaseLayout,
    elves: &[&ElfFile],
) -> Result<Vec<u32>, PrelinkedRunError> {
    assign_library_bases_from(layout, elves, USER_LIB_BASE_0)
}

/// Assign bases relative to a caller-selected entry image base.
///
/// The standalone prelink diagnostic keeps using [`USER_LIB_BASE_0`]. Suite 4
/// uses the same deterministic relative layout inside the root member's
/// canonical slot, so its Kernel can enter the shared domain dispatcher using
/// the member-relative RVA sealed in Entry ABI metadata.
pub fn assign_library_bases_from(
    layout: PrelinkBaseLayout,
    elves: &[&ElfFile],
    entry_base: u32,
) -> Result<Vec<u32>, PrelinkedRunError> {
    if elves.is_empty() {
        return Err(PrelinkedRunError::NoLibraries);
    }
    if elves.len() > FIXED_PRELINK_BASES.len() {
        return Err(PrelinkedRunError::Memory(format!(
            "prelink supports at most {} libraries, got {}",
            FIXED_PRELINK_BASES.len(),
            elves.len()
        )));
    }

    match layout {
        PrelinkBaseLayout::Fixed => FIXED_PRELINK_BASES[..elves.len()]
            .iter()
            .map(|base| {
                entry_base
                    .checked_add(base.saturating_sub(USER_LIB_BASE_0))
                    .ok_or_else(|| {
                        PrelinkedRunError::Memory(
                            "prelink fixed base assignment overflows the guest address space"
                                .to_owned(),
                        )
                    })
            })
            .collect(),
        PrelinkBaseLayout::Dynamic => {
            let mut bases = Vec::with_capacity(elves.len());
            let mut cursor = entry_base;
            for elf in elves {
                bases.push(cursor);
                cursor = align_up(mapped_high_water(elf, cursor), PAGE);
            }
            Ok(bases)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::core::elf_loader::ElfParser;

    use super::*;

    use crate::core::prelink::contract_fixtures;

    fn fixture_elf(name: &str) -> Arc<ElfFile> {
        let bytes = contract_fixtures::read_contract_artifact(name);
        Arc::new(ElfParser::parse_data(&bytes).expect("valid ELF"))
    }

    #[test]
    fn dynamic_bases_are_tighter_than_fixed_gaps() {
        let elves = [
            fixture_elf(contract_fixtures::ENTRY_BUNDLE),
            fixture_elf("libtxplane_runtime.so"),
            fixture_elf("libc.so"),
        ];
        let refs: Vec<&ElfFile> = elves.iter().map(|elf| elf.as_ref()).collect();

        let fixed = assign_library_bases(PrelinkBaseLayout::Fixed, &refs).expect("fixed");
        let dynamic = assign_library_bases(PrelinkBaseLayout::Dynamic, &refs).expect("dynamic");

        assert_eq!(fixed[0], dynamic[0], "entry stays at USER_LIB_BASE_0");
        assert!(
            dynamic[1] < fixed[1],
            "runtime sits below the fixed 0x7010_0000 slot"
        );
        assert!(
            dynamic[2] < fixed[2],
            "libc sits below the fixed 0x7040_0000 slot"
        );

        let fixed_span = mapped_high_water(&elves[2], fixed[2]);
        let dynamic_span = mapped_high_water(&elves[2], dynamic[2]);
        assert!(
            dynamic_span < fixed_span,
            "dynamic layout uses less guest VA ({dynamic_span:#X} vs {fixed_span:#X})"
        );
    }
}
