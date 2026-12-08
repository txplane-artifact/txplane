//! Bounded static decode data. The caller must complete the current authorized fetch before lookup. A hit cannot
//! grant access.
use super::guest_memory::SharedPage;
use std::sync::Arc;

const PAGE_COUNT: usize = 4;
const WORDS_PER_PAGE: usize = 1024;

/// The type fixes the RV32 decoding rules. It stores relative immediates independently of load address and fee
/// schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodedInstruction {
    pub raw: u32,
    pub immediate: u32,
    pub opcode: u8,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub funct3: u8,
    pub funct7: u8,
}

impl DecodedInstruction {
    /// Returns neither errors nor legality decisions. The shared executor handles illegal encodings after charging.
    pub fn decode(raw: u32) -> Self {
        let opcode = (raw & 127) as u8;
        let immediate = match opcode {
            0x37 | 0x17 => raw & 0xffff_f000,
            0x23 => ((((raw >> 25) << 5 | ((raw >> 7) & 31)) as i32) << 20 >> 20) as u32,
            0x63 => {
                let bits = ((raw >> 31) << 12)
                    | (((raw >> 7) & 1) << 11)
                    | (((raw >> 25) & 63) << 5)
                    | (((raw >> 8) & 15) << 1);
                ((bits as i32) << 19 >> 19) as u32
            }
            0x6f => {
                let bits = ((raw >> 31) << 20)
                    | (raw & 0x000f_f000)
                    | (((raw >> 20) & 1) << 11)
                    | (((raw >> 21) & 1023) << 1);
                ((bits as i32) << 11 >> 11) as u32
            }
            _ => (raw as i32 >> 20) as u32,
        };
        Self {
            raw,
            immediate,
            opcode,
            rd: ((raw >> 7) & 31) as u8,
            rs1: ((raw >> 15) & 31) as u8,
            rs2: ((raw >> 20) & 31) as u8,
            funct3: ((raw >> 12) & 7) as u8,
            funct7: (raw >> 25) as u8,
        }
    }
}

struct Page {
    // A strong reference prevents a reused address from impersonating the original identity. Eviction releases it
    // with the decoded record.
    source: SharedPage,
    entries: Box<[Option<DecodedInstruction>; WORDS_PER_PAGE]>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct PredecodeStats {
    pub builds: u64,
    pub hits: u64,
    pub evictions: u64,
    pub pages: usize,
}

pub(crate) struct PredecodeCache {
    pages: [Option<Page>; PAGE_COUNT],
    next: usize,
    pub stats: PredecodeStats,
}

impl Default for PredecodeCache {
    fn default() -> Self {
        Self {
            pages: std::array::from_fn(|_| None),
            next: 0,
            stats: PredecodeStats::default(),
        }
    }
}

impl PredecodeCache {
    /// None indicates an uncacheable value without raising a Guest error. raw must come from this authorized fetch.
    pub fn decode(
        &mut self,
        source: SharedPage,
        offset: usize,
        raw: u32,
    ) -> Option<DecodedInstruction> {
        if offset > 4092
            || offset & 3 != 0
            || u32::from_le_bytes(source[offset..offset + 4].try_into().unwrap()) != raw
        {
            return None;
        }
        let index = self.pages.iter().position(|page| {
            page.as_ref()
                .is_some_and(|page| Arc::ptr_eq(&page.source, &source))
        });
        let index = index.unwrap_or_else(|| {
            let index = self.next;
            self.next = (self.next + 1) % PAGE_COUNT;
            if self.pages[index].is_some() {
                self.stats.evictions += 1;
            } else {
                self.stats.pages += 1;
            }
            self.pages[index] = Some(Page {
                source,
                entries: Box::new([None; WORDS_PER_PAGE]),
            });
            index
        });
        let entry = &mut self.pages[index].as_mut().unwrap().entries[offset / 4];
        if let Some(decoded) = entry {
            self.stats.hits += 1;
            Some(*decoded)
        } else {
            let decoded = DecodedInstruction::decode(raw);
            *entry = Some(decoded);
            self.stats.builds += 1;
            Some(decoded)
        }
    }

    pub fn maximum_retained_bytes() -> usize {
        std::mem::size_of::<Self>()
            + PAGE_COUNT
                * (std::mem::size_of::<[Option<DecodedInstruction>; WORDS_PER_PAGE]>() + 4096)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_preserves_fields_and_signed_relative_immediates_without_validation() {
        for (word, immediate) in [
            (0xfff00293, u32::MAX),
            (0xfe532e23, u32::MAX - 3),
            (0xff9ff06f, u32::MAX - 7),
            (0xfe000ee3, u32::MAX - 3),
            (0x123452b7, 0x12345000),
        ] {
            let decoded = DecodedInstruction::decode(word);
            assert_eq!(decoded.raw, word);
            assert_eq!(decoded.immediate, immediate);
            assert_eq!(u32::from(decoded.rd), word >> 7 & 31);
            assert_eq!(u32::from(decoded.rs1), word >> 15 & 31);
            assert_eq!(u32::from(decoded.rs2), word >> 20 & 31);
        }
        assert_eq!(DecodedInstruction::decode(u32::MAX).raw, u32::MAX);
        assert_eq!(DecodedInstruction::decode(0).raw, 0);
    }

    #[test]
    fn cache_binds_actual_immutable_page_and_offset_and_has_fixed_budget() {
        let mut bytes = [0u8; 4096];
        bytes[..4].copy_from_slice(&0x00100293u32.to_le_bytes());
        let page = Arc::new(bytes);
        let replacement = Arc::new(bytes);
        let mut cache = PredecodeCache::default();
        assert_eq!(cache.stats.builds, 0);
        assert_eq!(
            cache.decode(page.clone(), 0, 0x00100293).unwrap().immediate,
            1
        );
        assert!(cache.decode(page.clone(), 0, 0x00100293).is_some());
        assert_eq!(cache.stats.hits, 1);
        assert!(cache.decode(replacement, 0, 0x00100293).is_some());
        assert_eq!(cache.stats.builds, 2, "a new version with identical bytes must have a distinct object identity");
        for offset in [1, 4093, usize::MAX] {
            assert!(cache.decode(page.clone(), offset, 0).is_none());
        }
        assert!(cache.decode(page.clone(), 0, 0x00200293).is_none());
        for _ in 0..5 {
            assert!(cache.decode(Arc::new(bytes), 0, 0x00100293).is_some());
        }
        assert_eq!(cache.stats.pages, 4);
        assert_eq!(cache.stats.evictions, 3);
        assert!(PredecodeCache::maximum_retained_bytes() < 1024 * 1024);
        assert_eq!(Arc::strong_count(&page), 1, "an evicted page must release its reference to the old backing");
    }
}
