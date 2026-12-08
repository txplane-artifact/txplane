//! OPT-011 borrowed SECURITY V4 layout, admitted by the provider Profile.
//!
//! These are synchronous RV32 runtime descriptors, NOT persistent packets.
//! Installation/producer validation owns geometry and provenance. Rules borrow
//! facts for one invocation and never retain addresses. No Rust-private layout,
//! Host pointer, generation probe or fallback snapshot crosses this boundary.
//! Existing V3 consumers remain V3. Optional extensions have a distinct demand
//! bit and explicit record version; the original 88-byte CALL layout is frozen.

use super::{
    CallAncestorViewV1, FrameHistoryViewV1, GrantHistoryViewV1, ProposedGrantViewV2,
    SECURITY_EVENT_CALL_ENTER, SECURITY_EVENT_KCALL_REQUEST, SECURITY_EVENT_TX_EFFECT_CHECK,
};
use core::mem::{align_of, offset_of, size_of};

pub const SECURITY_HOOK_ABI_V4: u32 = 4;
pub const FACT_ARGUMENTS: u32 = 1;
pub const FACT_ANCESTORS: u32 = 2;
pub const FACT_PROPOSED_GRANTS: u32 = 4;
pub const FACT_ENTRY_ABI: u32 = 8;
pub const FACT_KCALL_ABI: u32 = 16;
pub const FACT_KCALL_INPUT: u32 = 32;
pub const FACT_KCALL_CANDIDATE: u32 = 64;
pub const FACT_EFFECT_MATERIAL: u32 = 128;
pub const FACT_FRAME_HISTORY: u32 = 256;
pub const FACT_GRANT_HISTORY: u32 = 512;
/// CALL object-body extension v1. Only objects in validated candidate grants
/// are exposed, read-only and for the synchronous invocation's lifetime.
pub const FACT_OBJECT_BODIES: u32 = 1024;
pub const CALL_FACTS: u32 = FACT_ARGUMENTS | FACT_ANCESTORS | FACT_PROPOSED_GRANTS | FACT_ENTRY_ABI | FACT_OBJECT_BODIES;
pub const KCALL_FACTS: u32 = FACT_KCALL_ABI | FACT_KCALL_INPUT | FACT_KCALL_CANDIDATE;
pub const EFFECT_FACTS: u32 = FACT_EFFECT_MATERIAL | FACT_FRAME_HISTORY | FACT_GRANT_HISTORY;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteSpanV4 {
    pub guest_va: u32,
    pub byte_len: u32,
}
impl ByteSpanV4 {
    #[inline]
    pub fn is_valid(self) -> bool {
        if self.byte_len == 0 {
            self.guest_va == 0
        } else {
            self.guest_va != 0 && self.guest_va.checked_add(self.byte_len).is_some()
        }
    }
    #[inline]
    pub fn is_absent(self) -> bool {
        self == Self::default()
    }
}

/// A present but empty table keeps its declared stride/version and has VA=0.
/// An absent table is all-zero. The fact mask distinguishes absence from empty.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordSpanV4 {
    pub guest_va: u32,
    pub count: u32,
    pub stride: u32,
    pub record_version: u32,
}
impl RecordSpanV4 {
    #[inline]
    pub fn is_absent(self) -> bool {
        self == Self::default()
    }
    #[inline]
    pub fn is_valid(self, stride: u32, version: u32, capacity: u32) -> bool {
        if stride == 0
            || stride % 4 != 0
            || self.stride != stride
            || self.record_version != version
            || self.count > capacity
        {
            return false;
        }
        if self.count == 0 {
            return self.guest_va == 0;
        }
        self.guest_va != 0
            && self.guest_va % 4 == 0
            && self
                .count
                .checked_mul(stride)
                .and_then(|length| self.guest_va.checked_add(length))
                .is_some()
    }
}

/// Validated, ordered, disjoint ranges in raw arguments. They are presented as
/// zero by the canonical accessor; raw descriptor slots are never overwritten.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgumentMaskRangeV4 {
    pub offset: u32,
    pub length: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgumentViewV4 {
    pub raw: ByteSpanV4,
    pub object_ranges: RecordSpanV4,
}
impl ArgumentViewV4 {
    #[inline]
    pub fn is_absent(self) -> bool {
        self == Self::default()
    }
    /// Called while constructing/admitting facts, not once per binding/row.
    /// Range bytes must come from the validated ABI plan, never USER claims.
    #[inline]
    pub fn validate_ranges(
        self,
        ranges: &[ArgumentMaskRangeV4],
        max_bytes: u32,
        max_objects: u32,
    ) -> bool {
        if !self.raw.is_valid()
            || self.raw.byte_len > max_bytes
            || !self.object_ranges.is_valid(8, 1, max_objects)
            || ranges.len() != self.object_ranges.count as usize
        {
            return false;
        }
        let mut end = 0;
        for range in ranges {
            if range.length == 0 || range.offset < end {
                return false;
            }
            let Some(next) = range.offset.checked_add(range.length) else {
                return false;
            };
            if next > self.raw.byte_len {
                return false;
            }
            end = next;
        }
        true
    }
}

/// Producer-validated canonical parameter geometry. Construct once per event;
/// a consumer iterates borrowed ordinary ranges and implicit zero ranges. This
/// helper never reads or overwrites the source and never materializes a packet.
pub struct CanonicalArgumentRangesV4<'a> {
    raw: ByteSpanV4,
    ranges: &'a [ArgumentMaskRangeV4],
}
impl<'a> CanonicalArgumentRangesV4<'a> {
    #[inline]
    pub fn prepare(
        view: ArgumentViewV4,
        ranges: &'a [ArgumentMaskRangeV4],
        max_bytes: u32,
        max_objects: u32,
    ) -> Option<Self> {
        view.validate_ranges(ranges, max_bytes, max_objects)
            .then_some(Self {
                raw: view.raw,
                ranges,
            })
    }
    #[inline]
    pub fn segments(&self) -> CanonicalArgumentSegmentsV4<'a> {
        CanonicalArgumentSegmentsV4 {
            raw: self.raw,
            ranges: self.ranges,
            position: 0,
            index: 0,
        }
    }
}
/// Internal iterator item, not part of the C ABI or a persistent wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalArgumentSegmentV4 {
    Borrowed(ByteSpanV4),
    Zero(u32),
}
pub struct CanonicalArgumentSegmentsV4<'a> {
    raw: ByteSpanV4,
    ranges: &'a [ArgumentMaskRangeV4],
    position: u32,
    index: usize,
}
impl Iterator for CanonicalArgumentSegmentsV4<'_> {
    type Item = CanonicalArgumentSegmentV4;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(range) = self.ranges.get(self.index) {
            if self.position < range.offset {
                let span = ByteSpanV4 {
                    guest_va: self.raw.guest_va + self.position,
                    byte_len: range.offset - self.position,
                };
                self.position = range.offset;
                return Some(CanonicalArgumentSegmentV4::Borrowed(span));
            }
            self.position = range.offset + range.length;
            self.index += 1;
            return Some(CanonicalArgumentSegmentV4::Zero(range.length));
        }
        if self.position < self.raw.byte_len {
            let span = ByteSpanV4 {
                guest_va: self.raw.guest_va + self.position,
                byte_len: self.raw.byte_len - self.position,
            };
            self.position = self.raw.byte_len;
            return Some(CanonicalArgumentSegmentV4::Borrowed(span));
        }
        None
    }
}

/// Per-binding header. `facts` points at an event descriptor shared by the
/// bindings for this event; `config` is this binding's admitted read-only data.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BorrowedHookHeaderV4 {
    pub abi_version: u32,
    pub descriptor_size: u32,
    pub event_kind: u32,
    pub binding_id: u32,
    pub current_frame_id: u32,
    pub scope_root_frame_id: u32,
    pub fact_mask: u32,
    pub facts: ByteSpanV4,
    pub config: ByteSpanV4,
    pub reserved: u32,
}
impl BorrowedHookHeaderV4 {
    /// Structural check only. Mapping provenance, configured requirements,
    /// binding identity and semantic scope remain the producer's obligations.
    #[inline]
    pub fn valid_geometry(self) -> bool {
        let (allowed, length) = match self.event_kind {
            SECURITY_EVENT_CALL_ENTER => (CALL_FACTS, if self.fact_mask & FACT_OBJECT_BODIES != 0 {
                CallObjectFactsV1::BYTE_LEN
            } else { CallFactsV4::BYTE_LEN }),
            SECURITY_EVENT_KCALL_REQUEST => (KCALL_FACTS, size_of::<KCallFactsV4>()),
            SECURITY_EVENT_TX_EFFECT_CHECK => (EFFECT_FACTS, size_of::<EffectFactsV4>()),
            _ => return false,
        };
        self.abi_version == SECURITY_HOOK_ABI_V4
            && self.descriptor_size == size_of::<Self>() as u32
            && self.reserved == 0
            && self.fact_mask & !allowed == 0
            && self.facts.is_valid()
            && self.facts.guest_va % 4 == 0
            && self.facts.byte_len == length as u32
            && self.config.is_valid()
    }
    #[inline]
    pub fn supplies(self, required: u32) -> bool {
        self.valid_geometry() && self.fact_mask & required == required
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallFactsV4 {
    pub source_domain_id: u32,
    pub destination_domain_id: u32,
    pub caller_contract_handle: u32,
    pub callee_contract_handle: u32,
    pub entry_id: u32,
    pub entry_visibility: u32,
    pub entry_abi: ByteSpanV4,
    pub arguments: ArgumentViewV4,
    pub ancestors: RecordSpanV4,
    pub proposed_grants: RecordSpanV4,
}
/// Extension v1: the original CALL prefix followed by a versioned object table.
/// No body copies, host pointers, or private Kernel struct layouts are exposed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallObjectFactsV1 {
    pub call: CallFactsV4,
    pub objects: RecordSpanV4,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectBodyViewV1 {
    pub object_id: u32,
    pub object_type_id: u32,
    pub body: ByteSpanV4,
}
impl ObjectBodyViewV1 {
    pub const BYTE_LEN: usize = 16;
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == Self::BYTE_LEN).then(|| Self {
            object_id: descriptor_word(b, 0), object_type_id: descriptor_word(b, 4),
            body: descriptor_span(b, 8),
        })
    }
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_descriptor(&[self.object_id, self.object_type_id, self.body.guest_va, self.body.byte_len])
    }
}
impl CallObjectFactsV1 {
    pub const BYTE_LEN: usize = 104;
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != Self::BYTE_LEN { return None; }
        Some(Self { call: CallFactsV4::from_le_bytes(&b[..88])?, objects: descriptor_table(b, 88) })
    }
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut b = [0; Self::BYTE_LEN];
        b[..88].copy_from_slice(&self.call.to_le_bytes());
        b[88..].copy_from_slice(&encode_descriptor::<16>(&[
            self.objects.guest_va, self.objects.count, self.objects.stride, self.objects.record_version,
        ]));
        b
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallFactsV4 {
    pub caller_domain_id: u32,
    pub caller_contract_handle: u32,
    pub kcall_id: u32,
    pub output_capacity: u32,
    pub kcall_abi: ByteSpanV4,
    pub input: ByteSpanV4,
    pub candidate: ByteSpanV4,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectFactsV4 {
    pub material: ByteSpanV4,
    pub frame_history: RecordSpanV4,
    pub grant_history: RecordSpanV4,
    pub flags: u32,
    pub reserved: u32,
}

// Runtime descriptor decoding belongs to the shared ABI. These methods do
// not authenticate addresses or make these descriptors persistent records.
fn descriptor_word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("exact descriptor size"),
    )
}
fn descriptor_span(bytes: &[u8], offset: usize) -> ByteSpanV4 {
    ByteSpanV4 {
        guest_va: descriptor_word(bytes, offset),
        byte_len: descriptor_word(bytes, offset + 4),
    }
}
fn descriptor_table(bytes: &[u8], offset: usize) -> RecordSpanV4 {
    RecordSpanV4 {
        guest_va: descriptor_word(bytes, offset),
        count: descriptor_word(bytes, offset + 4),
        stride: descriptor_word(bytes, offset + 8),
        record_version: descriptor_word(bytes, offset + 12),
    }
}
impl BorrowedHookHeaderV4 {
    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != size_of::<Self>() {
            return None;
        }
        Some(Self {
            abi_version: descriptor_word(b, 0),
            descriptor_size: descriptor_word(b, 4),
            event_kind: descriptor_word(b, 8),
            binding_id: descriptor_word(b, 12),
            current_frame_id: descriptor_word(b, 16),
            scope_root_frame_id: descriptor_word(b, 20),
            fact_mask: descriptor_word(b, 24),
            facts: descriptor_span(b, 28),
            config: descriptor_span(b, 36),
            reserved: descriptor_word(b, 44),
        })
    }
}
impl CallFactsV4 {
    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != size_of::<Self>() {
            return None;
        }
        Some(Self {
            source_domain_id: descriptor_word(b, 0),
            destination_domain_id: descriptor_word(b, 4),
            caller_contract_handle: descriptor_word(b, 8),
            callee_contract_handle: descriptor_word(b, 12),
            entry_id: descriptor_word(b, 16),
            entry_visibility: descriptor_word(b, 20),
            entry_abi: descriptor_span(b, 24),
            arguments: ArgumentViewV4 {
                raw: descriptor_span(b, 32),
                object_ranges: descriptor_table(b, 40),
            },
            ancestors: descriptor_table(b, 56),
            proposed_grants: descriptor_table(b, 72),
        })
    }
}
impl KCallFactsV4 {
    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != size_of::<Self>() {
            return None;
        }
        Some(Self {
            caller_domain_id: descriptor_word(b, 0),
            caller_contract_handle: descriptor_word(b, 4),
            kcall_id: descriptor_word(b, 8),
            output_capacity: descriptor_word(b, 12),
            kcall_abi: descriptor_span(b, 16),
            input: descriptor_span(b, 24),
            candidate: descriptor_span(b, 32),
        })
    }
}
impl EffectFactsV4 {
    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != size_of::<Self>() {
            return None;
        }
        Some(Self {
            material: descriptor_span(b, 0),
            frame_history: descriptor_table(b, 8),
            grant_history: descriptor_table(b, 24),
            flags: descriptor_word(b, 40),
            reserved: descriptor_word(b, 44),
        })
    }
}

// Existing public row versions are reused, never private Kernel structs.
pub const ANCESTOR_STRIDE_V4: u32 = CallAncestorViewV1::BYTE_LEN as u32;
pub const PROPOSED_GRANT_STRIDE_V4: u32 = ProposedGrantViewV2::BYTE_LEN as u32;
pub const FRAME_HISTORY_STRIDE_V4: u32 = FrameHistoryViewV1::BYTE_LEN as u32;
pub const GRANT_HISTORY_STRIDE_V4: u32 = GrantHistoryViewV1::BYTE_LEN as u32;
const _: () = {
    assert!(size_of::<ByteSpanV4>() == 8);
    assert!(size_of::<RecordSpanV4>() == 16);
    assert!(size_of::<ArgumentMaskRangeV4>() == 8);
    assert!(size_of::<ArgumentViewV4>() == 24);
    assert!(size_of::<BorrowedHookHeaderV4>() == 48);
    assert!(align_of::<BorrowedHookHeaderV4>() == 4);
    assert!(offset_of!(BorrowedHookHeaderV4, facts) == 28);
    assert!(offset_of!(BorrowedHookHeaderV4, config) == 36);
    assert!(size_of::<CallFactsV4>() == 88);
    assert!(size_of::<CallObjectFactsV1>() == 104);
    assert!(size_of::<ObjectBodyViewV1>() == 16);
    assert!(size_of::<KCallFactsV4>() == 40);
    assert!(size_of::<EffectFactsV4>() == 48);
    assert!(offset_of!(CallFactsV4, arguments) == 32);
    assert!(offset_of!(CallFactsV4, ancestors) == 56);
    assert!(offset_of!(CallFactsV4, proposed_grants) == 72);
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_three_events_require_v4_exact_geometry_and_declared_facts() {
        for (event, mask, size) in [
            (1, CALL_FACTS & !FACT_OBJECT_BODIES, 88),
            (1, CALL_FACTS, 104),
            (2, KCALL_FACTS, 40),
            (3, EFFECT_FACTS, 48),
        ] {
            let good = BorrowedHookHeaderV4 {
                abi_version: 4,
                descriptor_size: 48,
                event_kind: event,
                fact_mask: mask,
                facts: ByteSpanV4 {
                    guest_va: 0x1000,
                    byte_len: size,
                },
                ..Default::default()
            };
            assert!(good.supplies(mask));
            assert!(!good.supplies(1 << 31));
            for bad in [
                BorrowedHookHeaderV4 {
                    abi_version: 3,
                    ..good
                },
                BorrowedHookHeaderV4 {
                    descriptor_size: 44,
                    ..good
                },
                BorrowedHookHeaderV4 {
                    reserved: 1,
                    ..good
                },
                BorrowedHookHeaderV4 {
                    fact_mask: 2048,
                    ..good
                },
                BorrowedHookHeaderV4 {
                    facts: ByteSpanV4 {
                        guest_va: 0x1001,
                        byte_len: size,
                    },
                    ..good
                },
                BorrowedHookHeaderV4 {
                    facts: ByteSpanV4 {
                        guest_va: 0x1000,
                        byte_len: size - 4,
                    },
                    ..good
                },
            ] {
                assert!(!bad.valid_geometry());
            }
        }
    }
    #[test]
    fn spans_reject_wraparound_and_distinguish_absence_from_empty() {
        assert!(!ByteSpanV4 {
            guest_va: u32::MAX - 3,
            byte_len: 8
        }
        .is_valid());
        assert!(!ByteSpanV4 {
            guest_va: 4,
            byte_len: 0
        }
        .is_valid());
        let empty = RecordSpanV4 {
            guest_va: 0,
            count: 0,
            stride: 36,
            record_version: 2,
        };
        assert!(empty.is_valid(36, 2, 512));
        assert!(!empty.is_absent());
        assert!(!RecordSpanV4::default().is_valid(36, 2, 512));
        let full = RecordSpanV4 {
            guest_va: 0x1000,
            count: 64,
            ..empty
        };
        assert!(full.is_valid(36, 2, 64));
        assert!(!full.is_valid(36, 2, 63));
        assert!(!RecordSpanV4 {
            count: u32::MAX,
            ..full
        }
        .is_valid(36, 2, u32::MAX));
        assert!(!RecordSpanV4 {
            guest_va: u32::MAX - 3,
            ..full
        }
        .is_valid(36, 2, 64));
        assert!(!RecordSpanV4 {
            record_version: 1,
            ..full
        }
        .is_valid(36, 2, 64));
    }
    #[test]
    fn canonical_segments_borrow_ordinary_bytes_and_leave_object_slots_intact() {
        let source = [7u8; 32];
        let ranges = [
            ArgumentMaskRangeV4 {
                offset: 4,
                length: 8,
            },
            ArgumentMaskRangeV4 {
                offset: 20,
                length: 12,
            },
        ];
        let view = ArgumentViewV4 {
            raw: ByteSpanV4 {
                guest_va: 0x1000,
                byte_len: 32,
            },
            object_ranges: RecordSpanV4 {
                guest_va: 0x8000,
                count: 2,
                stride: 8,
                record_version: 1,
            },
        };
        let prepared = CanonicalArgumentRangesV4::prepare(view, &ranges, 16384, 64).unwrap();
        let mut actual = [255; 32];
        let mut position = 0;
        for segment in prepared.segments() {
            match segment {
                CanonicalArgumentSegmentV4::Borrowed(span) => {
                    let start = (span.guest_va - 0x1000) as usize;
                    let n = span.byte_len as usize;
                    actual[position..position + n].copy_from_slice(&source[start..start + n]);
                    position += n;
                }
                CanonicalArgumentSegmentV4::Zero(n) => {
                    actual[position..position + n as usize].fill(0);
                    position += n as usize;
                }
            }
        }
        assert_eq!(position, 32);
        assert_eq!(
            actual,
            [
                7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0
            ]
        );
        assert_eq!(source, [7; 32]);
        assert_eq!(prepared.segments().count(), 4);
    }

    #[test]
    fn normalization_rejects_overlapping_wrapping_and_out_of_bounds_ranges() {
        let args = ArgumentViewV4 {
            raw: ByteSpanV4 {
                guest_va: 0x1000,
                byte_len: 16384,
            },
            object_ranges: RecordSpanV4 {
                guest_va: 0x6000,
                count: 2,
                stride: 8,
                record_version: 1,
            },
        };
        let ranges = [
            ArgumentMaskRangeV4 {
                offset: 256,
                length: 24,
            },
            ArgumentMaskRangeV4 {
                offset: 16000,
                length: 24,
            },
        ];
        assert!(args.validate_ranges(&ranges, 16384, 64));
        assert!(!args.validate_ranges(&ranges, 256, 64));
        assert!(!args.validate_ranges(&ranges, 16384, 1));
        assert!(!args.validate_ranges(&ranges[..1], 16384, 64));
        for bad in [
            ArgumentMaskRangeV4 {
                offset: 257,
                length: 24,
            },
            ArgumentMaskRangeV4 {
                offset: 16380,
                length: 24,
            },
            ArgumentMaskRangeV4 {
                offset: u32::MAX,
                length: 24,
            },
            ArgumentMaskRangeV4 {
                offset: 300,
                length: 0,
            },
        ] {
            assert!(!args.validate_ranges(&[ranges[0], bad], 16384, 64));
        }
    }
}

fn encode_descriptor<const N: usize>(words: &[u32]) -> [u8; N] {
    let mut bytes = [0; N];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}
impl BorrowedHookHeaderV4 {
    pub const BYTE_LEN: usize = 48;
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_descriptor(&[
            self.abi_version,
            self.descriptor_size,
            self.event_kind,
            self.binding_id,
            self.current_frame_id,
            self.scope_root_frame_id,
            self.fact_mask,
            self.facts.guest_va,
            self.facts.byte_len,
            self.config.guest_va,
            self.config.byte_len,
            self.reserved,
        ])
    }
}
impl CallFactsV4 {
    pub const BYTE_LEN: usize = 88;
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_descriptor(&[
            self.source_domain_id,
            self.destination_domain_id,
            self.caller_contract_handle,
            self.callee_contract_handle,
            self.entry_id,
            self.entry_visibility,
            self.entry_abi.guest_va,
            self.entry_abi.byte_len,
            self.arguments.raw.guest_va,
            self.arguments.raw.byte_len,
            self.arguments.object_ranges.guest_va,
            self.arguments.object_ranges.count,
            self.arguments.object_ranges.stride,
            self.arguments.object_ranges.record_version,
            self.ancestors.guest_va,
            self.ancestors.count,
            self.ancestors.stride,
            self.ancestors.record_version,
            self.proposed_grants.guest_va,
            self.proposed_grants.count,
            self.proposed_grants.stride,
            self.proposed_grants.record_version,
        ])
    }
}
impl KCallFactsV4 {
    pub const BYTE_LEN: usize = 40;
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_descriptor(&[
            self.caller_domain_id,
            self.caller_contract_handle,
            self.kcall_id,
            self.output_capacity,
            self.kcall_abi.guest_va,
            self.kcall_abi.byte_len,
            self.input.guest_va,
            self.input.byte_len,
            self.candidate.guest_va,
            self.candidate.byte_len,
        ])
    }
}
impl EffectFactsV4 {
    pub const BYTE_LEN: usize = 48;
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_descriptor(&[
            self.material.guest_va,
            self.material.byte_len,
            self.frame_history.guest_va,
            self.frame_history.count,
            self.frame_history.stride,
            self.frame_history.record_version,
            self.grant_history.guest_va,
            self.grant_history.count,
            self.grant_history.stride,
            self.grant_history.record_version,
            self.flags,
            self.reserved,
        ])
    }
}
