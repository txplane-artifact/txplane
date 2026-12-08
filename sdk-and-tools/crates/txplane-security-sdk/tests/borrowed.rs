use std::cell::Cell;
use txplane_abi::suite::stable_v1::hook::{borrowed::*, *};
use txplane_security_sdk::borrowed::*;

struct Memory {
    regions: Vec<(u32, Vec<u8>)>,
    reads: Cell<usize>,
}
impl InvocationMemory for Memory {
    fn resolve(&self, span: ByteSpanV4) -> Option<&[u8]> {
        self.reads.set(self.reads.get() + 1);
        self.regions.iter().find_map(|(address, b)| {
            let start = span.guest_va.checked_sub(*address)? as usize;
            b.get(start..start.checked_add(span.byte_len as usize)?)
        })
    }
}
fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|v| v.to_le_bytes()).collect()
}
fn limits() -> Limits {
    Limits {
        bytes: 16384,
        config_bytes: 128,
        objects: 64,
        ancestors: 16,
        candidates: 256,
        frames: 16,
        grants: 512,
    }
}
fn header(event: u32, mask: u32, len: u32) -> BorrowedHookHeaderV4 {
    BorrowedHookHeaderV4 {
        abi_version: 4,
        descriptor_size: 48,
        event_kind: event,
        binding_id: 19,
        current_frame_id: 3,
        scope_root_frame_id: 1,
        fact_mask: mask,
        facts: ByteSpanV4 {
            guest_va: 0x1000,
            byte_len: len,
        },
        ..Default::default()
    }
}
fn call_memory() -> Memory {
    Memory {
        reads: Cell::new(0),
        regions: vec![
            (
                0x1000,
                words(&[
                    1, 2, 3, 4, 5, 0, 0, 0, 0x3000, 12, 0x5000, 1, 8, 1, 0x7000, 1, 16, 1, 0x9000,
                    1, 36, 2,
                ]),
            ),
            (0x3000, (0..12).collect()),
            (0x5000, words(&[4, 4])),
            (
                0x7000,
                CallAncestorViewV1 {
                    frame_id: 1,
                    domain_id: 2,
                    entry_contract_handle: 3,
                    entry_id: 4,
                }
                .to_le_bytes()
                .to_vec(),
            ),
            (
                0x9000,
                ProposedGrantViewV2 {
                    grant: ProposedGrantViewV1 {
                        object_id: 8,
                        rights: 3,
                        ..Default::default()
                    },
                    object_type_id: 10,
                }
                .to_le_bytes()
                .to_vec(),
            ),
        ],
    }
}
#[test]
fn object_extension_borrows_large_body_without_parameter_capacity_or_copy() {
    let mut memory=call_memory();
    let original=CallFactsV4::from_le_bytes(&memory.regions[0].1).unwrap();
    let extension=CallObjectFactsV1 {call:original,objects:RecordSpanV4 {guest_va:0xa000,count:1,stride:16,record_version:1}};
    memory.regions[0].1=extension.to_le_bytes().to_vec();
    memory.regions.push((0xa000,ObjectBodyViewV1 {object_id:8,object_type_id:10,
        body:ByteSpanV4 {guest_va:0x100000,byte_len:262144}}.to_le_bytes().to_vec()));
    memory.regions.push((0x100000,vec![7;262144]));
    let h=header(1,FACT_ARGUMENTS|FACT_ANCESTORS|FACT_PROPOSED_GRANTS|FACT_OBJECT_BODIES,104);
    let ctx=Context::prepare(&memory,h,1,FACT_OBJECT_BODIES,limits()).unwrap();
    let Facts::Call(call)=ctx.facts else {panic!()};
    let bodies=call.object_bodies.unwrap();let body=bodies.get(0).unwrap();
    assert_eq!(body.object_id,8);assert_eq!(body.bytes.len(),262144);
    assert_eq!(body.bytes.as_ptr(),memory.regions.last().unwrap().1.as_ptr());
    assert!(bodies.get(1).is_none());
    // An extension cannot masquerade as the original frozen 88-byte record.
    assert!(!BorrowedHookHeaderV4 {fact_mask:h.fact_mask&!FACT_OBJECT_BODIES,..h}.valid_geometry());
    assert!(!BorrowedHookHeaderV4 {facts:ByteSpanV4 {byte_len:88,..h.facts},..h}.valid_geometry());
}
#[test]
fn call_borrows_noncontiguous_regions_and_masks_without_mutation_or_row_resolve() {
    let memory = call_memory();
    let h = header(
        1,
        FACT_ARGUMENTS | FACT_ANCESTORS | FACT_PROPOSED_GRANTS,
        88,
    );
    let ctx = Context::prepare(&memory, h, 1, FACT_ARGUMENTS, limits()).unwrap();
    assert_eq!(
        (ctx.binding_id, ctx.current_frame, ctx.scope_root),
        (19, 3, 1)
    );
    let Facts::Call(call) = ctx.facts else {
        panic!()
    };
    let prepared_reads = memory.reads.get();
    assert_eq!(call.ancestors().unwrap().next().unwrap().domain_id, 2);
    assert_eq!(
        call.candidates()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .object_type_id,
        10
    );
    let args = call.arguments.as_ref().unwrap();
    let mut segments = args.segments();
    let Some(ArgumentSegment::Bytes(first)) = segments.next() else {
        panic!()
    };
    assert_eq!(first.as_ptr(), memory.regions[1].1.as_ptr());
    assert_eq!(first, &[0, 1, 2, 3]);
    assert!(matches!(segments.next(), Some(ArgumentSegment::Zeros(4))));
    assert!(matches!(segments.next(),Some(ArgumentSegment::Bytes(b)) if b==[8,9,10,11]));
    assert!(segments.next().is_none());
    assert_eq!(memory.regions[1].1, (0..12).collect::<Vec<_>>());
    assert_eq!(memory.reads.get(), prepared_reads);
}
#[test]
fn kcall_and_effect_borrow_original_bytes_and_public_history_rows() {
    let memory = Memory {
        reads: Cell::new(0),
        regions: vec![
            (0x1000, words(&[7, 8, 9, 10, 0, 0, 0x3000, 4, 0x5000, 4])),
            (0x3000, vec![1, 2, 3, 4]),
            (0x5000, vec![5, 6, 7, 8]),
        ],
    };
    let ctx = Context::prepare(
        &memory,
        header(2, FACT_KCALL_INPUT | FACT_KCALL_CANDIDATE, 40),
        2,
        FACT_KCALL_INPUT,
        limits(),
    )
    .unwrap();
    let Facts::KCall(k) = ctx.facts else { panic!() };
    assert_eq!(k.input.unwrap().as_ptr(), memory.regions[1].1.as_ptr());
    assert_eq!(k.candidate.unwrap().as_ptr(), memory.regions[2].1.as_ptr());
    assert_eq!(k.kcall_id, 9);
    let memory = Memory {
        reads: Cell::new(0),
        regions: vec![
            (
                0x1000,
                words(&[0x3000, 4, 0x5000, 1, 20, 1, 0x7000, 1, 32, 1, 0, 0]),
            ),
            (0x3000, vec![1, 2, 3, 4]),
            (0x5000, words(&[1, 2, 3, 4, 5])),
            (0x7000, words(&[1, 2, 3, 4, 5, 6, 7, 8])),
        ],
    };
    let ctx = Context::prepare(
        &memory,
        header(3, EFFECT_FACTS, 48),
        3,
        FACT_EFFECT_MATERIAL,
        limits(),
    )
    .unwrap();
    let Facts::Effect(e) = ctx.facts else {
        panic!()
    };
    let count = memory.reads.get();
    assert_eq!(e.material.unwrap().as_ptr(), memory.regions[1].1.as_ptr());
    assert_eq!(e.frames().unwrap().next().unwrap().domain_id, 2);
    assert_eq!(e.grants().unwrap().next().unwrap().issued_by_frame_id, 7);
    assert_eq!(memory.reads.get(), count);
}
#[test]
fn rejects_wrong_event_version_and_missing_required_facts_before_reading() {
    let memory = call_memory();
    let h = header(1, FACT_ARGUMENTS, 88);
    for (h, event, required) in [
        (h, 2, 0),
        (h, 1, FACT_ANCESTORS),
        (
            BorrowedHookHeaderV4 {
                abi_version: 3,
                ..h
            },
            1,
            0,
        ),
        (
            BorrowedHookHeaderV4 {
                facts: ByteSpanV4 {
                    guest_va: u32::MAX - 4,
                    byte_len: 88,
                },
                ..h
            },
            1,
            0,
        ),
    ] {
        assert!(Context::prepare(&memory, h, event, required, limits()).is_none());
    }
    assert_eq!(memory.reads.get(), 0);
}
#[test]
fn rejects_bad_ranges_table_versions_missing_regions_and_capacity() {
    let h = header(
        1,
        FACT_ARGUMENTS | FACT_ANCESTORS | FACT_PROPOSED_GRANTS,
        88,
    );
    for (region, offset, value) in [
        (0, 52, 2),
        (0, 68, 2),
        (0, 84, 1),
        (1, 0, 0),
        (2, 0, u32::MAX),
        (2, 4, 0),
        (2, 4, 9),
    ] {
        let mut memory = call_memory();
        if region == 1 {
            memory.regions.remove(1);
        } else {
            memory.regions[region].1[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        assert!(
            Context::prepare(&memory, h, 1, 0, limits()).is_none(),
            "{region}/{offset}/{value}"
        );
    }
    let memory = call_memory();
    let mut small = limits();
    small.bytes = 11;
    assert!(Context::prepare(&memory, h, 1, 0, small).is_none());
    let mut small = limits();
    small.ancestors = 0;
    assert!(Context::prepare(&memory, h, 1, 0, small).is_none());
    // Fact bit removed while a nonempty descriptor survives is not absence.
    assert!(Context::prepare(
        &memory,
        BorrowedHookHeaderV4 {
            fact_mask: FACT_ARGUMENTS,
            ..h
        },
        1,
        0,
        limits()
    )
    .is_none());
}
#[test]
fn empty_present_is_distinct_from_absent_and_unknown_effect_flags_reject() {
    let mut memory = Memory {
        reads: Cell::new(0),
        regions: vec![(0x1000, words(&[0, 0, 0, 0, 20, 1, 0, 0, 32, 1, 0, 0]))],
    };
    let h = header(3, EFFECT_FACTS, 48);
    let ctx = Context::prepare(&memory, h, 3, EFFECT_FACTS, limits()).unwrap();
    let Facts::Effect(e) = ctx.facts else {
        panic!()
    };
    assert_eq!(e.frames().unwrap().count(), 0);
    assert_eq!(e.grants().unwrap().count(), 0);
    assert_eq!(e.material, Some(&[][..]));
    memory.regions[0].1[40] = 1;
    assert!(Context::prepare(&memory, h, 3, 0, limits()).is_none());
}
#[test]
fn all_truncated_runtime_descriptors_reject() {
    for n in 0..88 {
        assert!(CallFactsV4::from_le_bytes(&vec![0; n]).is_none());
    }
    for n in 0..40 {
        assert!(KCallFactsV4::from_le_bytes(&vec![0; n]).is_none());
    }
    for n in 0..48 {
        assert!(EffectFactsV4::from_le_bytes(&vec![0; n]).is_none());
        assert!(BorrowedHookHeaderV4::from_le_bytes(&vec![0; n]).is_none());
    }
}

#[test]
fn header_decodes_explicit_fields_and_trailing_bytes_are_not_a_second_layout() {
    let bytes = words(&[
        4,
        48,
        2,
        19,
        3,
        1,
        FACT_KCALL_INPUT,
        0x1000,
        40,
        0x2000,
        8,
        0,
    ]);
    let h = BorrowedHookHeaderV4::from_le_bytes(&bytes).unwrap();
    assert!(h.supplies(FACT_KCALL_INPUT));
    assert_eq!(h.binding_id, 19);
    assert_eq!(h.current_frame_id, 3);
    assert_eq!(
        h.config,
        ByteSpanV4 {
            guest_va: 0x2000,
            byte_len: 8
        }
    );
    assert!(BorrowedHookHeaderV4::from_le_bytes(&vec![0; 52]).is_none());
    assert!(CallFactsV4::from_le_bytes(&vec![0; 92]).is_none());
    assert!(KCallFactsV4::from_le_bytes(&vec![0; 44]).is_none());
    assert!(EffectFactsV4::from_le_bytes(&vec![0; 52]).is_none());
}
#[test]
fn aligned_body_words_borrow_without_copying_or_per_word_resolution() {
    let words = [0x12345678u32, 0x90abcdef];
    // SAFETY: a u32 array contains initialized bytes for its entire extent.
    let bytes = unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), 8) };
    let borrowed = txplane_security_sdk::borrowed::aligned_words(bytes).unwrap();
    assert_eq!(borrowed, words);
    assert_eq!(borrowed.as_ptr(), words.as_ptr());
    assert!(txplane_security_sdk::borrowed::aligned_words(&bytes[1..5]).is_none());
    assert!(txplane_security_sdk::borrowed::aligned_words(&bytes[..7]).is_none());
    assert_eq!(txplane_security_sdk::borrowed::aligned_words(&[]), Some(&[][..]));
}
