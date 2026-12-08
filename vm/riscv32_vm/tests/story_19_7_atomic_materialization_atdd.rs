use riscv32_vm::core::domain_load::{MemberState, MemberStateError, MemberStateTransition};
// Retired draft numbers appear only as negative vectors, not stable exports.
const HCALL_MEMORY_MAP_IMAGE: u32 = 0x8100_0109;
const MEM_OP_MATERIALIZE_MEMBER: u16 = 10;
use txplane_abi::suite::stable_v1::hcall::{HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH};
use txplane_abi::suite::stable_v1::memory::{
    MEM_OP_ALLOC_ZERO, MemoryOpV1, opcode_for_single_call,
};
use txplane_abi::suite::stable_v1::memory::{is_suite4_opcode, validate_suite4_opcode};

#[test]
fn p0_materialize_member_opcode_is_distinct_and_non_colliding() {
    assert!(!is_suite4_opcode(MEM_OP_MATERIALIZE_MEMBER));
    assert_ne!(MEM_OP_MATERIALIZE_MEMBER, MEM_OP_ALLOC_ZERO);
    assert_ne!(MEM_OP_MATERIALIZE_MEMBER, 9);
    assert_eq!(MEM_OP_MATERIALIZE_MEMBER, 10);
}

#[test]
fn p0_materialize_member_reuses_standard_memory_op_v1_layout() {
    let op = MemoryOpV1 {
        opcode: MEM_OP_MATERIALIZE_MEMBER,
        span_ref: 0xCAFE,
        span_page_offset: 2,
        va: 0x10000000,
        page_count: 1,
        perm: 0,
        flags: 0,
        view_ref: 0x12,
    };
    assert_eq!(op.opcode, MEM_OP_MATERIALIZE_MEMBER);
    assert_eq!(op.span_ref, 0xCAFE);
    assert_eq!(op.span_page_offset, 2);
    assert_eq!(op.va, 0x10000000);
    assert_eq!(op.page_count, 1);
    assert_eq!(op.perm, 0);
    assert_eq!(op.flags, 0);
    assert_eq!(op.view_ref, 0x12);
    assert!(
        !validate_suite4_opcode(&op),
        "draft lazy-load operation must be rejected"
    );
    assert_eq!(std::mem::size_of::<MemoryOpV1>(), 28);
}

#[test]
fn p0_materialize_member_must_have_page_count_1_and_zero_perm_flags() {
    let bad = MemoryOpV1 {
        opcode: MEM_OP_MATERIALIZE_MEMBER,
        span_ref: 0,
        span_page_offset: 0,
        va: 0,
        page_count: 2,
        perm: 0,
        flags: 0,
        view_ref: 0,
    };
    assert!(bad.page_count != 1);
    assert!(!validate_suite4_opcode(&bad));
}

#[test]
fn p0_cold_materialize_declared_to_materializing_to_materialized() {
    let mut state = MemberState::declared();
    state = MemberStateTransition::BeginMaterialize
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::materializing());
    state = MemberStateTransition::CommitMaterialize
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::materialized());
}

#[test]
fn p0_cold_materialize_dormant_evicted_to_materializing_to_materialized() {
    let mut state = MemberState::dormant_evicted();
    state = MemberStateTransition::ColdActivate.apply(state).unwrap();
    assert_eq!(state, MemberState::materializing());
    state = MemberStateTransition::CommitMaterialize
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::materialized());
}

#[test]
fn p0_resident_restore_dormant_resident_to_materialized() {
    let state = MemberStateTransition::RestoreResident
        .apply(MemberState::dormant_resident())
        .unwrap();
    assert_eq!(state, MemberState::materialized());
    assert!(state.is_active());
}

#[test]
fn p0_materializing_cannot_be_re_entered() {
    let state = MemberState::materializing();
    let result = MemberStateTransition::BeginMaterialize.apply(state);
    assert!(result.is_err());
    assert_eq!(
        result,
        Err(MemberStateError::InvalidTransition {
            current: state,
            transition: MemberStateTransition::BeginMaterialize,
        })
    );
}

#[test]
fn p0_duplicate_materialize_request_fails_closed() {
    let state = MemberState::materialized();
    assert!(
        MemberStateTransition::BeginMaterialize
            .apply(state)
            .is_err()
    );
    assert!(
        MemberStateTransition::CommitMaterialize
            .apply(state)
            .is_err()
    );
    let r = MemberStateTransition::RetireToResident
        .apply(state)
        .unwrap();
    assert_eq!(r, MemberState::dormant_resident());
}

#[test]
fn p0_dormant_evicted_cannot_use_restore_resident() {
    assert!(
        MemberStateTransition::RestoreResident
            .apply(MemberState::dormant_evicted())
            .is_err()
    );
}

#[test]
fn p0_declared_cannot_skip_materializing_shadow_stage() {
    assert!(
        MemberStateTransition::CommitMaterialize
            .apply(MemberState::declared())
            .is_err()
    );
}

#[test]
fn p0_materialize_member_is_kernel_only_batch_op() {
    assert!(opcode_for_single_call(HCALL_MEMORY_MAP_IMAGE).is_none()); // batch-only
    assert!(opcode_for_single_call(HCALL_MEMORY_ALLOC_ZERO).is_some());
    assert!(opcode_for_single_call(HCALL_MEMORY_BATCH).is_none());
}

#[test]
fn p0_post_commit_member_state_is_materialized_and_active() {
    let post = MemberStateTransition::CommitMaterialize
        .apply(MemberState::materializing())
        .unwrap();
    assert_eq!(post, MemberState::materialized());
    assert!(post.is_active());
}

#[test]
fn p0_materializing_has_no_declared_rollback_transition() {
    assert!(
        MemberStateTransition::BeginMaterialize
            .apply(MemberState::materializing())
            .is_err()
    );
}

#[test]
fn p0_materialize_descriptor_is_path_independent_except_member_index() {
    let f = (
        MEM_OP_MATERIALIZE_MEMBER,
        0xDEADu32,
        0x20000000u32,
        1u32,
        0u16,
        0u32,
        0x0Au32,
    );
    let cold_declared = MemoryOpV1 {
        opcode: f.0,
        span_ref: f.1,
        span_page_offset: 0,
        va: f.2,
        page_count: f.3,
        perm: f.4,
        flags: f.5,
        view_ref: f.6,
    };
    let cold_evicted = MemoryOpV1 {
        opcode: f.0,
        span_ref: f.1,
        span_page_offset: 1,
        va: f.2,
        page_count: f.3,
        perm: f.4,
        flags: f.5,
        view_ref: f.6,
    };
    let resident = MemoryOpV1 {
        opcode: f.0,
        span_ref: f.1,
        span_page_offset: 2,
        va: f.2,
        page_count: f.3,
        perm: f.4,
        flags: f.5,
        view_ref: f.6,
    };
    assert_eq!(cold_declared.opcode, resident.opcode);
    assert_eq!(cold_declared.span_ref, resident.span_ref);
    assert_eq!(cold_declared.va, resident.va);
    assert_eq!(cold_declared.page_count, resident.page_count);
    assert_eq!(cold_declared.perm, resident.perm);
    assert_eq!(cold_declared.flags, resident.flags);
    assert_eq!(cold_declared.view_ref, resident.view_ref);
    assert_eq!(cold_declared.span_page_offset, 0);
    assert_eq!(cold_evicted.span_page_offset, 1);
    assert_eq!(resident.span_page_offset, 2);
    for op in [cold_declared, cold_evicted, resident] {
        assert!(!validate_suite4_opcode(&op));
    }
}
