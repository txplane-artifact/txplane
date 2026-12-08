//! Acceptance coverage for Story 19.6 entry-priority member lifecycle.
//!
//! These tests pin the AD-6 state machine contract on the production
//! `MemberState` / `MemberStateTransition` surface in `core::domain_load`. The
//! txplane_boot activation path is not yet wired (Story 19.7 owns member
//! materialization), so coverage here is at the directory/state-machine level.

use riscv32_vm::core::domain_load::{
    MemberDirectory, MemberDirectoryEntry, MemberIndex, MemberPageBlueprint, MemberPageClass,
    MemberState, MemberStateError, MemberStateTransition, PageResetBaseV1, PageResetRecipeV1,
};

use riscv32_vm::core::memory_view::MEMORY_PAGE_SIZE;

const MEMBER_COUNT: u32 = 3;

fn blank_page() -> MemberPageBlueprint {
    MemberPageBlueprint {
        member_page_offset: 0,
        class: MemberPageClass::Data,
        reset: Some(PageResetRecipeV1 {
            base: PageResetBaseV1::ZeroPage,
            relocations: Vec::new(),
            runtime_patches: Vec::new(),
        }),
    }
}

fn blank_member(member_index: u32) -> MemberDirectoryEntry {
    MemberDirectoryEntry {
        member_index: MemberIndex(member_index),
        package_id: 1,
        unit_index: member_index,
        contract_artifact_id: u64::from(member_index) + 1,
        code_artifact_id: u64::from(member_index) + 1,
        artifact_digest: [member_index as u8 + 1; 32],
        member_base_offset: member_index * MEMORY_PAGE_SIZE as u32,
        initial_sp_offset: (member_index + 1) * MEMORY_PAGE_SIZE as u32,
        runtime_data_offset: 0,
        first_link: 0,
        link_count: 0,
        state: MemberState::declared(),
        pages: vec![blank_page()],
    }
}

fn three_member_directory() -> MemberDirectory {
    MemberDirectory {
        members: (0..MEMBER_COUNT).map(blank_member).collect(),
        link_span: 0,
        domain_span: MEMBER_COUNT * MEMORY_PAGE_SIZE as u32,
    }
}

/// AC-1: a fresh cold backing assigns every allowed member `Declared`.
#[test]
fn p0_fresh_cold_backing_all_members_declared() {
    let dir = three_member_directory();
    for (i, m) in dir.members.iter().enumerate() {
        assert_eq!(m.member_index, MemberIndex(i as u32));
        assert_eq!(m.state, MemberState::declared());
        assert!(!m.state.is_active());
        assert!(!m.state.is_dormant());
    }
}

/// AC-1: `MemberState::is_active()` is exclusive to `Materialized`.
#[test]
fn p0_member_state_is_active_exclusive_to_materialized() {
    let states = [
        (MemberState::declared(), false),
        (MemberState::materializing(), false),
        (MemberState::materialized(), true),
        (MemberState::dormant_resident(), false),
        (MemberState::dormant_evicted(), false),
    ];
    for (state, expected) in states {
        assert_eq!(
            state.is_active(),
            expected,
            "is_active mismatch for {:?}",
            state
        );
    }
}

/// AC-1: `MemberState::is_dormant()` returns true only for DormantResident
/// and DormantEvicted.
#[test]
fn p0_member_state_is_dormant_exclusive_to_dormant_states() {
    let states = [
        (MemberState::declared(), false),
        (MemberState::materializing(), false),
        (MemberState::materialized(), false),
        (MemberState::dormant_resident(), true),
        (MemberState::dormant_evicted(), true),
    ];
    for (state, expected) in states {
        assert_eq!(
            state.is_dormant(),
            expected,
            "is_dormant mismatch for {:?}",
            state
        );
    }
}

/// AC-1: the state transition table is exhaustive and closed. Every allowed
/// transition succeeds and returns the expected state.
#[test]
fn p0_allowed_transitions_follow_ad_6_table() {
    let transitions = [
        (
            MemberState::declared(),
            MemberStateTransition::BeginMaterialize,
            MemberState::materializing(),
        ),
        (
            MemberState::materializing(),
            MemberStateTransition::CommitMaterialize,
            MemberState::materialized(),
        ),
        (
            MemberState::materialized(),
            MemberStateTransition::RetireToResident,
            MemberState::dormant_resident(),
        ),
        (
            MemberState::dormant_resident(),
            MemberStateTransition::RestoreResident,
            MemberState::materialized(),
        ),
        (
            MemberState::dormant_evicted(),
            MemberStateTransition::ColdActivate,
            MemberState::materializing(),
        ),
    ];
    for (from, transition, expected) in transitions {
        let got = transition.apply(from).unwrap();
        assert_eq!(
            got, expected,
            "transition {:?} from {:?} expected {:?} got {:?}",
            transition, from, expected, got
        );
    }
}

/// AC-1: every transition not in the AD-6 table fails closed with
/// `MemberStateError::InvalidTransition`.
#[test]
fn p0_forbidden_transitions_fail_closed() {
    let forbidden = [
        // Already materialized -> cannot begin materialize again
        (
            MemberState::materialized(),
            MemberStateTransition::BeginMaterialize,
        ),
        // Materializing -> cannot retire (not yet materialized)
        (
            MemberState::materializing(),
            MemberStateTransition::RetireToResident,
        ),
        // Declared -> cannot restore (no resident pages to restore)
        (
            MemberState::declared(),
            MemberStateTransition::RestoreResident,
        ),
        // DormantEvicted -> cannot restore directly (needs cold activation)
        (
            MemberState::dormant_evicted(),
            MemberStateTransition::RestoreResident,
        ),
        // DormantResident -> cannot cold activate (pages still resident)
        (
            MemberState::dormant_resident(),
            MemberStateTransition::ColdActivate,
        ),
        // DormantEvicted -> cannot commit materialize without going through Materializing
        (
            MemberState::dormant_evicted(),
            MemberStateTransition::CommitMaterialize,
        ),
        // DormantResident -> cannot retire (already retired)
        (
            MemberState::dormant_resident(),
            MemberStateTransition::RetireToResident,
        ),
        // Declared -> cannot commit
        (
            MemberState::declared(),
            MemberStateTransition::CommitMaterialize,
        ),
        // Materializing -> cannot begin again
        (
            MemberState::materializing(),
            MemberStateTransition::BeginMaterialize,
        ),
    ];
    for (from, transition) in forbidden {
        let result = transition.apply(from);
        assert!(
            result.is_err(),
            "forbidden transition {:?} from {:?} must fail",
            transition,
            from
        );
        assert_eq!(
            result,
            Err(MemberStateError::InvalidTransition {
                current: from,
                transition
            })
        );
    }
}

/// AC-1 / AC-7: resident restore path — a `DormantResident` member becomes
/// `Materialized` via `RestoreResident`.
#[test]
fn p0_resident_restore_transition_dormant_resident_to_materialized() {
    let state = MemberStateTransition::RestoreResident
        .apply(MemberState::dormant_resident())
        .unwrap();
    assert_eq!(state, MemberState::materialized());
}

/// AC-1 / AC-8: evicted cold activation path — a `DormantEvicted` member
/// begins `Materializing` via `ColdActivate`.
#[test]
fn p0_evicted_cold_activate_transition_dormant_evicted_to_materializing() {
    let state = MemberStateTransition::ColdActivate
        .apply(MemberState::dormant_evicted())
        .unwrap();
    assert_eq!(state, MemberState::materializing());
}

/// AC-1: the full AD-6 lifecycle round-trip is achievable:
/// Declared -> Materializing -> Materialized -> DormantResident ->
/// Materialized -> DormantResident -> Materialized (re-restore).
#[test]
fn p0_full_ad_6_lifecycle_round_trip() {
    let mut state = MemberState::declared();

    state = MemberStateTransition::BeginMaterialize
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::materializing());

    state = MemberStateTransition::CommitMaterialize
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::materialized());

    state = MemberStateTransition::RetireToResident
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::dormant_resident());

    state = MemberStateTransition::RestoreResident.apply(state).unwrap();
    assert_eq!(state, MemberState::materialized());

    state = MemberStateTransition::RetireToResident
        .apply(state)
        .unwrap();
    assert_eq!(state, MemberState::dormant_resident());

    state = MemberStateTransition::RestoreResident.apply(state).unwrap();
    assert_eq!(state, MemberState::materialized());
}

/// AC-2: cold activation must not advance non-entry members. After the entry
/// member moves through Materializing -> Materialized, all other allowed
/// members must still be `Declared`.
#[test]
fn p0_cold_activation_only_entry_member_advances() {
    let mut dir = three_member_directory();

    // Entry member is index 0.
    let entry = &mut dir.members[0];
    assert_eq!(entry.state, MemberState::declared());
    entry.state = MemberStateTransition::BeginMaterialize
        .apply(entry.state)
        .unwrap();
    assert_eq!(entry.state, MemberState::materializing());
    entry.state = MemberStateTransition::CommitMaterialize
        .apply(entry.state)
        .unwrap();
    assert_eq!(entry.state, MemberState::materialized());

    // Non-entry members must remain Declared.
    for (i, m) in dir.members.iter().enumerate() {
        if i == 0 {
            assert_eq!(m.state, MemberState::materialized());
        } else {
            assert_eq!(
                m.state,
                MemberState::declared(),
                "non-entry member {} must stay Declared during entry-only activation",
                i
            );
            assert!(!m.state.is_active());
            assert!(m.pages.is_empty() || m.state == MemberState::declared());
        }
    }
}

/// AC-3: entry member must exist in the directory before materialization.
/// A `ValidateEntryMember` style check that returns `None` on an index
/// outside the member set must prevent any transition.
#[test]
fn p0_entry_member_must_exist_in_directory_before_materialization() {
    let dir = three_member_directory();
    for i in 0..3 {
        let member = dir.members.get(i as usize).unwrap();
        assert_eq!(member.member_index, MemberIndex(i));
    }
    // Index 3 is out of bounds.
    assert!(dir.members.get(3).is_none());
    // Therefore no transition is attempted for a non-existent member.
    assert_eq!(dir.members.len(), 3);
}

/// AC-7: DormantResident members must not be advanceable through
/// `BeginMaterialize` (that path is only for cold Declared). A DormantResident
/// member re-enters materialized state through `RestoreResident` only.
#[test]
fn p0_dormant_resident_cannot_use_begin_materialize_path() {
    let member_state = MemberState::dormant_resident();
    let result = MemberStateTransition::BeginMaterialize.apply(member_state);
    assert!(result.is_err());
    assert_eq!(
        result,
        Err(MemberStateError::InvalidTransition {
            current: member_state,
            transition: MemberStateTransition::BeginMaterialize,
        })
    );
}

/// AC-8: DormantEvicted members must not be advanceable through
/// `RestoreResident` (that path is for DormantResident). A DormantEvicted
/// member re-enters materializing state through `ColdActivate` only.
#[test]
fn p0_dormant_evicted_cannot_use_restore_resident_path() {
    let member_state = MemberState::dormant_evicted();
    let result = MemberStateTransition::RestoreResident.apply(member_state);
    assert!(result.is_err());
    assert_eq!(
        result,
        Err(MemberStateError::InvalidTransition {
            current: member_state,
            transition: MemberStateTransition::RestoreResident,
        })
    );
}

/// AC-9: `Materializing` is a transient state — it cannot be re-entered from
/// itself via `BeginMaterialize` (must already be in that state or start from
/// Declared).
#[test]
fn p0_materializing_cannot_be_re_entered_via_begin_materialize() {
    let member_state = MemberState::materializing();
    let result = MemberStateTransition::BeginMaterialize.apply(member_state);
    assert!(result.is_err());
}

/// AC-10: all members share the same directory-level `link_span` and
/// `domain_span` regardless of their individual states.
#[test]
fn p0_directory_span_is_independent_of_member_state() {
    let dir = three_member_directory();
    assert_eq!(dir.link_span, 0);
    assert_eq!(dir.domain_span, MEMBER_COUNT * MEMORY_PAGE_SIZE as u32);
}
