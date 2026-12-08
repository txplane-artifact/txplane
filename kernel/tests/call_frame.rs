//! Execute the production private-frame cache against observable authorities.
extern crate self as gkostd;
extern crate self as kernel_abi;
pub mod cell {
    pub struct SingleHartCell<T>(std::sync::Mutex<T>);
    impl<T> SingleHartCell<T> {
        pub const fn new(value: T) -> Self {
            Self(std::sync::Mutex::new(value))
        }
        pub fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            f(&mut self.0.lock().unwrap())
        }
    }
}
pub mod gate {
    pub fn is_assigned_frame_id(id: u32) -> bool {
        id != u32::MAX
    }
    #[derive(Clone, Copy)]
    pub struct SavedUserContextV1 {
        pub next_pc: u32,
        pub gpr: [u32; 32],
    }
}
pub mod layout {
    pub const POOL_USER_PID_MAX: u32 = 4;
    pub mod gk {
        pub fn gk_process_slot_base(pid: u32) -> u32 {
            pid * 0x10000
        }
        pub fn gk_slot_end(pid: u32) -> u32 {
            (pid + 1) * 0x10000
        }
    }
}
use std::cell::Cell;
mod syscall {
    pub mod orch_trap {
        pub fn pinned_call_caller_handle() -> u32 {
            super::super::CALLER.get()
        }
    }
}
thread_local! {
    static CALLER: Cell<u32> = const { Cell::new(41) };
    static ACTIVE: Cell<u32> = const { Cell::new(1) };
    static FRAMES: Cell<[u32; 5]> = const { Cell::new([u32::MAX, 0, 2, 3, 4]) };
    static GENERATIONS: Cell<[u32; 5]> = const { Cell::new([1; 5]) };
    static GRANT_REV: Cell<u32> = const { Cell::new(1) };
    static HAVE_GRANT_FACTS: Cell<bool> = const { Cell::new(true) };
    static VALID_SP: Cell<bool> = const { Cell::new(true) };
    static CONTEXT_VALID: Cell<bool> = const { Cell::new(true) };
    static SOURCE_VIEWS: Cell<[u32; 5]> = const { Cell::new([0, 11, 12, 13, 14]) };
    static LIVE_VIEWS: Cell<[u32; 5]> = const { Cell::new([0, 11, 12, 13, 14]) };
    static ANCESTRY_VALID: Cell<bool> = const { Cell::new(true) };
    static GRANT_CHECKS: Cell<u32> = const { Cell::new(0) };
    static INTERVAL_RESTORES: Cell<u32> = const { Cell::new(0) };
    static INTERVAL_FAIL: Cell<bool> = const { Cell::new(false) };
    static CONTEXT_READS: Cell<u32> = const { Cell::new(0) };
}
// Production CALLS is global while the observable authorities below are
// thread-local. Serialize these tests so one cannot overwrite another call.
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reset() {
    CALLER.set(41);
    ACTIVE.set(1);
    FRAMES.set([u32::MAX, 0, 2, 3, 4]);
    GENERATIONS.set([1; 5]);
    GRANT_REV.set(1);
    HAVE_GRANT_FACTS.set(true);
    VALID_SP.set(true);
    CONTEXT_VALID.set(true);
    SOURCE_VIEWS.set([0, 11, 12, 13, 14]);
    LIVE_VIEWS.set([0, 11, 12, 13, 14]);
    ANCESTRY_VALID.set(true);
    GRANT_CHECKS.set(0);
    INTERVAL_RESTORES.set(0);
    INTERVAL_FAIL.set(false);
    CONTEXT_READS.set(0);
}
mod frame_table {
    pub fn slot_frame(pid: u32) -> u32 {
        super::FRAMES.get()[pid as usize]
    }
    pub fn ancestry_matches_pcb_parent(child: u32, parent: u32) -> bool {
        super::ANCESTRY_VALID.get() && child == parent + 1
    }
}
mod pmp {
    pub fn current_active_pid() -> u32 {
        super::ACTIVE.get()
    }
}
mod slot_context {
    pub fn get(pid: u32) -> Option<super::gate::SavedUserContextV1> {
        super::CONTEXT_READS.set(super::CONTEXT_READS.get() + 1);
        if !super::CONTEXT_VALID.get() {
            return None;
        }
        let mut gpr = [0; 32];
        gpr[2] = if super::VALID_SP.get() {
            pid * 0x10000 + 0x100
        } else {
            3
        };
        gpr[13] = 0xabcdef; // saved register must survive return
        Some(super::gate::SavedUserContextV1 {
            next_pc: pid * 0x10000 + 4,
            gpr,
        })
    }
    pub fn source_view_id(pid: u32) -> u32 {
        super::SOURCE_VIEWS.get()[pid as usize]
    }
    pub fn import_gen(pid: u32) -> u32 {
        super::GENERATIONS.get()[pid as usize]
    }
}
mod hcall {
    pub fn view_id_for_pid(pid: u32) -> u32 {
        super::LIVE_VIEWS.get()[pid as usize]
    }
    pub fn active_user_view_id() -> u32 {
        view_id_for_pid(super::ACTIVE.get())
    }
}
mod grant {
    #[derive(Clone, Copy)]
    pub struct ResumeGrantFacts {
        revision: u32,
        binding: (u32, u32, u32),
    }
    #[derive(Debug, PartialEq, Eq)]
    pub enum GrantError {
        Epoch,
    }
    pub fn resume_facts(pid: u32, view: u32) -> Option<ResumeGrantFacts> {
        if !super::HAVE_GRANT_FACTS.get() {
            return None;
        }
        Some(ResumeGrantFacts {
            revision: super::GRANT_REV.get(),
            binding: (pid, view, super::frame_table::slot_frame(pid)),
        })
    }
    // Exercise the production SavedReturn admission and consumption boundary.
    // Mutable epoch/projection checks use the real Grant module's unit tests.
    pub fn resume_verified_intervals(
        identity: super::call_frame::VerifiedParentIdentity<'_>,
        facts: &ResumeGrantFacts,
    ) -> Result<bool, GrantError> {
        super::GRANT_CHECKS.set(super::GRANT_CHECKS.get() + 1);
        assert_eq!(identity.binding(), facts.binding, "proof must retain its exact target");
        if facts.revision != super::GRANT_REV.get() {
            return Ok(false);
        }
        if super::INTERVAL_FAIL.get() {
            return Err(GrantError::Epoch);
        }
        super::INTERVAL_RESTORES.set(super::INTERVAL_RESTORES.get() + 1);
        Ok(true)
    }
}
mod gate_error {
    pub mod exit {
        pub const CANDIDATE_PREPARE: i32 = 123;
    }
    #[derive(Debug)]
    pub struct TerminalFailure {
        pub status: i32,
        pub reason: &'static str,
    }
    pub fn terminate_internal(status: i32, reason: &'static str) -> ! {
        std::panic::panic_any(TerminalFailure { status, reason })
    }
}
#[path = "../src/call_frame.rs"]
mod call_frame;

#[test]
fn return_requires_commit_and_consumes_the_exact_saved_call_once() {
    let _lock = TEST_LOCK.lock().unwrap();
    reset();
    use call_frame::*;
    stage(1, 2);
    ACTIVE.set(2);
    assert!(take_return(2, 1).is_none(), "uncommitted call");
    stage(1, 2);
    commit(2);
    CALLER.set(99); // a later nested CALL must not overwrite the saved recipient
    let returned = take_return(2, 1).unwrap();
    assert_eq!(returned.caller_contract(), 41);
    assert!(take_return(2, 1).is_none(), "cannot replay");
    ACTIVE.set(1);
    let context = returned.restore().unwrap().into_context();
    assert_eq!(context.next_pc, 0x10004);
    assert_eq!(context.gpr[13], 0xabcdef);
    assert_eq!(GRANT_CHECKS.get(), 1);
    assert_eq!(INTERVAL_RESTORES.get(), 1);
    assert!(take_return(2, 1).is_none(), "restored call cannot be acquired again");
}

#[test]
fn changed_parent_binding_never_reaches_grant_interval_admission() {
    let _lock = TEST_LOCK.lock().unwrap();
    use call_frame::*;
    for mutation in 0..7 {
        reset();
        stage(1, 2);
        commit(2);
        ACTIVE.set(2);
        let returned = take_return(2, 1).unwrap();
        ACTIVE.set(1);
        CONTEXT_READS.set(0);
        match mutation {
            0 => {
                let mut g = GENERATIONS.get();
                g[1] += 1;
                GENERATIONS.set(g);
            }
            1 => {
                let mut f = FRAMES.get();
                f[1] += 10;
                FRAMES.set(f);
            }
            2 => ACTIVE.set(3),
            3 | 4 => {
                let mut views = SOURCE_VIEWS.get();
                views[1] = if mutation == 3 { 27 } else { 0 };
                SOURCE_VIEWS.set(views);
            }
            _ => {
                let mut views = LIVE_VIEWS.get();
                views[1] = if mutation == 5 { 27 } else { 0 };
                LIVE_VIEWS.set(views);
            }
        }
        assert!(
            returned.restore().is_none(),
            "changed parent binding {mutation} must use slow path"
        );
        assert_eq!(GRANT_CHECKS.get(), 0, "unbound target must not produce a Grant proof");
        assert_eq!(INTERVAL_RESTORES.get(), 0);
        assert_eq!(CONTEXT_READS.get(), 0, "rejected binding cannot yield USER context");
    }
}

#[test]
fn actual_call_member_survives_a_missing_fast_resume_cache() {
    let _lock = TEST_LOCK.lock().unwrap();
    reset();
    HAVE_GRANT_FACTS.set(false);
    CALLER.set(42);
    call_frame::stage(1, 2);
    call_frame::commit(2);
    CALLER.set(99);
    ACTIVE.set(2);
    let saved = call_frame::take_return(2, 1).unwrap();
    assert_eq!(saved.caller_contract(), 42);
    ACTIVE.set(1);
    assert!(saved.restore().is_none(), "ordinary convergence, not a lost recipient");
}

#[test]
fn authority_miss_or_interval_failure_cannot_produce_user_ready_context() {
    let _lock = TEST_LOCK.lock().unwrap();
    use call_frame::*;
    for mutation in 0..3 {
        reset();
        stage(1, 2);
        commit(2);
        ACTIVE.set(2);
        let returned = take_return(2, 1).unwrap();
        ACTIVE.set(1);
        CONTEXT_READS.set(0);
        match mutation {
            0 => {
                GRANT_REV.set(2);
                assert!(
                    returned.restore().is_none(),
                    "changed authority requires full convergence"
                );
                assert_eq!(CONTEXT_READS.get(), 0);
                assert_eq!(INTERVAL_RESTORES.get(), 0);
            }
            1 => {
                INTERVAL_FAIL.set(true);
                let failure = std::panic::catch_unwind(|| returned.restore());
                let error = match failure {
                    Err(error) => error,
                    Ok(_) => panic!("interval recovery failure must terminate before USER proof"),
                };
                let terminal = error.downcast_ref::<gate_error::TerminalFailure>().unwrap();
                assert_eq!(terminal.status, gate_error::exit::CANDIDATE_PREPARE);
                assert!(terminal.reason.contains("parent_interval_restore_failed"));
                assert_eq!(CONTEXT_READS.get(), 0);
                assert_eq!(INTERVAL_RESTORES.get(), 0);
            }
            _ => {
                CONTEXT_VALID.set(false);
                assert!(
                    returned.restore().is_none(),
                    "missing trusted snapshot is not a USER context"
                );
                assert_eq!(CONTEXT_READS.get(), 1);
                assert_eq!(INTERVAL_RESTORES.get(), 1);
            }
        }
        assert_eq!(GRANT_CHECKS.get(), 1, "exactly one mutable-facts admission");
        assert!(take_return(2, 1).is_none(), "failure cannot replay the consumed call");
    }
}

#[test]
fn child_reuse_wrong_parent_or_ancestry_cannot_acquire_saved_return() {
    let _lock = TEST_LOCK.lock().unwrap();
    use call_frame::*;
    for mutation in 0..4 {
        reset();
        stage(1, 2);
        commit(2);
        ACTIVE.set(2);
        match mutation {
            0 => {
                let mut f = FRAMES.get();
                f[2] += 10;
                FRAMES.set(f);
            }
            1 => ANCESTRY_VALID.set(false),
            2 => ACTIVE.set(3),
            _ => {}
        }
        let parent = if mutation == 3 { 3 } else { 1 };
        assert!(take_return(2, parent).is_none());
        assert!(
            take_return(2, 1).is_none(),
            "rejected take still consumes the saved call"
        );
        assert_eq!(GRANT_CHECKS.get(), 0);
    }
}

#[test]
fn invalid_saved_geometry_is_rejected_and_nested_calls_keep_distinct_contexts() {
    let _lock = TEST_LOCK.lock().unwrap();
    reset();
    use call_frame::*;
    VALID_SP.set(false);
    stage(1, 2);
    commit(2);
    ACTIVE.set(2);
    assert!(take_return(2, 1).is_none(), "saved geometry was never validated");
    assert_eq!(GRANT_CHECKS.get(), 0);
    reset();
    stage(1, 2);
    commit(2);
    ACTIVE.set(2);
    stage(2, 3);
    commit(3);
    ACTIVE.set(3);
    let nested = take_return(3, 2).unwrap();
    ACTIVE.set(2);
    assert_eq!(nested.restore().unwrap().into_context().next_pc, 0x20004);
    let outer = take_return(2, 1).unwrap();
    ACTIVE.set(1);
    assert_eq!(outer.restore().unwrap().into_context().next_pc, 0x10004);
    assert_eq!(GRANT_CHECKS.get(), 2);
    assert_eq!(INTERVAL_RESTORES.get(), 2);
}
