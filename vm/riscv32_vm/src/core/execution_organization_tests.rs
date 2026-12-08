use super::*;

fn key(value: u8) -> CompatibilityKey {
    CompatibilityKey {
        suite: 7,
        kernel_sha256: [value; 32],
        profile_seal: [2; 32],
        domain_load_keys: vec![[3; 32]],
    }
}
fn reusable_session(pool: &mut ExecutionPool, terminal: VmExitClass) -> ExecutionSession {
    let mut session = pool.begin(key(1));
    session.terminal = Some(terminal);
    session.max_idle = 4;
    #[cfg(not(feature = "e07-execution-host-frames"))]
    session.returned.push(UserExecutionInstance::new());
    #[cfg(feature = "e07-execution-host-frames")]
    {
        session.shared = Some(UserExecutionInstance::new());
    }
    session.reclaim().unwrap();
    session
}

#[test]
fn g7_pool_publishes_only_after_receipt_and_only_for_compatible_resources() {
    let mut pool = ExecutionPool::default();
    let session = reusable_session(&mut pool, VmExitClass::Completed);
    pool.stage_reclaimed(11, session).unwrap();
    assert!(pool.idle.is_empty());
    assert!(
        pool.begin(key(1)).untouched.is_empty(),
        "pending resources must not be borrowed"
    );
    pool.finalize(11, true);
    let expected = usize::from(matches!(
        ORGANIZATION,
        Organization::FramePool | Organization::HostFrames
    ));
    assert_eq!(pool.idle.len(), expected);
    pool.finalize(11, true);
    assert_eq!(
        pool.idle.len(),
        expected,
        "finalization must not duplicate an instance"
    );
    let acquired = pool.begin(key(1));
    assert_eq!(acquired.untouched.len(), expected);
    assert!(
        pool.idle.is_empty(),
        "a leased instance must not remain idle"
    );
    drop(acquired);
    let session = reusable_session(&mut pool, VmExitClass::Completed);
    pool.stage_reclaimed(12, session).unwrap();
    drop(pool.begin(key(9)));
    pool.finalize(12, true);
    assert!(
        pool.idle.is_empty(),
        "old pending resources cannot cross a compatibility change"
    );
}

#[test]
fn g7_pool_failed_transaction_discards_touched_p_resources_but_preserves_untouched() {
    let mut pool = ExecutionPool::default();
    let mut session = reusable_session(&mut pool, VmExitClass::UserError);
    if ORGANIZATION == Organization::FramePool {
        session.untouched.push(UserExecutionInstance::new());
    }
    pool.stage_reclaimed(13, session).unwrap();
    pool.finalize(13, false);
    // H keeps its one sanitized executor for user failures; P retains only the
    // inherited idle instance that this transaction never touched.
    assert_eq!(
        pool.idle.len(),
        usize::from(matches!(
            ORGANIZATION,
            Organization::FramePool | Organization::HostFrames
        ))
    );
    pool.clear();
    assert!(pool.idle.is_empty() && pool.pending.is_empty() && pool.key.is_none());
}

#[test]
fn g7_pool_quarantines_faults_and_requires_reclaim_before_staging() {
    for terminal in [
        VmExitClass::HostFault,
        VmExitClass::KernelFault,
        VmExitClass::HostServiceError,
        VmExitClass::HostResourceFailure,
    ] {
        let mut pool = ExecutionPool::default();
        let mut session = reusable_session(&mut pool, terminal);
        session.reclaimed = false;
        assert!(pool.stage_reclaimed(14, session).is_err());
        let session = reusable_session(&mut pool, terminal);
        pool.stage_reclaimed(14, session).unwrap();
        pool.finalize(14, false);
        assert!(pool.idle.is_empty());
    }
}
