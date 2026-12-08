//! Completeness gate only: success permits case-specific checks, never E2E PASS.
//! Producers/counters must come from trusted VM/chain adapters, not guest logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Other,
    MemoryBatch,
    ViewPublish,
    GrantPublish,
    HostCommit,
    TransactionEnd,
}
#[derive(Debug, Clone, Copy)]
pub struct Event {
    pub sequence: u32,
    pub producer: usize,
    pub kind: Kind,
}
#[derive(Debug, Clone, Copy)]
pub struct Counts {
    pub expected: u32,
    pub actual: u32,
    pub dropped: u32,
    /// Independent producer counters: memory batch, view, grant, host commit.
    pub operations: [u32; 4],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceError {
    Missing,
    Sequence,
    Producer,
    Dropped,
    Count,
    End,
}

pub fn check_completeness(
    events: &[Event],
    producers: &[Option<Counts>; 3],
) -> Result<(), EvidenceError> {
    if producers.iter().any(Option::is_none) || events.is_empty() {
        return Err(EvidenceError::Missing);
    }
    let mut count = [0u32; 3];
    let mut operations = [[0u32; 4]; 3];
    let mut ends = 0;
    for (index, event) in events.iter().enumerate() {
        if event.sequence as usize != index {
            return Err(EvidenceError::Sequence);
        }
        if event.producer >= 3 {
            return Err(EvidenceError::Producer);
        }
        count[event.producer] = count[event.producer]
            .checked_add(1)
            .ok_or(EvidenceError::Count)?;
        let op = match event.kind {
            Kind::MemoryBatch => Some(0),
            Kind::ViewPublish => Some(1),
            Kind::GrantPublish => Some(2),
            Kind::HostCommit => Some(3),
            Kind::TransactionEnd => {
                ends += 1;
                None
            }
            Kind::Other => None,
        };
        if let Some(op) = op {
            operations[event.producer][op] += 1;
        }
    }
    if ends != 1 || events.last().map(|e| e.kind) != Some(Kind::TransactionEnd) {
        return Err(EvidenceError::End);
    }
    for i in 0..3 {
        let c = producers[i].ok_or(EvidenceError::Missing)?;
        if c.dropped != 0 {
            return Err(EvidenceError::Dropped);
        }
        if c.expected != c.actual || c.actual != count[i] || c.operations != operations[i] {
            return Err(EvidenceError::Count);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZERO: Counts = Counts {
        expected: 0,
        actual: 0,
        dropped: 0,
        operations: [0; 4],
    };
    fn complete() -> ([Event; 2], [Option<Counts>; 3]) {
        (
            [
                Event {
                    sequence: 0,
                    producer: 0,
                    kind: Kind::Other,
                },
                Event {
                    sequence: 1,
                    producer: 2,
                    kind: Kind::TransactionEnd,
                },
            ],
            [
                Some(Counts {
                    expected: 1,
                    actual: 1,
                    ..ZERO
                }),
                Some(ZERO),
                Some(Counts {
                    expected: 1,
                    actual: 1,
                    ..ZERO
                }),
            ],
        )
    }
    #[test]
    fn missing_or_dropped_evidence_never_reaches_case_oracle() {
        let (e, mut c) = complete();
        assert_eq!(check_completeness(&e, &c), Ok(()));
        c[1] = None;
        assert_eq!(check_completeness(&e, &c), Err(EvidenceError::Missing));
        c[1] = Some(Counts { dropped: 1, ..ZERO });
        assert_eq!(check_completeness(&e, &c), Err(EvidenceError::Dropped));
    }
    #[test]
    fn hidden_publish_or_commit_is_detected_by_independent_counts() {
        let (e, c) = complete();
        for op in 0..4 {
            let mut c = c;
            c[1].as_mut().unwrap().operations[op] = 1;
            assert_eq!(check_completeness(&e, &c), Err(EvidenceError::Count));
        }
    }
    #[test]
    fn gaps_and_missing_transaction_end_block() {
        let (mut e, c) = complete();
        e[1].sequence = 2;
        assert_eq!(check_completeness(&e, &c), Err(EvidenceError::Sequence));
        e[1].sequence = 1;
        e[1].kind = Kind::Other;
        assert_eq!(check_completeness(&e, &c), Err(EvidenceError::End));
    }
}
