//! Fixed-size exclusive ledger; the caller owns clock reads and parent spans.

pub(super) const NAMES: [&str; 11] = [
    "guest.execute",
    "kernel.unclassified",
    "kernel.entry",
    "kernel.domain/frame",
    "kernel.auth",
    "kernel.auth/security",
    "kernel.ipc/transport",
    "kernel.copy/materialize",
    "kernel.view/map",
    "kernel.effect",
    "kernel.load",
];

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Bucket {
    pub ns: u64,
    pub segments: u64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct SymbolBucket {
    pub symbol_id: Option<u16>,
    pub phase: Option<usize>,
    pub bucket: Bucket,
}

pub(super) struct SymbolBuckets {
    rows: Vec<SymbolBucket>,
    count: usize,
    helper_offsets: Vec<Option<usize>>,
    caller_context: bool,
}

/// Allocate before the transaction service window. No symbol names or maps are
/// constructed in the interpreter; the last buckets represent unmapped phases.
pub(super) fn symbol_buckets(count: usize) -> Result<SymbolBuckets, &'static str> {
    if !(1..=4096).contains(&count) {
        return Err("invalid execution symbol capacity");
    }
    let mut rows = vec![SymbolBucket::default(); count + NAMES.len()];
    for (id, row) in rows[..count].iter_mut().enumerate() {
        row.symbol_id = Some(id as u16);
    }
    Ok(SymbolBuckets {
        rows,
        count,
        helper_offsets: Vec::new(),
        caller_context: false,
    })
}

pub(super) fn symbol_buckets_for_helpers(
    count: usize,
    helpers: &[u16],
) -> Result<SymbolBuckets, &'static str> {
    let mut storage = symbol_buckets(count)?;
    storage.caller_context = true;
    storage.helper_offsets = vec![None; count];
    for &id in helpers {
        let offset = storage
            .helper_offsets
            .get_mut(usize::from(id))
            .ok_or("unbound caller context helper")?;
        if offset.is_some() {
            return Err("duplicate caller context helper");
        }
        *offset = Some(storage.rows.len());
        storage
            .rows
            .extend((0..NAMES.len()).map(|phase| SymbolBucket {
                symbol_id: Some(id),
                phase: Some(phase),
                bucket: Bucket::default(),
            }));
    }
    Ok(storage)
}

pub(super) struct Accumulator {
    pub start: u64,
    pub last: u64,
    pub buckets: [Bucket; NAMES.len()],
    pub closed: bool,
    pub symbols: Vec<SymbolBucket>,
    pub symbol_count: usize,
    pub caller_context: bool,
    helper_offsets: Vec<Option<usize>>,
    current_symbol: Option<usize>,
    current: usize,
    paused: bool,
}

impl Accumulator {
    pub fn new(at: u64, name: &str) -> Result<Self, &'static str> {
        let current = Self::index(name)?;
        Ok(Self {
            start: at,
            last: at,
            buckets: [Bucket::default(); NAMES.len()],
            current,
            paused: false,
            closed: false,
            symbols: Vec::new(),
            symbol_count: 0,
            caller_context: false,
            helper_offsets: Vec::new(),
            current_symbol: None,
        })
    }

    pub fn with_symbols(
        at: u64,
        name: &str,
        symbol: Option<u16>,
        symbols: SymbolBuckets,
    ) -> Result<Self, &'static str> {
        let mut ledger = Self::new(at, name)?;
        ledger.symbol_count = symbols.count;
        ledger.symbols = symbols.rows;
        ledger.helper_offsets = symbols.helper_offsets;
        ledger.caller_context = symbols.caller_context;
        ledger.select_symbol(ledger.current, symbol)?;
        Ok(ledger)
    }

    fn symbol_index(&self, phase: usize, symbol: Option<u16>) -> Result<usize, &'static str> {
        let index = match symbol {
            Some(id) => {
                let index = usize::from(id);
                if index >= self.symbol_count
                    || matches!(NAMES[phase], "guest.execute" | "kernel.auth/security")
                {
                    return Err("unbound or non-Kernel execution symbol");
                }
                self.helper_offsets
                    .get(index)
                    .copied()
                    .flatten()
                    .map_or(index, |offset| offset + phase)
            }
            None => self.symbol_count + phase,
        };
        if self.symbols[index].phase.is_some_and(|p| p != phase) {
            return Err("execution symbol phase changed");
        }
        Ok(index)
    }

    fn select_symbol(&mut self, phase: usize, symbol: Option<u16>) -> Result<(), &'static str> {
        let index = self.symbol_index(phase, symbol)?;
        self.symbols[index].phase = Some(phase);
        self.current_symbol = Some(index);
        Ok(())
    }

    fn index(name: &str) -> Result<usize, &'static str> {
        NAMES
            .iter()
            .position(|n| *n == name)
            .ok_or("unknown execution phase")
    }

    fn advance(&mut self, at: u64) -> Result<(), &'static str> {
        if self.closed {
            return Err("closed execution partition");
        }
        let elapsed = at
            .checked_sub(self.last)
            .ok_or("execution phase clock reversed")?;
        if !self.paused && elapsed > 0 {
            let bucket = &mut self.buckets[self.current];
            bucket.ns = bucket
                .ns
                .checked_add(elapsed)
                .ok_or("execution phase time overflow")?;
            bucket.segments = bucket
                .segments
                .checked_add(1)
                .ok_or("execution phase count overflow")?;
            if let Some(index) = self.current_symbol {
                let bucket = &mut self.symbols[index].bucket;
                bucket.ns = bucket
                    .ns
                    .checked_add(elapsed)
                    .ok_or("execution symbol time overflow")?;
                bucket.segments = bucket
                    .segments
                    .checked_add(1)
                    .ok_or("execution symbol count overflow")?;
            }
        }
        self.last = at;
        Ok(())
    }

    #[cfg(test)]
    pub fn change(&mut self, at: u64, name: &str) -> Result<(), &'static str> {
        self.change_with_symbol(at, name, None)
    }

    pub fn change_with_symbol(
        &mut self,
        at: u64,
        name: &str,
        symbol: Option<u16>,
    ) -> Result<(), &'static str> {
        let index = Self::index(name)?;
        if !self.symbols.is_empty() {
            self.symbol_index(index, symbol)?;
        } else if symbol.is_some() {
            return Err("execution symbol timing is disabled");
        }
        self.advance(at)?;
        self.current = index;
        if !self.symbols.is_empty() {
            self.select_symbol(index, symbol)?;
        }
        Ok(())
    }

    pub fn pause(&mut self, at: u64) -> Result<(), &'static str> {
        self.advance(at)?;
        self.paused = true;
        Ok(())
    }

    pub fn resume(&mut self, at: u64) -> Result<(), &'static str> {
        self.advance(at)?;
        self.paused = false;
        Ok(())
    }

    pub fn close(&mut self, at: u64) -> Result<(), &'static str> {
        self.advance(at)?;
        self.closed = true;
        Ok(())
    }

    #[cfg(test)]
    fn total(&self) -> u64 {
        self.buckets.iter().map(|b| b.ns).sum()
    }
    #[cfg(test)]
    fn cost(&self, name: &str) -> u64 {
        self.buckets[Self::index(name).unwrap()].ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_context_helpers_keep_separate_exclusive_family_buckets() {
        let mut ledger = Accumulator::with_symbols(
            0,
            "kernel.entry",
            Some(0),
            symbol_buckets_for_helpers(2, &[0]).unwrap(),
        )
        .unwrap();
        let storage = ledger.symbols.as_ptr();
        ledger
            .change_with_symbol(10, "kernel.auth", Some(0))
            .unwrap();
        ledger.pause(20).unwrap();
        ledger.resume(30).unwrap();
        ledger
            .change_with_symbol(40, "kernel.unclassified", Some(0))
            .unwrap();
        ledger.close(50).unwrap();
        assert_eq!(ledger.total(), 40);
        assert_eq!(ledger.cost("kernel.entry"), 10);
        assert_eq!(ledger.cost("kernel.auth"), 20);
        assert_eq!(ledger.cost("kernel.unclassified"), 10);
        assert_eq!(storage, ledger.symbols.as_ptr());
        assert_eq!(ledger.symbols.iter().map(|b| b.bucket.ns).sum::<u64>(), 40);
    }

    #[test]
    fn caller_context_whitelist_does_not_reclassify_arbitrary_functions() {
        assert!(symbol_buckets_for_helpers(2, &[2]).is_err());
        assert!(symbol_buckets_for_helpers(2, &[0, 0]).is_err());
        let mut ledger = Accumulator::with_symbols(
            0,
            "kernel.entry",
            Some(1),
            symbol_buckets_for_helpers(2, &[0]).unwrap(),
        )
        .unwrap();
        assert!(
            ledger
                .change_with_symbol(1, "kernel.auth", Some(1))
                .is_err()
        );
        assert!(
            ledger
                .change_with_symbol(1, "guest.execute", Some(0))
                .is_err()
        );
        assert!(
            ledger
                .change_with_symbol(1, "kernel.auth/security", Some(0))
                .is_err()
        );
    }

    #[test]
    fn symbol_intervals_are_direct_exclusive_and_reconcile_by_family() {
        let mut ledger = Accumulator::with_symbols(
            0,
            "kernel.unclassified",
            Some(0),
            symbol_buckets(2).unwrap(),
        )
        .unwrap();
        ledger
            .change_with_symbol(10, "kernel.unclassified", Some(1))
            .unwrap();
        ledger.pause(20).unwrap();
        ledger.pause(22).unwrap();
        ledger.resume(40).unwrap();
        ledger
            .change_with_symbol(50, "guest.execute", None)
            .unwrap();
        ledger.close(60).unwrap();
        assert_eq!(ledger.total(), 40);
        assert_eq!(ledger.symbols[0].bucket.ns, 10);
        assert_eq!(ledger.symbols[1].bucket.ns, 20);
        assert_eq!(ledger.symbols[2].bucket.ns, 10);
        for (phase, expected) in ledger.buckets.iter().enumerate() {
            let actual: Vec<_> = ledger
                .symbols
                .iter()
                .filter(|s| s.phase == Some(phase))
                .collect();
            assert_eq!(actual.iter().map(|s| s.bucket.ns).sum::<u64>(), expected.ns);
            assert_eq!(
                actual.iter().map(|s| s.bucket.segments).sum::<u64>(),
                expected.segments
            );
        }
    }

    #[test]
    fn symbol_ledger_rejects_unbound_ids_and_ambiguous_or_guest_binding() {
        assert!(symbol_buckets(0).is_err());
        assert!(symbol_buckets(4097).is_err());
        let mut ledger = Accumulator::with_symbols(
            0,
            "kernel.unclassified",
            Some(0),
            symbol_buckets(1).unwrap(),
        )
        .unwrap();
        assert!(
            ledger
                .change_with_symbol(10, "kernel.entry", Some(0))
                .is_err()
        );
        assert!(
            ledger
                .change_with_symbol(10, "kernel.unclassified", Some(1))
                .is_err()
        );
        assert!(
            ledger
                .change_with_symbol(10, "guest.execute", Some(0))
                .is_err()
        );
        assert!(
            ledger
                .change_with_symbol(10, "kernel.auth/security", Some(0))
                .is_err()
        );
        ledger
            .change_with_symbol(10, "kernel.unclassified", None)
            .unwrap();
        ledger.close(20).unwrap();
        assert_eq!(ledger.total(), 20);
        assert_eq!(ledger.symbols[0].bucket.ns, 10);
        assert_eq!(ledger.symbols[2].bucket.ns, 10);
    }

    #[test]
    fn symbol_switches_have_constant_storage_and_legacy_allocates_nothing() {
        let legacy = Accumulator::new(0, "kernel.unclassified").unwrap();
        assert!(legacy.symbols.is_empty());
        let mut ledger = Accumulator::with_symbols(
            0,
            "kernel.unclassified",
            Some(0),
            symbol_buckets(2).unwrap(),
        )
        .unwrap();
        let pointer = ledger.symbols.as_ptr();
        for stamp in 1..100_001 {
            ledger
                .change_with_symbol(stamp, "kernel.unclassified", Some((stamp % 2) as u16))
                .unwrap();
        }
        ledger.close(100_001).unwrap();
        assert_eq!(pointer, ledger.symbols.as_ptr());
        assert_eq!(ledger.symbols.len(), 2 + NAMES.len());
        assert_eq!(
            ledger.symbols.iter().map(|s| s.bucket.ns).sum::<u64>(),
            100_001
        );
    }

    #[test]
    fn user_kernel_host_kernel_user_are_exclusive() {
        let mut ledger = Accumulator::new(10, "guest.execute").unwrap();
        ledger.change(20, "kernel.entry").unwrap();
        ledger.pause(30).unwrap();
        // Nested host guards never restart a suspended phase.
        ledger.pause(35).unwrap();
        ledger.change(40, "kernel.auth").unwrap();
        ledger.resume(50).unwrap();
        ledger.change(60, "guest.execute").unwrap();
        ledger.close(70).unwrap();
        assert_eq!(ledger.total(), 40);
        assert_eq!(ledger.cost("guest.execute"), 20);
        assert_eq!(ledger.cost("kernel.entry"), 10);
        assert_eq!(ledger.cost("kernel.auth"), 10);
    }

    #[test]
    fn transitions_are_bounded_and_unknown_time_stays_named() {
        let mut ledger = Accumulator::new(0, "kernel.unclassified").unwrap();
        for i in 1..100_001 {
            ledger
                .change(
                    i,
                    if i % 2 == 0 {
                        "guest.execute"
                    } else {
                        "kernel.unclassified"
                    },
                )
                .unwrap();
        }
        ledger.close(100_001).unwrap();
        assert_eq!(ledger.total(), 100_001);
        assert_eq!(ledger.cost("kernel.unclassified"), 50_001);
        assert_eq!(ledger.buckets.len(), NAMES.len());
    }

    #[test]
    fn reject_clock_reversal_unknown_names_and_reopening() {
        assert!(Accumulator::new(0, "all-explained").is_err());
        let mut ledger = Accumulator::new(10, "guest.execute").unwrap();
        assert!(ledger.change(9, "kernel.auth").is_err());
        assert!(ledger.change(11, "fabricated").is_err());
        ledger.close(20).unwrap();
        assert!(ledger.close(21).is_err());
        assert!(ledger.change(21, "guest.execute").is_err());
    }

    #[test]
    fn terminal_exit_closes_suspended_interval_without_charging_host_twice() {
        let mut ledger = Accumulator::new(0, "kernel.effect").unwrap();
        ledger.pause(5).unwrap();
        ledger.close(30).unwrap();
        assert_eq!(ledger.total(), 5);
        assert!(ledger.closed);
    }
}
