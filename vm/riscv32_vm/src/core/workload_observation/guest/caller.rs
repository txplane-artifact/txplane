//! Bounded caller evidence from committed RV32 control-flow edges.
use super::ExecutionIdentity;

pub(crate) const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Symbol {
    pub id: u16,
    pub start: u32,
    pub end: u32,
    pub family: &'static str,
    pub helper: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub domain: Option<(u8, u32, bool)>,
    pub epoch: u64,
    pub revision: u64,
    pub priority: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub(crate) struct Step {
    pc: u32,
    instruction: u32,
    compressed: bool,
    rs1: u32,
    stamp: Stamp,
    source: Option<Symbol>,
}

#[derive(Clone, Copy)]
struct Frame {
    caller: Symbol,
    callee: u16,
    return_pc: u32,
    link: u32,
    family: &'static str,
}

pub(crate) struct Tracker {
    frames: [Option<Frame>; MAX_DEPTH],
    depth: usize,
    expected: Option<(u32, Stamp)>,
}
impl Default for Tracker {
    fn default() -> Self {
        Self {
            frames: [None; MAX_DEPTH],
            depth: 0,
            expected: None,
        }
    }
}
impl Tracker {
    pub(crate) fn reset(&mut self) {
        // Entries above depth are inaccessible; no O(depth) clearing per fault.
        self.depth = 0;
        self.expected = None;
    }
    pub(crate) fn identity(
        &mut self,
        pc: u32,
        stamp: Stamp,
        symbol: Option<Symbol>,
    ) -> ExecutionIdentity {
        if stamp.priority.is_some()
            || self
                .expected
                .is_some_and(|expected| expected != (pc, stamp))
        {
            self.reset();
        }
        let mut family = symbol.map_or("kernel.unclassified", |s| s.family);
        if let Some(symbol) = symbol.filter(|s| s.helper) {
            if let Some(frame) = self.top().filter(|frame| frame.callee == symbol.id) {
                family = frame.family;
            }
        }
        ExecutionIdentity {
            family,
            symbol_id: symbol.map(|s| s.id),
        }
    }
    fn top(&self) -> Option<Frame> {
        self.depth
            .checked_sub(1)
            .and_then(|index| self.frames[index])
    }
    pub(crate) fn before(
        &mut self,
        pc: u32,
        instruction: u32,
        compressed: bool,
        rs1: u32,
        stamp: Stamp,
        source: Option<Symbol>,
    ) -> Step {
        self.identity(pc, stamp, source);
        Step {
            pc,
            instruction,
            compressed,
            rs1,
            stamp,
            source,
        }
    }
    pub(crate) fn after(
        &mut self,
        step: Step,
        success: bool,
        pc: u32,
        link: u32,
        stamp: Stamp,
        destination: Option<Symbol>,
    ) {
        let opcode = step.instruction & 0x7f;
        if !success
            || step.compressed
            || step.stamp != stamp
            || stamp.priority.is_some()
            || opcode == 0x73
        {
            self.reset();
            return;
        }
        let (Some(source), Some(destination)) = (step.source, destination) else {
            self.reset();
            return;
        };
        if !(source.start..source.end).contains(&step.pc)
            || !(destination.start..destination.end).contains(&pc)
        {
            self.reset();
            return;
        }
        let rd = (step.instruction >> 7) & 31;
        let rs1 = (step.instruction >> 15) & 31;
        let immediate = (step.instruction as i32 >> 20) as u32;
        let target = match opcode {
            0x6f => {
                let word = step.instruction;
                let offset = ((word >> 31) << 20)
                    | ((word >> 12 & 255) << 12)
                    | ((word >> 20 & 1) << 11)
                    | ((word >> 21 & 1023) << 1);
                step.pc.wrapping_add(((offset << 11) as i32 >> 11) as u32)
            }
            0x67 if step.instruction >> 12 & 7 == 0 => step.rs1.wrapping_add(immediate) & !1,
            0x67 => {
                self.reset();
                return;
            }
            _ => pc,
        };
        if matches!(opcode, 0x6f | 0x67) && (target != pc || pc & 3 != 0) {
            self.reset();
            return;
        }
        if opcode == 0x67 && rd == 0 && matches!(rs1, 1 | 5) && immediate == 0 {
            let matched = self.top().is_some_and(|frame| {
                frame.callee == source.id
                    && frame.caller.id == destination.id
                    && frame.link == rs1
                    && frame.return_pc == pc
            });
            if matched {
                self.depth -= 1;
            } else {
                self.reset();
                return;
            }
        } else if matches!(opcode, 0x6f | 0x67) && matches!(rd, 1 | 5) {
            // x1<->x5 coroutine pop+push has no v1 evidence model.
            if (opcode == 0x67 && matches!(rs1, 1 | 5) && rs1 != rd)
                || pc != destination.start
                || link != step.pc.wrapping_add(4)
                || self.depth == MAX_DEPTH
            {
                self.reset();
                return;
            }
            let family = self.identity(step.pc, step.stamp, Some(source)).family;
            self.frames[self.depth] = Some(Frame {
                caller: source,
                callee: destination.id,
                return_pc: step.pc.wrapping_add(4),
                link: rd,
                family,
            });
            self.depth += 1;
        } else {
            // Tail calls, unknown indirect transfers, and cross-symbol fallthrough
            // are not evidence of a caller scope. Preserve only local successors.
            let valid_local = source.id == destination.id
                && match opcode {
                    0x67 => false,
                    0x6f => rd == 0,
                    0x63 => {
                        let word = step.instruction;
                        let offset = ((word >> 31) << 12)
                            | ((word >> 7 & 1) << 11)
                            | ((word >> 25 & 63) << 5)
                            | ((word >> 8 & 15) << 1);
                        pc == step.pc.wrapping_add(4)
                            || pc == step.pc.wrapping_add(((offset << 19) as i32 >> 19) as u32)
                    }
                    _ => pc == step.pc.wrapping_add(4),
                };
            if !valid_local {
                self.reset();
                return;
            }
        }
        self.expected = Some((pc, stamp));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: Symbol = Symbol {
        id: 0,
        start: 0x1000,
        end: 0x1100,
        family: "kernel.entry",
        helper: false,
    };
    const COPY: Symbol = Symbol {
        id: 1,
        start: 0x2000,
        end: 0x2100,
        family: "kernel.unclassified",
        helper: true,
    };
    const HASH: Symbol = Symbol {
        id: 2,
        start: 0x3000,
        end: 0x3100,
        family: "kernel.unclassified",
        helper: true,
    };
    const UNKNOWN: Symbol = Symbol {
        id: 3,
        start: 0x4000,
        end: 0x4100,
        family: "kernel.unclassified",
        helper: false,
    };
    fn jalr(rd: u32, rs1: u32) -> u32 {
        (rs1 << 15) | (rd << 7) | 0x67
    }
    fn jal(rd: u32, delta: u32) -> u32 {
        ((delta >> 20 & 1) << 31)
            | ((delta >> 1 & 1023) << 21)
            | ((delta >> 11 & 1) << 20)
            | (delta & 0xff000)
            | (rd << 7)
            | 0x6f
    }
    fn step(
        t: &mut Tracker,
        from: Symbol,
        pc: u32,
        instruction: u32,
        rs1: u32,
        to: Symbol,
        next: u32,
        link: u32,
    ) {
        let stamp = Stamp::default();
        let pending = t.before(pc, instruction, false, rs1, stamp, Some(from));
        t.after(pending, true, next, link, stamp, Some(to));
    }
    fn family(t: &mut Tracker, symbol: Symbol, pc: u32) -> &'static str {
        t.identity(pc, Stamp::default(), Some(symbol)).family
    }
    fn call(t: &mut Tracker) {
        step(
            t,
            ROOT,
            ROOT.start,
            jal(1, COPY.start - ROOT.start),
            0,
            COPY,
            COPY.start,
            ROOT.start + 4,
        );
        assert_eq!(family(t, COPY, COPY.start), "kernel.entry");
    }
    #[test]
    fn verified_calls_nested_x1_x5_returns_preserve_physical_ids() {
        let mut t = Tracker::default();
        call(&mut t);
        step(
            &mut t,
            COPY,
            COPY.start,
            jalr(5, 5),
            HASH.start,
            HASH,
            HASH.start,
            COPY.start + 4,
        );
        assert_eq!(
            t.identity(HASH.start, Stamp::default(), Some(HASH)),
            ExecutionIdentity {
                family: "kernel.entry",
                symbol_id: Some(HASH.id)
            }
        );
        step(
            &mut t,
            HASH,
            HASH.start,
            jalr(0, 5),
            COPY.start + 4,
            COPY,
            COPY.start + 4,
            0,
        );
        assert_eq!(family(&mut t, COPY, COPY.start + 4), "kernel.entry");
        step(
            &mut t,
            COPY,
            COPY.start + 4,
            jalr(0, 1),
            ROOT.start + 4,
            ROOT,
            ROOT.start + 4,
            0,
        );
        assert_eq!(family(&mut t, ROOT, ROOT.start + 4), "kernel.entry");
        assert_eq!(family(&mut t, COPY, COPY.start), "kernel.unclassified");
    }
    #[test]
    fn verified_calls_unknown_wrapper_tail_and_mid_symbol_do_not_inherit() {
        let mut t = Tracker::default();
        call(&mut t);
        step(
            &mut t,
            COPY,
            COPY.start,
            jalr(1, 10),
            UNKNOWN.start,
            UNKNOWN,
            UNKNOWN.start,
            COPY.start + 4,
        );
        step(
            &mut t,
            UNKNOWN,
            UNKNOWN.start,
            jalr(1, 10),
            HASH.start,
            HASH,
            HASH.start,
            UNKNOWN.start + 4,
        );
        assert_eq!(family(&mut t, HASH, HASH.start), "kernel.unclassified");
        for (instruction, target) in [
            (jal(0, HASH.start - COPY.start), HASH.start),
            (jalr(1, 10), HASH.start + 4),
        ] {
            t.reset();
            call(&mut t);
            step(
                &mut t,
                COPY,
                COPY.start,
                instruction,
                target,
                HASH,
                target,
                COPY.start + 4,
            );
            assert_eq!(family(&mut t, HASH, target), "kernel.unclassified");
        }
    }
    #[test]
    fn verified_calls_fault_rejected_target_and_link_mismatch_never_commit() {
        for (success, target, link) in [
            (false, COPY.start, ROOT.start + 4),
            (true, COPY.start + 4, ROOT.start + 4),
            (true, COPY.start, 0),
        ] {
            let mut t = Tracker::default();
            let pending = t.before(
                ROOT.start,
                jalr(1, 10),
                false,
                COPY.start,
                Stamp::default(),
                Some(ROOT),
            );
            t.after(pending, success, target, link, Stamp::default(), Some(COPY));
            assert_eq!(family(&mut t, COPY, target), "kernel.unclassified");
        }
    }
    #[test]
    fn verified_calls_system_domain_and_unexpected_pc_drop_context() {
        for change in 0..8 {
            let mut t = Tracker::default();
            call(&mut t);
            let instruction = if change == 0 { 0x73 } else { 0x13 };
            let pending = t.before(
                COPY.start,
                instruction,
                false,
                0,
                Stamp::default(),
                Some(COPY),
            );
            let mut stamp = Stamp::default();
            if change == 1 {
                stamp.epoch = 1;
            }
            if change == 2 {
                stamp.revision = 1;
            }
            if change == 3 {
                stamp.priority = Some("guest.execute");
            }
            if change == 5 {
                stamp.priority = Some("kernel.auth/security");
            }
            if change == 6 {
                stamp.domain = Some((1, 17, false));
            }
            if change == 7 {
                stamp.domain = Some((1, 0, true));
            }
            t.after(pending, true, COPY.start + 4, 0, stamp, Some(COPY));
            let pc = if change == 4 {
                COPY.start + 8
            } else {
                COPY.start + 4
            };
            assert_eq!(family(&mut t, COPY, pc), "kernel.unclassified");
        }
    }
    #[test]
    fn verified_calls_non_lifo_coroutine_and_overflow_do_not_reconstruct_from_ra() {
        for instruction in [jalr(0, 5), jalr(5, 1)] {
            let mut t = Tracker::default();
            call(&mut t);
            step(
                &mut t,
                COPY,
                COPY.start,
                instruction,
                ROOT.start + 4,
                ROOT,
                ROOT.start + 4,
                COPY.start + 4,
            );
            assert_eq!(family(&mut t, COPY, COPY.start), "kernel.unclassified");
        }
        let mut t = Tracker::default();
        call(&mut t);
        for _ in 0..MAX_DEPTH {
            step(
                &mut t,
                COPY,
                COPY.start,
                jalr(1, 10),
                COPY.start,
                COPY,
                COPY.start,
                COPY.start + 4,
            );
        }
        assert_eq!(family(&mut t, COPY, COPY.start), "kernel.unclassified");
    }
    #[test]
    fn verified_calls_same_helper_id_can_have_different_proven_families() {
        let mut t = Tracker::default();
        call(&mut t);
        step(
            &mut t,
            COPY,
            COPY.start,
            jalr(0, 1),
            ROOT.start + 4,
            ROOT,
            ROOT.start + 4,
            0,
        );
        let auth = Symbol {
            family: "kernel.auth",
            ..ROOT
        };
        step(
            &mut t,
            auth,
            ROOT.start + 4,
            jalr(1, 10),
            COPY.start,
            COPY,
            COPY.start,
            ROOT.start + 8,
        );
        assert_eq!(
            t.identity(COPY.start, Stamp::default(), Some(COPY)),
            ExecutionIdentity {
                family: "kernel.auth",
                symbol_id: Some(COPY.id)
            }
        );
    }
}
