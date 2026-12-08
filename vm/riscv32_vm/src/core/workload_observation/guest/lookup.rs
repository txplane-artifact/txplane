//! Diagnostic-only intervals. Does not confer authority or change VM execution.
use super::{Region, StageCount};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct Interval {
    pub view: u32,
    pub pc: u32,
    pub complete: bool,
    pub count: StageCount,
    // Exclusive steps/loads/stores; shared helpers belong to this observed call.
    pub functions: BTreeMap<String, [u64; 3]>,
}
#[derive(Debug, Default)]
pub struct LookupIntervals {
    pub rows: Vec<Interval>,
    pub pending: Option<usize>,
    pub error: Option<&'static str>,
    pub outside_kernel_steps: u64,
}
impl LookupIntervals {
    pub(crate) fn observe(&mut self, pc: u32, instruction: u32, view: Option<u32>, call: u32, regions: &[Region]) {
        if let Some(view) = view {
            if let Some(i) = self.pending.take() {
                let r = &mut self.rows[i];
                r.complete = r.view == view && r.pc.checked_add(4) == Some(pc);
                if !r.complete { self.error = Some("LOOKUP returned to unexpected view/PC"); }
            }
            if instruction == 0x73 && call == txplane_abi::suite::stable_v1::kcall::KCALL_OBJECT_LOOKUP {
                if self.rows.len() == 256 {
                    self.error = Some("LOOKUP diagnostic capacity exceeded");
                    return;
                }
                self.pending = Some(self.rows.len());
                self.rows.push(Interval { view, pc, complete: false, count: StageCount::default(), functions: BTreeMap::new() });
            }
            return;
        }
        let Some(i) = self.pending else { self.outside_kernel_steps += 1; return; };
        let r = &mut self.rows[i];
        let load = u64::from(instruction & 0x7f == 0x03);
        let store = u64::from(instruction & 0x7f == 0x23);
        r.count.steps += 1; r.count.loads += load; r.count.stores += store;
        let index = regions.partition_point(|r| r.start <= pc);
        let symbol = index.checked_sub(1).and_then(|i| regions.get(i))
            .filter(|r| pc < r.end).map_or("[unclassified]", |r| r.symbol.as_str());
        let c = r.functions.entry(symbol.into()).or_default();
        c[0] += 1; c[1] += load; c[2] += store;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_boundary_and_closure() {
        let mut o = LookupIntervals::default();
        o.observe(4, 0x03, None, 0, &[]);
        o.observe(100, 0x73, Some(7), 8, &[]);
        o.observe(8, 0x03, None, 0, &[]);
        o.observe(12, 0x23, None, 0, &[]);
        o.observe(104, 0x13, Some(7), 0, &[]);
        assert!(o.rows[0].complete);
        assert_eq!(o.rows[0].functions["[unclassified]"], [2, 1, 1]);
        assert_eq!(o.outside_kernel_steps + o.rows[0].count.steps, 3);
        assert!(o.pending.is_none());
    }
    #[test]
    fn wrong_binding_and_unreturned_call_are_not_success() {
        for (view, pc) in [(8, 104), (7, 108)] {
            let mut o = LookupIntervals::default();
            o.observe(100, 0x73, Some(7), 8, &[]);
            assert!(o.pending.is_some());
            assert!(!o.rows[0].complete);
            o.observe(pc, 0x13, Some(view), 0, &[]);
            assert!(o.error.is_some());
            assert!(!o.rows[0].complete);
        }
    }
}
