//! Bounded function result cache keyed by the entire abstract entry state. Within one entry solve, call edges,
//! function proofs and HCALL/helper dependencies grow monotonically. A hit retains the first analysis's complete
//! graph. Final SCC and peak-stack verification still run. The image is fixed. Clear summaries on entry contract or
//! root classification changes without resetting the total Work budget.
use super::*;

pub(super) struct FunctionMemo {
    entry: u32,
    link: usize,
    input: State,
    outputs: Vec<State>,
    peak: u32,
    leaf: bool,
}

impl FunctionMemo {
    pub(super) fn units(&self) -> usize {
        1 + self.outputs.len()
    }
}

// Tokens are symbolic identities, not concrete return addresses. Renaming
// preserves every equality/alias relation in registers AND saved stack slots.
// Numeric addresses, SP offsets, byte facts, capacities and all other values
// remain part of the exact key. No facts are dropped to manufacture a hit.
fn rename(state: &State, mut token: impl FnMut(u32) -> Option<u32>) -> Option<State> {
    let mut result = state.clone();
    for value in result.registers.iter_mut().chain(result.slots.values_mut()) {
        if let Value::Set(atoms) = value {
            for atom in atoms.iter_mut() {
                match atom {
                    Atom::Return(id) | Atom::Saved(id, _) => *id = token(*id)?,
                    _ => {}
                }
            }
            atoms.sort_unstable();
        }
    }
    Some(result)
}

fn normalize(state: &State) -> (State, Vec<u32>) {
    let mut tokens = Vec::new();
    let normalized = rename(state, |id| {
        let index = tokens.iter().position(|old| *old == id).unwrap_or_else(|| {
            tokens.push(id);
            tokens.len() - 1
        });
        Some(index as u32)
    })
    .expect("normalization always assigns a token");
    (normalized, tokens)
}

impl Work {
    pub(super) fn reuse_function(
        &mut self,
        entry: u32,
        link: usize,
        initial: &State,
    ) -> Option<(Vec<State>, u32, bool)> {
        if !self
            .function_memo
            .iter()
            .any(|old| old.entry == entry && old.link == link)
        {
            return None;
        }
        let (input, tokens) = normalize(initial);
        let old = self
            .function_memo
            .iter()
            .find(|old| old.entry == entry && old.link == link && old.input == input)?;
        let outputs: Option<Vec<_>> = old
            .outputs
            .iter()
            .map(|out| rename(out, |id| tokens.get(id as usize).copied()))
            .collect();
        let outputs = outputs?;
        if old.leaf {
            self.leaf_cache_hits += 1;
        } else {
            self.call_cache_hits += 1;
        }
        Some((outputs, old.peak, old.leaf))
    }

    pub(super) fn remember_function(
        &mut self,
        entry: u32,
        link: usize,
        initial: &State,
        outputs: &[State],
        peak: u32,
        leaf: bool,
    ) {
        // The function currently returns one joined state at most. Keep this
        // explicit so a future change cannot silently grow the memo budget.
        if self.disable_memo || outputs.len() > 1 {
            return;
        }
        let (input, tokens) = normalize(initial);
        let Some(outputs) = outputs
            .iter()
            .map(|out| {
                rename(out, |id| {
                    tokens
                        .iter()
                        .position(|old| *old == id)
                        .map(|index| index as u32)
                })
            })
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        let memo = FunctionMemo {
            entry,
            link,
            input,
            outputs,
            peak,
            leaf,
        };
        if self.function_memo.len() == 32 {
            let old = self.function_memo.pop_front().unwrap();
            let units = old.units();
            drop(old);
            self.live_state_units -= units;
        }
        let units = memo.units();
        if self.live_state_units > MAX_STATES - units {
            return;
        }
        self.live_state_units += units;
        self.peak_state_units = self.peak_state_units.max(self.live_state_units);
        self.function_memo.push_back(memo);
    }

    #[cfg(test)]
    pub(super) fn remember_leaf(
        &mut self,
        entry: u32,
        link: usize,
        initial: &State,
        outputs: &[State],
        peak: u32,
    ) {
        self.remember_function(entry, link, initial, outputs, peak, true);
    }

    #[cfg(test)]
    pub(super) fn reuse_leaf(
        &mut self,
        entry: u32,
        link: usize,
        initial: &State,
    ) -> Option<(Vec<State>, u32)> {
        self.reuse_function(entry, link, initial)
            .map(|(states, peak, _)| (states, peak))
    }
}
