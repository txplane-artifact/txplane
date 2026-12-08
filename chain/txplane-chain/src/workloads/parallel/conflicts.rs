//! Exact conflict counts from resource postings, without scanning unrelated pairs.
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const CATEGORIES: [&str; 4] = ["business", "gas", "binding", "allocator"];

enum Postings {
    Sparse(Vec<usize>),
    Dense(Vec<u64>),
}

impl Default for Postings {
    fn default() -> Self {
        Self::Sparse(Vec::new())
    }
}

impl Postings {
    fn insert(&mut self, transaction: usize) {
        match self {
            Self::Sparse(ids) => {
                if ids.last() == Some(&transaction) {
                    return;
                }
                ids.push(transaction);
                let words = transaction / 64 + 1;
                // Keep isolated resources cheap; promote a hot resource only
                // when its bitmap is no larger than the sparse index list.
                if ids.len() >= 128 && words <= ids.len() {
                    let mut bits = vec![0; words];
                    for &id in ids.iter() {
                        bits[id / 64] |= 1 << (id % 64);
                    }
                    *self = Self::Dense(bits);
                }
            }
            Self::Dense(words) => {
                words.resize(transaction / 64 + 1, 0);
                words[transaction / 64] |= 1 << (transaction % 64);
            }
        }
    }

    fn union_into(&self, target: &mut PairSet) {
        match self {
            Self::Sparse(ids) => {
                for &id in ids {
                    target.union_word(id / 64, 1 << (id % 64));
                }
            }
            Self::Dense(words) => {
                for (index, &word) in words.iter().enumerate() {
                    target.union_word(index, word);
                }
            }
        }
    }
}

#[derive(Default)]
struct ResourceAccess {
    readers: Postings,
    writers: Postings,
}

struct PairSet {
    words: Vec<u64>,
    touched: Vec<usize>,
}

impl PairSet {
    fn new(transactions: usize) -> Self {
        Self {
            words: vec![0; transactions.div_ceil(64)],
            touched: Vec::new(),
        }
    }

    fn union_word(&mut self, index: usize, word: u64) {
        if word != 0 {
            if self.words[index] == 0 {
                self.touched.push(index);
            }
            self.words[index] |= word;
        }
    }

    fn count(&self) -> u64 {
        self.touched
            .iter()
            .map(|&index| u64::from(self.words[index].count_ones()))
            .sum()
    }

    fn drain_into(&mut self, target: &mut Self) {
        for index in self.touched.drain(..) {
            target.union_word(index, self.words[index]);
            self.words[index] = 0;
        }
    }

    fn clear(&mut self) {
        for index in self.touched.drain(..) {
            self.words[index] = 0;
        }
    }
}

pub(super) fn conflict_stats(plans: &[Value]) -> Value {
    let mut indexes: [HashMap<&str, ResourceAccess>; 4] = std::array::from_fn(|_| HashMap::new());
    let mut counts = BTreeMap::from([
        ("business", 0u64),
        ("gas", 0),
        ("binding", 0),
        ("allocator", 0),
        ("any", 0),
    ]);
    let mut category_pairs = PairSet::new(plans.len());
    let mut any_pairs = PairSet::new(plans.len());
    for (transaction, plan) in plans.iter().enumerate() {
        for (category, index) in CATEGORIES.iter().zip(&mut indexes) {
            let entries = plan[*category].as_array().expect("validated resource plan");
            // Query only earlier transactions. Publication is a separate pass
            // so duplicate entries never introduce a self-conflict.
            for entry in entries {
                let key = entry[0].as_str().expect("validated resource name");
                if let Some(access) = index.get(key) {
                    access.writers.union_into(&mut category_pairs);
                    if entry[1] == "Write" {
                        access.readers.union_into(&mut category_pairs);
                    }
                }
            }
            *counts.get_mut(category).unwrap() += category_pairs.count();
            category_pairs.drain_into(&mut any_pairs);
            for entry in entries {
                let access = index
                    .entry(entry[0].as_str().expect("validated resource name"))
                    .or_default();
                if entry[1] == "Write" {
                    access.writers.insert(transaction);
                } else {
                    access.readers.insert(transaction);
                }
            }
        }
        // Count each pair once even when several resources/categories conflict.
        *counts.get_mut("any").unwrap() += any_pairs.count();
        any_pairs.clear();
    }
    let pairs = plans.len().saturating_mul(plans.len().saturating_sub(1)) / 2;
    json!({"pairs":pairs,"counts":counts,"rates":counts.iter().map(|(k,v)|(*k,if pairs==0{0.}else{*v as f64/pairs as f64})).collect::<BTreeMap<_,_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;

    // Preserve the old pairwise definition as an independent differential oracle.
    fn reference(plans: &[Value]) -> Value {
        let mut counts = BTreeMap::from([
            ("business", 0u64),
            ("gas", 0),
            ("binding", 0),
            ("allocator", 0),
            ("any", 0),
        ]);
        for (i, a) in plans.iter().enumerate() {
            for b in &plans[i + 1..] {
                let mut any = false;
                for category in CATEGORIES {
                    let conflict = a[category].as_array().unwrap().iter().any(|x| {
                        b[category]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|y| x[0] == y[0] && (x[1] == "Write" || y[1] == "Write"))
                    });
                    if conflict {
                        *counts.get_mut(category).unwrap() += 1;
                        any = true;
                    }
                }
                if any {
                    *counts.get_mut("any").unwrap() += 1;
                }
            }
        }
        let pairs = plans.len().saturating_mul(plans.len().saturating_sub(1)) / 2;
        json!({"pairs":pairs,"counts":counts,"rates":counts.iter().map(|(k,v)|(*k,if pairs==0{0.}else{*v as f64/pairs as f64})).collect::<BTreeMap<_,_>>()})
    }

    #[test]
    fn indexed_counts_match_pairwise_definition_with_duplicates_and_cross_category_overlap() {
        let mut seed = 42u64;
        for count in [0, 1, 2, 63, 64, 65, 129, 257] {
            let plans: Vec<_> = (0..count)
                .map(|_| {
                    let mut plan = json!({});
                    for category in CATEGORIES {
                        let entries: Vec<_> = (0..super::super::random(&mut seed) % 5)
                            .map(|_| {
                                let key = super::super::random(&mut seed) % 9;
                                let mode = if super::super::random(&mut seed) & 1 == 0 {
                                    "Read"
                                } else {
                                    "Write"
                                };
                                json!([format!("resource-{key}"), mode])
                            })
                            .collect();
                        plan[category] = json!(entries);
                    }
                    plan
                })
                .collect();
            assert_eq!(conflict_stats(&plans), reference(&plans), "count={count}");
        }
    }

    #[test]
    fn dense_postings_preserve_read_read_exclusion_and_count_each_pair_once() {
        let plans: Vec<_> = (0..320)
            .map(|i| {
                let mode = if i < 160 { "Read" } else { "Write" };
                json!({"business":[["shared",mode],["shared",mode]],
                "gas":[["shared",mode]],"binding":[["shared",mode]],"allocator":[]})
            })
            .collect();
        let stats = conflict_stats(&plans);
        assert_eq!(stats, reference(&plans));
        let expected = 320u64 * 319 / 2 - 160 * 159 / 2;
        assert_eq!(stats["counts"]["business"], expected);
        assert_eq!(stats["counts"]["any"], expected);
        let reads: Vec<_> = (0..320)
            .map(|_| {
                json!({"business":[["R","Read"]],
            "gas":[],"binding":[],"allocator":[]})
            })
            .collect();
        assert_eq!(conflict_stats(&reads)["counts"]["any"], 0);
    }

    #[test]
    fn independent_resources_do_not_materialize_transaction_pairs() {
        let plans: Vec<_> = (0..10_000)
            .map(|i| {
                json!({"business":[],
            "gas":[[format!("Gas({i})"),"Write"]],"binding":[],"allocator":[]})
            })
            .collect();
        let stats = conflict_stats(&plans);
        assert_eq!(stats["pairs"], 49_995_000u64);
        for category in CATEGORIES.into_iter().chain(["any"]) {
            assert_eq!(stats["counts"][category], 0);
        }
    }
}
