//! Process-wide admission for live, candidate and quarantined Host resources.
//! Charges follow ownership, not runtime visibility (a poisoned getter is not
//! proof that an OS resource disappeared). Limits are node-local, never Guest gas.

use std::sync::{Arc, Mutex, OnceLock};

use super::HostMmuError;
#[cfg(feature = "host-mmu-diagnostics")]
use super::diagnostics;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceUsage {
    pub reserved_bytes: usize,
    pub windows: usize,
    pub stores: usize,
    pub pages: usize,
    pub aliases: usize,
}

impl ResourceUsage {
    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            reserved_bytes: self.reserved_bytes.checked_add(other.reserved_bytes)?,
            windows: self.windows.checked_add(other.windows)?,
            stores: self.stores.checked_add(other.stores)?,
            pages: self.pages.checked_add(other.pages)?,
            aliases: self.aliases.checked_add(other.aliases)?,
        })
    }

    fn within(self, limit: Self) -> bool {
        self.reserved_bytes <= limit.reserved_bytes
            && self.windows <= limit.windows
            && self.stores <= limit.stores
            && self.pages <= limit.pages
            && self.aliases <= limit.aliases
    }
}

#[derive(Debug)]
struct Budget {
    usage: Mutex<ResourceUsage>,
    limit: ResourceUsage,
}

impl Budget {
    fn claim(self: &Arc<Self>, amount: ResourceUsage) -> Result<Charge, HostMmuError> {
        let mut usage = self
            .usage
            .lock()
            .map_err(|_| HostMmuError::invalid("resource admission", "resource budget poisoned"))?;
        let next = usage
            .add(amount)
            .filter(|next| next.within(self.limit))
            .ok_or_else(|| {
                HostMmuError::invalid(
                    "resource admission",
                    "live/candidate/quarantine budget exhausted",
                )
            })?;
        *usage = next;
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::resource_peak(
            usage.reserved_bytes,
            usage.windows,
            usage.stores,
            usage.pages,
            usage.aliases,
        );
        Ok(Charge {
            budget: Arc::clone(self),
            amount,
        })
    }
}

#[derive(Debug)]
pub(super) struct Charge {
    budget: Arc<Budget>,
    amount: ResourceUsage,
}

impl Drop for Charge {
    fn drop(&mut self) {
        if let Ok(mut usage) = self.budget.usage.lock() {
            usage.reserved_bytes -= self.amount.reserved_bytes;
            usage.windows -= self.amount.windows;
            usage.stores -= self.amount.stores;
            usage.pages -= self.amount.pages;
            usage.aliases -= self.amount.aliases;
        }
    }
}

fn process_budget() -> &'static Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET.get_or_init(|| {
        Arc::new(Budget {
            usage: Mutex::new(ResourceUsage::default()),
            // Conservative safety ceilings for the experimental Linux/x86-64
            // backend. Deployment-specific configuration remains a factory task.
            // A page charge covers a 4 KiB offset + sparse metadata OR one
            // temporary canonical-export Box or a 4 KiB portion of an owned
            // signal stack. Published cache Boxes have the factory store's
            // separate ArenaConfig capacity limit. Signal stacks also charge
            // their guarded reservation/windows, retained on failed cleanup.
            // aliases each bound a file VMA plus reservation fragmentation.
            limit: ResourceUsage {
                reserved_bytes: 1usize << 40,
                windows: 4096,
                stores: 1024,
                pages: 262_144,
                aliases: 524_288,
            },
        })
    })
}

pub(super) fn claim(amount: ResourceUsage) -> Result<Charge, HostMmuError> {
    #[cfg(test)]
    if let Some(budget) = TEST_BUDGET.with(|slot| slot.borrow().clone()) {
        return budget.claim(amount);
    }
    process_budget().claim(amount)
}

#[cfg(test)]
thread_local! {
    static TEST_BUDGET: std::cell::RefCell<Option<Arc<Budget>>> = const { std::cell::RefCell::new(None) };
}

/// Exercise the real admission/refund code with a small per-test budget.
/// Never compiled into product or test-support artifacts. Existing charges
/// keep their own Arc<Budget>; switching the scope cannot reassign ownership.
#[cfg(test)]
pub(super) fn with_alias_budget_for_test<T>(
    aliases: usize,
    operation: impl FnOnce() -> T,
) -> (T, ResourceUsage) {
    with_budget_for_test(
        ResourceUsage {
            reserved_bytes: usize::MAX,
            windows: usize::MAX,
            stores: usize::MAX,
            pages: usize::MAX,
            aliases,
        },
        operation,
    )
}

#[cfg(test)]
pub(super) fn with_page_budget_for_test<T>(
    pages: usize,
    operation: impl FnOnce() -> T,
) -> (T, ResourceUsage) {
    with_budget_for_test(
        ResourceUsage {
            reserved_bytes: usize::MAX,
            windows: usize::MAX,
            stores: usize::MAX,
            pages,
            aliases: usize::MAX,
        },
        operation,
    )
}

#[cfg(test)]
fn with_budget_for_test<T>(
    limit: ResourceUsage,
    operation: impl FnOnce() -> T,
) -> (T, ResourceUsage) {
    let budget = Arc::new(Budget {
        usage: Mutex::new(ResourceUsage::default()),
        limit,
    });
    struct Restore(Option<Arc<Budget>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_BUDGET.with(|slot| {
                slot.replace(self.0.take());
            });
        }
    }
    let _restore = Restore(TEST_BUDGET.with(|slot| slot.replace(Some(Arc::clone(&budget)))));
    let result = operation();
    let usage = *budget.usage.lock().unwrap();
    (result, usage)
}

/// Includes resources held by failed cleanup, even after their VM is dropped.
pub fn process_usage() -> Result<ResourceUsage, HostMmuError> {
    process_budget()
        .usage
        .lock()
        .map(|usage| *usage)
        .map_err(|_| HostMmuError::invalid("resource snapshot", "resource budget poisoned"))
}

/// Read-only production admission ceilings, distinct from current consumption.
pub fn process_limits() -> ResourceUsage {
    process_budget().limit
}

pub use super::material_cache::capacity_limits as material_cache_limits;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_and_candidate_share_peak_budget_and_failed_claim_is_atomic() {
        let budget = Arc::new(Budget {
            usage: Mutex::new(ResourceUsage::default()),
            limit: ResourceUsage {
                windows: 2,
                ..ResourceUsage::default()
            },
        });
        let one = ResourceUsage {
            windows: 1,
            ..ResourceUsage::default()
        };
        let live = budget.claim(one).unwrap();
        let candidate = budget.claim(one).unwrap();
        assert!(budget.claim(one).is_err());
        assert_eq!(budget.usage.lock().unwrap().windows, 2);
        drop(candidate);
        assert_eq!(budget.usage.lock().unwrap().windows, 1);
        drop(live);
        assert_eq!(*budget.usage.lock().unwrap(), ResourceUsage::default());
    }

    #[test]
    fn every_resource_dimension_is_checked_before_admission() {
        let limit = ResourceUsage {
            reserved_bytes: 10,
            windows: 1,
            stores: 1,
            pages: 1,
            aliases: 1,
        };
        let budget = Arc::new(Budget {
            usage: Mutex::new(ResourceUsage::default()),
            limit,
        });
        for amount in [
            ResourceUsage {
                reserved_bytes: 11,
                ..ResourceUsage::default()
            },
            ResourceUsage {
                windows: 2,
                ..ResourceUsage::default()
            },
            ResourceUsage {
                stores: 2,
                ..ResourceUsage::default()
            },
            ResourceUsage {
                pages: 2,
                ..ResourceUsage::default()
            },
            ResourceUsage {
                aliases: 2,
                ..ResourceUsage::default()
            },
        ] {
            assert!(budget.claim(amount).is_err());
            assert_eq!(*budget.usage.lock().unwrap(), ResourceUsage::default());
        }
    }
}
