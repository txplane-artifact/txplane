//! Opt-in host preflight for the contract transaction projection.
//!
//! Counts refer to the complete loaded member closure and its *combined*
//! EntryMetadataBundle, not the number of functions in CTT0 and not a global
//! restriction on BPA publication. This check does not resolve the closure,
//! validate ABI bytes, or prove that Kernel candidate publication is atomic.

use std::fmt;
pub use txplane_abi::suite::stable_v1::{
    contract_table::CONTRACT_TABLE_MAX_ENTRIES, entry_abi::ENTRY_METADATA_MAX_ENTRIES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityError {
    EmptyProjection,
    MemberCount { actual: usize, limit: usize },
    EntryCount { actual: usize, limit: usize },
    ArithmeticOverflow,
}

impl fmt::Display for CapacityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProjection => f.write_str("transaction projection requires a root entry"),
            Self::MemberCount { actual, limit } => {
                write!(f, "member count {actual} exceeds {limit}")
            }
            Self::EntryCount { actual, limit } => {
                write!(f, "combined entry count {actual} exceeds {limit}")
            }
            Self::ArithmeticOverflow => f.write_str("combined entry count overflow"),
        }
    }
}

impl std::error::Error for CapacityError {}

/// Check every participating member once, including members with zero external
/// entries (e.g. a group-only member). Never truncate or repartition the counts.
pub fn check_demo_transaction_capacity(member_entry_counts: &[usize]) -> Result<(), CapacityError> {
    if member_entry_counts.len() > CONTRACT_TABLE_MAX_ENTRIES {
        return Err(CapacityError::MemberCount {
            actual: member_entry_counts.len(),
            limit: CONTRACT_TABLE_MAX_ENTRIES,
        });
    }
    let entries = member_entry_counts
        .iter()
        .try_fold(0usize, |sum, count| sum.checked_add(*count))
        .ok_or(CapacityError::ArithmeticOverflow)?;
    if entries == 0 {
        return Err(CapacityError::EmptyProjection);
    }
    if entries > ENTRY_METADATA_MAX_ENTRIES {
        return Err(CapacityError::EntryCount {
            actual: entries,
            limit: ENTRY_METADATA_MAX_ENTRIES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_and_combined_entry_limits_are_independent() {
        for count in [
            31,
            32,
            33,
            CONTRACT_TABLE_MAX_ENTRIES - 1,
            CONTRACT_TABLE_MAX_ENTRIES,
        ] {
            assert_eq!(check_demo_transaction_capacity(&vec![1; count]), Ok(()));
            let mut sparse = vec![0; count];
            sparse[count - 1] = ENTRY_METADATA_MAX_ENTRIES;
            assert_eq!(check_demo_transaction_capacity(&sparse), Ok(()));
        }
        assert_eq!(
            check_demo_transaction_capacity(&[1; CONTRACT_TABLE_MAX_ENTRIES]),
            Ok(())
        );
        assert_eq!(
            check_demo_transaction_capacity(&[ENTRY_METADATA_MAX_ENTRIES]),
            Ok(())
        );
        assert_eq!(
            check_demo_transaction_capacity(&[2; ENTRY_METADATA_MAX_ENTRIES / 2]),
            Ok(())
        );
        assert_eq!(
            check_demo_transaction_capacity(&[1; CONTRACT_TABLE_MAX_ENTRIES + 1]),
            Err(CapacityError::MemberCount {
                actual: CONTRACT_TABLE_MAX_ENTRIES + 1,
                limit: CONTRACT_TABLE_MAX_ENTRIES
            })
        );
        assert_eq!(
            check_demo_transaction_capacity(&[ENTRY_METADATA_MAX_ENTRIES, 1]),
            Err(CapacityError::EntryCount {
                actual: ENTRY_METADATA_MAX_ENTRIES + 1,
                limit: ENTRY_METADATA_MAX_ENTRIES
            })
        );
    }

    #[test]
    fn empty_and_overflow_are_not_silently_normalized() {
        assert_eq!(
            check_demo_transaction_capacity(&[]),
            Err(CapacityError::EmptyProjection)
        );
        assert_eq!(
            check_demo_transaction_capacity(&[0]),
            Err(CapacityError::EmptyProjection)
        );
        assert_eq!(check_demo_transaction_capacity(&[1, 0]), Ok(()));
        assert_eq!(
            check_demo_transaction_capacity(&[usize::MAX, 1]),
            Err(CapacityError::ArithmeticOverflow)
        );
    }
}
