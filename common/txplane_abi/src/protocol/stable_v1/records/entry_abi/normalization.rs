//! Private CALL normalization helpers; no wire-layout change.
use super::{OBJECT_DIR_INPUT, OBJECT_DIR_RETURN, ObjectSlotPlanV1};
use crate::protocol::stable_v1::resource_budget::{BudgetError, object_slot_range};

/// Return offsets are relative to the return buffer, not the CALL buffer. They
/// must never erase ordinary arguments or make a valid short CALL fail because
/// its return descriptors are larger than its input. Unknown directions fail.
/// The immutable access plan is validated at deployment; this checks the range
/// again against the actual pinned CALL length before publishing its recipe.
pub fn call_normalization_offset(
    slot: &ObjectSlotPlanV1,
    used_bytes: u32,
) -> Result<Option<u32>, BudgetError> {
    match slot.direction {
        OBJECT_DIR_INPUT => {
            object_slot_range(slot.offset, used_bytes).map(|range| Some(range.start))
        }
        OBJECT_DIR_RETURN => Ok(None),
        _ => Err(BudgetError::SlotRange),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::resource_budget::CALL_BYTES;

    fn slot(direction: u32, offset: u32) -> ObjectSlotPlanV1 {
        ObjectSlotPlanV1 {
            direction,
            offset,
            ..ObjectSlotPlanV1::default()
        }
    }

    #[test]
    fn return_slots_do_not_erase_input_at_same_offset() {
        assert_eq!(
            call_normalization_offset(&slot(OBJECT_DIR_RETURN, 0), 4),
            Ok(None)
        );
        assert_eq!(
            call_normalization_offset(&slot(OBJECT_DIR_RETURN, 1512), 0),
            Ok(None)
        );
        assert_eq!(
            call_normalization_offset(&slot(OBJECT_DIR_INPUT, 0), 4),
            Err(BudgetError::SlotRange)
        );
        assert_eq!(
            call_normalization_offset(&slot(99, 0), CALL_BYTES),
            Err(BudgetError::SlotRange)
        );
    }

    #[test]
    fn sixty_four_positions_preserve_full_width_offsets() {
        let mut arguments = [0xa5u8; 1540];
        for index in 0..64 {
            let offset = call_normalization_offset(&slot(OBJECT_DIR_INPUT, index * 24), 1540)
                .unwrap()
                .unwrap() as usize;
            arguments[offset..offset + 24].fill(0);
        }
        assert!(arguments[..1536].iter().all(|byte| *byte == 0));
        assert_eq!(&arguments[1536..], &[0xa5; 4]);
        assert_eq!(
            call_normalization_offset(&slot(OBJECT_DIR_INPUT, 16360), CALL_BYTES),
            Ok(Some(16360))
        );
        assert_eq!(
            call_normalization_offset(&slot(OBJECT_DIR_INPUT, u32::MAX - 3), CALL_BYTES),
            Err(BudgetError::Overflow)
        );
    }
}
