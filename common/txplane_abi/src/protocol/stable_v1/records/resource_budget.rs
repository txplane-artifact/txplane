//! Shared production admission budgets, including the OPT-009 quota expansion.

/// Simultaneously resident execution slots, including the root. Geometry and
/// sealed image handles do not grant additional activation capacity.
pub const ACTIVE_SLOTS: u32 = crate::configuration::ACTIVE_SLOTS;
pub const LOADED_MEMBERS: u32 = crate::configuration::LOADED_MEMBERS;
pub const LOADED_DOMAINS: u32 = crate::configuration::LOADED_DOMAINS;
pub const EXTERNAL_ENTRIES: u32 = crate::configuration::EXTERNAL_ENTRIES;
/// Independent transaction-wide tables, never entries multiplied by entries.
pub const CALL_BINDINGS: u32 = crate::configuration::CALL_BINDINGS;
pub const ENTRY_SECURITY_BINDINGS: u32 = crate::configuration::ENTRY_SECURITY_BINDINGS;
/// Byte admission limits. Consumers map/copy only validated, effective lengths.
pub const PROFILE_BYTES: u32 = crate::configuration::PROFILE_BYTES;
pub const MODULE_CONFIG_BYTES: u32 = crate::configuration::MODULE_CONFIG_BYTES;
pub const EXECUTION_INPUT_BYTES: u32 = crate::configuration::EXECUTION_INPUT_BYTES;
pub const ENTRY_METADATA_BYTES: u32 = crate::configuration::ENTRY_METADATA_BYTES;
pub const CALL_FACTS_BYTES: u32 = crate::configuration::CALL_FACTS_BYTES;
pub const KCALL_FACTS_BYTES: u32 = crate::configuration::KCALL_FACTS_BYTES;
pub const EFFECT_FACTS_BYTES: u32 = crate::configuration::EFFECT_FACTS_BYTES;
pub const ACTIVE_TX_POLICIES: u32 = crate::configuration::ACTIVE_TX_POLICIES;
/// Event item and transaction limits are independent admission budgets.
pub const EVENT_TOPICS_BYTES: u32 = crate::configuration::EVENT_TOPICS_BYTES;
pub const EVENT_PAYLOAD_BYTES: u32 = crate::configuration::EVENT_PAYLOAD_BYTES;
pub const EVENTS_PER_TX: u32 = crate::configuration::EVENTS_PER_TX;
pub const EVENT_BODY_BYTES_PER_TX: u32 = crate::configuration::EVENT_BYTES_PER_TX;

pub const CALL_BYTES: u32 = crate::configuration::CALL_BYTES;
pub const RETURN_BYTES: u32 = crate::configuration::RETURN_BYTES;
pub const ABI_POSITIONS_PER_DIRECTION: u32 = crate::configuration::ABI_POSITIONS_PER_DIRECTION;
pub const OBJECT_POSITIONS_PER_DIRECTION: u32 = crate::configuration::OBJECT_POSITIONS_PER_DIRECTION;
pub const COPIED_BYTES_PER_TX: u32 = crate::configuration::COPIED_BYTES_PER_TX;
/// Imports plus cumulative creates. Deleting an object does not refund a row.
pub const DISTINCT_OBJECTS_PER_TX: u32 = crate::configuration::DISTINCT_OBJECTS_PER_TX;
pub const GRANT_HISTORY_ROWS: u32 = crate::configuration::GRANT_HISTORY_ROWS;
/// Active projection storage is independent of Grant history and slot count.
/// OPT-010 round 3: two views of 64 objects, independent of the 31 active slots.
pub const ACTIVE_PROJECTIONS: u32 = crate::configuration::ACTIVE_PROJECTIONS;
pub const ACTIVE_BORROWS: u32 = crate::configuration::ACTIVE_BORROWS;
pub const PENDING_GRANTS: u32 = crate::configuration::PENDING_GRANTS;
pub const TYPED_CANDIDATE_GRANTS: u32 = crate::configuration::TYPED_CANDIDATE_GRANTS;
pub const EFFECT_CANDIDATES: u32 = crate::configuration::EFFECT_CANDIDATES;
/// Encoded EFFECT request only. Referenced object/event/result bodies remain
/// subject to the frozen profile's independent total material byte budget.
/// Round 3's 64 objects plus lifecycle/epoch rows already exceed one page.
pub const EFFECT_METADATA_BYTES: u32 = crate::configuration::EFFECT_METADATA_BYTES;
pub const OBJECT_TYPES: u32 = crate::configuration::ACTIVE_TYPES;
pub const CREATE_TYPES_PER_DOMAIN: u32 = crate::configuration::CREATABLE_TYPES_PER_DOMAIN;
// Public transaction admission budget; the physical history arena may be larger.
pub const FRAME_HISTORY_ROWS: u32 = super::frame_history::FRAME_HISTORY_CAPACITY as u32;
pub const OBJECT_SLOT_BYTES: u32 = 24;
pub const ENVELOPE_HEADER_BYTES: u32 = 4;
pub const CALL_ENVELOPE_BYTES: u32 = CALL_BYTES + ENVELOPE_HEADER_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    Overflow,
    CallBytes,
    ReturnBytes,
    AbiPositions,
    ObjectPositions,
    CopiedBytes,
    Objects,
    GrantHistory,
    EffectCandidates,
    FrameHistory,
    SlotRange,
    RegionCapacity,
}

/// Independent directions; return reservation is never counted as a copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallShape {
    pub input_bytes: u32,
    pub return_bytes: u32,
    pub input_positions: u32,
    pub return_positions: u32,
    pub input_objects: u32,
    pub return_objects: u32,
}

impl CallShape {
    pub fn validate(self) -> Result<(), BudgetError> {
        if self.input_bytes > CALL_BYTES {
            return Err(BudgetError::CallBytes);
        }
        if self.return_bytes > RETURN_BYTES {
            return Err(BudgetError::ReturnBytes);
        }
        if self.input_positions > ABI_POSITIONS_PER_DIRECTION
            || self.return_positions > ABI_POSITIONS_PER_DIRECTION
        {
            return Err(BudgetError::AbiPositions);
        }
        if self.input_objects > OBJECT_POSITIONS_PER_DIRECTION
            || self.return_objects > OBJECT_POSITIONS_PER_DIRECTION
            || self.input_objects > self.input_positions
            || self.return_objects > self.return_positions
        {
            return Err(BudgetError::ObjectPositions);
        }
        if self
            .input_objects
            .checked_mul(OBJECT_SLOT_BYTES)
            .ok_or(BudgetError::Overflow)?
            > self.input_bytes
            || self
                .return_objects
                .checked_mul(OBJECT_SLOT_BYTES)
                .ok_or(BudgetError::Overflow)?
                > self.return_bytes
        {
            return Err(BudgetError::SlotRange);
        }
        Ok(())
    }
}

/// Validates full-width offsets, including offsets beyond byte 255. A slot must
/// be four-byte aligned, entirely within the effective payload, and nonwrapping.
/// This deliberately does not apply the proposed quota to an existing protocol:
/// the caller must first validate its selected ABI's payload bound.
pub fn object_slot_range(
    offset: u32,
    used_bytes: u32,
) -> Result<core::ops::Range<u32>, BudgetError> {
    let end = offset
        .checked_add(OBJECT_SLOT_BYTES)
        .ok_or(BudgetError::Overflow)?;
    if offset & 3 != 0 || end > used_bytes {
        return Err(BudgetError::SlotRange);
    }
    Ok(offset..end)
}

/// Cumulative *performed canonical payload operations*, not buffer reservations
/// or internal scratch projections. A failed admission leaves the counter intact.
/// Integration must define its commit point at each actual CALL/RETURN copy;
/// retries must not charge a reservation and then charge the same copy again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyUsage {
    bytes: u32,
}

impl CopyUsage {
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    pub fn charge_call(&mut self, actual_bytes: u32) -> Result<(), BudgetError> {
        if actual_bytes > CALL_BYTES {
            return Err(BudgetError::CallBytes);
        }
        self.charge(actual_bytes)
    }

    pub fn charge_return(&mut self, actual_bytes: u32) -> Result<(), BudgetError> {
        if actual_bytes > RETURN_BYTES {
            return Err(BudgetError::ReturnBytes);
        }
        self.charge(actual_bytes)
    }

    fn charge(&mut self, actual_bytes: u32) -> Result<(), BudgetError> {
        let next = self
            .bytes
            .checked_add(actual_bytes)
            .ok_or(BudgetError::Overflow)?;
        if next > COPIED_BYTES_PER_TX {
            return Err(BudgetError::CopiedBytes);
        }
        self.bytes = next;
        Ok(())
    }
}

/// Historical counts, independently of currently live Frames or Grants. Objects
/// must be deduplicated by trusted identity before supplying this demand; slot
/// occurrences are not distinct objects. Revocation does not reclaim history.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxDemand {
    pub distinct_objects: u32,
    pub grant_history_rows: u32,
    pub peak_effect_candidates: u32,
    pub frame_history_rows: u32,
}

impl TxDemand {
    pub fn validate(self) -> Result<(), BudgetError> {
        if self.distinct_objects > DISTINCT_OBJECTS_PER_TX {
            return Err(BudgetError::Objects);
        }
        if self.grant_history_rows > GRANT_HISTORY_ROWS {
            return Err(BudgetError::GrantHistory);
        }
        if self.peak_effect_candidates > EFFECT_CANDIDATES {
            return Err(BudgetError::EffectCandidates);
        }
        if self.frame_history_rows > FRAME_HISTORY_ROWS {
            return Err(BudgetError::FrameHistory);
        }
        Ok(())
    }

    /// Preflight a serial fixture, not a substitute for runtime accounting.
    /// `import_grants` includes all real import grants (e.g. gas/bound state),
    /// rather than just the K grants visible at the protected callee.
    pub fn serial(
        distinct_objects: u32,
        import_grants: u32,
        grants_per_call: u32,
        calls: u32,
        peak_effect_candidates: u32,
    ) -> Result<Self, BudgetError> {
        let demand = Self {
            distinct_objects,
            grant_history_rows: grants_per_call
                .checked_mul(calls)
                .and_then(|derived| import_grants.checked_add(derived))
                .ok_or(BudgetError::Overflow)?,
            peak_effect_candidates,
            frame_history_rows: calls.checked_add(1).ok_or(BudgetError::Overflow)?,
        };
        demand.validate()?;
        Ok(demand)
    }
}

/// Check a real serialized region using its actual row width and headers.
/// Each import/material/metadata region must pass separately: having enough
/// Grant rows does not establish that its byte arena or effect region fits.
pub fn region_bytes(
    header: u32,
    rows: u32,
    row_bytes: u32,
    tail: u32,
    capacity: u32,
) -> Result<u32, BudgetError> {
    let required = rows
        .checked_mul(row_bytes)
        .and_then(|bytes| header.checked_add(bytes))
        .and_then(|bytes| bytes.checked_add(tail))
        .ok_or(BudgetError::Overflow)?;
    if required > capacity {
        return Err(BudgetError::RegionCapacity);
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_directions_accept_64_objects_each() {
        let both = CallShape {
            input_bytes: 1536,
            return_bytes: 1536,
            input_positions: 64,
            return_positions: 64,
            input_objects: 64,
            return_objects: 64,
        };
        assert_eq!(both.validate(), Ok(()));
        assert_eq!(
            CallShape {
                input_objects: 65,
                input_positions: 65,
                ..both
            }
            .validate(),
            Err(BudgetError::ObjectPositions)
        );
        assert_eq!(
            CallShape {
                return_objects: 65,
                return_positions: 65,
                ..both
            }
            .validate(),
            Err(BudgetError::ObjectPositions)
        );
        assert_eq!(
            CallShape {
                input_positions: 129,
                ..both
            }
            .validate(),
            Err(BudgetError::AbiPositions)
        );
        assert_eq!(
            CallShape {
                return_positions: 129,
                ..both
            }
            .validate(),
            Err(BudgetError::AbiPositions)
        );
        assert_eq!(
            CallShape {
                input_positions: 128,
                return_positions: 128,
                ..both
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn old_boundary_and_new_independent_byte_limits() {
        for length in [0, 4, 255, 256, 257, CALL_BYTES] {
            assert_eq!(
                CallShape {
                    input_bytes: length,
                    return_bytes: length,
                    ..CallShape::default()
                }
                .validate(),
                Ok(())
            );
        }
        assert_eq!(
            CallShape {
                input_bytes: CALL_BYTES + 1,
                ..CallShape::default()
            }
            .validate(),
            Err(BudgetError::CallBytes)
        );
        assert_eq!(
            CallShape {
                return_bytes: RETURN_BYTES + 1,
                ..CallShape::default()
            }
            .validate(),
            Err(BudgetError::ReturnBytes)
        );
        assert_eq!(
            CallShape {
                input_bytes: u32::MAX,
                ..CallShape::default()
            }
            .validate(),
            Err(BudgetError::CallBytes)
        );
    }

    #[test]
    fn slots_above_255_and_last_slot_do_not_truncate() {
        for index in 0..64 {
            assert_eq!(
                object_slot_range(index * 24, 1536),
                Ok(index * 24..index * 24 + 24)
            );
        }
        assert_eq!(object_slot_range(256, 280), Ok(256..280));
        assert_eq!(
            object_slot_range(CALL_BYTES - 24, CALL_BYTES),
            Ok(CALL_BYTES - 24..CALL_BYTES)
        );
        assert_eq!(object_slot_range(257, 512), Err(BudgetError::SlotRange));
        assert_eq!(object_slot_range(256, 279), Err(BudgetError::SlotRange));
        assert_eq!(
            object_slot_range(u32::MAX - 3, CALL_BYTES),
            Err(BudgetError::Overflow)
        );
    }

    #[test]
    fn actual_copy_accounting_and_atomic_rejection() {
        let mut usage = CopyUsage::default();
        // A maximum return reservation makes no charge; only effective copies do.
        let shape = CallShape {
            input_bytes: 4,
            return_bytes: RETURN_BYTES,
            ..CallShape::default()
        };
        shape.validate().unwrap();
        assert_eq!(usage.bytes(), 0);
        usage.charge_call(4).unwrap();
        usage.charge_return(0).unwrap();
        assert_eq!(usage.bytes(), 4);
        let mut usage = CopyUsage::default();
        for _ in 0..32 {
            usage.charge_call(CALL_BYTES).unwrap();
            usage.charge_return(RETURN_BYTES).unwrap();
        }
        assert_eq!(usage.bytes(), COPIED_BYTES_PER_TX);
        assert_eq!(usage.charge_call(1), Err(BudgetError::CopiedBytes));
        assert_eq!(usage.bytes(), COPIED_BYTES_PER_TX);
        assert_eq!(usage.charge_return(u32::MAX), Err(BudgetError::ReturnBytes));
        usage.bytes = u32::MAX;
        assert_eq!(usage.charge_call(1), Err(BudgetError::Overflow));
        assert_eq!(usage.bytes(), u32::MAX);
    }

    #[test]
    fn gs_preflight_uses_history_and_real_imports_not_live_count() {
        // Arithmetic only; these assertions are NOT GS execution evidence.
        assert_eq!(
            TxDemand::serial(64, 64, 64, 1, 64)
                .unwrap()
                .grant_history_rows,
            128
        );
        assert_eq!(
            TxDemand::serial(17, 17, 16, 8, 17)
                .unwrap()
                .grant_history_rows,
            145
        );
        assert_eq!(
            TxDemand::serial(1, 1, 64, 8, 1),
            Err(BudgetError::GrantHistory)
        );
        assert_eq!(
            TxDemand::serial(1, 1, 1, FRAME_HISTORY_ROWS, 1),
            Err(BudgetError::FrameHistory)
        );
        assert_eq!(
            TxDemand::serial(1, 1, u32::MAX, 2, 1),
            Err(BudgetError::Overflow)
        );
        assert_eq!(
            TxDemand {
                distinct_objects: 64,
                grant_history_rows: 256,
                peak_effect_candidates: 64,
                frame_history_rows: FRAME_HISTORY_ROWS
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            TxDemand {
                distinct_objects: 65,
                ..TxDemand::default()
            }
            .validate(),
            Err(BudgetError::Objects)
        );
        assert_eq!(
            TxDemand {
                peak_effect_candidates: 65,
                ..TxDemand::default()
            }
            .validate(),
            Err(BudgetError::EffectCandidates)
        );
        // The previous 256-object/512-Grant profile remains an explicit
        // rejection fixture; historical capacity is not silently grandfathered.
        for count in [65, 255, 256, 257] {
            assert_eq!(TxDemand { distinct_objects: count, ..TxDemand::default() }.validate(),
                Err(BudgetError::Objects));
            assert_eq!(TxDemand { peak_effect_candidates: count, ..TxDemand::default() }.validate(),
                Err(BudgetError::EffectCandidates));
        }
        for count in [257, 511, 512, 513] {
            assert_eq!(TxDemand { grant_history_rows: count, ..TxDemand::default() }.validate(),
                Err(BudgetError::GrantHistory));
        }
    }

    #[test]
    fn region_counts_do_not_replace_byte_capacity_checks() {
        assert_eq!(region_bytes(16, 512, 32, 0, 16400), Ok(16400));
        assert_eq!(
            region_bytes(16, 512, 32, 0, 16384),
            Err(BudgetError::RegionCapacity)
        );
        assert_eq!(
            region_bytes(16, u32::MAX, 32, 0, u32::MAX),
            Err(BudgetError::Overflow)
        );
        assert_eq!(
            region_bytes(u32::MAX, 0, 32, 1, u32::MAX),
            Err(BudgetError::Overflow)
        );
    }
}
