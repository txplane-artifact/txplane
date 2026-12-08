//! Counted entry metadata. EAP2 is preserved for existing values; EAP3 adds
//! an explicit String validator word and currently forbids object rows.
//! Counts are budgets, never wire capacity.
//!
//! ABI: identity[2], EAC2, param_count, return_count, object_count,
//! actual input/return type words, actual 24-byte binding rows.
//! Plan: identity[2], EAP2, four length words, object_count, then actual
//! (ValuePath, ObjectSlotPlanV1) rows. All integers are little endian.
//! The tags occupy a word that was a bounded count in the fixed encoding;
//! the two encodings are disjoint, including at equal total byte lengths.
use super::*;

pub const ENTRY_ABI_COMPACT_TAG: u32 = u32::from_le_bytes(*b"EAC2");
pub const ENTRY_PLAN_COMPACT_TAG: u32 = u32::from_le_bytes(*b"EAP2");
pub const ENTRY_PLAN_STRING_TAG: u32 = u32::from_le_bytes(*b"EAP3");
pub const COMPACT_STRING_PLAN_HEADER_BYTES: usize = 36;
pub const COMPACT_ABI_HEADER_BYTES: usize = 24;
pub const COMPACT_PLAN_HEADER_BYTES: usize = 32;
pub const COMPACT_PLAN_SLOT_BYTES: usize = 36;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryPlanLengths {
    pub param_exact_len: u32,
    pub param_max_len: u32,
    pub return_min_len: u32,
    pub return_exact_len: u32,
    pub object_slot_count: u32,
}

/// One validation implementation for native tooling and borrowed Kernel plans.
pub trait EntryPlanAccess {
    fn lengths(&self) -> EntryPlanLengths;
    fn dynamic_kind(&self) -> u32 {
        0
    }
    fn object_slot(&self, index: usize) -> Option<ObjectSlotPlanV1>;
    fn value_rule_count(&self, _direction: u32) -> usize {
        0
    }
    fn value_rule(&self, _direction: u32, _index: usize) -> Option<ValueLayoutRule> {
        None
    }
}

impl EntryPlanAccess for EntryAbiAccessPlanV1 {
    fn dynamic_kind(&self) -> u32 {
        self.dynamic_kind
    }
    fn lengths(&self) -> EntryPlanLengths {
        EntryPlanLengths {
            param_exact_len: self.param_exact_len,
            param_max_len: self.param_max_len,
            return_min_len: self.return_min_len,
            return_exact_len: self.return_exact_len,
            object_slot_count: self.object_slot_count,
        }
    }
    fn object_slot(&self, index: usize) -> Option<ObjectSlotPlanV1> {
        (index < self.object_slot_count as usize)
            .then(|| self.object_slots.get(index).copied())
            .flatten()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EntryAbiPlanWireView<'a> {
    bytes: &'a [u8],
    pub contract_handle: u32,
    pub entry_id: u32,
    pub lengths: EntryPlanLengths,
    param_rule_count: u32,
    return_rule_count: u32,
}

impl<'a> EntryAbiPlanWireView<'a> {
    /// Structural decode only. Admission must compare this with the ABI's
    /// unique derivation; a plan never grants authority on its own.
    pub fn from_validated(bytes: &'a [u8]) -> Option<Self> {
        let mut cursor = 0;
        let contract_handle = take_word(bytes, &mut cursor)?;
        let entry_id = take_word(bytes, &mut cursor)?;
        let tag = take_word(bytes, &mut cursor)?;
        if tag != ENTRY_PLAN_COMPACT_TAG && tag != ENTRY_PLAN_STRING_TAG {
            return None;
        }
        let lengths = EntryPlanLengths {
            param_exact_len: take_word(bytes, &mut cursor)?,
            param_max_len: take_word(bytes, &mut cursor)?,
            return_min_len: take_word(bytes, &mut cursor)?,
            return_exact_len: take_word(bytes, &mut cursor)?,
            object_slot_count: take_word(bytes, &mut cursor)?,
        };
        if lengths.object_slot_count as usize > ENTRY_ABI_MAX_OBJECT_SLOTS {
            return None;
        }
        let header = if tag == ENTRY_PLAN_STRING_TAG {
            if take_word(bytes, &mut cursor)? != 2 {
                return None;
            }
            COMPACT_STRING_PLAN_HEADER_BYTES
        } else {
            COMPACT_PLAN_HEADER_BYTES
        };
        let base = header.checked_add(
            (lengths.object_slot_count as usize).checked_mul(COMPACT_PLAN_SLOT_BYTES)?,
        )?;
        let (param_rule_count, return_rule_count) = if bytes.len() == base {
            (0, 0)
        } else {
            let mut cursor = base;
            if take_word(bytes, &mut cursor)? != VALUE_PLAN_EXTENSION_TAG {
                return None;
            }
            let pn = take_word(bytes, &mut cursor)?;
            let rn = take_word(bytes, &mut cursor)?;
            if pn > 2 * ENTRY_ABI_MAX_TYPES as u32
                || rn > 2 * ENTRY_ABI_MAX_TYPES as u32
                || pn + rn == 0
                || bytes.len()
                    != cursor.checked_add(((pn + rn) as usize).checked_mul(VALUE_RULE_BYTES)?)?
            {
                return None;
            }
            (pn, rn)
        };
        Some(Self {
            bytes,
            contract_handle,
            entry_id,
            lengths,
            param_rule_count,
            return_rule_count,
        })
    }
    pub fn header_bytes(&self) -> usize {
        if self.bytes.get(8..12) == Some(&ENTRY_PLAN_STRING_TAG.to_le_bytes()) {
            COMPACT_STRING_PLAN_HEADER_BYTES
        } else {
            COMPACT_PLAN_HEADER_BYTES
        }
    }
    pub fn value_path(&self, index: usize) -> Option<u32> {
        if index >= self.lengths.object_slot_count as usize {
            return None;
        }
        take_word(
            self.bytes,
            &mut (self.header_bytes() + index * COMPACT_PLAN_SLOT_BYTES),
        )
    }
    pub fn has_value_rules(&self) -> bool {
        self.param_rule_count != 0 || self.return_rule_count != 0
    }
    /// Fixed compatibility records cannot represent dynamic/padding rows.
    /// Production always consumes this borrowed, counted view directly.
    pub fn to_record(&self) -> EntryAbiAccessPlanV1 {
        assert!(
            !self.has_value_rules(),
            "value rules require the counted plan"
        );
        let mut result = EntryAbiAccessPlanV1 {
            dynamic_kind: self.dynamic_kind(),
            contract_handle: self.contract_handle,
            entry_id: self.entry_id,
            param_exact_len: self.lengths.param_exact_len,
            param_max_len: self.lengths.param_max_len,
            return_min_len: self.lengths.return_min_len,
            return_exact_len: self.lengths.return_exact_len,
            object_slot_count: self.lengths.object_slot_count,
            ..Default::default()
        };
        for i in 0..result.object_slot_count as usize {
            result.object_slots[i] = self.object_slot(i).unwrap();
        }
        result
    }
}

impl EntryPlanAccess for EntryAbiPlanWireView<'_> {
    fn dynamic_kind(&self) -> u32 {
        if self.bytes.get(8..12) == Some(&ENTRY_PLAN_STRING_TAG.to_le_bytes()) {
            2
        } else if self.param_rule_count == 0
            && self.lengths.param_max_len != 0
            && self.lengths.param_exact_len != 0
        {
            1
        } else if self.param_rule_count != 0 {
            // Bytes spans use EVP1 rows; BCS tails never coexist with Bytes spans.
            let bytes_tail = (0..self.param_rule_count as usize).any(|i| {
                self.value_rule(OBJECT_DIR_INPUT, i)
                    .is_some_and(|r| type_kind(r.type_word) == ABI_TY_BYTES)
            });
            if !bytes_tail && self.lengths.param_max_len != 0 {
                1
            } else {
                0
            }
        } else {
            0
        }
    }
    fn lengths(&self) -> EntryPlanLengths {
        self.lengths
    }
    fn value_rule_count(&self, direction: u32) -> usize {
        match direction {
            OBJECT_DIR_INPUT => self.param_rule_count as usize,
            OBJECT_DIR_RETURN => self.return_rule_count as usize,
            _ => 0,
        }
    }
    fn value_rule(&self, direction: u32, index: usize) -> Option<ValueLayoutRule> {
        if index >= self.value_rule_count(direction) {
            return None;
        }
        let index = index
            + if direction == OBJECT_DIR_RETURN {
                self.param_rule_count as usize
            } else {
                0
            };
        let mut cursor = self.header_bytes()
            + self.lengths.object_slot_count as usize * COMPACT_PLAN_SLOT_BYTES
            + VALUE_PLAN_EXTENSION_HEADER_BYTES
            + index * VALUE_RULE_BYTES;
        Some(ValueLayoutRule {
            offset: take_word(self.bytes, &mut cursor)?,
            type_word: take_word(self.bytes, &mut cursor)?,
        })
    }
    fn object_slot(&self, index: usize) -> Option<ObjectSlotPlanV1> {
        if index >= self.lengths.object_slot_count as usize {
            return None;
        }
        ObjectSlotPlanV1::read_le(
            self.bytes,
            &mut (self.header_bytes() + index * COMPACT_PLAN_SLOT_BYTES + 4),
        )
    }
}

impl EntryAbiWireView<'_> {
    pub fn compact_abi_len(&self) -> usize {
        COMPACT_ABI_HEADER_BYTES
            + 4 * (self.param_type_count + self.return_type_count) as usize
            + 24 * self.object_slot_count as usize
    }
    pub fn compact_plan_len(&self) -> usize {
        let rules = (self.param_rule_count + self.return_rule_count) as usize;
        (if self.dynamic_kind == 2 {
            COMPACT_STRING_PLAN_HEADER_BYTES
        } else {
            COMPACT_PLAN_HEADER_BYTES
        }) + COMPACT_PLAN_SLOT_BYTES * self.object_slot_count as usize
            + if rules == 0 {
                0
            } else {
                VALUE_PLAN_EXTENSION_HEADER_BYTES + rules * VALUE_RULE_BYTES
            }
    }
    /// Streaming encoders also serve no-allocator Kernel imports. No maximum
    /// record, unused array tail, or second full-capacity cache is constructed.
    pub fn write_compact_abi(&self, mut write: impl FnMut(usize, &[u8])) {
        if self.is_compact() {
            write(0, self.bytes());
            return;
        }
        for (i, word) in [
            self.contract_handle,
            self.entry_id,
            ENTRY_ABI_COMPACT_TAG,
            self.param_type_count,
            self.return_type_count,
            self.object_slot_count,
        ]
        .into_iter()
        .enumerate()
        {
            write(i * 4, &word.to_le_bytes());
        }
        let mut offset = COMPACT_ABI_HEADER_BYTES;
        for direction in [OBJECT_DIR_INPUT, OBJECT_DIR_RETURN] {
            let count = if direction == OBJECT_DIR_INPUT {
                self.param_type_count
            } else {
                self.return_type_count
            };
            for i in 0..count as usize {
                write(offset, &self.type_at(direction, i).to_le_bytes());
                offset += 4;
            }
        }
        for i in 0..self.object_slot_count as usize {
            for field in 0..6 {
                write(offset, &self.binding_word(i, field).to_le_bytes());
                offset += 4;
            }
        }
    }
    pub fn write_compact_plan(&self, mut write: impl FnMut(usize, &[u8])) {
        for (i, word) in [
            self.contract_handle,
            self.entry_id,
            if self.dynamic_kind == 2 {
                ENTRY_PLAN_STRING_TAG
            } else {
                ENTRY_PLAN_COMPACT_TAG
            },
            self.param_exact_len,
            self.param_max_len,
            self.return_min_len,
            self.return_exact_len,
            self.object_slot_count,
        ]
        .into_iter()
        .enumerate()
        {
            write(i * 4, &word.to_le_bytes());
        }
        let mut offset = COMPACT_PLAN_HEADER_BYTES;
        if self.dynamic_kind == 2 {
            write(offset, &2u32.to_le_bytes());
            offset = COMPACT_STRING_PLAN_HEADER_BYTES;
        }
        self.for_each_object_slot(|path, slot| {
            write(offset, &path.to_le_bytes());
            let mut bytes = [0; ObjectSlotPlanV1::BYTE_LEN as usize];
            slot.write_le(&mut bytes, &mut 0);
            write(offset + 4, &bytes);
            offset += COMPACT_PLAN_SLOT_BYTES;
        });
        if self.param_rule_count + self.return_rule_count != 0 {
            for word in [
                VALUE_PLAN_EXTENSION_TAG,
                self.param_rule_count,
                self.return_rule_count,
            ] {
                write(offset, &word.to_le_bytes());
                offset += 4;
            }
            self.for_each_value_rule(|_, rule| {
                write(offset, &rule.offset.to_le_bytes());
                write(offset + 4, &rule.type_word.to_le_bytes());
                offset += VALUE_RULE_BYTES;
            });
        }
    }
    pub fn to_record(&self) -> EntryAbiRecordV1 {
        let mut record = EntryAbiRecordV1 {
            contract_handle: self.contract_handle,
            entry_id: self.entry_id,
            param_type_count: self.param_type_count,
            return_type_count: self.return_type_count,
            ..Default::default()
        };
        for i in 0..self.param_type_count as usize {
            record.param_types[i] = self.type_at(OBJECT_DIR_INPUT, i);
        }
        for i in 0..self.return_type_count as usize {
            record.return_types[i] = self.type_at(OBJECT_DIR_RETURN, i);
        }
        for i in 0..self.object_slot_count as usize {
            record.object_policy_ids[i] = self.binding_word(i, 0);
            record.object_sources[i] = self.binding_word(i, 1);
            record.object_bound_state_keys[i] = self.binding_word(i, 2);
            record.object_layout_constraint_refs[i] = self.binding_word(i, 3);
            record.object_policy_config_refs[i] = PolicyConfigRefV1 {
                config_offset: self.binding_word(i, 4),
                config_length: self.binding_word(i, 5),
            };
        }
        record
    }
}
