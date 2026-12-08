//! Deterministic T7 `EntryMetadataBundleV1` tooling.
//!
//! The common ABI crate owns the wire structs and the low-level bounds checker.
//! This module is the host/toolchain layer: it lowers one contract member's
//! already-validated entries into the canonical physical order and applies the
//! deployment rules that need the owning entry table (entry ordering and dense
//! entry-local binding IDs).  It intentionally does not resolve contract
//! handles, executable ranges, or security module admission; those belong to
//! the chain consumer.

use std::fmt;

use txplane_abi::suite::stable_v1::hook::{
    entry_security_hook_mask_is_valid, entry_visibility_is_valid,
    validate_entry_metadata_bundle_layout, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1,
    EntrySecurityBindingImportV1, ENTRY_VISIBILITY_CALLER_SET, ENTRY_VISIBILITY_PUBLIC,
    ENTRY_VISIBILITY_ROOT_ONLY,
};

const INVALID_MODULE_ID: u32 = u32::MAX;
const INVALID_CONTRACT_HANDLE: u32 = u32::MAX;

/// One entry binding before it is assigned an offset in the bundle config area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntrySecurityBindingSpec {
    pub binding_id: u32,
    pub module_id: u32,
    pub hook_mask: u32,
    pub config: Vec<u8>,
}

/// One member-local entry lowered into `EntryMetadataBundleV1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryMetadataSpec {
    pub entry_id: u32,
    pub external_entry_offset: u32,
    pub visibility: u32,
    pub caller_handles: Vec<u32>,
    pub entry_abi: Vec<u8>,
    pub access_plan: Vec<u8>,
    pub bindings: Vec<EntrySecurityBindingSpec>,
}

/// Errors returned by deterministic bundle construction/validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryMetadataBuildError {
    InvalidInput(&'static str),
    Overflow,
    Layout(txplane_abi::suite::stable_v1::hook::EntryMetadataError),
}

impl fmt::Display for EntryMetadataBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid entry metadata: {reason}"),
            Self::Overflow => f.write_str("entry metadata exceeds u32 size limit"),
            Self::Layout(error) => write!(f, "non-canonical entry metadata layout: {error:?}"),
        }
    }
}

impl std::error::Error for EntryMetadataBuildError {}

/// Build one canonical bundle for a single contract member.
///
/// Entries and their bindings must be supplied in their protocol order.  The
/// function rejects reordered input instead of sorting it, so a changed source
/// manifest cannot silently produce a different deployment identity.
pub fn build_entry_metadata_bundle(
    entries: &[EntryMetadataSpec],
) -> Result<Vec<u8>, EntryMetadataBuildError> {
    let entry_count = checked_u32(entries.len())?;
    let mut binding_count = 0u32;
    let mut caller_count = 0u32;
    let mut previous_entry_id = None;
    let mut flattened_bindings = Vec::new();

    for entry in entries {
        if previous_entry_id.is_some_and(|previous| previous >= entry.entry_id) {
            return Err(EntryMetadataBuildError::InvalidInput(
                "entry IDs must be strictly ascending",
            ));
        }
        previous_entry_id = Some(entry.entry_id);
        if entry.external_entry_offset % 4 != 0 {
            return Err(EntryMetadataBuildError::InvalidInput(
                "external entry offsets must be 4-byte aligned",
            ));
        }
        if !entry_visibility_is_valid(entry.visibility) {
            return Err(EntryMetadataBuildError::InvalidInput(
                "invalid entry visibility",
            ));
        }
        if entry.entry_abi.is_empty() || entry.access_plan.is_empty() {
            return Err(EntryMetadataBuildError::InvalidInput(
                "entry ABI and access plan must be non-empty",
            ));
        }
        match entry.visibility {
            ENTRY_VISIBILITY_PUBLIC | ENTRY_VISIBILITY_ROOT_ONLY => {
                if !entry.caller_handles.is_empty() {
                    return Err(EntryMetadataBuildError::InvalidInput(
                        "public/root-only entries cannot have caller handles",
                    ));
                }
            }
            ENTRY_VISIBILITY_CALLER_SET => {
                if entry.caller_handles.is_empty()
                    || entry
                        .caller_handles
                        .windows(2)
                        .any(|pair| pair[0] >= pair[1])
                    || entry.caller_handles.contains(&INVALID_CONTRACT_HANDLE)
                {
                    return Err(EntryMetadataBuildError::InvalidInput(
                        "caller-set handles must be non-empty, ascending and valid",
                    ));
                }
            }
            _ => unreachable!(),
        }

        let expected_binding_count = entry.bindings.len();
        for (expected, binding) in entry.bindings.iter().enumerate() {
            if binding.binding_id != expected as u32 {
                return Err(EntryMetadataBuildError::InvalidInput(
                    "binding IDs must be dense from zero per entry",
                ));
            }
            if binding.module_id == 0 || binding.module_id == INVALID_MODULE_ID {
                return Err(EntryMetadataBuildError::InvalidInput(
                    "security binding module ID must be non-zero and valid",
                ));
            }
            if !entry_security_hook_mask_is_valid(binding.hook_mask) {
                return Err(EntryMetadataBuildError::InvalidInput(
                    "binding hook mask is not an entry hook mask",
                ));
            }
            flattened_bindings.push(binding.clone());
        }
        binding_count = binding_count
            .checked_add(checked_u32(expected_binding_count)?)
            .ok_or(EntryMetadataBuildError::Overflow)?;
        caller_count = caller_count
            .checked_add(checked_u32(entry.caller_handles.len())?)
            .ok_or(EntryMetadataBuildError::Overflow)?;
    }

    let header_size = u32::try_from(EntryMetadataBundleHeaderV1::BYTE_LEN)
        .map_err(|_| EntryMetadataBuildError::Overflow)?;
    let records_offset = if entry_count == 0 { 0 } else { header_size };
    let after_records = checked_add(
        header_size,
        checked_mul(entry_count, EntryMetadataRecordV1::BYTE_LEN as u32)?,
    )?;
    let bindings_offset = if binding_count == 0 { 0 } else { after_records };
    let after_bindings = checked_add(
        after_records,
        checked_mul(binding_count, EntrySecurityBindingImportV1::BYTE_LEN as u32)?,
    )?;
    let callers_offset = if caller_count == 0 { 0 } else { after_bindings };
    let fixed_end = checked_add(after_bindings, checked_mul(caller_count, 4)?)?;
    let mut bytes =
        vec![0u8; usize::try_from(fixed_end).map_err(|_| EntryMetadataBuildError::Overflow)?];

    let mut abi_offsets = Vec::with_capacity(entries.len());
    let mut access_offsets = Vec::with_capacity(entries.len());
    for entry in entries {
        abi_offsets.push(append_blob(&mut bytes, &entry.entry_abi)?);
    }
    for entry in entries {
        access_offsets.push(append_blob(&mut bytes, &entry.access_plan)?);
    }

    // Configurations are deduplicated only by exact byte equality and are
    // emitted at first use. This is the sole canonical sharing form allowed by
    // the wire validator.
    let mut config_offsets: Vec<(Vec<u8>, u32)> = Vec::new();
    let mut binding_config_offsets = Vec::with_capacity(flattened_bindings.len());
    for binding in &flattened_bindings {
        if binding.config.is_empty() {
            binding_config_offsets.push((0, 0));
            continue;
        }
        if let Some((config, offset)) = config_offsets
            .iter()
            .find(|(config, _)| config == &binding.config)
        {
            binding_config_offsets.push((*offset, checked_u32(config.len())?));
        } else {
            let offset = append_blob(&mut bytes, &binding.config)?;
            let length = checked_u32(binding.config.len())?;
            config_offsets.push((binding.config.clone(), offset));
            binding_config_offsets.push((offset, length));
        }
    }

    let total_size = checked_u32(bytes.len())?;
    let header = EntryMetadataBundleHeaderV1 {
        header_size,
        total_size,
        entry_records_offset: records_offset,
        entry_record_count: entry_count,
        bindings_offset,
        binding_count,
        caller_handles_offset: callers_offset,
        caller_handle_count: caller_count,
    };
    write_at(&mut bytes, 0, &header.to_le_bytes())?;

    let mut caller_first = 0u32;
    let mut binding_first = 0u32;
    let mut flattened_binding_index = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        let record = EntryMetadataRecordV1 {
            entry_id: entry.entry_id,
            external_entry_offset: entry.external_entry_offset,
            visibility: entry.visibility,
            caller_first: if entry.caller_handles.is_empty() {
                0
            } else {
                caller_first
            },
            caller_count: checked_u32(entry.caller_handles.len())?,
            entry_abi_offset: abi_offsets[index],
            entry_abi_length: checked_u32(entry.entry_abi.len())?,
            access_plan_offset: access_offsets[index],
            access_plan_length: checked_u32(entry.access_plan.len())?,
            binding_first,
            binding_count: checked_u32(entry.bindings.len())?,
            reserved: 0,
        };
        let record_offset = checked_add(
            records_offset,
            checked_mul(checked_u32(index)?, EntryMetadataRecordV1::BYTE_LEN as u32)?,
        )?;
        write_at(&mut bytes, record_offset, &record.to_le_bytes())?;
        for handle in &entry.caller_handles {
            let offset = checked_add(callers_offset, checked_mul(caller_first, 4)?)?;
            write_at(&mut bytes, offset, &handle.to_le_bytes())?;
            caller_first = caller_first
                .checked_add(1)
                .ok_or(EntryMetadataBuildError::Overflow)?;
        }
        for _ in &entry.bindings {
            let binding = &flattened_bindings[flattened_binding_index];
            let (config_offset, config_length) = binding_config_offsets[flattened_binding_index];
            let wire = EntrySecurityBindingImportV1 {
                binding_id: binding.binding_id,
                module_id: binding.module_id,
                hook_mask: binding.hook_mask,
                config_offset,
                config_length,
                reserved: 0,
            };
            let offset = checked_add(
                bindings_offset,
                checked_mul(binding_first, EntrySecurityBindingImportV1::BYTE_LEN as u32)?,
            )?;
            write_at(&mut bytes, offset, &wire.to_le_bytes())?;
            binding_first = binding_first
                .checked_add(1)
                .ok_or(EntryMetadataBuildError::Overflow)?;
            flattened_binding_index += 1;
        }
        // `caller_first` and `binding_first` are cumulative cursors; the
        // record captured each entry's starting slice before the cursors were
        // advanced above.
    }

    validate_entry_metadata_bundle(&bytes)?;
    Ok(bytes)
}

/// Validate the common wire layout and the additional deterministic member
/// rules enforced by the toolchain.
pub fn validate_entry_metadata_bundle(
    bytes: &[u8],
) -> Result<EntryMetadataBundleHeaderV1, EntryMetadataBuildError> {
    let header =
        validate_entry_metadata_bundle_layout(bytes).map_err(EntryMetadataBuildError::Layout)?;
    let mut previous_entry_id = None;
    for index in 0..header.entry_record_count {
        let record = read_record(bytes, header.entry_records_offset, index)?;
        if previous_entry_id.is_some_and(|previous| previous >= record.entry_id) {
            return Err(EntryMetadataBuildError::InvalidInput(
                "entry IDs must be strictly ascending",
            ));
        }
        previous_entry_id = Some(record.entry_id);
        for relative in 0..record.binding_count {
            let binding_index = record
                .binding_first
                .checked_add(relative)
                .ok_or(EntryMetadataBuildError::Overflow)?;
            let binding = read_record_binding(bytes, header.bindings_offset, binding_index)?;
            if binding.module_id == 0 || binding.module_id == INVALID_MODULE_ID {
                return Err(EntryMetadataBuildError::InvalidInput(
                    "security binding module ID must be non-zero and valid",
                ));
            }
            if binding.binding_id != relative {
                return Err(EntryMetadataBuildError::InvalidInput(
                    "binding IDs must be dense from zero per entry",
                ));
            }
        }
    }
    Ok(header)
}

fn checked_u32(value: usize) -> Result<u32, EntryMetadataBuildError> {
    u32::try_from(value).map_err(|_| EntryMetadataBuildError::Overflow)
}

fn checked_add(left: u32, right: u32) -> Result<u32, EntryMetadataBuildError> {
    left.checked_add(right)
        .ok_or(EntryMetadataBuildError::Overflow)
}

fn checked_mul(left: u32, right: u32) -> Result<u32, EntryMetadataBuildError> {
    left.checked_mul(right)
        .ok_or(EntryMetadataBuildError::Overflow)
}

fn align4(value: usize) -> Result<usize, EntryMetadataBuildError> {
    value
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or(EntryMetadataBuildError::Overflow)
}

fn append_blob(bytes: &mut Vec<u8>, blob: &[u8]) -> Result<u32, EntryMetadataBuildError> {
    let aligned = align4(bytes.len())?;
    bytes.resize(aligned, 0);
    let offset = checked_u32(bytes.len())?;
    bytes.extend_from_slice(blob);
    Ok(offset)
}

fn write_at(bytes: &mut [u8], offset: u32, value: &[u8]) -> Result<(), EntryMetadataBuildError> {
    let start = usize::try_from(offset).map_err(|_| EntryMetadataBuildError::Overflow)?;
    let end = start
        .checked_add(value.len())
        .ok_or(EntryMetadataBuildError::Overflow)?;
    bytes
        .get_mut(start..end)
        .ok_or(EntryMetadataBuildError::Overflow)?
        .copy_from_slice(value);
    Ok(())
}

fn read_record(
    bytes: &[u8],
    base: u32,
    index: u32,
) -> Result<EntryMetadataRecordV1, EntryMetadataBuildError> {
    let offset = checked_add(
        base,
        checked_mul(index, EntryMetadataRecordV1::BYTE_LEN as u32)?,
    )?;
    let start = usize::try_from(offset).map_err(|_| EntryMetadataBuildError::Overflow)?;
    let end = start
        .checked_add(EntryMetadataRecordV1::BYTE_LEN)
        .ok_or(EntryMetadataBuildError::Overflow)?;
    EntryMetadataRecordV1::from_le_bytes(bytes.get(start..end).ok_or(
        EntryMetadataBuildError::InvalidInput("truncated entry record"),
    )?)
    .ok_or(EntryMetadataBuildError::InvalidInput(
        "truncated entry record",
    ))
}

fn read_record_binding(
    bytes: &[u8],
    base: u32,
    index: u32,
) -> Result<EntrySecurityBindingImportV1, EntryMetadataBuildError> {
    let offset = checked_add(
        base,
        checked_mul(index, EntrySecurityBindingImportV1::BYTE_LEN as u32)?,
    )?;
    let start = usize::try_from(offset).map_err(|_| EntryMetadataBuildError::Overflow)?;
    let end = start
        .checked_add(EntrySecurityBindingImportV1::BYTE_LEN)
        .ok_or(EntryMetadataBuildError::Overflow)?;
    EntrySecurityBindingImportV1::from_le_bytes(bytes.get(start..end).ok_or(
        EntryMetadataBuildError::InvalidInput("truncated binding record"),
    )?)
    .ok_or(EntryMetadataBuildError::InvalidInput(
        "truncated binding record",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u32, visibility: u32) -> EntryMetadataSpec {
        EntryMetadataSpec {
            entry_id: id,
            external_entry_offset: 0x100 + id * 4,
            visibility,
            caller_handles: if visibility == ENTRY_VISIBILITY_CALLER_SET {
                vec![3, 7]
            } else {
                Vec::new()
            },
            entry_abi: vec![id as u8, 1, 0, 0],
            access_plan: vec![2, 0, 0, 0],
            bindings: vec![EntrySecurityBindingSpec {
                binding_id: 0,
                module_id: 16 + id,
                hook_mask: 1,
                config: vec![9, 8],
            }],
        }
    }

    #[test]
    fn builder_is_deterministic_and_deduplicates_config() {
        let entries = vec![
            entry(0, ENTRY_VISIBILITY_PUBLIC),
            entry(1, ENTRY_VISIBILITY_CALLER_SET),
        ];
        let first = build_entry_metadata_bundle(&entries).expect("build");
        let second = build_entry_metadata_bundle(&entries).expect("build");
        assert_eq!(first, second);
        let header = validate_entry_metadata_bundle(&first).expect("validate");
        assert_eq!(header.entry_record_count, 2);
        assert_eq!(header.binding_count, 2);
        assert_eq!(first.len(), 202);
        assert_eq!(u32::from_le_bytes(first[4..8].try_into().unwrap()), 202);
        assert_eq!(&first[200..202], &[9, 8]);
    }

    #[test]
    fn empty_member_bundle_uses_zero_offsets() {
        let bytes = build_entry_metadata_bundle(&[]).expect("build");
        assert_eq!(bytes.len(), EntryMetadataBundleHeaderV1::BYTE_LEN);
        let header = validate_entry_metadata_bundle(&bytes).expect("validate");
        assert_eq!(
            header,
            EntryMetadataBundleHeaderV1 {
                header_size: 32,
                total_size: 32,
                ..EntryMetadataBundleHeaderV1::default()
            }
        );
    }

    #[test]
    fn builder_rejects_reordered_entries_and_bindings() {
        let mut entries = vec![
            entry(1, ENTRY_VISIBILITY_PUBLIC),
            entry(0, ENTRY_VISIBILITY_PUBLIC),
        ];
        assert_eq!(
            build_entry_metadata_bundle(&entries),
            Err(EntryMetadataBuildError::InvalidInput(
                "entry IDs must be strictly ascending"
            ))
        );
        entries = vec![entry(0, ENTRY_VISIBILITY_PUBLIC)];
        entries[0].bindings[0].binding_id = 1;
        assert_eq!(
            build_entry_metadata_bundle(&entries),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding IDs must be dense from zero per entry"
            ))
        );
    }

    #[test]
    fn builder_accepts_binding_ids_dense_from_zero() {
        let mut value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        let mut second = value.bindings[0].clone();
        second.binding_id = 1;
        second.module_id = 17;
        value.bindings.push(second);
        build_entry_metadata_bundle(&[value]).expect("binding IDs 0,1 are canonical");
    }

    #[test]
    fn builder_rejects_zero_module_id() {
        let mut value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        value.bindings[0].module_id = 0;
        assert_eq!(
            build_entry_metadata_bundle(&[value]),
            Err(EntryMetadataBuildError::InvalidInput(
                "security binding module ID must be non-zero and valid"
            ))
        );
    }

    #[test]
    fn builder_rejects_duplicate_binding_id() {
        let mut value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        value.bindings.push(value.bindings[0].clone());
        assert_eq!(
            build_entry_metadata_bundle(&[value]),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding IDs must be dense from zero per entry"
            ))
        );
    }

    #[test]
    fn builder_rejects_binding_id_gap() {
        let mut value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        let mut second = value.bindings[0].clone();
        second.binding_id = 2;
        value.bindings.push(second);
        assert_eq!(
            build_entry_metadata_bundle(&[value]),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding IDs must be dense from zero per entry"
            ))
        );
    }

    #[test]
    fn builder_rejects_invalid_binding_id_sentinel() {
        let mut value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        value.bindings[0].binding_id = u32::MAX;
        assert_eq!(
            build_entry_metadata_bundle(&[value]),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding IDs must be dense from zero per entry"
            ))
        );
    }

    #[test]
    fn builder_rejects_invalid_visibility_and_hook_mask() {
        let mut value = entry(0, 99);
        assert!(matches!(
            build_entry_metadata_bundle(&[value.clone()]),
            Err(EntryMetadataBuildError::InvalidInput(
                "invalid entry visibility"
            ))
        ));
        value = entry(0, ENTRY_VISIBILITY_PUBLIC);
        value.bindings[0].hook_mask = 2;
        assert!(matches!(
            build_entry_metadata_bundle(&[value]),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding hook mask is not an entry hook mask"
            ))
        ));
    }

    #[test]
    fn validator_rejects_reordered_wire_records() {
        let entries = vec![
            entry(0, ENTRY_VISIBILITY_PUBLIC),
            entry(1, ENTRY_VISIBILITY_PUBLIC),
        ];
        let mut bytes = build_entry_metadata_bundle(&entries).expect("build");
        bytes[32..36].copy_from_slice(&2u32.to_le_bytes());
        bytes[80..84].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            validate_entry_metadata_bundle(&bytes),
            Err(EntryMetadataBuildError::InvalidInput(
                "entry IDs must be strictly ascending"
            ))
        );

        let mut bytes = build_entry_metadata_bundle(&entries).expect("build");
        // The second entry's binding starts after the first 24-byte binding.
        bytes[128 + 24..128 + 28].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            validate_entry_metadata_bundle(&bytes),
            Err(EntryMetadataBuildError::InvalidInput(
                "binding IDs must be dense from zero per entry"
            ))
        );
    }
}
