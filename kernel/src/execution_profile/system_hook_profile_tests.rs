// SPDX-License-Identifier: MPL-2.0

//! Compare narrow system Hook Profile reads with full header decoding for binding, the complete seal, hook order,
//! modules and config references. Run native minikernel lib tests filtered to system_hook_profile_tests with
//! --test-threads=1. Raw input still requires full admission before this hot path.

use super::*;

struct BindingFixture(ProfileBindingState);

impl BindingFixture {
    fn new(profile: SelectedExecutionProfile) -> Self {
        let previous = BINDING.get();
        bind(profile);
        Self(previous)
    }
}

impl Drop for BindingFixture {
    fn drop(&mut self) {
        BINDING.set(self.0);
    }
}

fn bind(profile: SelectedExecutionProfile) {
    store_profile_digest(profile.profile_seal_digest);
    BINDING.with_mut(|binding| binding.published_version = SELECTED_PROFILE_VERSION as u8);
}

fn profile() -> SelectedExecutionProfile {
    let mut profile = SelectedExecutionProfile::empty(1024);
    profile.system_hook_table = ProfileTableRefV1::new(320, 3, SystemHookRuntimeEntryV1::BYTE_LEN as u32);
    profile.module_descriptor_table = ProfileTableRefV1::new(512, 2, KernelModuleDescriptorV1::BYTE_LEN as u32);
    profile.module_config_table = ProfileTableRefV1::new(640, 2, ModuleConfigRuntimeEntryV1::BYTE_LEN as u32);
    for (index, byte) in profile.profile_seal_digest.iter_mut().enumerate() {
        *byte = (index * 11 + 5) as u8;
    }
    profile
}

/// Independent oracle: retain the previous full decoder and header checks,
/// including every word of the frozen seal, rather than using the new reader.
fn full_header_oracle(bytes: &[u8]) -> Option<SelectedExecutionProfile> {
    let binding = BINDING.get();
    if binding.published_version == 0 {
        return None;
    }
    let profile = SelectedExecutionProfile::from_le_bytes(bytes)?;
    if profile.magic != SELECTED_PROFILE_MAGIC
        || profile.version != SELECTED_PROFILE_VERSION
        || profile.header_size != EXECUTION_PROFILE_HEADER_SIZE_U32
        || profile.total_size < EXECUTION_PROFILE_HEADER_SIZE_U32
        || profile.total_size > EXECUTION_PROFILE_MAX_BYTES_U32
        || profile.total_size % 4 != 0
    {
        return None;
    }
    for index in 0..8 {
        let offset = index * 4;
        if u32::from_le_bytes(profile.profile_seal_digest[offset..offset + 4].try_into().unwrap())
            != binding.digest[index]
        {
            return None;
        }
    }
    Some(profile)
}

fn check_header(bytes: &[u8]) {
    assert_eq!(
        bound_system_hook_header(bytes),
        full_header_oracle(bytes).map(|p| (p.total_size, p.system_hook_table)),
    );
}

fn old_binding(blob: &[u8], index: u32) -> Option<SystemHookBindingV1> {
    let profile = full_header_oracle(blob)?;
    if index >= profile.system_hook_table.count || index >= SYSTEM_HOOK_MAX_BINDINGS_V1 as u32 {
        return None;
    }
    let row = read_system_hook(blob, profile.system_hook_table, index)?;
    let descriptor = read_descriptor(blob, profile, row.module_descriptor_ref)?;
    let (config_ref, config_length) = resolve_config(blob, profile, row.module_config_ref)?;
    Some(SystemHookBindingV1 {
        event_kind: row.event_kind,
        binding_id: index.checked_add(1)?,
        module_id: descriptor.module_id,
        config_ref,
        config_length,
        reserved: 0,
    })
}

fn new_binding(blob: &[u8], index: u32) -> Option<SystemHookBindingV1> {
    let (_, table) = bound_system_hook_header(blob)?;
    read_bound_system_hook_binding(blob, blob, table, index)
}

fn blob() -> [u8; 1024] {
    let profile = profile();
    let mut blob = [0u8; 1024];
    blob[..SelectedExecutionProfile::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    for (index, row) in [
        SystemHookRuntimeEntryV1 {
            event_kind: 1,
            module_descriptor_ref: 1,
            module_config_ref: 0,
        },
        SystemHookRuntimeEntryV1 {
            event_kind: 1,
            module_descriptor_ref: 2,
            module_config_ref: 2,
        },
        SystemHookRuntimeEntryV1 {
            event_kind: 3,
            module_descriptor_ref: 1,
            module_config_ref: 1,
        },
    ]
    .iter()
    .enumerate()
    {
        let offset = table_row_offset(profile.system_hook_table, index as u32).unwrap();
        blob[offset..offset + SystemHookRuntimeEntryV1::BYTE_LEN].copy_from_slice(&row.to_le_bytes());
    }
    for (index, module_id) in [17, 29].into_iter().enumerate() {
        let descriptor = KernelModuleDescriptorV1 {
            module_id,
            ..KernelModuleDescriptorV1::default()
        };
        let offset = table_row_offset(profile.module_descriptor_table, index as u32).unwrap();
        blob[offset..offset + KernelModuleDescriptorV1::BYTE_LEN].copy_from_slice(&descriptor.to_le_bytes());
    }
    for (index, (offset, length)) in [(704, 12), (720, 16)].into_iter().enumerate() {
        let row = ModuleConfigRuntimeEntryV1 { offset, length };
        let start = table_row_offset(profile.module_config_table, index as u32).unwrap();
        blob[start..start + ModuleConfigRuntimeEntryV1::BYTE_LEN].copy_from_slice(&row.to_le_bytes());
    }
    blob
}

#[test]
fn system_hook_projection_requires_full_header_and_matches_each_byte_mutation() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let bytes = profile.to_le_bytes();
    for length in 0..SelectedExecutionProfile::BYTE_LEN {
        assert!(bound_system_hook_header(&bytes[..length]).is_none());
        check_header(&bytes[..length]);
    }
    assert_eq!(
        bound_system_hook_header(&bytes),
        Some((profile.total_size, profile.system_hook_table))
    );
    for offset in 0..bytes.len() {
        for mask in [1, 0x80, 0xff] {
            let mut changed = blob();
            changed[offset] ^= mask;
            check_header(&changed);
            for index in [0, 1, 2, 3, SYSTEM_HOOK_MAX_BINDINGS_V1 as u32, u32::MAX] {
                assert_eq!(
                    new_binding(&changed, index),
                    old_binding(&changed, index),
                    "header byte {offset}, mask {mask}, binding {index}"
                );
            }
        }
    }
}

#[test]
fn system_hook_projection_preserves_header_identity_size_and_alignment_checks() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    for changed in [
        SelectedExecutionProfile { magic: 0, ..profile },
        SelectedExecutionProfile {
            version: profile.version + 1,
            ..profile
        },
        SelectedExecutionProfile {
            header_size: 0,
            ..profile
        },
        SelectedExecutionProfile {
            header_size: profile.header_size - 4,
            ..profile
        },
        SelectedExecutionProfile {
            header_size: profile.header_size + 4,
            ..profile
        },
    ] {
        assert!(bound_system_hook_header(&changed.to_le_bytes()).is_none());
        check_header(&changed.to_le_bytes());
    }
    for total_size in [
        0,
        296,
        299,
        300,
        301,
        302,
        303,
        304,
        EXECUTION_PROFILE_MAX_BYTES_U32 - 1,
        EXECUTION_PROFILE_MAX_BYTES_U32,
        EXECUTION_PROFILE_MAX_BYTES_U32 + 4,
        u32::MAX,
    ] {
        let bytes = SelectedExecutionProfile { total_size, ..profile }.to_le_bytes();
        check_header(&bytes);
        assert_eq!(
            bound_system_hook_header(&bytes).is_some(),
            (EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&total_size)
                && total_size % 4 == 0
        );
    }
}

#[test]
fn system_hook_projection_checks_every_seal_byte_and_rebinding_lifetime() {
    let old = profile();
    let _binding = BindingFixture::new(old);
    for index in 0..32 {
        let mut wrong = old;
        wrong.profile_seal_digest[index] ^= 0x80;
        assert!(
            bound_system_hook_header(&wrong.to_le_bytes()).is_none(),
            "seal byte {index}"
        );
        check_header(&wrong.to_le_bytes());
    }
    BINDING.with_mut(|binding| binding.published_version = 0);
    assert!(bound_system_hook_header(&old.to_le_bytes()).is_none());
    let mut new = old;
    new.profile_seal_digest[31] ^= 1;
    new.system_hook_table = ProfileTableRefV1::new(768, 1, SystemHookRuntimeEntryV1::BYTE_LEN as u32);
    store_profile_digest(new.profile_seal_digest);
    assert!(bound_system_hook_header(&new.to_le_bytes()).is_none());
    bind(new);
    assert!(bound_system_hook_header(&old.to_le_bytes()).is_none());
    assert_eq!(
        bound_system_hook_header(&new.to_le_bytes()),
        Some((new.total_size, new.system_hook_table))
    );
    check_header(&new.to_le_bytes());
    bind(old);
    assert!(bound_system_hook_header(&new.to_le_bytes()).is_none());
}

#[test]
fn system_hook_projection_preserves_events_modules_and_optional_configs() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let blob = blob();
    let (_, table) = bound_system_hook_header(&blob).unwrap();
    for event in [0, 1, 2, 3, 4, u32::MAX] {
        assert_eq!(
            system_hook_table_has_event(&blob, table, event),
            event == 1 || event == 3
        );
    }
    let expected = [(1, 17, 0, 0), (1, 29, 720, 16), (3, 17, 704, 12)];
    for (index, (event_kind, module_id, config_ref, config_length)) in expected.into_iter().enumerate() {
        assert_eq!(
            new_binding(&blob, index as u32),
            Some(SystemHookBindingV1 {
                event_kind,
                binding_id: index as u32 + 1,
                module_id,
                config_ref,
                config_length,
                reserved: 0,
            })
        );
        assert_eq!(new_binding(&blob, index as u32), old_binding(&blob, index as u32));
    }
    for index in [3, SYSTEM_HOOK_MAX_BINDINGS_V1 as u32, u32::MAX] {
        assert_eq!(new_binding(&blob, index), None);
    }
    let empty = ProfileTableRefV1::empty();
    assert!(!system_hook_table_has_event(&blob, empty, 1));
    assert_eq!(read_bound_system_hook_binding(&blob, &blob, empty, 0), None);
}

#[test]
fn system_hook_projection_rejects_bad_module_and_config_references() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let row_offset = profile.system_hook_table.offset as usize;
    for (field_offset, reference) in [(4, 0u32), (4, 3), (4, u32::MAX), (8, 3), (8, u32::MAX)] {
        let mut blob = blob();
        blob[row_offset + field_offset..row_offset + field_offset + 4].copy_from_slice(&reference.to_le_bytes());
        assert_eq!(new_binding(&blob, 0), None);
        assert_eq!(new_binding(&blob, 0), old_binding(&blob, 0));
    }
}

#[test]
fn system_hook_projection_keeps_table_overflow_and_truncated_row_rejection() {
    let base = profile();
    let _binding = BindingFixture::new(base);
    for reference in [
        ProfileTableRefV1::new(1020, 1, 12),
        ProfileTableRefV1::new(1024, 1, 12),
        ProfileTableRefV1::new(u32::MAX - 3, 1, 12),
    ] {
        let mut blob = blob();
        let profile = SelectedExecutionProfile {
            system_hook_table: reference,
            ..base
        };
        blob[..SelectedExecutionProfile::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
        assert_eq!(new_binding(&blob, 0), None);
        assert_eq!(new_binding(&blob, 0), old_binding(&blob, 0));
        assert!(!system_hook_table_has_event(&blob, reference, 1));
    }
    let bytes = blob();
    // With an admitted identity, a truncated backing must not turn a partial
    // descriptor/config record into a successful binding.
    for length in SelectedExecutionProfile::BYTE_LEN..bytes.len() {
        for index in 0..3 {
            assert_eq!(
                new_binding(&bytes[..length], index),
                old_binding(&bytes[..length], index),
                "blob length {length}, binding {index}"
            );
        }
    }
    let oversized = ProfileTableRefV1::new(base.system_hook_table.offset, u32::MAX, u32::MAX);
    assert_eq!(read_bound_system_hook_binding(&bytes, &bytes, oversized, 2), None);
    assert_eq!(
        read_bound_system_hook_binding(&bytes, &bytes, oversized, SYSTEM_HOOK_MAX_BINDINGS_V1 as u32),
        None
    );
}
