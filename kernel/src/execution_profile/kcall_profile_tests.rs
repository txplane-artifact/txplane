// SPDX-License-Identifier: MPL-2.0

//! Compare the KCALL Profile projection with full header decoding, including binding, the complete seal and bounds
//! checks. Run the native minikernel lib tests filtered to kcall_profile_tests with --test-threads=1. The existing
//! validator handles full admission.

use super::*;

type Projection = (u32, ProfileTableRefV1, ProfileTableRefV1);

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
    profile.kcall_table = ProfileTableRefV1::new(320, 4, KCallTableEntryV2::BYTE_LEN as u32);
    profile.function_abi_table = ProfileTableRefV1::new(512, 1, FunctionKCallAbiV1::BYTE_LEN as u32);
    for (index, byte) in profile.profile_seal_digest.iter_mut().enumerate() {
        *byte = (index * 7 + 3) as u8;
    }
    profile
}

/// Keep this oracle independent from the projection and its digest helper:
/// decode all original fields, then apply the previous hot-reader checks.
fn full_header_oracle(bytes: &[u8]) -> Option<Projection> {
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
    Some((profile.total_size, profile.kcall_table, profile.function_abi_table))
}

fn check(bytes: &[u8]) {
    assert_eq!(bound_kcall_header(bytes), full_header_oracle(bytes));
}

#[test]
fn kcall_projection_requires_the_complete_header_before_reading_selected_fields() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let bytes = profile.to_le_bytes();
    for length in 0..SelectedExecutionProfile::BYTE_LEN {
        assert!(bound_kcall_header(&bytes[..length]).is_none());
        check(&bytes[..length]);
    }
    assert_eq!(
        bound_kcall_header(&bytes),
        Some((profile.total_size, profile.kcall_table, profile.function_abi_table))
    );
    let mut padded = [0xa5; 1024];
    padded[..bytes.len()].copy_from_slice(&bytes);
    check(&padded);
}

#[test]
fn kcall_projection_matches_full_decoder_for_every_header_byte_mutation() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let bytes = profile.to_le_bytes();
    for offset in 0..bytes.len() {
        for mask in [1, 0x80, 0xff] {
            let mut mutated = bytes;
            mutated[offset] ^= mask;
            assert_eq!(
                bound_kcall_header(&mutated),
                full_header_oracle(&mutated),
                "header offset {offset}, mask {mask}"
            );
        }
    }
    // These fields are decoded but not semantically checked by bound_profile.
    // Admission owns their validation; a local projection must not pretend
    // that the previous hot path supplied an additional validation boundary.
    let irrelevant = SelectedExecutionProfile {
        flags: u32::MAX,
        reserved0: u32::MAX,
        reserved: [u32::MAX; 5],
        ..profile
    };
    assert_eq!(
        bound_kcall_header(&irrelevant.to_le_bytes()),
        bound_kcall_header(&bytes)
    );
}

#[test]
fn kcall_projection_preserves_header_identity_size_and_alignment_rejection() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    for (magic, version, header_size) in [
        (0, profile.version, profile.header_size),
        (profile.magic ^ 1, profile.version, profile.header_size),
        (profile.magic, 0, profile.header_size),
        (profile.magic, profile.version + 1, profile.header_size),
        (profile.magic, profile.version, 0),
        (profile.magic, profile.version, profile.header_size - 4),
        (profile.magic, profile.version, profile.header_size + 4),
    ] {
        let bytes = SelectedExecutionProfile {
            magic,
            version,
            header_size,
            ..profile
        }
        .to_le_bytes();
        assert!(bound_kcall_header(&bytes).is_none());
        check(&bytes);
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
        check(&bytes);
        let allowed = (EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&total_size)
            && total_size % 4 == 0;
        assert_eq!(bound_kcall_header(&bytes).is_some(), allowed);
    }
}

#[test]
fn kcall_projection_compares_every_byte_of_the_bound_seal() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    for index in 0..32 {
        let mut wrong = profile;
        wrong.profile_seal_digest[index] ^= 0x80;
        assert!(bound_kcall_header(&wrong.to_le_bytes()).is_none(), "seal byte {index}");
        check(&wrong.to_le_bytes());
    }
}

#[test]
fn kcall_projection_rechecks_binding_and_current_tables_after_rebinding() {
    let old = profile();
    let _binding = BindingFixture::new(old);
    assert!(bound_kcall_header(&old.to_le_bytes()).is_some());
    BINDING.with_mut(|binding| binding.published_version = 0);
    assert!(bound_kcall_header(&old.to_le_bytes()).is_none());
    check(&old.to_le_bytes());

    let mut new = old;
    new.kcall_table = ProfileTableRefV1::new(640, 2, KCallTableEntryV2::BYTE_LEN as u32);
    new.function_abi_table = ProfileTableRefV1::new(800, 2, FunctionKCallAbiV1::BYTE_LEN as u32);
    new.profile_seal_digest[31] ^= 1;
    store_profile_digest(new.profile_seal_digest);
    // Writing an identity alone does not publish a successful binding.
    assert!(bound_kcall_header(&new.to_le_bytes()).is_none());
    BINDING.with_mut(|binding| binding.published_version = SELECTED_PROFILE_VERSION as u8);
    assert!(bound_kcall_header(&old.to_le_bytes()).is_none());
    assert_eq!(
        bound_kcall_header(&new.to_le_bytes()),
        Some((new.total_size, new.kcall_table, new.function_abi_table))
    );
    check(&new.to_le_bytes());
    bind(old);
    assert!(bound_kcall_header(&new.to_le_bytes()).is_none());
    check(&old.to_le_bytes());
}

fn lookup(blob: &[u8], table: ProfileTableRefV1, call: u32) -> Option<KCallTableEntryV2> {
    #[cfg(not(feature = "kernel-release-v2"))]
    {
        find_kcall_row_linear(blob, table, call)
    }
    #[cfg(feature = "kernel-release-v2")]
    {
        find_kcall_row_binary(blob, table, call)
    }
}

#[test]
fn kcall_projection_preserves_selected_rows_function_abi_and_hook_count() {
    let profile = profile();
    let _binding = BindingFixture::new(profile);
    let rows = [
        KCallTableEntryV2 {
            kcall_id: 2,
            ..KCallTableEntryV2::default()
        },
        KCallTableEntryV2 {
            kcall_id: 4,
            provider_kind: 1,
            ..KCallTableEntryV2::default()
        },
        KCallTableEntryV2 {
            kcall_id: 8,
            handler_entry_offset: 64,
            function_abi_ref: 1,
            security_first: 2,
            security_count: 3,
            provider_kind: 2,
        },
        KCallTableEntryV2 {
            kcall_id: 12,
            security_count: 1,
            ..KCallTableEntryV2::default()
        },
    ];
    let abi = FunctionKCallAbiV1 {
        request_layout_ref: 3,
        result_layout_ref: 7,
        max_request_bytes: 80,
        max_result_bytes: 24,
        error_list_first: 4,
        error_list_count: 2,
    };
    let mut blob = [0u8; 1024];
    blob[..SelectedExecutionProfile::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    for (index, row) in rows.iter().enumerate() {
        let offset = profile.kcall_table.offset as usize + index * KCallTableEntryV2::BYTE_LEN;
        blob[offset..offset + KCallTableEntryV2::BYTE_LEN].copy_from_slice(&row.to_le_bytes());
    }
    let abi_offset = profile.function_abi_table.offset as usize;
    blob[abi_offset..abi_offset + FunctionKCallAbiV1::BYTE_LEN].copy_from_slice(&abi.to_le_bytes());
    let old = full_header_oracle(&blob).unwrap();
    let new = bound_kcall_header(&blob).unwrap();
    for call in [0, 1, 2, 3, 4, 7, 8, 9, 12, 13, u32::MAX] {
        let expected = lookup(&blob, old.1, call);
        let actual = lookup(&blob, new.1, call);
        assert_eq!(actual, expected);
        assert_eq!(actual, rows.iter().copied().find(|row| row.kcall_id == call));
        if let Some(row) = actual {
            assert_eq!(
                AdmittedKCallRequest::from_row(row).has_empty_hooks_for(call),
                row.security_count == 0
            );
            assert!(!AdmittedKCallRequest::from_row(row).has_empty_hooks_for(call + 1));
            assert_eq!(
                read_function_abi(&blob, new.2, row.function_abi_ref),
                read_function_abi(&blob, old.2, row.function_abi_ref)
            );
        }
    }
    assert_eq!(read_function_abi(&blob, new.2, 1), Some(abi));
    assert_eq!(read_function_abi(&blob, new.2, 0), None);
    assert_eq!(read_function_abi(&blob, new.2, 2), None);
}

#[test]
fn kcall_projection_keeps_existing_table_bounds_checks() {
    let base = profile();
    let _binding = BindingFixture::new(base);
    let mut blob = [0u8; 1024];
    for reference in [
        ProfileTableRefV1::empty(),
        ProfileTableRefV1::new(1020, 1, 24),
        ProfileTableRefV1::new(1024, 1, 24),
        ProfileTableRefV1::new(u32::MAX - 3, 1, 24),
    ] {
        let profile = SelectedExecutionProfile {
            kcall_table: reference,
            function_abi_table: reference,
            ..base
        };
        blob[..SelectedExecutionProfile::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
        let old = full_header_oracle(&blob).unwrap();
        let new = bound_kcall_header(&blob).unwrap();
        assert_eq!(lookup(&blob, old.1, 2), None);
        assert_eq!(lookup(&blob, new.1, 2), None);
        assert_eq!(read_function_abi(&blob, old.2, 1), None);
        assert_eq!(read_function_abi(&blob, new.2, 1), None);
    }
}
