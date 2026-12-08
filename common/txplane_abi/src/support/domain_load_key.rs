//! Canonical stable identity for a frozen Suite 4 domain load plan.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::suite::stable_v1::domain_image::{DOMAIN_LAYOUT_VERSION_V1, DomainLayoutV1};
use crate::suite::stable_v1::trust_group::{
    LinkBindingV1, MemberGroupExportV1, MemberRuntimeV1, domain_end_offset, link_span,
    member_placement, validate_group_exports, validate_link_bindings, validate_load_member_set,
};

pub const DOMAIN_LOAD_KEY_MAGIC: [u8; 4] = *b"DLDK";
pub const DOMAIN_LOAD_KEY_SCHEMA_V1: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct DomainLoadKey([u8; 32]);

impl DomainLoadKey {
    pub const BYTE_LEN: usize = 32;

    pub const fn from_bytes(bytes: [u8; Self::BYTE_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; Self::BYTE_LEN] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainLoadKeyError {
    EmptyMembers,
    InvalidIdentity,
    NonCanonicalMembers,
    NonCanonicalExports,
    NonCanonicalLoadMemberSet,
    NonCanonicalBindings,
    LoadMemberSetNotClosed,
    InvalidLayout,
    InvalidRuntime,
    InvalidPlacement,
    InvalidSpan,
    LengthOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalAddressProfileV1 {
    pub version: u32,
    pub user_arena_base: u32,
    pub slot_span: u32,
    pub object_arena_base: u32,
    pub kernel_base: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalDomainLoadMemberV1 {
    pub member_index: u32,
    pub package_id: u64,
    pub unit_index: u32,
    pub contract_artifact_id: u64,
    pub code_artifact_id: u64,
    pub domain_image_hash: [u8; 32],
    pub layout: DomainLayoutV1,
    pub runtime_data_offset: u32,
    pub group_import_count: u32,
    pub group_exports: Vec<MemberGroupExportV1>,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalDomainLoadPlanV1 {
    pub suite_id: u32,
    pub address_profile: CanonicalAddressProfileV1,
    pub domain_image_abi_version: u16,
    pub memory_abi_version: u16,
    pub trust_group_abi_version: u16,
    pub domain_binding_id: u64,
    pub members: Vec<CanonicalDomainLoadMemberV1>,
    pub load_member_set: Vec<u32>,
    pub link_bindings: Vec<LinkBindingV1>,
    pub link_span: u32,
    pub domain_span: u32,
}

fn count(value: usize) -> Result<u32, DomainLoadKeyError> {
    u32::try_from(value).map_err(|_| DomainLoadKeyError::LengthOverflow)
}

fn put_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn validate_plan(plan: &CanonicalDomainLoadPlanV1) -> Result<(), DomainLoadKeyError> {
    if plan.members.is_empty() {
        return Err(DomainLoadKeyError::EmptyMembers);
    }
    if plan.suite_id == 0
        || plan.address_profile.version == 0
        || plan.address_profile.slot_span == 0
        || plan.domain_image_abi_version == 0
        || plan.memory_abi_version == 0
        || plan.trust_group_abi_version == 0
        || plan.domain_binding_id == 0
    {
        return Err(DomainLoadKeyError::InvalidIdentity);
    }

    let import_counts = plan
        .members
        .iter()
        .map(|member| member.group_import_count)
        .collect::<Vec<_>>();
    let layouts = plan
        .members
        .iter()
        .map(|member| member.layout)
        .collect::<Vec<_>>();
    for (index, member) in plan.members.iter().enumerate() {
        if usize::try_from(member.member_index).ok() != Some(index) {
            return Err(DomainLoadKeyError::NonCanonicalMembers);
        }
        if member.package_id == 0
            || member.contract_artifact_id == 0
            || member.code_artifact_id == 0
            || member.domain_image_hash == [0; 32]
        {
            return Err(DomainLoadKeyError::InvalidIdentity);
        }
        if member.layout.version != DOMAIN_LAYOUT_VERSION_V1
            || member.layout.slot_footprint() == u32::MAX
        {
            return Err(DomainLoadKeyError::InvalidLayout);
        }
        validate_group_exports(&member.group_exports, member.layout.code_size)
            .map_err(|_| DomainLoadKeyError::NonCanonicalExports)?;
        let runtime_end = member
            .runtime_data_offset
            .checked_add(MemberRuntimeV1::BYTE_LEN as u32)
            .ok_or(DomainLoadKeyError::InvalidRuntime)?;
        let regions = crate::suite::stable_v1::layout::canonical_slot_regions(
            0,
            member.layout.slot_footprint(),
            &crate::suite::stable_v1::layout::LayoutSizesV1 {
                code_size: member.layout.code_size,
                rodata_size: member.layout.rodata_size,
                data_size: member.layout.data_size,
                heap_size: member.layout.heap_size,
                stack_size: member.layout.stack_size,
            },
        )
        .map_err(|_| DomainLoadKeyError::InvalidLayout)?;
        if member.runtime_data_offset % 4 != 0
            || member.runtime_data_offset < regions.data.base
            || runtime_end > regions.data.end
        {
            return Err(DomainLoadKeyError::InvalidRuntime);
        }
        let placement = member_placement(
            &import_counts,
            &layouts,
            plan.address_profile.slot_span,
            member.member_index,
        )
        .map_err(|_| DomainLoadKeyError::InvalidPlacement)?;
        if placement.member_base_offset != member.member_base_offset
            || placement.initial_sp_offset != member.initial_sp_offset
        {
            return Err(DomainLoadKeyError::InvalidPlacement);
        }
        count(member.group_exports.len())?;
    }

    if plan.load_member_set.is_empty()
        || plan
            .load_member_set
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(DomainLoadKeyError::NonCanonicalLoadMemberSet);
    }
    let mut loaded = alloc::vec![false; plan.members.len()];
    for member_index in &plan.load_member_set {
        let selected = loaded
            .get_mut(*member_index as usize)
            .ok_or(DomainLoadKeyError::NonCanonicalLoadMemberSet)?;
        *selected = true;
    }
    validate_link_bindings(&import_counts, &plan.link_bindings)
        .map_err(|_| DomainLoadKeyError::NonCanonicalBindings)?;
    for binding in &plan.link_bindings {
        let callee = plan
            .members
            .get(binding.callee_member_index as usize)
            .ok_or(DomainLoadKeyError::NonCanonicalBindings)?;
        if callee
            .group_exports
            .binary_search_by_key(&binding.group_export_id, |export| export.group_export_id)
            .is_err()
        {
            return Err(DomainLoadKeyError::NonCanonicalBindings);
        }
    }
    validate_load_member_set(&import_counts, &loaded, &plan.link_bindings)
        .map_err(|_| DomainLoadKeyError::LoadMemberSetNotClosed)?;

    let expected_link_span =
        link_span(&import_counts).map_err(|_| DomainLoadKeyError::InvalidSpan)?;
    let expected_domain_span =
        domain_end_offset(&import_counts, &layouts, plan.address_profile.slot_span)
            .map_err(|_| DomainLoadKeyError::InvalidSpan)?;
    if plan.link_span != expected_link_span || plan.domain_span != expected_domain_span {
        return Err(DomainLoadKeyError::InvalidSpan);
    }

    count(plan.members.len())?;
    count(plan.load_member_set.len())?;
    count(plan.link_bindings.len())?;
    Ok(())
}

pub fn canonical_plan_bytes_v1(
    plan: &CanonicalDomainLoadPlanV1,
) -> Result<Vec<u8>, DomainLoadKeyError> {
    validate_plan(plan)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DOMAIN_LOAD_KEY_MAGIC);
    put_u16(&mut bytes, DOMAIN_LOAD_KEY_SCHEMA_V1);
    put_u32(&mut bytes, plan.suite_id);
    for value in [
        plan.address_profile.version,
        plan.address_profile.user_arena_base,
        plan.address_profile.slot_span,
        plan.address_profile.object_arena_base,
        plan.address_profile.kernel_base,
    ] {
        put_u32(&mut bytes, value);
    }
    put_u16(&mut bytes, plan.domain_image_abi_version);
    put_u16(&mut bytes, plan.memory_abi_version);
    put_u16(&mut bytes, plan.trust_group_abi_version);
    put_u64(&mut bytes, plan.domain_binding_id);
    put_u32(&mut bytes, count(plan.members.len())?);
    for member in &plan.members {
        put_u32(&mut bytes, member.member_index);
        put_u64(&mut bytes, member.package_id);
        put_u32(&mut bytes, member.unit_index);
        put_u64(&mut bytes, member.contract_artifact_id);
        put_u64(&mut bytes, member.code_artifact_id);
        bytes.extend_from_slice(&member.domain_image_hash);
        bytes.extend_from_slice(&member.layout.to_le_bytes());
        put_u32(&mut bytes, member.runtime_data_offset);
        put_u32(&mut bytes, member.group_import_count);
        put_u32(&mut bytes, count(member.group_exports.len())?);
        for export in &member.group_exports {
            bytes.extend_from_slice(&export.to_le_bytes());
        }
        put_u32(&mut bytes, member.member_base_offset);
        put_u32(&mut bytes, member.initial_sp_offset);
    }
    put_u32(&mut bytes, count(plan.load_member_set.len())?);
    for member_index in &plan.load_member_set {
        put_u32(&mut bytes, *member_index);
    }
    put_u32(&mut bytes, count(plan.link_bindings.len())?);
    for binding in &plan.link_bindings {
        bytes.extend_from_slice(&binding.to_le_bytes());
    }
    put_u32(&mut bytes, plan.link_span);
    put_u32(&mut bytes, plan.domain_span);
    Ok(bytes)
}

pub fn domain_load_key_v1(
    plan: &CanonicalDomainLoadPlanV1,
) -> Result<DomainLoadKey, DomainLoadKeyError> {
    let digest: [u8; 32] = Sha256::digest(canonical_plan_bytes_v1(plan)?).into();
    Ok(DomainLoadKey::from_bytes(digest))
}
