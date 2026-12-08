//! Stable domain-load identity, registry and production member-directory model.
use std::collections::BTreeMap;

use txplane_abi::suite::stable_v1::domain_image::DomainLayoutV1;
use txplane_abi::suite::stable_v1::layout::{LayoutSizesV1, canonical_slot_regions};
use txplane_abi::suite::stable_v1::trust_group::MemberRuntimeV1;
use txplane_abi::support::domain_load_key::{
    CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1, DomainLoadKey, domain_load_key_v1,
};

use super::memory_view::MEMORY_PAGE_SIZE;

pub use txplane_abi::support::domain_load_key::{DOMAIN_LOAD_KEY_MAGIC, DOMAIN_LOAD_KEY_SCHEMA_V1};

/// Stable identity of one host backing within a backing-store lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct BackingId(pub u64);

/// Stable index of a member within one frozen domain load plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct MemberIndex(pub u32);

/// Lifecycle state of one allowed member within a backing's active view.
///
/// AD-6 entry-priority states:
/// - `Declared`         — allowed but not yet materialized; no pages/PTE/Runtime.
/// - `Materializing`    — transient activation boot state; never guest-visible.
/// - `Materialized`     — active execution target; pages + PTE + Runtime + links.
/// - `DormantResident`  — resident backing was retired with this member materialized,
///                        but this transaction's entry is elsewhere; pages retained,
///                        not mapped.
/// - `DormantEvicted`   — member was materialized in a prior backing now evicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    Declared,
    Materializing,
    Materialized,
    DormantResident,
    DormantEvicted,
}

impl MemberState {
    #[must_use]
    pub const fn materializing() -> Self {
        MemberState::Materializing
    }

    #[must_use]
    pub const fn declared() -> Self {
        MemberState::Declared
    }

    #[must_use]
    pub const fn materialized() -> Self {
        MemberState::Materialized
    }

    #[must_use]
    pub const fn dormant_resident() -> Self {
        MemberState::DormantResident
    }

    #[must_use]
    pub const fn dormant_evicted() -> Self {
        MemberState::DormantEvicted
    }

    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, MemberState::Materialized)
    }

    #[must_use]
    pub const fn is_dormant(self) -> bool {
        matches!(
            self,
            MemberState::DormantResident | MemberState::DormantEvicted
        )
    }
}

impl Default for MemberState {
    fn default() -> Self {
        Self::declared()
    }
}

/// Authoritative member-state transitions. The closed table is:
///
/// Declared        -> Materializing       (BeginMaterialize)
/// Materializing   -> Materialized        (CommitMaterialize)
/// Materialized    -> DormantResident     (RetireToResident)
/// DormantResident -> Materialized        (RestoreResident)
/// DormantEvicted  -> Materializing       (ColdActivate)
///
/// Any other combination fails closed with `MemberStateError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStateTransition {
    BeginMaterialize,
    CommitMaterialize,
    RetireToResident,
    RestoreResident,
    ColdActivate,
}

impl MemberStateTransition {
    pub fn apply(self, current: MemberState) -> Result<MemberState, MemberStateError> {
        match (current, self) {
            (MemberState::Declared, MemberStateTransition::BeginMaterialize) => {
                Ok(MemberState::Materializing)
            }
            (MemberState::Materializing, MemberStateTransition::CommitMaterialize) => {
                Ok(MemberState::Materialized)
            }
            (MemberState::Materialized, MemberStateTransition::RetireToResident) => {
                Ok(MemberState::DormantResident)
            }
            (MemberState::DormantResident, MemberStateTransition::RestoreResident) => {
                Ok(MemberState::Materialized)
            }
            (MemberState::DormantEvicted, MemberStateTransition::ColdActivate) => {
                Ok(MemberState::Materializing)
            }
            _ => Err(MemberStateError::InvalidTransition {
                current,
                transition: self,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStateError {
    InvalidTransition {
        current: MemberState,
        transition: MemberStateTransition,
    },
}

/// Exclusive owner of one slot-private backend page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivatePageOwner {
    pub backing_id: BackingId,
    pub member_index: MemberIndex,
}

/// Semantic class of a page in the canonical member directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberPageClass {
    Code,
    Rodata,
    Data,
    Bss,
    Heap,
    Stack,
    Runtime,
    Temporary,
    SharedZero,
    SharedObject,
}

impl MemberPageClass {
    /// Whether writes to this class belong to a slot-private dirty set.
    pub const fn is_slot_private(self) -> bool {
        matches!(
            self,
            Self::Data | Self::Bss | Self::Heap | Self::Stack | Self::Runtime | Self::Temporary
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageResetBaseV1 {
    TemplatePage {
        artifact_digest: [u8; 32],
        artifact_page_index: u32,
        initialized_len: u32,
    },
    ZeroPage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTemplatePageV1<'a> {
    pub artifact_digest: [u8; 32],
    pub artifact_page_index: u32,
    pub initialized: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationPatchV1 {
    Base32 { offset: u32, addend: i32 },
}

impl RelocationPatchV1 {
    const fn range(self) -> (u32, u32) {
        match self {
            Self::Base32 { offset, .. } => (offset, offset.saturating_add(4)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePatchV1 {
    SlotRelativeWord {
        offset: u32,
        member_base_offset: u32,
        value_offset: u32,
    },
    ConstantWord {
        offset: u32,
        value: u32,
    },
    MemberRuntime {
        offset: u32,
        value: MemberRuntimeV1,
    },
    MemberRuntimeRelative {
        offset: u32,
        member_base_offset: u32,
        group_link_offset: u32,
        first_link: u32,
        saved_sp_offset: u32,
    },
}

impl RuntimePatchV1 {
    const fn range(self) -> (u32, u32) {
        match self {
            Self::SlotRelativeWord { offset, .. } | Self::ConstantWord { offset, .. } => {
                (offset, offset.saturating_add(4))
            }
            Self::MemberRuntime { offset, .. } | Self::MemberRuntimeRelative { offset, .. } => (
                offset,
                offset.saturating_add(MemberRuntimeV1::BYTE_LEN as u32),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageResetRecipeV1 {
    pub base: PageResetBaseV1,
    pub relocations: Vec<RelocationPatchV1>,
    pub runtime_patches: Vec<RuntimePatchV1>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainLoadError {
    #[error("invalid or duplicate transaction-local domain load handle")]
    InvalidHandle,
    #[error("claimed DomainLoadKey does not match canonical DLDK/v1 bytes")]
    KeyMismatch,
    #[error("canonical domain load plan is invalid")]
    InvalidCanonicalPlan,
    #[error("artifact projection does not match the frozen member directory")]
    ArtifactMismatch,
    #[error("member directory layout is invalid or overlapping")]
    InvalidDirectory,
    #[error("entry member cursor is outside LoadMemberSet")]
    InvalidEntryMember,
    #[error("page reset recipe is invalid")]
    InvalidResetRecipe,
}

impl PageResetRecipeV1 {
    pub fn validate(&self) -> Result<(), DomainLoadError> {
        if let PageResetBaseV1::TemplatePage {
            artifact_digest,
            initialized_len,
            ..
        } = &self.base
            && (*artifact_digest == [0; 32] || *initialized_len > MEMORY_PAGE_SIZE)
        {
            return Err(DomainLoadError::InvalidResetRecipe);
        }
        let mut previous_end = 0;
        for patch in &self.relocations {
            let (start, end) = patch.range();
            if start % 4 != 0 || end > MEMORY_PAGE_SIZE || start < previous_end || end <= start {
                return Err(DomainLoadError::InvalidResetRecipe);
            }
            previous_end = end;
        }
        previous_end = 0;
        for patch in &self.runtime_patches {
            let (start, end) = patch.range();
            if start % 4 != 0 || end > MEMORY_PAGE_SIZE || start < previous_end || end <= start {
                return Err(DomainLoadError::InvalidResetRecipe);
            }
            previous_end = end;
        }
        for relocation in &self.relocations {
            let (left_start, left_end) = relocation.range();
            if self.runtime_patches.iter().any(|runtime| {
                let (right_start, right_end) = runtime.range();
                left_start < right_end && right_start < left_end
            }) {
                return Err(DomainLoadError::InvalidResetRecipe);
            }
        }
        Ok(())
    }

    pub fn apply_to_page(
        &self,
        page: &mut [u8; MEMORY_PAGE_SIZE as usize],
        member_base: u32,
        template: Option<VerifiedTemplatePageV1<'_>>,
    ) -> Result<(), DomainLoadError> {
        self.validate()?;
        let mut rebuilt = [0u8; MEMORY_PAGE_SIZE as usize];
        match (&self.base, template) {
            (
                PageResetBaseV1::TemplatePage {
                    artifact_digest,
                    artifact_page_index,
                    initialized_len,
                },
                Some(source),
            ) if source.artifact_digest == *artifact_digest
                && source.artifact_page_index == *artifact_page_index
                && source.initialized.len() == *initialized_len as usize =>
            {
                rebuilt[..source.initialized.len()].copy_from_slice(source.initialized);
            }
            (PageResetBaseV1::ZeroPage, None) => {}
            _ => return Err(DomainLoadError::InvalidResetRecipe),
        }
        for patch in &self.relocations {
            match *patch {
                RelocationPatchV1::Base32 { offset, addend } => {
                    let value = member_base.wrapping_add_signed(addend);
                    let start = offset as usize;
                    rebuilt[start..start + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
        }
        for patch in &self.runtime_patches {
            match *patch {
                RuntimePatchV1::SlotRelativeWord {
                    offset,
                    member_base_offset,
                    value_offset,
                } => {
                    let value = member_base
                        .checked_sub(member_base_offset)
                        .and_then(|base| base.checked_add(value_offset))
                        .ok_or(DomainLoadError::InvalidResetRecipe)?;
                    rebuilt[offset as usize..offset as usize + 4]
                        .copy_from_slice(&value.to_le_bytes());
                }
                RuntimePatchV1::ConstantWord { offset, value } => {
                    rebuilt[offset as usize..offset as usize + 4]
                        .copy_from_slice(&value.to_le_bytes());
                }
                RuntimePatchV1::MemberRuntime { offset, value } => {
                    let start = offset as usize;
                    rebuilt[start..start + MemberRuntimeV1::BYTE_LEN]
                        .copy_from_slice(&value.to_le_bytes());
                }
                RuntimePatchV1::MemberRuntimeRelative {
                    offset,
                    member_base_offset,
                    group_link_offset,
                    first_link,
                    saved_sp_offset,
                } => {
                    let slot_base = member_base
                        .checked_sub(member_base_offset)
                        .ok_or(DomainLoadError::InvalidResetRecipe)?;
                    let value = MemberRuntimeV1 {
                        group_link_base: slot_base
                            .checked_add(group_link_offset)
                            .ok_or(DomainLoadError::InvalidResetRecipe)?,
                        first_link,
                        saved_sp: slot_base
                            .checked_add(saved_sp_offset)
                            .ok_or(DomainLoadError::InvalidResetRecipe)?,
                    };
                    let start = offset as usize;
                    rebuilt[start..start + MemberRuntimeV1::BYTE_LEN]
                        .copy_from_slice(&value.to_le_bytes());
                }
            }
        }
        *page = rebuilt;
        Ok(())
    }
}

/// Stable member-relative projection. It contains no backing or page instance identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPageBlueprint {
    pub member_page_offset: u32,
    pub class: MemberPageClass,
    pub reset: Option<PageResetRecipeV1>,
}

/// Runtime instance fields are bound only when a blueprint is materialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPageInstance {
    pub owner: Option<PrivatePageOwner>,
    pub guest_va: u32,
    pub backend_page: u32,
}

/// Production directory entry for one allowed member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberDirectoryEntry {
    pub member_index: MemberIndex,
    pub package_id: u64,
    pub unit_index: u32,
    pub contract_artifact_id: u64,
    pub code_artifact_id: u64,
    pub artifact_digest: [u8; 32],
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
    pub runtime_data_offset: u32,
    pub first_link: u32,
    pub link_count: u32,
    /// Lifecycle state of this member within the current view. Guest-visible
    /// authority is `Materialized` only; all other states must not have slot-
    /// private pages, user PTEs or executable runtime projections.
    pub state: MemberState,
    pub pages: Vec<MemberPageBlueprint>,
}

pub type MemberDirectoryBlueprint = MemberDirectory;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberDirectory {
    pub members: Vec<MemberDirectoryEntry>,
    pub link_span: u32,
    pub domain_span: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifactProjectionV1 {
    pub member_index: u32,
    pub package_id: u64,
    pub unit_index: u32,
    pub contract_artifact_id: u64,
    pub code_artifact_id: u64,
    pub image_hash: [u8; 32],
    pub layout: DomainLayoutV1,
    pub data_template_len: u32,
    pub relocations: Vec<RelocationPatchV1>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLoadRegistrationV1 {
    pub domain_id: u32,
    pub domain_load_handle: u32,
    pub claimed_key: [u8; 32],
    pub artifacts: Vec<VerifiedArtifactProjectionV1>,
    pub canonical_plan: CanonicalDomainLoadPlanV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDomainLoad {
    domain_id: u32,
    key: DomainLoadKey,
    canonical_plan: CanonicalDomainLoadPlanV1,
    directory: MemberDirectoryBlueprint,
}

impl RegisteredDomainLoad {
    pub const fn domain_id(&self) -> u32 {
        self.domain_id
    }

    pub const fn key(&self) -> DomainLoadKey {
        self.key
    }

    pub fn canonical_plan(&self) -> &CanonicalDomainLoadPlanV1 {
        &self.canonical_plan
    }

    pub fn directory(&self) -> &MemberDirectoryBlueprint {
        &self.directory
    }

    pub fn validate_entry_member(&self, member_index: u32) -> Result<MemberIndex, DomainLoadError> {
        self.canonical_plan
            .load_member_set
            .binary_search(&member_index)
            .map(|_| MemberIndex(member_index))
            .map_err(|_| DomainLoadError::InvalidEntryMember)
    }
}

#[derive(Debug, Default, Clone)]
pub struct DomainLoadRegistry {
    entries: BTreeMap<u32, RegisteredDomainLoad>,
}

impl DomainLoadRegistry {
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn register(
        &mut self,
        registration: DomainLoadRegistrationV1,
    ) -> Result<&RegisteredDomainLoad, DomainLoadError> {
        let directory =
            build_member_directory(&registration.canonical_plan, &registration.artifacts)?;
        if registration.domain_load_handle == 0
            || self.entries.contains_key(&registration.domain_load_handle)
        {
            return Err(DomainLoadError::InvalidHandle);
        }
        let key = domain_load_key_v1(&registration.canonical_plan)
            .map_err(|_| DomainLoadError::InvalidCanonicalPlan)?;
        if key.to_bytes() != registration.claimed_key {
            return Err(DomainLoadError::KeyMismatch);
        }
        if registration.artifacts.len() != registration.canonical_plan.load_member_set.len()
            || registration
                .artifacts
                .iter()
                .zip(&registration.canonical_plan.load_member_set)
                .any(|(artifact, member_index)| {
                    registration
                        .canonical_plan
                        .members
                        .get(*member_index as usize)
                        .is_none_or(|member| !artifact_matches(artifact, member))
                })
        {
            return Err(DomainLoadError::ArtifactMismatch);
        }
        validate_directory(
            &directory,
            &registration.canonical_plan,
            &registration.artifacts,
        )?;
        let handle = registration.domain_load_handle;
        self.entries.insert(
            handle,
            RegisteredDomainLoad {
                domain_id: registration.domain_id,
                key,
                canonical_plan: registration.canonical_plan,
                directory,
            },
        );
        Ok(self.entries.get(&handle).expect("entry was just inserted"))
    }

    pub fn resolve(&self, domain_load_handle: u32) -> Option<&RegisteredDomainLoad> {
        self.entries.get(&domain_load_handle)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn artifact_matches(
    artifact: &VerifiedArtifactProjectionV1,
    member: &CanonicalDomainLoadMemberV1,
) -> bool {
    artifact.member_index == member.member_index
        && artifact.package_id == member.package_id
        && artifact.unit_index == member.unit_index
        && artifact.contract_artifact_id == member.contract_artifact_id
        && artifact.code_artifact_id == member.code_artifact_id
        && artifact.image_hash == member.domain_image_hash
        && artifact.layout == member.layout
        && artifact.data_template_len <= member.layout.data_size
}

pub(crate) fn build_member_directory(
    plan: &CanonicalDomainLoadPlanV1,
    artifacts: &[VerifiedArtifactProjectionV1],
) -> Result<MemberDirectoryBlueprint, DomainLoadError> {
    if artifacts.len() != plan.load_member_set.len() {
        return Err(DomainLoadError::ArtifactMismatch);
    }
    let mut members = Vec::with_capacity(plan.load_member_set.len());
    for (&member_index, artifact) in plan.load_member_set.iter().zip(artifacts) {
        let member = plan
            .members
            .get(member_index as usize)
            .ok_or(DomainLoadError::InvalidDirectory)?;
        if !artifact_matches(artifact, member) {
            return Err(DomainLoadError::ArtifactMismatch);
        }
        let first_link = plan.members[..member_index as usize]
            .iter()
            .try_fold(0u32, |sum, previous| {
                sum.checked_add(previous.group_import_count)
            })
            .ok_or(DomainLoadError::InvalidDirectory)?;
        let regions = canonical_slot_regions(
            0,
            member.layout.slot_footprint(),
            &LayoutSizesV1 {
                code_size: member.layout.code_size,
                rodata_size: member.layout.rodata_size,
                data_size: member.layout.data_size,
                heap_size: member.layout.heap_size,
                stack_size: member.layout.stack_size,
            },
        )
        .map_err(|_| DomainLoadError::InvalidDirectory)?;
        let mut pages = Vec::new();
        append_pages(
            &mut pages,
            regions.code.base,
            regions.code.end,
            MemberPageClass::Code,
            None,
        )?;
        append_pages(
            &mut pages,
            regions.rodata.base,
            regions.rodata.end,
            MemberPageClass::Rodata,
            None,
        )?;
        append_data_pages(
            &mut pages,
            regions.data.base,
            regions.data.end,
            artifact.image_hash,
            artifact.data_template_len,
        )?;
        append_private_pages(
            &mut pages,
            regions.heap.base,
            regions.heap.end,
            MemberPageClass::Heap,
        )?;
        append_private_pages(
            &mut pages,
            regions.stack.base,
            regions.stack.end,
            MemberPageClass::Stack,
        )?;
        let link_count = member.group_import_count;
        let runtime_end = member
            .runtime_data_offset
            .checked_add(MemberRuntimeV1::BYTE_LEN as u32)
            .ok_or(DomainLoadError::InvalidDirectory)?;
        if member.runtime_data_offset < regions.data.base || runtime_end > regions.data.end {
            return Err(DomainLoadError::InvalidDirectory);
        }
        append_runtime_patches(
            &mut pages,
            member.runtime_data_offset,
            member.member_base_offset,
            first_link,
            member.initial_sp_offset,
        )?;
        for relocation in &artifact.relocations {
            let RelocationPatchV1::Base32 { offset, addend } = *relocation;
            let relocation_end = offset
                .checked_add(4)
                .ok_or(DomainLoadError::InvalidDirectory)?;
            if offset % 4 != 0 || relocation_end > member.layout.data_size {
                return Err(DomainLoadError::InvalidDirectory);
            }
            let member_offset = regions
                .data
                .base
                .checked_add(offset)
                .ok_or(DomainLoadError::InvalidDirectory)?;
            let page_offset = member_offset & !(MEMORY_PAGE_SIZE - 1);
            // Canonical regions are appended in strictly increasing page order.
            // Large members can have thousands of relocations: do not scan all
            // preceding code/rodata pages again for every data word.
            let page_index = pages
                .binary_search_by_key(&page_offset, |page| page.member_page_offset)
                .map_err(|_| DomainLoadError::InvalidDirectory)?;
            let page = &mut pages[page_index];
            if !page.class.is_slot_private() {
                return Err(DomainLoadError::InvalidDirectory);
            }
            page.reset
                .as_mut()
                .ok_or(DomainLoadError::InvalidDirectory)?
                .relocations
                .push(RelocationPatchV1::Base32 {
                    offset: member_offset - page_offset,
                    addend,
                });
        }
        for page in &pages {
            if let Some(recipe) = &page.reset {
                recipe.validate()?;
            }
        }
        members.push(MemberDirectoryEntry {
            member_index: MemberIndex(member.member_index),
            package_id: member.package_id,
            unit_index: member.unit_index,
            contract_artifact_id: member.contract_artifact_id,
            code_artifact_id: member.code_artifact_id,
            artifact_digest: member.domain_image_hash,
            member_base_offset: member.member_base_offset,
            initial_sp_offset: member.initial_sp_offset,
            runtime_data_offset: member.runtime_data_offset,
            first_link,
            link_count,
            state: MemberState::declared(),
            pages,
        });
    }
    Ok(MemberDirectory {
        members,
        link_span: plan.link_span,
        domain_span: plan.domain_span,
    })
}

/// MemberRuntimeV1 is word-aligned, not page-aligned. Keep each reset patch
/// inside its owning page while reconstructing the same three ABI words.
fn append_runtime_patches(
    pages: &mut [MemberPageBlueprint],
    runtime_offset: u32,
    member_base_offset: u32,
    first_link: u32,
    saved_sp_offset: u32,
) -> Result<(), DomainLoadError> {
    if runtime_offset % 4 != 0 {
        return Err(DomainLoadError::InvalidDirectory);
    }
    for word in 0..3 {
        let address = runtime_offset
            .checked_add(word * 4)
            .ok_or(DomainLoadError::InvalidDirectory)?;
        let page_offset = address & !(MEMORY_PAGE_SIZE - 1);
        let page = pages
            .iter_mut()
            .find(|page| page.member_page_offset == page_offset && page.class.is_slot_private())
            .ok_or(DomainLoadError::InvalidDirectory)?;
        let offset = address - page_offset;
        let patch = match word {
            0 => RuntimePatchV1::SlotRelativeWord {
                offset,
                member_base_offset,
                value_offset: txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET,
            },
            1 => RuntimePatchV1::ConstantWord {
                offset,
                value: first_link,
            },
            _ => RuntimePatchV1::SlotRelativeWord {
                offset,
                member_base_offset,
                value_offset: saved_sp_offset,
            },
        };
        page.reset
            .as_mut()
            .ok_or(DomainLoadError::InvalidDirectory)?
            .runtime_patches
            .push(patch);
    }
    Ok(())
}

fn append_pages(
    pages: &mut Vec<MemberPageBlueprint>,
    start: u32,
    end: u32,
    class: MemberPageClass,
    reset: Option<PageResetRecipeV1>,
) -> Result<(), DomainLoadError> {
    if start % MEMORY_PAGE_SIZE != 0 || end % MEMORY_PAGE_SIZE != 0 || end < start {
        return Err(DomainLoadError::InvalidDirectory);
    }
    let mut offset = start;
    while offset < end {
        pages.push(MemberPageBlueprint {
            member_page_offset: offset,
            class,
            reset: reset.clone(),
        });
        offset = offset
            .checked_add(MEMORY_PAGE_SIZE)
            .ok_or(DomainLoadError::InvalidDirectory)?;
    }
    Ok(())
}

fn append_private_pages(
    pages: &mut Vec<MemberPageBlueprint>,
    start: u32,
    end: u32,
    class: MemberPageClass,
) -> Result<(), DomainLoadError> {
    append_pages(
        pages,
        start,
        end,
        class,
        Some(PageResetRecipeV1 {
            base: PageResetBaseV1::ZeroPage,
            relocations: Vec::new(),
            runtime_patches: Vec::new(),
        }),
    )
}

fn append_data_pages(
    pages: &mut Vec<MemberPageBlueprint>,
    start: u32,
    end: u32,
    artifact_digest: [u8; 32],
    data_template_len: u32,
) -> Result<(), DomainLoadError> {
    if data_template_len > end.saturating_sub(start) {
        return Err(DomainLoadError::InvalidDirectory);
    }
    let mut page = start;
    while page < end {
        let data_offset = page - start;
        let initialized_len = data_template_len
            .saturating_sub(data_offset)
            .min(MEMORY_PAGE_SIZE);
        let (class, base) = if initialized_len == 0 {
            (MemberPageClass::Bss, PageResetBaseV1::ZeroPage)
        } else {
            (
                MemberPageClass::Data,
                PageResetBaseV1::TemplatePage {
                    artifact_digest,
                    artifact_page_index: data_offset / MEMORY_PAGE_SIZE,
                    initialized_len,
                },
            )
        };
        pages.push(MemberPageBlueprint {
            member_page_offset: page,
            class,
            reset: Some(PageResetRecipeV1 {
                base,
                relocations: Vec::new(),
                runtime_patches: Vec::new(),
            }),
        });
        page = page
            .checked_add(MEMORY_PAGE_SIZE)
            .ok_or(DomainLoadError::InvalidDirectory)?;
    }
    Ok(())
}

fn validate_directory(
    directory: &MemberDirectoryBlueprint,
    plan: &CanonicalDomainLoadPlanV1,
    artifacts: &[VerifiedArtifactProjectionV1],
) -> Result<(), DomainLoadError> {
    if directory.link_span != plan.link_span
        || directory.domain_span != plan.domain_span
        || directory.members.len() != plan.load_member_set.len()
    {
        return Err(DomainLoadError::InvalidDirectory);
    }
    let expected = build_member_directory(plan, artifacts)?;
    let mut previous_member_end = plan.link_span;
    for (entry, expected_entry) in directory.members.iter().zip(&expected.members) {
        let member = plan
            .members
            .get(entry.member_index.0 as usize)
            .ok_or(DomainLoadError::InvalidDirectory)?;
        if entry.member_index.0 != member.member_index
            || entry.package_id != member.package_id
            || entry.unit_index != member.unit_index
            || entry.contract_artifact_id != member.contract_artifact_id
            || entry.code_artifact_id != member.code_artifact_id
            || entry.artifact_digest != member.domain_image_hash
            || entry.member_base_offset != member.member_base_offset
            || entry.initial_sp_offset != member.initial_sp_offset
            || entry.runtime_data_offset != member.runtime_data_offset
            || entry.first_link != expected_entry.first_link
            || entry.link_count != member.group_import_count
            || entry.pages.len() != expected_entry.pages.len()
            || entry.member_base_offset < previous_member_end
        {
            return Err(DomainLoadError::InvalidDirectory);
        }
        let footprint = member.layout.slot_footprint();
        let member_end = entry
            .member_base_offset
            .checked_add(footprint)
            .ok_or(DomainLoadError::InvalidDirectory)?;
        if member_end > directory.domain_span {
            return Err(DomainLoadError::InvalidDirectory);
        }
        let mut previous_page_end = 0;
        for (page, expected_page) in entry.pages.iter().zip(&expected_entry.pages) {
            if page.member_page_offset % MEMORY_PAGE_SIZE != 0
                || page.member_page_offset < previous_page_end
                || page.member_page_offset != expected_page.member_page_offset
                || page.class != expected_page.class
                || page
                    .member_page_offset
                    .checked_add(MEMORY_PAGE_SIZE)
                    .is_none_or(|end| end > footprint)
                || page.class.is_slot_private() != page.reset.is_some()
            {
                return Err(DomainLoadError::InvalidDirectory);
            }
            if let Some(recipe) = &page.reset {
                recipe.validate()?;
                let expected_recipe = expected_page
                    .reset
                    .as_ref()
                    .ok_or(DomainLoadError::InvalidDirectory)?;
                if recipe.base != expected_recipe.base
                    || recipe.runtime_patches != expected_recipe.runtime_patches
                    || (!recipe.relocations.is_empty()
                        && !matches!(page.class, MemberPageClass::Data | MemberPageClass::Bss))
                {
                    return Err(DomainLoadError::InvalidDirectory);
                }
            }
            previous_page_end = page.member_page_offset + MEMORY_PAGE_SIZE;
        }
        previous_member_end = member_end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_runtime_reset_supports_every_word_aligned_page_tail() {
        for runtime_offset in [0x1ff4, 0x1ff8, 0x1ffc] {
            let mut pages = Vec::new();
            append_private_pages(&mut pages, 0x1000, 0x3000, MemberPageClass::Data).unwrap();
            append_runtime_patches(&mut pages, runtime_offset, 0x4000, 7, 0x9000).unwrap();
            for member_base in [0x14000u32, 0x24000] {
                let mut restored = vec![0xa5; 8192];
                for (i, page) in pages.iter().enumerate() {
                    let mut bytes = [0xa5; 4096];
                    page.reset
                        .as_ref()
                        .unwrap()
                        .apply_to_page(&mut bytes, member_base, None)
                        .unwrap();
                    restored[i * 4096..(i + 1) * 4096].copy_from_slice(&bytes);
                }
                let slot_base = member_base - 0x4000;
                let runtime = MemberRuntimeV1 {
                    group_link_base: slot_base
                        + txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET,
                    first_link: 7,
                    saved_sp: slot_base + 0x9000,
                };
                let mut expected = vec![0; 8192];
                let offset = runtime_offset as usize - 0x1000;
                expected[offset..offset + MemberRuntimeV1::BYTE_LEN]
                    .copy_from_slice(&runtime.to_le_bytes());
                assert_eq!(restored, expected);
            }
        }
    }

    #[test]
    fn runtime_word_patches_reject_bad_ranges_and_relocation_overlap() {
        for offset in [0x1fff, 0x2ffc, u32::MAX - 3] {
            let mut pages = Vec::new();
            append_private_pages(&mut pages, 0x1000, 0x3000, MemberPageClass::Data).unwrap();
            assert_eq!(
                append_runtime_patches(&mut pages, offset, 0, 0, 0),
                Err(DomainLoadError::InvalidDirectory)
            );
        }
        let mut recipe = PageResetRecipeV1 {
            base: PageResetBaseV1::ZeroPage,
            relocations: vec![RelocationPatchV1::Base32 {
                offset: 4092,
                addend: 0,
            }],
            runtime_patches: vec![RuntimePatchV1::ConstantWord {
                offset: 4092,
                value: 7,
            }],
        };
        assert_eq!(recipe.validate(), Err(DomainLoadError::InvalidResetRecipe));
        recipe.relocations.clear();
        recipe.runtime_patches = vec![RuntimePatchV1::SlotRelativeWord {
            offset: 4092,
            member_base_offset: 0x4000,
            value_offset: u32::MAX,
        }];
        let mut page = [0xa5; 4096];
        for base in [0x3000, 0x5000] {
            assert_eq!(
                recipe.apply_to_page(&mut page, base, None),
                Err(DomainLoadError::InvalidResetRecipe)
            );
            assert_eq!(page, [0xa5; 4096]);
        }
    }

    #[test]
    fn key_round_trip_preserves_all_bytes() {
        let bytes = [0x5a; DomainLoadKey::BYTE_LEN];
        let key = DomainLoadKey::from_bytes(bytes);

        assert_eq!(key.as_bytes(), &bytes);
        assert_eq!(key.to_bytes(), bytes);
    }

    #[test]
    fn only_private_page_classes_enter_slot_dirty_sets() {
        for class in [
            MemberPageClass::Data,
            MemberPageClass::Bss,
            MemberPageClass::Heap,
            MemberPageClass::Stack,
            MemberPageClass::Runtime,
            MemberPageClass::Temporary,
        ] {
            assert!(class.is_slot_private());
        }
        for class in [
            MemberPageClass::Code,
            MemberPageClass::Rodata,
            MemberPageClass::SharedZero,
            MemberPageClass::SharedObject,
        ] {
            assert!(!class.is_slot_private());
        }
    }
}
