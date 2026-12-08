// Preload batch: batch request for objects and domain templates.
// Implements T10 §4: preload all materials before transaction execution.

use crate::{
    abi::{AccessMode, DomainLoadMember, ExecutionPackage, LinkBindingV1},
    error::{ChainError, ErrorCode},
};
use chain_vm_api::{
    PreparedDomainInput, PreparedDomainTemplate, PreparedExecutionMaterials, PreparedObjectBacking,
    PreparedObjectInput,
};
use std::sync::Arc;

use crate::object_cache::ObjectBackingKey;
use txplane_abi::support::domain_load_key::DomainLoadKey;

/// Host source representation only; access authority still comes from the input
/// Grant and normal VM permissions. The common G2 source policy is compile-fixed.
pub(crate) fn requires_private_backing(access: AccessMode) -> bool {
    !cfg!(feature = "e07-object-source") && access != AccessMode::Read
}

#[cfg(test)]
std::thread_local! {
    static MEMBER_VALIDATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A single preload request item.
#[derive(Clone, Debug)]
pub enum PreloadItem {
    Object(ObjectBackingKey),
    DomainTemplate(DomainLoadKey),
}

/// Result of a single preload item.
#[derive(Clone, Debug)]
pub enum PreloadResult {
    Hit,
    Miss,
    /// Actual material is ready; this alone says nothing about a cache hit.
    Prepared,
    Error(String),
}

/// A batch of preload requests for one transaction.
#[derive(Debug)]
pub struct PreloadBatch {
    items: Vec<PreloadItem>,
    results: Vec<PreloadResult>,
    materials: Option<PreparedExecutionMaterials>,
}

impl PreloadBatch {
    /// Create an empty batch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            results: Vec::new(),
            materials: None,
        }
    }

    /// Add an object preload request.
    pub fn add_object(&mut self, key: ObjectBackingKey) {
        self.items.push(PreloadItem::Object(key));
        self.results.push(PreloadResult::Miss);
    }

    /// Add a domain template preload request.
    pub fn add_domain_template(&mut self, key: DomainLoadKey) {
        self.items.push(PreloadItem::DomainTemplate(key));
        self.results.push(PreloadResult::Miss);
    }

    /// Number of items in the batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Check if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Get all items.
    #[must_use]
    pub fn items(&self) -> &[PreloadItem] {
        &self.items
    }

    /// Set result for an item.
    pub fn set_result(&mut self, index: usize, result: PreloadResult) {
        if index < self.results.len() {
            self.results[index] = result;
        }
    }

    /// Get results.
    #[must_use]
    pub fn results(&self) -> &[PreloadResult] {
        &self.results
    }

    /// Count hits.
    #[must_use]
    pub fn hit_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| matches!(r, PreloadResult::Hit))
            .count()
    }

    /// Count misses.
    #[must_use]
    pub fn miss_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| matches!(r, PreloadResult::Miss))
            .count()
    }

    /// Clear the batch.
    pub fn clear(&mut self) {
        self.items.clear();
        self.results.clear();
        self.materials = None;
    }

    /// Package authority has already been resolved by the runner. Validate the
    /// complete object/index mapping again before issuing any owned VM lease.
    pub fn prepare(package: &ExecutionPackage) -> Result<Self, ChainError> {
        Self::prepare_cached(
            package,
            &mut crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(0),
        )
    }

    pub fn prepare_cached(
        package: &ExecutionPackage,
        cache: &mut crate::domain_template_cache::DomainLoadTemplateCache<PreparedDomainTemplate>,
    ) -> Result<Self, ChainError> {
        Self::prepare_all(
            package,
            cache,
            &mut crate::object_cache::ObjectBackingCache::new(0),
        )
    }

    pub fn prepare_all(
        package: &ExecutionPackage,
        cache: &mut crate::domain_template_cache::DomainLoadTemplateCache<PreparedDomainTemplate>,
        object_cache: &mut crate::object_cache::ObjectBackingCache,
    ) -> Result<Self, ChainError> {
        let invalid = || ChainError::new(ErrorCode::InvalidAbi, "invalid object preload");
        if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id)
            || package.object_inputs.len() != package.object_imports.len()
        {
            return Err(invalid());
        }
        let mut batch = Self::new();
        let mut objects = Vec::with_capacity(package.object_inputs.len());
        for (index, (input, import)) in package
            .object_inputs
            .iter()
            .zip(&package.object_imports)
            .enumerate()
        {
            if input.id != import.ledger_object_id
                || input.version != import.input_version
                || import.host_object_handle == 0
                || import.logical_length as usize != input.data.len()
                || import.object_type_id == 0
                || package.object_imports[..index]
                    .iter()
                    .any(|other| other.host_object_handle == import.host_object_handle)
            {
                return Err(invalid());
            }
            let key = ObjectBackingKey {
                canonical_identity: input.id.to_le_bytes().to_vec(),
                version: input.version,
                type_id: import.object_type_id,
                layout_ref: import.object_layout_ref,
                codec_version: 1,
            };
            // The source-policy cohort gives *every* transport the same immutable
            // committed body. Its writable clone lives only in the VM page plane.
            let backing = if requires_private_backing(input.access_mode) {
                PreparedObjectBacking::Private(input.data.to_vec())
            } else {
                PreparedObjectBacking::Shared(Arc::clone(&input.data))
            };
            batch.add_object(key.clone());
            let canonical_pages = object_cache
                .canonical_pages(&key, &input.data)
                .map_err(|_| invalid())?;
            objects.push(PreparedObjectInput {
                key,
                object_id: u32::try_from(index).map_err(|_| invalid())?,
                host_object_handle: import.host_object_handle,
                backing,
                canonical_pages,
            });
        }
        let domains = prepare_domains(package, cache)?;
        for domain in &domains {
            batch.add_domain_template(DomainLoadKey::from_bytes(domain.template.domain_load_key));
        }
        batch.results.fill(PreloadResult::Prepared);
        batch.materials = Some(PreparedExecutionMaterials {
            transaction_id: package.transaction_id,
            abi_suite_id: package.abi_suite_id,
            objects,
            domains,
        });
        Ok(batch)
    }

    pub fn into_materials(mut self) -> Result<PreparedExecutionMaterials, ChainError> {
        self.materials.take().ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "preload counters are not prepared materials",
            )
        })
    }
}

fn prepare_domains(
    package: &ExecutionPackage,
    cache: &mut crate::domain_template_cache::DomainLoadTemplateCache<PreparedDomainTemplate>,
) -> Result<Vec<PreparedDomainInput>, ChainError> {
    use crate::abi::{ArtifactFormat, ArtifactKind};
    use txplane_abi::suite::stable_v1::artifact::{
        self, MEMBER_SECTION_GROUP_EXPORT_TABLE_V1, MemberImageSectionV1, MemberLayoutV1,
    };
    let invalid = |message: &str| ChainError::new(ErrorCode::InvalidManifest, message);
    if package.domain_load_plans.is_empty() {
        return Err(invalid("preloaded execution requires complete canonical domain plans"));
    }
    // Index once. Preserve rejection of duplicate selected IDs without rejecting
    // unrelated, unselected materials that the previous path did not inspect.
    let mut sources = std::collections::BTreeMap::new();
    for source in std::iter::once(&package.entry_artifact).chain(&package.referenced_artifacts) {
        sources
            .entry(source.id)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(source));
    }
    let mut selected = std::collections::BTreeSet::new();
    let mut handles = std::collections::BTreeSet::new();
    let mut root_count = 0;
    let mut result = Vec::new();
    for (index, plan) in package.domain_load_plans.iter().enumerate() {
        if plan.domain_id != index as u32
            || plan.domain_load_handle == 0
            || !handles.insert(plan.domain_load_handle)
        {
            return Err(invalid("domain IDs/handles are not canonical"));
        }
        let key = domain_load_key(
            txplane_abi::suite::stable_v1::SUITE_ID,
            plan.domain_binding_id,
            &plan.members,
            &plan.link_bindings,
            &plan.load_member_set,
            plan.link_span,
            plan.domain_span,
        )?;
        if plan.domain_load_key != key {
            return Err(invalid("domain key does not bind this plan"));
        }
        let key = DomainLoadKey::from_bytes(key);
        let cached = cache.lookup(&key);
        if let Some(template) = &cached {
            if template.domain_load_key != key.to_bytes()
                || template.members != plan.members
                || template.links != plan.link_bindings
                || template.load_member_set != plan.load_member_set
                || template.domain_binding_id != plan.domain_binding_id
                || template.link_span != plan.link_span
                || template.domain_span != plan.domain_span
                || template
                    .member_images
                    .iter()
                    .map(|(index, _)| *index)
                    .ne(plan.load_member_set.iter().copied())
            {
                return Err(invalid(
                    "cached domain metadata does not match its immutable key",
                ));
            }
        }
        let mut images = Vec::new();
        let mut root = false;
        for (position, member_index) in plan.load_member_set.iter().enumerate() {
            let member = &plan.members[*member_index as usize]; // shared key validator bounds-checked this
            if !selected.insert(member.contract_artifact_id) {
                return Err(invalid("member is selected by more than one domain"));
            }
            root |= member.contract_artifact_id == package.entry_artifact.id;
            let source = sources
                .get(&member.code_artifact_id)
                .ok_or_else(|| invalid("selected member material is missing"))?
                .ok_or_else(|| invalid("duplicate selected member material"))?;
            if source.kind != ArtifactKind::UserContract
                || source.format != ArtifactFormat::TxPlaneMemberImageV1
            {
                return Err(invalid(
                    "preloaded execution requires explicit TXMI material; no TXDI/ELF fallback",
                ));
            }
            if let Some(template) = &cached {
                // The ordered member/image correspondence and all plan metadata
                // were checked above. The cache retains the validated Arc, so
                // neither callers nor a transaction can mutate these bytes.
                let image = &template.member_images[position].1;
                if image.as_ref() != source.content.as_slice() {
                    return Err(invalid("cached member bytes changed"));
                }
                continue;
            }
            #[cfg(test)]
            MEMBER_VALIDATIONS.with(|count| count.set(count.get() + 1));
            artifact::validate_member_image_hash(&source.content)
                .map_err(|_| invalid("canonical member image hash or structure is invalid"))?;
            // The frozen ABI validator already checked the complete structure.
            // Decode only its fixed header; do not scan the sections again.
            let header = artifact::MemberImageHeaderV1::from_le_bytes(&source.content)
                .ok_or_else(|| invalid("validated member header is missing"))?;
            if header.image_hash != member.domain_image_hash
                || header.layout != MemberLayoutV1::from(member.layout)
                || header.runtime_data_offset != member.runtime_data_offset
                || header.import_count != member.group_import_count
            {
                return Err(invalid(
                    "member material differs from frozen deployment metadata",
                ));
            }
            let mut exports = Vec::new();
            for row in 0..header.section_count as usize {
                let offset =
                    header.section_table_offset as usize + row * MemberImageSectionV1::BYTE_LEN;
                let section =
                    MemberImageSectionV1::from_le_bytes(&source.content[offset..]).unwrap();
                if section.kind == MEMBER_SECTION_GROUP_EXPORT_TABLE_V1 {
                    for bytes in source.content[section.file_offset as usize
                        ..(section.file_offset + section.file_size) as usize]
                        .chunks_exact(8)
                    {
                        exports
                            .push(crate::abi::MemberGroupExportV1::from_le_bytes(bytes).unwrap());
                    }
                }
            }
            if exports != member.group_exports {
                return Err(invalid("member exports differ from frozen deployment"));
            }
            let image = Arc::from(source.content.as_slice());
            images.push((*member_index, image));
        }
        let template = if let Some(template) = cached {
            template
        } else {
            let template = Arc::new(PreparedDomainTemplate {
                domain_load_key: key.to_bytes(),
                domain_binding_id: plan.domain_binding_id,
                members: plan.members.clone(),
                links: plan.link_bindings.clone(),
                load_member_set: plan.load_member_set.clone(),
                link_span: plan.link_span,
                domain_span: plan.domain_span,
                member_images: images,
            });
            cache.insert(key, Arc::clone(&template));
            template
        };
        root_count += usize::from(root);
        result.push(PreparedDomainInput {
            domain_id: plan.domain_id,
            domain_load_handle: plan.domain_load_handle,
            template,
            prepare_initial_staging: root,
        });
    }
    let manifests: std::collections::BTreeSet<_> = package
        .contract_manifests
        .iter()
        .map(|m| m.contract_artifact_id)
        .collect();
    if root_count != 1
        || manifests != selected
        || manifests.len() != package.contract_manifests.len()
        || package.contract_imports.len() != package.contract_manifests.len()
    {
        return Err(invalid(
            "preload is not the complete canonical execution closure",
        ));
    }
    for (manifest, import) in package
        .contract_manifests
        .iter()
        .zip(&package.contract_imports)
    {
        let plan = package
            .domain_load_plans
            .get(import.domain_id as usize)
            .ok_or_else(|| invalid("contract import domain is missing"))?;
        let member = plan
            .members
            .get(import.member_index as usize)
            .ok_or_else(|| invalid("contract import member is missing"))?;
        if member.contract_artifact_id != manifest.contract_artifact_id
            || plan.domain_load_handle != import.domain_load_handle
            || !plan.load_member_set.contains(&import.member_index)
            || member.member_base_offset != import.member_base_offset
            || member.initial_sp_offset != import.initial_sp_offset
        {
            return Err(invalid(
                "contract import is not bound to the prepared member",
            ));
        }
    }
    Ok(result)
}

impl Default for PreloadBatch {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn domain_load_key(
    suite_id: u32,
    domain_binding_id: u64,
    members: &[DomainLoadMember],
    links: &[LinkBindingV1],
    load_member_set: &[u32],
    link_span: u32,
    domain_span: u32,
) -> Result<[u8; 32], ChainError> {
    use txplane_abi::support::domain_load_key::{
        CanonicalAddressProfileV1, CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1,
        domain_load_key_v1,
    };

    if !txplane_abi::suite::stable_v1::accepts_suite(suite_id) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "unsupported domain key suite",
        ));
    }
    let profile = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
    let canonical = CanonicalDomainLoadPlanV1 {
        suite_id,
        address_profile: CanonicalAddressProfileV1 {
            version: profile.version,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            object_arena_base: profile.object_arena_base,
            kernel_base: profile.kernel_base,
        },
        domain_image_abi_version: txplane_abi::suite::stable_v1::DESCRIPTOR.domain_image,
        memory_abi_version: txplane_abi::suite::stable_v1::MEMORY_VERSION,
        trust_group_abi_version: txplane_abi::suite::stable_v1::TRUST_GROUP_VERSION,
        domain_binding_id,
        members: members
            .iter()
            .map(|member| CanonicalDomainLoadMemberV1 {
                member_index: member.member_index,
                package_id: member.package_id,
                unit_index: member.unit_index,
                contract_artifact_id: member.contract_artifact_id,
                code_artifact_id: member.code_artifact_id,
                domain_image_hash: member.domain_image_hash,
                layout: member.layout,
                runtime_data_offset: member.runtime_data_offset,
                group_import_count: member.group_import_count,
                group_exports: member.group_exports.clone(),
                member_base_offset: member.member_base_offset,
                initial_sp_offset: member.initial_sp_offset,
            })
            .collect(),
        load_member_set: load_member_set.to_vec(),
        link_bindings: links.to_vec(),
        link_span,
        domain_span,
    };
    domain_load_key_v1(&canonical)
        .map(|key| key.to_bytes())
        .map_err(|error| {
            ChainError::new(
                ErrorCode::InvalidManifest,
                format!("domain load plan is not canonical: {error:?}"),
            )
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn package() -> ExecutionPackage {
        use crate::abi::*;
        let mut package = ExecutionPackage {
            transaction_id: 1,
            caller: 7,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            kernel_config: None,
            profile: ExecutionProfile::default(),
            kernel_artifact: None,
            entry_artifact: Artifact::new(
                1,
                ArtifactKind::UserContract,
                ArtifactFormat::FakeBytesV1,
                vec![0],
            ),
            referenced_artifacts: vec![],
            domain_load_plans: vec![],
            contract_manifests: vec![],
            object_inputs: vec![ObjectSnapshot {
                id: 17,
                version: 0,
                owner: OwnerIdentity::Account(7),
                data: Arc::from(&b"body"[..]),
                access_mode: AccessMode::Read,
            }],
            contract_imports: vec![],
            call_binding_imports: vec![],
            entry_runtime_records: vec![],
            entry_metadata: vec![],
            object_imports: vec![ObjectImport {
                host_object_handle: 1,
                ledger_object_id: 17,
                input_version: 0,
                page_span_handle: 0,
                object_type_id: 1,
                object_layout_ref: 9,
                logical_length: 4,
            }],
            bound_state_access: vec![],
            root_argument_access: vec![],
            environment: Environment::default(),
            gas_payment: None,
            arguments: vec![],
            resource_limit: 100,
        };
        add_domain(&mut package, 0, &[1], vec![], &[0]);
        package
    }

    fn add_domain(
        package: &mut ExecutionPackage,
        domain: u32,
        ids: &[u64],
        links: Vec<LinkBindingV1>,
        selected: &[u32],
    ) {
        use crate::abi::*;
        use sha2::{Digest, Sha256};
        use txplane_abi::suite::stable_v1::{artifact::*, trust_group as group};
        let counts: Vec<u32> = (0..ids.len())
            .map(|i| {
                links
                    .iter()
                    .filter(|link| link.caller_member_index == i as u32)
                    .count() as u32
            })
            .collect();
        let layout = DomainLayoutV1 {
            version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: 4,
            rodata_size: 0,
            data_size: 12,
            heap_size: group::MEMBER_ENVELOPE_CAPACITY_V1.next_multiple_of(4096),
            stack_size: 4096,
        };
        let layouts = vec![layout; ids.len()];
        let mut members = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            let mut bytes = vec![0u8; 232];
            let mut header = MemberImageHeaderV1::new(232, layout, 136, 3);
            header.runtime_data_offset = 4096;
            header.import_count = counts[index];
            bytes[..136].copy_from_slice(&header.to_le_bytes());
            for (i, (kind, offset, len, mem)) in [
                (MEMBER_SECTION_CODE_V1, 208, 4, 4),
                (MEMBER_SECTION_DATA_TEMPLATE_V1, 212, 12, 12),
                (MEMBER_SECTION_GROUP_EXPORT_TABLE_V1, 224, 8, 0),
            ]
            .iter()
            .enumerate()
            {
                bytes[136 + i * 24..160 + i * 24].copy_from_slice(
                    &MemberImageSectionV1 {
                        kind: *kind,
                        file_offset: *offset,
                        file_size: *len,
                        memory_size: *mem,
                        alignment: 4,
                        flags: 0,
                    }
                    .to_le_bytes(),
                );
            }
            bytes[208..212].copy_from_slice(&0x00008067u32.to_le_bytes());
            let exports = vec![MemberGroupExportV1 {
                group_export_id: 1,
                group_entry_offset: 0,
            }];
            bytes[224..232].copy_from_slice(&exports[0].to_le_bytes());
            header.image_hash = Sha256::digest(&bytes).into();
            bytes[104..136].copy_from_slice(&header.image_hash);
            validate_member_image_hash(&bytes).unwrap();
            let placement = group::member_placement(
                &counts,
                &layouts,
                txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
                index as u32,
            )
            .unwrap();
            members.push(DomainLoadMember {
                member_index: index as u32,
                package_id: 1,
                unit_index: index as u32,
                contract_artifact_id: *id,
                code_artifact_id: *id,
                domain_image_hash: header.image_hash,
                layout,
                runtime_data_offset: 4096,
                group_import_count: counts[index],
                group_exports: exports,
                member_base_offset: placement.member_base_offset,
                initial_sp_offset: placement.initial_sp_offset,
            });
            if selected.contains(&(index as u32)) {
                let artifact = Artifact::new(
                    *id,
                    ArtifactKind::UserContract,
                    ArtifactFormat::TxPlaneMemberImageV1,
                    bytes,
                );
                if *id == package.entry_artifact.id {
                    package.entry_artifact = artifact;
                } else {
                    package.referenced_artifacts.push(artifact);
                }
                package.contract_manifests.push(ContractManifest {
                    contract_artifact_id: *id,
                    ..Default::default()
                });
                package.contract_imports.push(ContractImport {
                    host_contract_record_handle: *id as u32,
                    domain_id: domain,
                    member_index: index as u32,
                    domain_load_handle: domain + 1,
                    entry_first: 0,
                    call_binding_first: 0,
                    create_type_set_ref: 0,
                    bound_state_key_set_ref: 0,
                    member_base_offset: placement.member_base_offset,
                    initial_sp_offset: placement.initial_sp_offset,
                });
            }
        }
        let link_span = group::link_span(&counts).unwrap();
        let domain_span = group::domain_end_offset(
            &counts,
            &layouts,
            txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span,
        )
        .unwrap();
        let key = domain_load_key(
            txplane_abi::suite::stable_v1::SUITE_ID,
            domain as u64 + 1,
            &members,
            &links,
            selected,
            link_span,
            domain_span,
        )
        .unwrap();
        package.domain_load_plans.push(DomainLoadPlan {
            domain_id: domain,
            domain_load_handle: domain + 1,
            domain_load_key: key,
            domain_binding_id: domain as u64 + 1,
            members,
            link_bindings: links,
            load_member_set: selected.to_vec(),
            link_span,
            domain_span,
        });
    }

    #[test]
    fn t10_domain_templates_prepare_all_domains_but_stage_only_initial_domain() {
        let mut package = package();
        add_domain(
            &mut package,
            1,
            &[2, 3, 4],
            vec![LinkBindingV1 {
                caller_member_index: 0,
                import_id: 0,
                callee_member_index: 1,
                group_export_id: 1,
            }],
            &[0, 1],
        );
        let mut cache = crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(128);
        let first = PreloadBatch::prepare_cached(&package, &mut cache)
            .unwrap()
            .into_materials()
            .unwrap();
        assert_eq!(first.domains.len(), 2);
        assert!(first.domains[0].prepare_initial_staging);
        assert!(!first.domains[1].prepare_initial_staging);
        assert_eq!(first.domains[1].template.members.len(), 3); // C retains its hole
        assert_eq!(first.domains[1].template.member_images.len(), 2);
        package.transaction_id += 1;
        for plan in &mut package.domain_load_plans {
            plan.domain_load_handle += 10;
        }
        for import in &mut package.contract_imports {
            import.domain_load_handle += 10;
        }
        let second = PreloadBatch::prepare_cached(&package, &mut cache)
            .unwrap()
            .into_materials()
            .unwrap();
        assert!(Arc::ptr_eq(
            &first.domains[1].template,
            &second.domains[1].template
        ));
        assert_ne!(
            first.domains[1].domain_load_handle,
            second.domains[1].domain_load_handle
        );
    }

    #[test]
    fn t10_domain_preload_rejects_old_formats_missing_members_and_forged_keys() {
        let original = package();
        let mut wrong = original.clone();
        wrong.entry_artifact.format = crate::abi::ArtifactFormat::TxPlaneDomainImageV1;
        assert!(PreloadBatch::prepare(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.domain_load_plans[0].domain_load_key[0] ^= 1;
        assert!(PreloadBatch::prepare(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.domain_load_plans.clear();
        assert!(PreloadBatch::prepare(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.entry_artifact.content[208] ^= 1;
        assert!(PreloadBatch::prepare(&wrong).is_err());
        let plan = &original.domain_load_plans[0];
        assert!(
            domain_load_key(
                4,
                plan.domain_binding_id,
                &plan.members,
                &plan.link_bindings,
                &plan.load_member_set,
                plan.link_span,
                plan.domain_span,
            )
            .is_err(),
            "retired Suite must not produce a usable cache key"
        );
    }

    #[test]
    fn unchanged_preload_reuses_validation_and_rejects_forged_sources() {
        let original = package();
        let mut cache = crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(128);
        MEMBER_VALIDATIONS.with(|count| count.set(0));
        let mut first = PreloadBatch::prepare_cached(&original, &mut cache)
            .unwrap()
            .into_materials()
            .unwrap();
        let validations = MEMBER_VALIDATIONS.with(|count| count.get());
        assert!(validations > 0);
        for _ in 0..3 {
            let warm = PreloadBatch::prepare_cached(&original, &mut cache)
                .unwrap()
                .into_materials()
                .unwrap();
            assert!(Arc::ptr_eq(
                &first.domains[0].template,
                &warm.domains[0].template
            ));
        }
        assert_eq!(MEMBER_VALIDATIONS.with(|count| count.get()), validations);

        // A caller can edit its lease with copy-on-write, but not the retained
        // cache value. Such a lease cannot be inserted into the template cache.
        Arc::make_mut(&mut first.domains[0].template)
            .member_images
            .clear();
        let warm = PreloadBatch::prepare_cached(&original, &mut cache)
            .unwrap()
            .into_materials()
            .unwrap();
        assert!(!warm.domains[0].template.member_images.is_empty());

        let mut changed = original.clone();
        changed.entry_artifact.content[208] ^= 1;
        assert_eq!(
            changed.entry_artifact.digest,
            original.entry_artifact.digest
        );
        assert!(PreloadBatch::prepare_cached(&changed, &mut cache).is_err());
        let mut duplicate = original.clone();
        duplicate
            .referenced_artifacts
            .push(duplicate.entry_artifact.clone());
        assert!(PreloadBatch::prepare_cached(&duplicate, &mut cache).is_err());
        let mut wrong_kind = original.clone();
        wrong_kind.entry_artifact.kind = crate::abi::ArtifactKind::KernelImage;
        assert!(PreloadBatch::prepare_cached(&wrong_kind, &mut cache).is_err());
        assert_eq!(MEMBER_VALIDATIONS.with(|count| count.get()), validations);

        cache.clear();
        assert!(PreloadBatch::prepare_cached(&changed, &mut cache).is_err());
        let rebuilt = PreloadBatch::prepare_cached(&original, &mut cache)
            .unwrap()
            .into_materials()
            .unwrap();
        assert_eq!(rebuilt.domains[0].template, warm.domains[0].template);
        assert!(!Arc::ptr_eq(
            &rebuilt.domains[0].template,
            &warm.domains[0].template
        ));
        assert!(MEMBER_VALIDATIONS.with(|count| count.get()) > validations);
    }

    #[test]
    fn t10_cached_domain_cannot_add_undeclared_material() {
        let package = package();
        let first = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        let mut template = (*first.domains[0].template).clone();
        template.member_images.push((1, Arc::from(&b"extra"[..])));
        let mut cache = crate::domain_template_cache::DomainLoadTemplateCache::with_capacity(128);
        cache.insert(
            DomainLoadKey::from_bytes(template.domain_load_key),
            Arc::new(template),
        );
        assert!(PreloadBatch::prepare_cached(&package, &mut cache).is_err());
    }

    #[test]
    #[cfg(feature = "e07-object-source")]
    fn g2_preload_keeps_the_real_committed_source_for_writable_objects() {
        let mut package = package();
        for access in [AccessMode::Read, AccessMode::Write, AccessMode::WriteDelete] {
            package.object_inputs[0].access_mode = access;
            let materials = PreloadBatch::prepare(&package).unwrap().into_materials().unwrap();
            let PreparedObjectBacking::Shared(bytes) = &materials.objects[0].backing else {
                panic!("source policy made an eager private body")
            };
            assert!(Arc::ptr_eq(bytes, &package.object_inputs[0].data));
            assert_eq!(&materials.objects[0].canonical_pages[0][..4], b"body");
        }
    }

    #[test]
    #[cfg(not(feature = "e07-object-source"))]
    fn t10_preload_shares_readonly_and_owns_private_writes() {
        let mut package = package();
        let readonly = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        let PreparedObjectBacking::Shared(bytes) = &readonly.objects[0].backing else {
            panic!("not shared")
        };
        assert!(Arc::ptr_eq(bytes, &package.object_inputs[0].data));
        package.object_inputs[0].access_mode = AccessMode::Write;
        let mut first = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        let PreparedObjectBacking::Private(bytes) = &mut first.objects[0].backing else {
            panic!("not private")
        };
        bytes[0] = b'X';
        drop(first); // Failed/OOG transaction: no route from this Vec into the cache.
        let second = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        assert_eq!(second.objects[0].backing.bytes(), b"body");
        assert_eq!(package.object_inputs[0].data.as_ref(), b"body");
    }

    #[test]
    fn t10_preload_preserves_stable_key_but_reissues_transaction_handles() {
        let mut package = package();
        let first = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        package.transaction_id += 1;
        package.object_imports[0].host_object_handle = 77;
        let second = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        assert_eq!(first.objects[0].key, second.objects[0].key);
        assert_ne!(first.transaction_id, second.transaction_id);
        assert_ne!(
            first.objects[0].host_object_handle,
            second.objects[0].host_object_handle
        );
        package.object_imports[0].input_version += 1;
        assert!(PreloadBatch::prepare(&package).is_err());
        assert!(PreloadBatch::new().into_materials().is_err());
    }

    #[test]
    fn t10_backend_must_explicitly_consume_preload_without_fixture_fallback() {
        use chain_vm_api::VmFactory;
        let package = package();
        let materials = PreloadBatch::prepare(&package)
            .unwrap()
            .into_materials()
            .unwrap();
        let result = crate::vm::TxPlaneRv32Factory::from_environment()
            .expect("selected memory backend")
            .create_preloaded(&package, materials);
        assert!(
            matches!(result, Err(error) if matches!(error.code, ErrorCode::VmBackendUnavailable | ErrorCode::InvalidAbi))
        );
    }

    #[test]
    fn test_empty_batch() {
        let batch = PreloadBatch::new();
        assert!(batch.is_empty());
        assert_eq!(batch.len(), 0);
    }

    #[test]
    fn test_add_items() {
        let mut batch = PreloadBatch::new();
        let obj_key = ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        batch.add_object(obj_key);
        assert_eq!(batch.len(), 1);
    }

    #[test]
    fn test_results() {
        let mut batch = PreloadBatch::new();
        batch.add_object(ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        });
        batch.set_result(0, PreloadResult::Hit);
        assert_eq!(batch.hit_count(), 1);
        assert_eq!(batch.miss_count(), 0);
    }

    #[test]
    fn test_clear() {
        let mut batch = PreloadBatch::new();
        batch.add_object(ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        });
        batch.clear();
        assert!(batch.is_empty());
    }
}
