//! OPT-007 candidate Profile V3 with explicit KCALL providers and independent digests.
//!
//! This candidate replaces Profile V2; old layouts are rejected, not converted.
//! Structure validation and digest checks do not allocate. Only the host builder
//! allocates the returned bounded blob; no V1/V2 runtime conversion is provided.

mod rows;
pub use self::rows::{
    CODE_DIGEST_REF_INVALID, COST_KEY_EFFECT_OBSERVE_V1, CodeDigestV1,
    ERROR_CODE_RUNTIME_ENTRY_V1_SIZE, EXECUTION_PROFILE_ACTIVE_DIGEST_LEN,
    EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET, EXECUTION_PROFILE_ALIGNMENT,
    EXECUTION_PROFILE_CONFIG_PREFIX_BYTES, EXECUTION_PROFILE_MAX_BYTES,
    EXECUTION_PROFILE_MAX_BYTES_U32, EXECUTION_PROFILE_TABLE_COUNT, ErrorCodeRuntimeEntryV1,
    FunctionKCallAbiV1, HELPER_RUNTIME_ENTRY_V1_SIZE, HOST_WORK_COST_ENTRY_V1_SIZE,
    HelperRuntimeEntryV1, HostWorkCostEntryV1, KCALL_PROVIDER_CORE, KCALL_PROVIDER_FIXED,
    KCALL_PROVIDER_FUNCTION, KCALL_SECURITY_RUNTIME_ENTRY_V1_SIZE, KCALL_TABLE_ENTRY_V2_SIZE,
    KCallSecurityRuntimeEntryV1, KCallTableEntryV2, KernelModuleDescriptorV1,
    MAX_CALL_ENVELOPE_BYTES, MAX_EFFECT_CANDIDATE_COUNT, MAX_FRAME_COUNT, MAX_GRANT_COUNT,
    MAX_MODULE_CONFIG_BYTES, MAX_MODULE_COUNT, MODULE_CONFIG_RUNTIME_ENTRY_V1_SIZE,
    MODULE_DESCRIPTOR_REF_INVALID, MODULE_KIND_FUNCTION, MODULE_KIND_POLICY, MODULE_KIND_SECURITY,
    ModuleConfigRuntimeEntryV1, OBJECT_DELETE_FORBIDDEN, OBJECT_DELETE_MODULE_ONLY,
    OBJECT_DELETE_OWNER, OBJECT_TYPE_RUNTIME_ENTRY_V1_SIZE, ObjectDeletePolicyV1,
    ObjectTypeRuntimeEntryV1, POLICY_ID_INVALID, POLICY_RUNTIME_ENTRY_V1_SIZE,
    PROFILE_ABSOLUTE_MAX_OBJECT_TYPE_COUNT, PROFILE_MAX_CALL_ENVELOPE_BYTES,
    PROFILE_MAX_EFFECT_CANDIDATE_COUNT, PROFILE_MAX_ERROR_CODE_COUNT, PROFILE_MAX_FRAME_COUNT,
    PROFILE_MAX_FUNCTION_KCALL_COUNT, PROFILE_MAX_FUNCTION_MODULE_COUNT, PROFILE_MAX_GRANT_COUNT,
    PROFILE_MAX_KCALL_HOOK_COUNT, PROFILE_MAX_MODULE_CONFIG_BYTES, PROFILE_MAX_MODULE_CONFIG_COUNT,
    PROFILE_MAX_MODULE_COUNT, PROFILE_MAX_OBJECT_TYPE_COUNT, PROFILE_MAX_POLICY_MODULE_COUNT,
    PROFILE_MAX_SECURITY_MODULE_COUNT, PROFILE_MAX_SYSTEM_HOOK_COUNT, PROFILE_MAX_UNBOUNDED_ROWS,
    PROFILE_OBJECT_MIN_CAPACITY, PROFILE_SPAN_REF_SIZE, PROFILE_SPAN_REF_V1_SIZE,
    PROFILE_TABLE_REF_SIZE, PROFILE_TABLE_REF_V1_SIZE, PolicyRuntimeEntryV1, ProfileSpanRefV1,
    ProfileTableRefV1, RESOURCE_LIMITS_V1_SIZE, ResourceLimitsV1, SYSTEM_HOOK_CALL_ENTER,
    SYSTEM_HOOK_RUNTIME_ENTRY_V1_SIZE, SYSTEM_HOOK_TX_EFFECT_CHECK, SecurityModuleHelperTableV2,
    SystemHookRuntimeEntryV1, TRACE_REQUIREMENT_EFFECT, TRACE_REQUIREMENT_LINEAGE,
    object_delete_policy_is_known,
};
use super::hook::provider::{KERNEL_BUILTIN, SECURITY_MODULE, SecurityProviderV1};
use crate::protocol::stable_v1::records::call_id::HCALL_BIT;
use crate::protocol::stable_v1::records::core::PAGE_SIZE;
use core::cmp::Ordering;
use core::mem::{offset_of, size_of};
pub const EXECUTION_PROFILE_V6_MAGIC: u32 = u32::from_le_bytes(*b"TFP6");
pub const EXECUTION_PROFILE_V6_VERSION: u32 = 6;
pub const EXECUTION_PROFILE_V5_MAGIC: u32 = u32::from_le_bytes(*b"TFP5");
pub const EXECUTION_PROFILE_MAGIC: u32 = EXECUTION_PROFILE_V5_MAGIC;
pub const EXECUTION_PROFILE_VERSION: u32 = 5;
pub const EXECUTION_PROFILE_V5_VERSION: u32 = 5;
pub const EXECUTION_PROFILE_HEADER_SIZE: usize = 300;
pub const EXECUTION_PROFILE_HEADER_SIZE_U32: u32 = 300;
pub const EXECUTION_PROFILE_SEAL_DIGEST_OFFSET: usize = 268;
pub const ACTIVE_REVISION_DOMAIN: &[u8] = b"TxPlane/ActiveRevisionV1\0";
pub const PROFILE_SEAL_DOMAIN: &[u8] = b"TxPlane/ProfileSealV2\0";

/// The fixed profile header.  The field order is the wire order from
/// the V1 wire format. Rust padding is excluded.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionProfileV5 {
    pub magic: u32,
    pub version: u32,
    pub header_size: u32,
    pub total_size: u32,
    pub flags: u32,
    pub config_version_lo: u32,
    pub config_version_hi: u32,
    pub trace_level: u32,
    pub active_revision_digest: [u8; 32],
    pub kernel_release_digest_ref: u32,
    pub reserved0: u32,
    pub module_descriptor_table: ProfileTableRefV1,
    pub code_digest_table: ProfileTableRefV1,
    pub policy_table: ProfileTableRefV1,
    pub kcall_table: ProfileTableRefV1,
    pub function_abi_table: ProfileTableRefV1,
    pub kcall_security_table: ProfileTableRefV1,
    pub system_hook_table: ProfileTableRefV1,
    pub error_code_table: ProfileTableRefV1,
    pub helper_table: ProfileTableRefV1,
    pub cost_schedule_table: ProfileTableRefV1,
    pub resource_limits_table: ProfileTableRefV1,
    pub object_type_table: ProfileTableRefV1,
    pub module_config_table: ProfileTableRefV1,
    pub service_import_table: ProfileTableRefV1,
    pub config_bytes: ProfileSpanRefV1,
    pub reserved: [u32; 5],
    pub profile_seal_digest: [u8; 32],
}

impl ExecutionProfileV5 {
    pub const BYTE_LEN: usize = EXECUTION_PROFILE_HEADER_SIZE;

    /// V6 shares the fixed header carrier, but gives the first three formerly
    /// reserved words an explicit provider-table meaning. V5 still requires
    /// all five words to be zero; changing only the version is never valid.
    #[inline]
    pub const fn has_security_providers(self) -> bool {
        self.magic == EXECUTION_PROFILE_V6_MAGIC && self.version == EXECUTION_PROFILE_V6_VERSION
    }

    #[inline]
    pub const fn security_provider_table(self) -> ProfileTableRefV1 {
        if self.has_security_providers() {
            ProfileTableRefV1 {
                offset: self.reserved[0],
                count: self.reserved[1],
                entry_size: self.reserved[2],
            }
        } else {
            ProfileTableRefV1::empty()
        }
    }

    #[inline]
    pub fn security_provider(self, blob: &[u8], reference: u32) -> Option<SecurityProviderV1> {
        let table = self.security_provider_table();
        if reference == 0 || reference > table.count {
            return None;
        }
        let start = (table.offset as usize)
            .checked_add((reference as usize - 1).checked_mul(SecurityProviderV1::BYTE_LEN)?)?;
        SecurityProviderV1::from_le_bytes(
            blob.get(start..start.checked_add(SecurityProviderV1::BYTE_LEN)?)?,
        )
    }

    #[must_use]
    pub const fn empty(total_size: u32) -> Self {
        Self {
            magic: EXECUTION_PROFILE_V5_MAGIC,
            version: EXECUTION_PROFILE_VERSION,
            header_size: EXECUTION_PROFILE_HEADER_SIZE_U32,
            total_size,
            flags: 0,
            config_version_lo: 0,
            config_version_hi: 0,
            trace_level: TRACE_REQUIREMENT_EFFECT,
            active_revision_digest: [0; 32],
            kernel_release_digest_ref: 0,
            reserved0: 0,
            module_descriptor_table: ProfileTableRefV1::empty(),
            code_digest_table: ProfileTableRefV1::empty(),
            policy_table: ProfileTableRefV1::empty(),
            kcall_table: ProfileTableRefV1::empty(),
            function_abi_table: ProfileTableRefV1::empty(),
            kcall_security_table: ProfileTableRefV1::empty(),
            system_hook_table: ProfileTableRefV1::empty(),
            error_code_table: ProfileTableRefV1::empty(),
            helper_table: ProfileTableRefV1::empty(),
            cost_schedule_table: ProfileTableRefV1::empty(),
            resource_limits_table: ProfileTableRefV1::empty(),
            object_type_table: ProfileTableRefV1::empty(),
            module_config_table: ProfileTableRefV1::empty(),
            service_import_table: ProfileTableRefV1::empty(),
            config_bytes: ProfileSpanRefV1::empty(),
            reserved: [0; 5],
            profile_seal_digest: [0; 32],
        }
    }

    #[must_use]
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_u32(&mut out, 0, self.magic);
        write_u32(&mut out, 4, self.version);
        write_u32(&mut out, 8, self.header_size);
        write_u32(&mut out, 12, self.total_size);
        write_u32(&mut out, 16, self.flags);
        write_u32(&mut out, 20, self.config_version_lo);
        write_u32(&mut out, 24, self.config_version_hi);
        write_u32(&mut out, 28, self.trace_level);
        out[32..64].copy_from_slice(&self.active_revision_digest);
        write_u32(&mut out, 64, self.kernel_release_digest_ref);
        write_u32(&mut out, 68, self.reserved0);
        let refs = [
            self.module_descriptor_table,
            self.code_digest_table,
            self.policy_table,
            self.kcall_table,
            self.function_abi_table,
            self.kcall_security_table,
            self.system_hook_table,
            self.error_code_table,
            self.helper_table,
            self.cost_schedule_table,
            self.resource_limits_table,
            self.object_type_table,
            self.module_config_table,
            self.service_import_table,
        ];
        let mut offset = 72;
        for reference in refs {
            out[offset..offset + 12].copy_from_slice(&reference.to_le_bytes());
            offset += 12;
        }
        out[240..248].copy_from_slice(&self.config_bytes.to_le_bytes());
        for (index, word) in self.reserved.into_iter().enumerate() {
            write_u32(&mut out, 248 + index * 4, word);
        }
        out[268..300].copy_from_slice(&self.profile_seal_digest);
        out
    }

    #[must_use]
    #[inline]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let mut refs = [ProfileTableRefV1::empty(); 14];
        let mut index = 0;
        while index < refs.len() {
            refs[index] = ProfileTableRefV1::from_le_bytes(&bytes[72 + index * 12..])?;
            index += 1;
        }
        let mut reserved = [0u32; 5];
        for (index, word) in reserved.iter_mut().enumerate() {
            *word = read_u32(bytes, 248 + index * 4)?;
        }
        Some(Self {
            magic: read_u32(bytes, 0)?,
            version: read_u32(bytes, 4)?,
            header_size: read_u32(bytes, 8)?,
            total_size: read_u32(bytes, 12)?,
            flags: read_u32(bytes, 16)?,
            config_version_lo: read_u32(bytes, 20)?,
            config_version_hi: read_u32(bytes, 24)?,
            trace_level: read_u32(bytes, 28)?,
            active_revision_digest: bytes[32..64].try_into().ok()?,
            kernel_release_digest_ref: read_u32(bytes, 64)?,
            reserved0: read_u32(bytes, 68)?,
            module_descriptor_table: refs[0],
            code_digest_table: refs[1],
            policy_table: refs[2],
            kcall_table: refs[3],
            function_abi_table: refs[4],
            kcall_security_table: refs[5],
            system_hook_table: refs[6],
            error_code_table: refs[7],
            helper_table: refs[8],
            cost_schedule_table: refs[9],
            resource_limits_table: refs[10],
            object_type_table: refs[11],
            module_config_table: refs[12],
            service_import_table: refs[13],
            config_bytes: ProfileSpanRefV1::from_le_bytes(&bytes[240..])?,
            reserved,
            profile_seal_digest: bytes[268..300].try_into().ok()?,
        })
    }

    /// Validate the structural and cross-reference rules that do not require
    /// cryptographic support.  Call [`Self::validate_with_digest`] when the
    /// `domain-image-integrity` feature is enabled.
    #[inline]
    pub fn validate(&self, blob: &[u8]) -> Result<(), ProfileError> {
        self.validate_inner(blob, false)
    }

    /// Decode and structurally validate one complete profile in one step.
    #[inline]
    pub fn decode_and_validate(blob: &[u8]) -> Result<Self, ProfileError> {
        let profile = Self::from_le_bytes(blob).ok_or(ProfileError::InvalidTotalSize)?;
        profile.validate(blob)?;
        Ok(profile)
    }

    #[cfg(feature = "domain-image-integrity")]
    #[inline]
    pub fn validate_with_digest(&self, blob: &[u8]) -> Result<(), ProfileError> {
        self.validate_inner(blob, true)
    }

    /// Decode and validate a profile including its SHA-256 seal.
    #[cfg(feature = "domain-image-integrity")]
    #[inline]
    pub fn decode_and_validate_with_digest(blob: &[u8]) -> Result<Self, ProfileError> {
        let profile = Self::from_le_bytes(blob).ok_or(ProfileError::InvalidTotalSize)?;
        profile.validate_with_digest(blob)?;
        Ok(profile)
    }

    #[cfg(not(feature = "domain-image-integrity"))]
    #[inline]
    pub fn validate_with_digest(&self, blob: &[u8]) -> Result<(), ProfileError> {
        let _ = blob;
        Err(ProfileError::DigestUnavailable)
    }

    fn validate_inner(&self, blob: &[u8], check_digest: bool) -> Result<(), ProfileError> {
        if blob.len() < EXECUTION_PROFILE_HEADER_SIZE {
            return Err(ProfileError::InvalidTotalSize);
        }
        if Self::from_le_bytes(blob).is_none_or(|decoded| decoded != *self) {
            return Err(ProfileError::InvalidHeaderEncoding);
        }
        if self.magic != EXECUTION_PROFILE_V5_MAGIC && self.magic != EXECUTION_PROFILE_V6_MAGIC {
            return Err(ProfileError::InvalidMagic);
        }
        if !((self.magic == EXECUTION_PROFILE_V5_MAGIC
            && self.version == EXECUTION_PROFILE_V5_VERSION)
            || self.has_security_providers())
        {
            return Err(ProfileError::UnsupportedVersion);
        }
        if self.header_size != EXECUTION_PROFILE_HEADER_SIZE_U32 {
            return Err(ProfileError::InvalidHeaderSize);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || (if self.has_security_providers() {
                &self.reserved[3..]
            } else {
                &self.reserved[..]
            })
            .iter()
            .any(|word| *word != 0)
        {
            return Err(ProfileError::ReservedNonZero);
        }
        if !matches!(
            self.trace_level,
            TRACE_REQUIREMENT_EFFECT | TRACE_REQUIREMENT_LINEAGE
        ) {
            return Err(ProfileError::InvalidTraceLevel);
        }
        if self.total_size < EXECUTION_PROFILE_HEADER_SIZE_U32
            || self.total_size > EXECUTION_PROFILE_MAX_BYTES_U32
            || !self.total_size.is_multiple_of(EXECUTION_PROFILE_ALIGNMENT)
            || blob.len() != self.total_size as usize
        {
            return Err(ProfileError::InvalidTotalSize);
        }
        if check_digest {
            #[cfg(feature = "domain-image-integrity")]
            {
                if digest_is_zero(&self.active_revision_digest)
                    || digest_is_zero(&self.profile_seal_digest)
                {
                    return Err(ProfileError::MissingDigest);
                }
                if compute_active_revision_digest(blob) != Some(self.active_revision_digest) {
                    return Err(ProfileError::DigestMismatch);
                }
                if compute_profile_seal_digest(blob) != Some(self.profile_seal_digest) {
                    return Err(ProfileError::ProfileSealMismatch);
                }
            }
        }

        let refs = self.table_refs();
        let expected = Self::expected_entry_sizes();
        let mut ranges = [(0usize, 0usize); 16];
        let mut range_count = 0usize;
        for (index, reference) in refs.iter().enumerate() {
            let expected_size = expected[index];
            if reference.count == 0 {
                if !reference.is_empty() {
                    return Err(ProfileError::MalformedEmptyReference);
                }
                continue;
            }
            if reference.offset < self.header_size
                || !reference.offset.is_multiple_of(EXECUTION_PROFILE_ALIGNMENT)
                || u32::try_from(expected_size).ok() != Some(reference.entry_size)
            {
                return Err(ProfileError::InvalidTableReference);
            }
            if (index == 8 || index == 10) && reference.count != 1 {
                return Err(ProfileError::InvalidTableCount);
            }
            if reference.count > Self::table_capacity(index) {
                return Err(ProfileError::CapacityExceeded);
            }
            let Some(range) = reference.byte_range(self.total_size) else {
                return Err(ProfileError::OutOfRange);
            };
            ranges[range_count] = range;
            range_count += 1;
        }

        let providers = self.security_provider_table();
        if self.has_security_providers() {
            if providers.count == 0
                || providers.count > PROFILE_MAX_SECURITY_MODULE_COUNT
                || providers.entry_size != SecurityProviderV1::BYTE_LEN as u32
                || providers.offset < self.header_size
                || providers.offset % 4 != 0
            {
                return Err(ProfileError::InvalidTableReference);
            }
            ranges[range_count] = providers
                .byte_range(self.total_size)
                .ok_or(ProfileError::OutOfRange)?;
            range_count += 1;
        }

        if self.config_bytes.length == 0 {
            if !self.config_bytes.is_empty() {
                return Err(ProfileError::MalformedEmptyReference);
            }
        } else {
            if self.config_bytes.offset < self.header_size
                || !self
                    .config_bytes
                    .offset
                    .is_multiple_of(EXECUTION_PROFILE_ALIGNMENT)
                || self.config_bytes.length < 4
            {
                return Err(ProfileError::InvalidConfigSpan);
            }
            let Some(range) = self.config_bytes.byte_range(self.total_size) else {
                return Err(ProfileError::OutOfRange);
            };
            ranges[range_count] = range;
            range_count += 1;
            // A zero prefix makes config index zero unambiguous.
            if blob[range.0..range.0 + 4].iter().any(|byte| *byte != 0) {
                return Err(ProfileError::NonZeroConfigPrefix);
            }
        }

        // Every range is disjoint, and every unreferenced byte after the
        // header is canonical zero padding.  Sorting is local and bounded.
        // V2 has one canonical physical order: thirteen tables, then config.
        // Do not sort malformed input into another accepted representation.
        let mut cursor = self.header_size as usize;
        for &(start, end) in &ranges[..range_count] {
            if start != cursor {
                return Err(ProfileError::NonCanonicalLayout);
            }
            if blob[cursor..start].iter().any(|byte| *byte != 0) {
                return Err(ProfileError::NonZeroPadding);
            }
            cursor = end;
        }
        let aligned_end = cursor.checked_add(3).ok_or(ProfileError::OutOfRange)? & !3;
        if aligned_end != self.total_size as usize {
            return Err(ProfileError::NonCanonicalLayout);
        }
        if blob[cursor..self.total_size as usize]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ProfileError::NonZeroPadding);
        }

        self.validate_tables(blob, &refs, &expected)?;
        self.validate_canonical_indices(blob)
    }

    pub fn table_refs(self) -> [ProfileTableRefV1; 14] {
        [
            self.module_descriptor_table,
            self.code_digest_table,
            self.policy_table,
            self.kcall_table,
            self.function_abi_table,
            self.kcall_security_table,
            self.system_hook_table,
            self.error_code_table,
            self.helper_table,
            self.cost_schedule_table,
            self.resource_limits_table,
            self.object_type_table,
            self.module_config_table,
            self.service_import_table,
        ]
    }

    pub const fn expected_entry_sizes() -> [usize; 14] {
        [
            KernelModuleDescriptorV1::BYTE_LEN,
            CodeDigestV1::BYTE_LEN,
            POLICY_RUNTIME_ENTRY_V1_SIZE,
            KCALL_TABLE_ENTRY_V2_SIZE,
            FunctionKCallAbiV1::BYTE_LEN,
            KCALL_SECURITY_RUNTIME_ENTRY_V1_SIZE,
            SYSTEM_HOOK_RUNTIME_ENTRY_V1_SIZE,
            ERROR_CODE_RUNTIME_ENTRY_V1_SIZE,
            HELPER_RUNTIME_ENTRY_V1_SIZE,
            HOST_WORK_COST_ENTRY_V1_SIZE,
            RESOURCE_LIMITS_V1_SIZE,
            OBJECT_TYPE_RUNTIME_ENTRY_V1_SIZE,
            MODULE_CONFIG_RUNTIME_ENTRY_V1_SIZE,
            super::context::object_services::ServiceBindingV1::BYTE_LEN,
        ]
    }

    const fn table_capacity(index: usize) -> u32 {
        match index {
            0 => PROFILE_MAX_MODULE_COUNT,
            1 => PROFILE_MAX_MODULE_COUNT + 1, // kernel release digest may be extra
            2 => PROFILE_MAX_POLICY_MODULE_COUNT,
            3 => PROFILE_MAX_UNBOUNDED_ROWS,
            4 => PROFILE_MAX_FUNCTION_KCALL_COUNT,
            5 => PROFILE_MAX_KCALL_HOOK_COUNT,
            6 => PROFILE_MAX_SYSTEM_HOOK_COUNT,
            7 => PROFILE_MAX_ERROR_CODE_COUNT,
            8 => 1,
            9 => PROFILE_MAX_UNBOUNDED_ROWS,
            10 => 1,
            11 => PROFILE_ABSOLUTE_MAX_OBJECT_TYPE_COUNT,
            12 => PROFILE_MAX_MODULE_CONFIG_COUNT,
            13 => PROFILE_MAX_MODULE_COUNT * super::context::object_services::MAX_IMPORTS,
            _ => 0,
        }
    }

    fn validate_tables(
        &self,
        blob: &[u8],
        refs: &[ProfileTableRefV1; 14],
        _expected: &[usize; 14],
    ) -> Result<(), ProfileError> {
        let descriptors = table_bytes(blob, refs[0]);
        let digests = table_bytes(blob, refs[1]);
        let policies = table_bytes(blob, refs[2]);
        let kcalls = table_bytes(blob, refs[3]);
        let function_abis = table_bytes(blob, refs[4]);
        let security = table_bytes(blob, refs[5]);
        let system = table_bytes(blob, refs[6]);
        let errors = table_bytes(blob, refs[7]);
        let helpers = table_bytes(blob, refs[8]);
        let costs = table_bytes(blob, refs[9]);
        let resources = table_bytes(blob, refs[10]);
        let objects = table_bytes(blob, refs[11]);
        let configs = table_bytes(blob, refs[12]);

        if self.kernel_release_digest_ref == 0
            || self.kernel_release_digest_ref > refs[1].count
            || !digest_at(digests, self.kernel_release_digest_ref)
                .is_some_and(|digest| digest.iter().any(|byte| *byte != 0))
        {
            return Err(ProfileError::InvalidReference);
        }

        // Digest rows are lexicographically sorted and unique.
        let mut previous_digest: Option<[u8; 32]> = None;
        for index in 0..refs[1].count as usize {
            let digest = CodeDigestV1::from_le_bytes(&digests[index * CodeDigestV1::BYTE_LEN..])
                .ok_or(ProfileError::MalformedRecord)?
                .sha256;
            if digest.iter().all(|byte| *byte == 0) {
                return Err(ProfileError::InvalidValue);
            }
            if let Some(previous) = previous_digest {
                if previous.cmp(&digest) != Ordering::Less {
                    return Err(ProfileError::UnsortedOrDuplicate);
                }
            }
            previous_digest = Some(digest);
        }

        let mut previous_module = None;
        let mut policy_count = 0u32;
        let mut security_module_count = 0u32;
        let mut function_module_count = 0u32;
        for index in 0..refs[0].count as usize {
            let descriptor = KernelModuleDescriptorV1::from_le_bytes(
                &descriptors[index * KernelModuleDescriptorV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if !descriptor.well_formed()
                || (descriptor.module_kind == MODULE_KIND_SECURITY
                    && descriptor.abi_version != if self.has_security_providers() { 4 } else { 3 })
                || descriptor.code_digest_ref > refs[1].count
                || descriptor
                    .code_digest_ref
                    .checked_sub(1)
                    .and_then(|row| digest_at(digests, row + 1))
                    .is_none()
            {
                return Err(ProfileError::InvalidValue);
            }
            // A snapshot must retain at least the trace material required by
            // every active module.  Rejecting a lower profile level here keeps
            // the requirement from being silently deferred to execution.
            if descriptor.trace_requirement > self.trace_level {
                return Err(ProfileError::InvalidTraceLevel);
            }
            if let Some(previous) = previous_module {
                if previous >= descriptor.module_id {
                    return Err(ProfileError::UnsortedOrDuplicate);
                }
            }
            previous_module = Some(descriptor.module_id);
            match descriptor.module_kind {
                MODULE_KIND_POLICY => policy_count += 1,
                MODULE_KIND_SECURITY => security_module_count += 1,
                MODULE_KIND_FUNCTION => function_module_count += 1,
                _ => return Err(ProfileError::InvalidValue),
            }
        }

        // Function ABI rows are fixed artifact metadata. Their layout and
        // error references are artifact-local, so this profile decoder checks
        // the wire but deliberately does not reinterpret those indices as
        // indices into the active global error table.
        for index in 0..refs[4].count as usize {
            FunctionKCallAbiV1::from_le_bytes(
                &function_abis[index * FunctionKCallAbiV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
        }

        let limits =
            ResourceLimitsV1::from_le_bytes(resources).ok_or(ProfileError::MalformedRecord)?;
        if !limits.is_suite4_demo() {
            return Err(ProfileError::InvalidResourceLimits);
        }
        if refs[0].count > limits.max_module_count
            || policy_count > limits.max_policy_module_count
            || security_module_count > limits.max_security_module_count
            || function_module_count > limits.max_function_module_count
            // `KCallTable` is the merged runtime directory: it contains the
            // immutable core KCALL rows as well as rows exported by active
            // function modules.  Its count is therefore bounded by the
            // profile blob/range checks, not by the function-only resource
            // limit.  The corresponding function-only table is
            // `function_abi_table` (refs[4]).
            || refs[4].count > limits.max_function_kcall_count
            || refs[5].count > limits.max_kcall_hook_count
            || refs[6].count > limits.max_system_hook_count
            || refs[7].count > limits.max_error_code_count
            || refs[11].count > limits.max_object_type_count
            || refs[12].count > limits.max_module_config_count
            || self.config_bytes.length > limits.max_module_config_bytes
        {
            return Err(ProfileError::CapacityExceeded);
        }
        if security_module_count != 0 && refs[8].count != 1 {
            return Err(ProfileError::InvalidTableCount);
        }

        let descriptor_at = |reference: u32| -> Option<KernelModuleDescriptorV1> {
            if reference == 0 || reference > refs[0].count {
                return None;
            }
            let index = reference as usize - 1;
            KernelModuleDescriptorV1::from_le_bytes(
                &descriptors[index * KernelModuleDescriptorV1::BYTE_LEN..],
            )
        };
        let config_at = |reference: u32| -> Option<ModuleConfigRuntimeEntryV1> {
            if reference == 0 || reference > refs[12].count {
                return None;
            }
            let index = reference as usize - 1;
            ModuleConfigRuntimeEntryV1::from_le_bytes(
                &configs[index * ModuleConfigRuntimeEntryV1::BYTE_LEN..],
            )
        };

        let provider_table = self.security_provider_table();
        let mut next_provider_config = 0u32;
        let mut provider_modules = 0u32;
        let mut previous_provider_id = None;
        for reference in 1..=provider_table.count {
            let row = self
                .security_provider(blob, reference)
                .ok_or(ProfileError::MalformedRecord)?;
            if previous_provider_id.is_some_and(|id| id >= row.module_id)
                || (row.config_count != 0 && row.config_first != next_provider_config)
                || row
                    .config_first
                    .checked_add(row.config_count)
                    .is_none_or(|end| end > refs[12].count)
            {
                return Err(ProfileError::NonCanonicalIndices);
            }
            match row.provider_kind {
                SECURITY_MODULE
                    if descriptor_at(row.module_descriptor_ref).is_some_and(|m| {
                        m.module_id == row.module_id
                            && m.module_kind == MODULE_KIND_SECURITY
                            && m.abi_version == 4
                    }) =>
                {
                    provider_modules += 1;
                }
                KERNEL_BUILTIN
                    if (0..refs[0].count).all(|i| {
                        descriptor_at(i + 1).is_some_and(|m| m.module_id != row.module_id)
                    }) => {}
                _ => return Err(ProfileError::InvalidReference),
            }
            next_provider_config += row.config_count;
            previous_provider_id = Some(row.module_id);
        }
        if self.has_security_providers()
            && (next_provider_config != refs[12].count || provider_modules != security_module_count)
        {
            return Err(ProfileError::NonCanonicalIndices);
        }
        let security_binding_valid = |reference: u32, config_ref: u32, hook: u32| -> bool {
            if self.has_security_providers() {
                self.security_provider(blob, reference).is_some_and(|p| {
                    p.hook_mask & hook != 0
                        && config_ref > p.config_first
                        && config_ref <= p.config_first + p.config_count
                })
            } else {
                descriptor_at(reference).is_some_and(|d| d.module_kind == MODULE_KIND_SECURITY)
                    && (config_ref == 0 || config_at(config_ref).is_some())
            }
        };

        let mut previous_import = None;
        let services = table_bytes(blob, refs[13]);
        for bytes in
            services.chunks_exact(super::context::object_services::ServiceBindingV1::BYTE_LEN)
        {
            let row = super::context::object_services::ServiceBindingV1::from_le_bytes(bytes)
                .ok_or(ProfileError::MalformedRecord)?;
            let key = (row.module_descriptor_ref, row.import.import_id);
            if !row.import.valid()
                || row.module_descriptor_ref == 0
                || previous_import.is_some_and(|old| old >= key)
                || descriptor_at(row.module_descriptor_ref)
                    .is_none_or(|m| m.module_kind != MODULE_KIND_FUNCTION)
            {
                return Err(ProfileError::InvalidValue);
            }
            previous_import = Some(key);
        }
        let mut previous_policy = None;
        for index in 0..refs[2].count as usize {
            let row = PolicyRuntimeEntryV1::from_le_bytes(
                &policies[index * PolicyRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if row.reserved != 0
                || row.policy_id == POLICY_ID_INVALID
                || row.module_descriptor_ref == 0
                || descriptor_at(row.module_descriptor_ref)
                    .is_none_or(|descriptor| descriptor.module_kind != MODULE_KIND_POLICY)
                || previous_policy.is_some_and(|previous| previous >= row.policy_id)
            {
                return Err(ProfileError::InvalidValue);
            }
            previous_policy = Some(row.policy_id);
        }

        let mut previous_kcall = None;
        for index in 0..refs[3].count as usize {
            let row =
                KCallTableEntryV2::from_le_bytes(&kcalls[index * KCallTableEntryV2::BYTE_LEN..])
                    .ok_or(ProfileError::MalformedRecord)?;
            let builtin = row.provider_kind == KCALL_PROVIDER_FIXED
                && row.handler_entry_offset == 0
                && row.function_abi_ref == 0;
            let core = row.provider_kind == KCALL_PROVIDER_CORE
                && row.handler_entry_offset == 0
                && row.function_abi_ref == 0
                && (super::coin::basic::Service::from_kcall(row.kcall_id).is_some()
                    || super::context::services::is_service(row.kcall_id));
            let function = row.provider_kind == KCALL_PROVIDER_FUNCTION
                && row.handler_entry_offset != 0
                && row.function_abi_ref != 0
                && row.function_abi_ref <= refs[4].count;
            // A profile KCall row must stay in the KCALL namespace.  Zero is
            // the invalid call id and the high bit is reserved for HCALLs;
            // accepting either here would let a malformed profile alias a
            // host call or the invalid trap path. Core KCALLs have no linked
            // function address/ABI reference; extension KCALLs require both.
            if row.kcall_id == 0
                || row.kcall_id == super::coin::COIN_SERVICE_KCALL_ID
                || row.kcall_id & HCALL_BIT != 0
                || row.handler_entry_offset % 4 != 0
                || (!builtin && !core && !function)
                || (row.security_count == 0 && row.security_first != 0)
                || row
                    .security_first
                    .checked_add(row.security_count)
                    .is_none_or(|end| end > refs[5].count)
                || previous_kcall.is_some_and(|previous| previous >= row.kcall_id)
            {
                return Err(ProfileError::InvalidValue);
            }
            // The first Core rollout has no internal-service Hook payload yet.
            // Never admit a target chain that the direct object adapter could
            // silently skip. P3 must add source-aware facts before lifting this.
            if core && row.security_count != 0 {
                return Err(ProfileError::InvalidValue);
            }
            if function && row.security_count != 0 {
                let abi = FunctionKCallAbiV1::from_le_bytes(
                    &function_abis[(row.function_abi_ref as usize - 1) * FunctionKCallAbiV1::BYTE_LEN..],
                ).ok_or(ProfileError::MalformedRecord)?;
                if !self.has_security_providers() || !abi.supports_request_hook() {
                    return Err(ProfileError::InvalidValue);
                }
            }
            if row.security_count != 0 {
                let end = row.security_first + row.security_count;
                // Compare against prior rows in place. The 4 KiB Profile bound
                // keeps this scan finite and avoids a ~1.6 KiB scratch array on
                // the RV32 Kernel's fixed 4 KiB service stack.
                for prior_index in 0..index {
                    let prior = KCallTableEntryV2::from_le_bytes(
                        &kcalls[prior_index * KCallTableEntryV2::BYTE_LEN..],
                    )
                    .ok_or(ProfileError::MalformedRecord)?;
                    let prior_end = prior
                        .security_first
                        .checked_add(prior.security_count)
                        .ok_or(ProfileError::OutOfRange)?;
                    if row.security_first < prior_end && prior.security_first < end {
                        return Err(ProfileError::OverlappingSlices);
                    }
                }
            }
            previous_kcall = Some(row.kcall_id);
        }

        let has_core_coin = refs[13].count != 0
            || (0..refs[3].count as usize).any(|index| {
                KCallTableEntryV2::from_le_bytes(&kcalls[index * KCallTableEntryV2::BYTE_LEN..])
                    .is_some_and(|row| {
                        super::coin::basic::Service::from_kcall(row.kcall_id).is_some()
                    })
            });
        if has_core_coin {
            for index in 0..refs[3].count as usize {
                let row = KCallTableEntryV2::from_le_bytes(
                    &kcalls[index * KCallTableEntryV2::BYTE_LEN..],
                )
                .ok_or(ProfileError::MalformedRecord)?;
                if row.security_count != 0
                    && matches!(
                        row.kcall_id,
                        super::kcall::KCALL_OBJECT_CREATE
                            | super::kcall::KCALL_OBJECT_DELETE
                            | super::kcall::KCALL_OBJECT_TRANSFER
                            | super::kcall::KCALL_OBJECT_LOOKUP
                    )
                {
                    return Err(ProfileError::InvalidValue);
                }
            }
        }

        // Each KCall security slice is an ordered chain of distinct security
        // modules.  The slice order is meaningful, so it cannot be normalized
        // by sorting; reject duplicate module bindings in place instead.  A
        // module may legitimately protect several different KCALLs, hence the
        // check is scoped to each KCall's own slice.
        for kcall_index in 0..refs[3].count as usize {
            let kcall = KCallTableEntryV2::from_le_bytes(
                &kcalls[kcall_index * KCallTableEntryV2::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            let first = kcall.security_first as usize;
            let end = first
                .checked_add(kcall.security_count as usize)
                .ok_or(ProfileError::OutOfRange)?;
            for left in first..end {
                let left_row = KCallSecurityRuntimeEntryV1::from_le_bytes(
                    &security[left * KCallSecurityRuntimeEntryV1::BYTE_LEN..],
                )
                .ok_or(ProfileError::MalformedRecord)?;
                for right in (left + 1)..end {
                    let right_row = KCallSecurityRuntimeEntryV1::from_le_bytes(
                        &security[right * KCallSecurityRuntimeEntryV1::BYTE_LEN..],
                    )
                    .ok_or(ProfileError::MalformedRecord)?;
                    if left_row.module_descriptor_ref == right_row.module_descriptor_ref {
                        return Err(ProfileError::UnsortedOrDuplicate);
                    }
                }
            }
        }

        for index in 0..refs[5].count as usize {
            let row = KCallSecurityRuntimeEntryV1::from_le_bytes(
                &security[index * KCallSecurityRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if !security_binding_valid(
                row.module_descriptor_ref,
                row.module_config_ref,
                super::hook::SECURITY_HOOK_KCALL_REQUEST,
            ) {
                return Err(ProfileError::InvalidReference);
            }
        }

        let mut previous_event = None;
        for index in 0..refs[6].count as usize {
            let row = SystemHookRuntimeEntryV1::from_le_bytes(
                &system[index * SystemHookRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if !matches!(
                row.event_kind,
                SYSTEM_HOOK_CALL_ENTER | SYSTEM_HOOK_TX_EFFECT_CHECK
            ) || !security_binding_valid(
                row.module_descriptor_ref,
                row.module_config_ref,
                if row.event_kind == SYSTEM_HOOK_CALL_ENTER {
                    super::hook::SECURITY_HOOK_CALL_ENTER
                } else {
                    super::hook::SECURITY_HOOK_TX_EFFECT_CHECK
                },
            ) || previous_event.is_some_and(|previous| previous > row.event_kind)
            {
                return Err(ProfileError::InvalidValue);
            }
            // A SystemHook binding is identified by its event and security
            // module. The configuration object rejects duplicate pairs; the
            // sealed profile must enforce the same invariant independently so
            // a hand-built profile cannot invoke one module twice for an event
            // merely by changing the config reference.
            for previous_index in 0..index {
                let previous_row = SystemHookRuntimeEntryV1::from_le_bytes(
                    &system[previous_index * SystemHookRuntimeEntryV1::BYTE_LEN..],
                )
                .ok_or(ProfileError::MalformedRecord)?;
                if previous_row.event_kind == row.event_kind
                    && previous_row.module_descriptor_ref == row.module_descriptor_ref
                {
                    return Err(ProfileError::UnsortedOrDuplicate);
                }
            }
            previous_event = Some(row.event_kind);
        }

        let mut previous_error = None;
        for index in 0..refs[7].count as usize {
            let row = ErrorCodeRuntimeEntryV1::from_le_bytes(
                &errors[index * ErrorCodeRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if row.error_code == 0
                || previous_error.is_some_and(|previous| previous >= row.error_code)
            {
                return Err(ProfileError::UnsortedOrDuplicate);
            }
            previous_error = Some(row.error_code);
        }

        if refs[8].count == 1 {
            let helper = HelperRuntimeEntryV1::from_le_bytes(helpers)
                .ok_or(ProfileError::MalformedRecord)?;
            // The profile validator cannot know the linked kernel image span;
            // it still enforces the complete wire shape and leaves RX-range
            // checking to the loader's `well_formed_in_rx` gate.
            if helper.magic
                != crate::protocol::stable_v1::records::hook::SECURITY_MODULE_HELPER_MAGIC
                || helper.version != crate::protocol::stable_v1::records::hook::SECURITY_HOOK_ABI_V2
                || helper.byte_len != 32
                || helper.flags != 0
                || !helper.has_canonical_offsets()
            {
                return Err(ProfileError::InvalidValue);
            }
        }

        let mut previous_cost = None;
        let mut effect_cost_seen = false;
        for index in 0..refs[9].count as usize {
            let row =
                HostWorkCostEntryV1::from_le_bytes(&costs[index * HostWorkCostEntryV1::BYTE_LEN..])
                    .ok_or(ProfileError::MalformedRecord)?;
            if previous_cost.is_some_and(|previous| previous >= row.cost_key) {
                return Err(ProfileError::UnsortedOrDuplicate);
            }
            if row.cost_key == COST_KEY_EFFECT_OBSERVE_V1
                && (row.base != 64 || row.per_input_unit != 8 || row.per_output_byte != 4)
            {
                return Err(ProfileError::InvalidCost);
            }
            if row.cost_key == COST_KEY_EFFECT_OBSERVE_V1 {
                effect_cost_seen = true;
            }
            previous_cost = Some(row.cost_key);
        }
        if !effect_cost_seen {
            return Err(ProfileError::InvalidCost);
        }

        let mut previous_object = None;
        for index in 0..refs[11].count as usize {
            let row = ObjectTypeRuntimeEntryV1::from_le_bytes(
                &objects[index * ObjectTypeRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            if row.object_type_id == 0
                || !object_delete_policy_is_known(row.delete_policy)
                || row.capacity_length < row.max_logical_length
                || row.capacity_length < PAGE_SIZE
                || !row.capacity_length.is_multiple_of(PAGE_SIZE)
                || previous_object.is_some_and(|previous| previous >= row.object_type_id)
            {
                return Err(ProfileError::InvalidValue);
            }
            previous_object = Some(row.object_type_id);
        }

        // Config rows are relative to config_bytes and must not reach its
        // reserved four-byte prefix.  Multiple bindings are allowed to share
        // one immutable config span (the profile docs explicitly permit this),
        // so overlapping rows are intentional here.
        let config_len = self.config_bytes.length;
        for index in 0..refs[12].count as usize {
            let row = ModuleConfigRuntimeEntryV1::from_le_bytes(
                &configs[index * ModuleConfigRuntimeEntryV1::BYTE_LEN..],
            )
            .ok_or(ProfileError::MalformedRecord)?;
            let end = row
                .offset
                .checked_add(row.length)
                .ok_or(ProfileError::OutOfRange)?;
            if self.config_bytes.length == 0 || row.offset < 4 || end > config_len {
                return Err(ProfileError::InvalidConfigSpan);
            }
        }

        Ok(())
    }
    /// Canonical indices are dense in first-use order, independent of the
    /// configuration object's historical allocation/order.
    fn validate_canonical_indices(&self, blob: &[u8]) -> Result<(), ProfileError> {
        let mut next_function = 1u32;
        let mut next_security = 0u32;
        for bytes in table_bytes(blob, self.kcall_table).chunks_exact(KCallTableEntryV2::BYTE_LEN) {
            let row =
                KCallTableEntryV2::from_le_bytes(bytes).ok_or(ProfileError::MalformedRecord)?;
            if row.function_abi_ref != 0 {
                if row.function_abi_ref != next_function {
                    return Err(ProfileError::NonCanonicalIndices);
                }
                next_function += 1;
            }
            if row.security_count != 0 {
                if row.security_first != next_security {
                    return Err(ProfileError::NonCanonicalIndices);
                }
                next_security = next_security
                    .checked_add(row.security_count)
                    .ok_or(ProfileError::OutOfRange)?;
            }
        }
        if next_function - 1 != self.function_abi_table.count
            || next_security != self.kcall_security_table.count
        {
            return Err(ProfileError::NonCanonicalIndices);
        }
        let mut next_config = 1u32;
        for (table, offset) in [
            (self.kcall_security_table, 4usize),
            (self.system_hook_table, 8usize),
        ] {
            if table.count == 0 {
                continue;
            }
            for bytes in table_bytes(blob, table).chunks_exact(table.entry_size as usize) {
                let reference = read_u32(bytes, offset).ok_or(ProfileError::MalformedRecord)?;
                if !self.has_security_providers() && reference > next_config {
                    return Err(ProfileError::NonCanonicalIndices);
                }
                if reference == next_config {
                    next_config += 1;
                }
            }
        }
        if !self.has_security_providers() && next_config - 1 != self.module_config_table.count {
            return Err(ProfileError::NonCanonicalIndices);
        }
        let configs = table_bytes(blob, self.module_config_table);
        let config = self
            .config_bytes
            .byte_range(self.total_size)
            .map_or(&[][..], |(start, end)| &blob[start..end]);
        let mut end = 4u32;
        for (index, bytes) in configs
            .chunks_exact(ModuleConfigRuntimeEntryV1::BYTE_LEN)
            .enumerate()
        {
            let row = ModuleConfigRuntimeEntryV1::from_le_bytes(bytes)
                .ok_or(ProfileError::MalformedRecord)?;
            let start = end.checked_add(3).ok_or(ProfileError::OutOfRange)? & !3;
            if row.offset != start || (row.length == 0 && !self.has_security_providers()) {
                return Err(ProfileError::NonCanonicalLayout);
            }
            if config[end as usize..start as usize]
                .iter()
                .any(|byte| *byte != 0)
            {
                return Err(ProfileError::NonZeroPadding);
            }
            end = start
                .checked_add(row.length)
                .ok_or(ProfileError::OutOfRange)?;
            let value = &config[start as usize..end as usize];
            for previous in configs[..index * ModuleConfigRuntimeEntryV1::BYTE_LEN]
                .chunks_exact(ModuleConfigRuntimeEntryV1::BYTE_LEN)
            {
                let prior = ModuleConfigRuntimeEntryV1::from_le_bytes(previous)
                    .ok_or(ProfileError::MalformedRecord)?;
                if !self.has_security_providers()
                    && &config[prior.offset as usize..(prior.offset + prior.length) as usize]
                        == value
                {
                    return Err(ProfileError::NonCanonicalIndices);
                }
            }
        }
        // No config bindings means the unique empty representation is a zero span.
        let expected = if self.module_config_table.count == 0 {
            0
        } else {
            end
        };
        if self.config_bytes.length != expected {
            return Err(ProfileError::NonCanonicalLayout);
        }
        Ok(())
    }
}

/// Structural validator failures.  No variant means “repair and continue”;
/// every failure is fail-closed at the profile bind boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileError {
    InvalidHeaderEncoding,
    InvalidMagic,
    UnsupportedVersion,
    InvalidHeaderSize,
    InvalidTotalSize,
    ReservedNonZero,
    InvalidTraceLevel,
    MissingDigest,
    DigestMismatch,
    DigestUnavailable,
    MalformedEmptyReference,
    InvalidTableReference,
    InvalidTableCount,
    CapacityExceeded,
    OutOfRange,
    InvalidConfigSpan,
    NonZeroConfigPrefix,
    OverlappingRanges,
    NonZeroPadding,
    MalformedRecord,
    InvalidReference,
    InvalidValue,
    UnsortedOrDuplicate,
    OverlappingSlices,
    InvalidResourceLimits,
    InvalidCost,
    ProfileSealMismatch,
    NonCanonicalLayout,
    NonCanonicalIndices,
}

fn table_bytes(blob: &[u8], reference: ProfileTableRefV1) -> &[u8] {
    reference
        .byte_range(u32::try_from(blob.len()).unwrap_or(u32::MAX))
        .map_or(&[], |(start, end)| &blob[start..end])
}

/// Scan the complete digest. A byte-wise short-circuit zero comparison makes
/// successful Guest admission cost depend on the seal's leading zero bytes,
/// so even an inactive governance change can alter instruction/Gas totals.
/// This is a fixed-work admission check, not a cryptographic timing guarantee.
#[cfg(feature = "domain-image-integrity")]
#[inline(never)]
fn digest_is_zero(digest: &[u8; 32]) -> bool {
    digest.iter().fold(0u8, |bits, byte| bits | byte) == 0
}

fn digest_at(bytes: &[u8], reference: u32) -> Option<&[u8]> {
    if reference == 0 {
        return None;
    }
    let start = (reference as usize - 1).checked_mul(CodeDigestV1::BYTE_LEN)?;
    bytes.get(start..start + CodeDigestV1::BYTE_LEN)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

const _: [(); 300] = [(); size_of::<ExecutionProfileV5>()];
const _: () = assert!(core::mem::align_of::<ExecutionProfileV5>() == 4);
const _: () = assert!(offset_of!(ExecutionProfileV5, active_revision_digest) == 32);
const _: () = assert!(offset_of!(ExecutionProfileV5, profile_seal_digest) == 268);

/// Host construction inputs. Each table uses the unchanged fixed row encoding,
/// in the same order as `ExecutionProfileV5::table_refs`.
pub struct ExecutionProfilePartsV3<'a> {
    pub config_object_version: u64,
    pub trace_level: u32,
    pub kernel_release_digest_ref: u32,
    pub tables: [&'a [u8]; EXECUTION_PROFILE_TABLE_COUNT],
    pub config_bytes: &'a [u8],
}

/// Build the one canonical, bounded representation. Failure publishes no blob.
/// The allocating host producer is optional; guest wire validation requires no heap.
#[cfg(any(test, feature = "alloc"))]
#[inline]
pub fn encode_execution_profile(
    parts: &ExecutionProfilePartsV3<'_>,
) -> Result<alloc::vec::Vec<u8>, ProfileError> {
    encode_profile_with_providers(parts, &[])
}

/// Explicit V6 producer. Provider order is ModuleID order, and configuration
/// rows are retained per provider, including a declared empty configuration.
#[cfg(any(test, feature = "alloc"))]
#[inline]
pub fn encode_execution_profile_v6(
    parts: &ExecutionProfilePartsV3<'_>,
    providers: &[SecurityProviderV1],
) -> Result<alloc::vec::Vec<u8>, ProfileError> {
    if providers.is_empty() {
        return Err(ProfileError::InvalidTableCount);
    }
    encode_profile_with_providers(parts, providers)
}

#[cfg(any(test, feature = "alloc"))]
fn encode_profile_with_providers(
    parts: &ExecutionProfilePartsV3<'_>,
    providers: &[SecurityProviderV1],
) -> Result<alloc::vec::Vec<u8>, ProfileError> {
    let mut refs = [ProfileTableRefV1::empty(); EXECUTION_PROFILE_TABLE_COUNT];
    let sizes = ExecutionProfileV5::expected_entry_sizes();
    let mut cursor = EXECUTION_PROFILE_HEADER_SIZE;
    for (index, bytes) in parts.tables.iter().enumerate() {
        if bytes.is_empty() {
            continue;
        }
        if bytes.len() % sizes[index] != 0 {
            return Err(ProfileError::MalformedRecord);
        }
        let count = u32::try_from(bytes.len() / sizes[index])
            .map_err(|_| ProfileError::CapacityExceeded)?;
        refs[index] = ProfileTableRefV1::new(
            u32::try_from(cursor).map_err(|_| ProfileError::InvalidTotalSize)?,
            count,
            sizes[index] as u32,
        );
        cursor = cursor
            .checked_add(bytes.len())
            .ok_or(ProfileError::InvalidTotalSize)?;
        if cursor > EXECUTION_PROFILE_MAX_BYTES {
            return Err(ProfileError::CapacityExceeded);
        }
    }
    let provider_offset = cursor;
    cursor = cursor
        .checked_add(
            providers
                .len()
                .checked_mul(SecurityProviderV1::BYTE_LEN)
                .ok_or(ProfileError::CapacityExceeded)?,
        )
        .ok_or(ProfileError::CapacityExceeded)?;
    let config_offset = cursor;
    cursor = cursor
        .checked_add(parts.config_bytes.len())
        .ok_or(ProfileError::InvalidTotalSize)?;
    cursor = cursor
        .checked_add(3)
        .ok_or(ProfileError::InvalidTotalSize)?
        & !3;
    if cursor > EXECUTION_PROFILE_MAX_BYTES {
        return Err(ProfileError::CapacityExceeded);
    }
    let mut profile = ExecutionProfileV5::empty(cursor as u32);
    if !providers.is_empty() {
        profile.magic = EXECUTION_PROFILE_V6_MAGIC;
        profile.version = EXECUTION_PROFILE_V6_VERSION;
        profile.reserved = [
            provider_offset as u32,
            providers.len() as u32,
            SecurityProviderV1::BYTE_LEN as u32,
            0,
            0,
        ];
    }
    profile.config_version_lo = parts.config_object_version as u32;
    profile.config_version_hi = (parts.config_object_version >> 32) as u32;
    profile.trace_level = parts.trace_level;
    profile.kernel_release_digest_ref = parts.kernel_release_digest_ref;
    profile.module_descriptor_table = refs[0];
    profile.code_digest_table = refs[1];
    profile.policy_table = refs[2];
    profile.kcall_table = refs[3];
    profile.function_abi_table = refs[4];
    profile.kcall_security_table = refs[5];
    profile.system_hook_table = refs[6];
    profile.error_code_table = refs[7];
    profile.helper_table = refs[8];
    profile.cost_schedule_table = refs[9];
    profile.resource_limits_table = refs[10];
    profile.object_type_table = refs[11];
    profile.module_config_table = refs[12];
    profile.service_import_table = refs[13];
    if !parts.config_bytes.is_empty() {
        profile.config_bytes = ProfileSpanRefV1 {
            offset: config_offset as u32,
            length: parts.config_bytes.len() as u32,
        };
    }
    let mut blob = alloc::vec![0; cursor];
    blob[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    for (reference, source) in refs.iter().zip(parts.tables) {
        if let Some((start, end)) = reference.byte_range(profile.total_size) {
            blob[start..end].copy_from_slice(source);
        }
    }
    for (index, provider) in providers.iter().enumerate() {
        let start = provider_offset + index * SecurityProviderV1::BYTE_LEN;
        blob[start..start + SecurityProviderV1::BYTE_LEN].copy_from_slice(&provider.to_le_bytes());
    }
    blob[config_offset..config_offset + parts.config_bytes.len()]
        .copy_from_slice(parts.config_bytes);
    seal_execution_profile(&mut blob)?;
    Ok(blob)
}

/// Hashes are not a substitute for structure or ledger-source validation.
/// These helpers hash a V3-shaped blob; admission must use the full validator.
fn digest_input(blob: &[u8]) -> Option<()> {
    if !(EXECUTION_PROFILE_HEADER_SIZE..=EXECUTION_PROFILE_MAX_BYTES).contains(&blob.len())
        || blob.len() % 4 != 0
        || !matches!(
            (read_u32(blob, 0)?, read_u32(blob, 4)?),
            (EXECUTION_PROFILE_V5_MAGIC, EXECUTION_PROFILE_V5_VERSION)
                | (EXECUTION_PROFILE_V6_MAGIC, EXECUTION_PROFILE_V6_VERSION)
        )
        || read_u32(blob, 8)? != EXECUTION_PROFILE_HEADER_SIZE_U32
        || read_u32(blob, 12)? as usize != blob.len()
    {
        return None;
    }
    Some(())
}

#[must_use]
pub fn compute_active_revision_digest(blob: &[u8]) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    digest_input(blob)?;
    let mut hash = Sha256::new();
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.active_revision_domain_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count(
        "sha256.active_revision_domain_preimage_bytes",
        ACTIVE_REVISION_DOMAIN.len() + blob.len(),
    );
    hash.update(ACTIVE_REVISION_DOMAIN);
    hash.update(&blob[..20]);
    hash.update([0u8; 8]); // configuration object version is provenance, not active identity
    hash.update(&blob[28..32]);
    hash.update([0u8; 32]);
    hash.update(&blob[64..268]);
    hash.update([0u8; 32]);
    hash.update(&blob[300..]);
    Some(hash.finalize().into())
}

#[must_use]
pub fn compute_profile_seal_digest(blob: &[u8]) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    digest_input(blob)?;
    let mut hash = Sha256::new();
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.profile_seal_domain_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count(
        "sha256.profile_seal_domain_preimage_bytes",
        PROFILE_SEAL_DOMAIN.len() + blob.len(),
    );
    hash.update(PROFILE_SEAL_DOMAIN);
    hash.update(&blob[..268]);
    hash.update([0u8; 32]); // include the active digest and configuration version
    hash.update(&blob[300..]);
    Some(hash.finalize().into())
}

/// Validate canonical structure before replacing either seal.
#[inline]
pub fn seal_execution_profile(blob: &mut [u8]) -> Result<ExecutionProfileV5, ProfileError> {
    let mut profile = ExecutionProfileV5::decode_and_validate(blob)?;
    let active = compute_active_revision_digest(blob).ok_or(ProfileError::InvalidTotalSize)?;
    // Hash the prospective active field without publishing a partially sealed
    // header. The rest of the canonical blob has already passed validation.
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.profile_seal_domain_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count(
        "sha256.profile_seal_domain_preimage_bytes",
        PROFILE_SEAL_DOMAIN.len() + blob.len(),
    );
    hash.update(PROFILE_SEAL_DOMAIN);
    hash.update(&blob[..32]);
    hash.update(active);
    hash.update(&blob[64..268]);
    hash.update([0u8; 32]);
    hash.update(&blob[300..]);
    profile.active_revision_digest = active;
    profile.profile_seal_digest = hash.finalize().into();
    blob[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    Ok(profile)
}

/// A new source version gets a new seal even when its active tables are reused.
#[inline]
pub fn rebind_config_version(
    blob: &mut [u8],
    version: u64,
) -> Result<ExecutionProfileV5, ProfileError> {
    let mut profile = ExecutionProfileV5::decode_and_validate_with_digest(blob)?;
    profile.config_version_lo = version as u32;
    profile.config_version_hi = (version >> 32) as u32;
    let header = profile.to_le_bytes();
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    #[cfg(feature = "host-cost-observation")]
    let _cost = crate::support::host_cost::span("sha256.profile_seal_domain_inclusive_ns");
    #[cfg(feature = "host-cost-observation")]
    crate::support::host_cost::count(
        "sha256.profile_seal_domain_preimage_bytes",
        PROFILE_SEAL_DOMAIN.len() + blob.len(),
    );
    hash.update(PROFILE_SEAL_DOMAIN);
    hash.update(&header[..268]);
    hash.update([0u8; 32]);
    hash.update(&blob[300..]);
    profile.profile_seal_digest = hash.finalize().into();
    blob[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn fixture(version: u64, error_code: u32) -> Vec<u8> {
        let digest = CodeDigestV1::new([0x42; 32]).to_bytes();
        let cost = HostWorkCostEntryV1 {
            cost_key: COST_KEY_EFFECT_OBSERVE_V1,
            base: 64,
            per_input_unit: 8,
            per_output_byte: 4,
        }
        .to_le_bytes();
        let resources = ResourceLimitsV1::demo_limits().to_le_bytes();
        let error = ErrorCodeRuntimeEntryV1 {
            error_code,
            error_class: 1,
            message_ref: 0,
        }
        .to_le_bytes();
        let mut tables = [&[][..]; 14];
        tables[1] = &digest;
        tables[7] = &error;
        tables[9] = &cost;
        tables[10] = &resources;
        encode_execution_profile(&ExecutionProfilePartsV3 {
            config_object_version: version,
            trace_level: 1,
            kernel_release_digest_ref: 1,
            tables,
            config_bytes: &[],
        })
        .unwrap()
    }

    #[test]
    fn v6_builtin_has_no_loaded_module_and_rejects_version_or_reference_substitution() {
        use super::super::hook::provider::SEMANTIC_KERNEL_BUILTIN;
        let old = fixture(1, 77);
        let header = ExecutionProfileV5::decode_and_validate_with_digest(&old).unwrap();
        let mut tables = header.table_refs().map(|r| table_bytes(&old, r));
        let config_row = ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: 0,
        }
        .to_le_bytes();
        tables[12] = &config_row;
        let provider = SecurityProviderV1 {
            version: 1,
            row_size: 64,
            module_id: 91,
            provider_kind: KERNEL_BUILTIN,
            abi_version: 4,
            hook_mask: 1,
            fact_mask: super::super::hook::borrowed::FACT_ANCESTORS,
            rule_contract_version: 1,
            contract_selectable: 1,
            config_first: 0,
            config_count: 1,
            config_schema_version: 1,
            semantic_position: SEMANTIC_KERNEL_BUILTIN,
            ..Default::default()
        };
        let blob = encode_execution_profile_v6(
            &ExecutionProfilePartsV3 {
                config_object_version: 1,
                trace_level: 1,
                kernel_release_digest_ref: 1,
                tables,
                config_bytes: &[0; 4],
            },
            &[provider],
        )
        .unwrap();
        let parsed = ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        assert_eq!(&blob[..8], b"TFP6\x06\0\0\0");
        assert_eq!(parsed.module_descriptor_table.count, 0);
        assert_eq!(parsed.security_provider(&blob, 1), Some(provider));
        assert_eq!(parsed.security_provider(&blob, 0), None);
        assert_eq!(parsed.security_provider(&blob, u32::MAX), None);
        for (offset, value) in [
            (0, EXECUTION_PROFILE_V5_MAGIC),
            (4, 5),
            (248, u32::MAX),
            (252, u32::MAX),
            (256, 48),
        ] {
            let mut bad = blob.clone();
            write_u32(&mut bad, offset, value);
            assert!(ExecutionProfileV5::decode_and_validate(&bad).is_err());
        }
        let mut bad = blob.clone();
        write_u32(
            &mut bad,
            parsed.security_provider_table().offset as usize + 16,
            1,
        );
        assert!(ExecutionProfileV5::decode_and_validate(&bad).is_err());
        let mut mixed = old.clone();
        write_u32(&mut mixed, 0, EXECUTION_PROFILE_V6_MAGIC);
        write_u32(&mut mixed, 4, 6);
        assert!(ExecutionProfileV5::decode_and_validate(&mixed).is_err());
    }

    #[test]
    fn v6_hook_order_is_binding_order_and_configs_cannot_cross_provider() {
        use super::super::hook::provider::SEMANTIC_KERNEL_BUILTIN;
        let old = fixture(1, 77);
        let header = ExecutionProfileV5::decode_and_validate_with_digest(&old).unwrap();
        let mut tables = header.table_refs().map(|r| table_bytes(&old, r));
        let configs = [ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: 0,
        }; 2]
            .into_iter()
            .flat_map(|r| r.to_le_bytes())
            .collect::<Vec<_>>();
        let system = [
            SystemHookRuntimeEntryV1 {
                event_kind: 1,
                module_descriptor_ref: 2,
                module_config_ref: 2,
            },
            SystemHookRuntimeEntryV1 {
                event_kind: 1,
                module_descriptor_ref: 1,
                module_config_ref: 1,
            },
        ]
        .into_iter()
        .flat_map(|r| r.to_le_bytes())
        .collect::<Vec<_>>();
        tables[12] = &configs;
        tables[6] = &system;
        let provider = SecurityProviderV1 {
            version: 1,
            row_size: 64,
            module_id: 91,
            provider_kind: KERNEL_BUILTIN,
            abi_version: 4,
            hook_mask: 1,
            fact_mask: 0,
            rule_contract_version: 1,
            contract_selectable: 1,
            config_count: 1,
            semantic_position: SEMANTIC_KERNEL_BUILTIN,
            ..Default::default()
        };
        let blob = encode_execution_profile_v6(
            &ExecutionProfilePartsV3 {
                config_object_version: 1,
                trace_level: 1,
                kernel_release_digest_ref: 1,
                tables,
                config_bytes: &[0; 4],
            },
            &[
                provider,
                SecurityProviderV1 {
                    module_id: 93,
                    config_first: 1,
                    ..provider
                },
            ],
        )
        .unwrap();
        let parsed = ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        assert_eq!(table_bytes(&blob, parsed.system_hook_table), system);
        let first = parsed.system_hook_table.offset as usize;
        for (offset, value) in [(first + 8, 1), (first + 4, 1), (first, 3)] {
            let mut bad = blob.clone();
            write_u32(&mut bad, offset, value);
            assert!(ExecutionProfileV5::decode_and_validate(&bad).is_err());
        }
    }

    #[test]
    fn v5_header_layout_and_round_trip() {
        let blob = fixture(0x0102_0304_0506_0708, 60001);
        let profile = ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        assert_eq!(&blob[..12], b"TFP5\x05\0\0\0\x2c\x01\0\0");
        assert_eq!(&blob[20..28], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(
            ExecutionProfileV5::from_le_bytes(&profile.to_le_bytes()),
            Some(profile)
        );
        for (index, reference) in profile.table_refs().into_iter().enumerate() {
            assert_eq!(
                &blob[72 + index * 12..84 + index * 12],
                &reference.to_le_bytes()
            );
        }
        assert_eq!(&blob[268..300], &profile.profile_seal_digest);
    }

    #[test]
    fn config_version_changes_only_the_profile_seal() {
        // Preserve the frozen ABI test inventory while checking every digest
        // byte remains significant after replacing the short-circuit check.
        assert!(digest_is_zero(&[0; 32]));
        for index in 0..32 {
            for bit in 0..8 {
                let mut digest = [0; 32];
                digest[index] = 1 << bit;
                assert!(!digest_is_zero(&digest));
            }
        }
        let mut blob = fixture(7, 60001);
        let old = ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        let rebound = rebind_config_version(&mut blob, 8).unwrap();
        assert_eq!(old.active_revision_digest, rebound.active_revision_digest);
        assert_ne!(old.profile_seal_digest, rebound.profile_seal_digest);
        assert_eq!(blob, fixture(8, 60001));
    }

    #[test]
    fn active_error_or_trace_changes_both_digests() {
        let before = fixture(7, 60001);
        let changed = fixture(7, 60002);
        assert_ne!(&before[32..64], &changed[32..64]);
        assert_ne!(&before[268..300], &changed[268..300]);
        let mut trace = before.clone();
        trace[28..32].copy_from_slice(&2u32.to_le_bytes());
        seal_execution_profile(&mut trace).unwrap();
        assert_ne!(&before[32..64], &trace[32..64]);
        assert_ne!(&before[268..300], &trace[268..300]);
    }

    #[test]
    fn all_byte_mutations_and_old_profiles_fail_admission() {
        let blob = fixture(7, 60001);
        for offset in 0..blob.len() {
            let mut mutated = blob.clone();
            mutated[offset] ^= 1;
            assert!(
                ExecutionProfileV5::decode_and_validate_with_digest(&mutated).is_err(),
                "offset {offset}"
            );
        }
        // An old capacity profile must not gain the new limits by relabeling.
        for (magic, version) in [(b"TFP3", 3u32), (b"TFP3", 4), (b"TFP4", 4)] {
            let mut previous = blob.clone();
            previous[..4].copy_from_slice(magic);
            previous[4..8].copy_from_slice(&version.to_le_bytes());
            assert!(ExecutionProfileV5::decode_and_validate(&previous).is_err());
        }
        // Stable has no old decoder: a TFP1 header is an explicit rejection vector.
        let mut retired = [0u8; 256];
        retired[..4].copy_from_slice(b"TFP1");
        retired[4..8].copy_from_slice(&1u32.to_le_bytes());
        retired[8..12].copy_from_slice(&256u32.to_le_bytes());
        retired[12..16].copy_from_slice(&256u32.to_le_bytes());
        assert!(ExecutionProfileV5::decode_and_validate_with_digest(&retired).is_err());
        let mut old = blob;
        old[..4].copy_from_slice(b"TFP1");
        old[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(ExecutionProfileV5::decode_and_validate(&old).is_err());
        for length in [0, 68, 128, 256, 287] {
            assert!(ExecutionProfileV5::decode_and_validate(&old[..length]).is_err());
        }
    }

    #[test]
    fn resealing_rejects_extra_padding_without_mutating_input() {
        let mut blob = fixture(7, 60001);
        blob.extend_from_slice(&[0; 4]);
        let len = blob.len() as u32;
        blob[12..16].copy_from_slice(&len.to_le_bytes());
        let before = blob.clone();
        assert_eq!(
            seal_execution_profile(&mut blob),
            Err(ProfileError::NonCanonicalLayout)
        );
        assert_eq!(blob, before);
    }

    #[test]
    fn profile_rows_have_one_type_identity() {
        fn accept_row(_: super::rows::ResourceLimitsV1) {}
        accept_row(ResourceLimitsV1::demo_limits());
    }

    #[test]
    fn profile_frame_capacity_matches_cumulative_history_and_call_admission() {
        use crate::protocol::stable_v1::records::{frame_history, resource_ledger};

        let blob = fixture(7, 60001);
        let profile = ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        let offset = profile.resource_limits_table.offset as usize;
        let limits = ResourceLimitsV1::from_le_bytes(&blob[offset..]).unwrap();
        assert_eq!(limits.max_frame_count, 65); // root plus 64 published children
        assert_eq!(
            limits.max_frame_count as usize,
            frame_history::FRAME_HISTORY_CAPACITY
        );
        assert_eq!(limits.max_frame_count, resource_ledger::MAX_FRAMES);

        let mut ledger = resource_ledger::ResourceLedgerV1::empty();
        ledger.frames_allocated = limits.max_frame_count - 1;
        assert!(resource_ledger::check_call_limits(&ledger, 0, 0, true).is_ok());
        ledger.frames_allocated += 1;
        assert_eq!(
            resource_ledger::check_call_limits(&ledger, 0, 0, true),
            Err(resource_ledger::ResourceLimitError::Frames)
        );

        for invalid_count in [0u32, 16, 64, 66, u32::MAX] {
            let mut rejected = blob.clone();
            rejected[offset + 48..offset + 52].copy_from_slice(&invalid_count.to_le_bytes());
            assert_eq!(
                ExecutionProfileV5::decode_and_validate(&rejected),
                Err(ProfileError::InvalidResourceLimits),
                "frame capacity {invalid_count} must not be admitted"
            );
        }
    }

    #[test]
    fn independent_sha256_golden_vectors() {
        for line in include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/releases/stable-v1/profile-vectors.txt"
        ))
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let columns: Vec<_> = line.split('|').collect();
            let inputs: Vec<u32> = columns[0].split(',').map(|s| s.parse().unwrap()).collect();
            let mut blob = fixture(inputs[0] as u64, inputs[1]);
            blob[28..32].copy_from_slice(&inputs[2].to_le_bytes());
            let profile = seal_execution_profile(&mut blob).unwrap();
            let hex = |bytes: &[u8]| {
                bytes
                    .iter()
                    .map(|b| std::format!("{b:02x}"))
                    .collect::<std::string::String>()
            };
            assert_eq!(blob.len(), 456);
            assert_eq!(hex(&profile.active_revision_digest), columns[1]);
            assert_eq!(hex(&profile.profile_seal_digest), columns[2]);
        }
    }

    #[test]
    fn malformed_ranges_and_counts_fail_without_mutation() {
        for offset in [72, 76, 80, 84, 88, 92, 228, 232] {
            for value in [1, 3, 4092, u32::MAX] {
                let mut blob = fixture(7, 60001);
                if read_u32(&blob, offset) == Some(value) {
                    continue;
                }
                blob[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                let before = blob.clone();
                assert!(
                    seal_execution_profile(&mut blob).is_err(),
                    "{offset} {value}"
                );
                assert_eq!(before, blob);
            }
        }
        let mut oversized = fixture(7, 60001);
        oversized.resize(4100, 0);
        oversized[12..16].copy_from_slice(&4100u32.to_le_bytes());
        assert!(seal_execution_profile(&mut oversized).is_err());
    }

    #[test]
    fn encoder_rejects_oversized_and_partial_rows() {
        let huge = [1u8; 4096];
        let mut tables = [&[][..]; 14];
        tables[1] = &huge;
        let mut parts = ExecutionProfilePartsV3 {
            config_object_version: 7,
            trace_level: 1,
            kernel_release_digest_ref: 1,
            tables,
            config_bytes: &[],
        };
        assert!(matches!(
            encode_execution_profile(&parts),
            Err(ProfileError::CapacityExceeded)
        ));
        parts.tables[1] = &[1];
        assert!(matches!(
            encode_execution_profile(&parts),
            Err(ProfileError::MalformedRecord)
        ));
    }

    fn owned_tables() -> [Vec<u8>; 14] {
        let blob = fixture(7, 60001);
        let profile = ExecutionProfileV5::decode_and_validate(&blob).unwrap();
        profile
            .table_refs()
            .map(|table| table_bytes(&blob, table).to_vec())
    }

    fn encode_tables(tables: &[Vec<u8>; 14], config: &[u8]) -> Result<Vec<u8>, ProfileError> {
        encode_execution_profile(&ExecutionProfilePartsV3 {
            config_object_version: 7,
            trace_level: 1,
            kernel_release_digest_ref: 1,
            tables: core::array::from_fn(|i| tables[i].as_slice()),
            config_bytes: config,
        })
    }

    #[test]
    fn suite5_inherits_known_object_delete_policies() {
        let mut tables = owned_tables();
        for policy in [
            OBJECT_DELETE_OWNER,
            OBJECT_DELETE_MODULE_ONLY,
            OBJECT_DELETE_FORBIDDEN,
            0,
            4,
            u32::MAX,
        ] {
            tables[11] = ObjectTypeRuntimeEntryV1 {
                object_type_id: 1,
                delete_policy: policy,
                max_logical_length: 1,
                capacity_length: PAGE_SIZE,
                ..ObjectTypeRuntimeEntryV1::default()
            }
            .to_le_bytes()
            .to_vec();
            let result = encode_tables(&tables, &[]);
            if object_delete_policy_is_known(policy) {
                let blob = result.unwrap();
                ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
            } else {
                assert_eq!(result, Err(ProfileError::InvalidValue));
            }
        }
    }

    #[test]
    fn frozen_type_directory_accepts_64_and_rejects_65_or_unsorted_ids() {
        for count in [4u32, 17, 64, 65] {
            let mut tables = owned_tables();
            tables[11] = (0..count).flat_map(|index| ObjectTypeRuntimeEntryV1 {
                object_type_id: 1009 + index * 31,
                delete_policy: OBJECT_DELETE_OWNER,
                max_logical_length: 65552,
                capacity_length: 68 * 1024,
                ..Default::default()
            }.to_le_bytes()).collect();
            let result = encode_tables(&tables, &[]);
            if count <= 64 {
                let blob = result.unwrap();
                assert_eq!(ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap().object_type_table.count, count);
                tables[11][ObjectTypeRuntimeEntryV1::BYTE_LEN..ObjectTypeRuntimeEntryV1::BYTE_LEN + 4]
                    .copy_from_slice(&1009u32.to_le_bytes());
                assert!(encode_tables(&tables, &[]).is_err());
            } else { assert!(result.is_err()); }
        }
    }

    #[test]
    fn core_providers_have_explicit_identity_and_no_module_pointer() {
        let mut tables = owned_tables();
        let service = super::super::coin::basic::Service::Split as u32;
        let row = KCallTableEntryV2 {
            kcall_id: service,
            provider_kind: KCALL_PROVIDER_CORE,
            ..Default::default()
        };
        tables[3] = row.to_le_bytes().to_vec();
        let blob = encode_tables(&tables, &[]).unwrap();
        assert_eq!(
            ExecutionProfileV5::decode_and_validate_with_digest(&blob)
                .unwrap()
                .kcall_table
                .count,
            1
        );
        for bad in [
            KCallTableEntryV2 {
                provider_kind: 99,
                ..row
            },
            KCallTableEntryV2 {
                kcall_id: 0x1234,
                ..row
            },
            KCallTableEntryV2 {
                handler_entry_offset: 4,
                ..row
            },
        ] {
            tables[3] = bad.to_le_bytes().to_vec();
            assert!(encode_tables(&tables, &[]).is_err());
        }
        tables[3] = row.to_le_bytes().to_vec();
        let mut old = encode_tables(&tables, &[]).unwrap();
        old[..4].copy_from_slice(b"TFP2");
        old[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(ExecutionProfileV5::decode_and_validate(&old).is_err());
        tables[3] = KCallTableEntryV2 {
            kcall_id: super::super::coin::COIN_SERVICE_KCALL_ID,
            ..Default::default()
        }
        .to_le_bytes()
        .to_vec();
        assert!(encode_tables(&tables, &[]).is_err());
    }

    #[test]
    fn suite5_inherits_canonical_security_helper_offsets() {
        let mut tables = owned_tables();
        let helper = SecurityModuleHelperTableV2::canonical();
        tables[8] = helper.to_le_bytes().to_vec();
        encode_tables(&tables, &[]).unwrap();
        for offset in [16, 20, 24, 28] {
            let mut bytes = helper.to_le_bytes();
            let original = read_u32(&bytes, offset).unwrap();
            bytes[offset..offset + 4].copy_from_slice(&(original + 4).to_le_bytes());
            tables[8] = bytes.to_vec();
            assert_eq!(encode_tables(&tables, &[]), Err(ProfileError::InvalidValue));
        }
    }

    #[test]
    fn canonical_function_indices_follow_kcall_order() {
        let mut tables = owned_tables();
        tables[4] = [FunctionKCallAbiV1::default().to_le_bytes(); 2].concat();
        tables[3] = [
            KCallTableEntryV2 {
                kcall_id: 1,
                handler_entry_offset: 4,
                function_abi_ref: 1,
                security_first: 0,
                security_count: 0,
                provider_kind: 2,
            }
            .to_le_bytes(),
            KCallTableEntryV2 {
                kcall_id: 2,
                handler_entry_offset: 8,
                function_abi_ref: 2,
                security_first: 0,
                security_count: 0,
                provider_kind: 2,
            }
            .to_le_bytes(),
        ]
        .concat();
        encode_tables(&tables, &[]).unwrap();
        tables[3][8..12].copy_from_slice(&2u32.to_le_bytes());
        tables[3][32..36].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            encode_tables(&tables, &[]),
            Err(ProfileError::NonCanonicalIndices)
        );
    }

    #[test]
    fn stable_kcall_capacity_is_the_full_profile_not_the_function_row_limit() {
        let mut tables = owned_tables();
        let fixed = EXECUTION_PROFILE_HEADER_SIZE + tables.iter().map(Vec::len).sum::<usize>();
        let count = (EXECUTION_PROFILE_MAX_BYTES - fixed) / KCallTableEntryV2::BYTE_LEN;
        assert_eq!(count, 1346); // 32 KiB Profile minus the 456-byte fixed fixture, 24 bytes per row.
        tables[3] = (1..=count)
            .flat_map(|id| {
                KCallTableEntryV2 {
                    kcall_id: id as u32,
                    ..Default::default()
                }
                .to_le_bytes()
            })
            .collect();
        let blob = encode_tables(&tables, &[]).unwrap();
        assert_eq!(blob.len(), 32_760);
        ExecutionProfileV5::decode_and_validate_with_digest(&blob).unwrap();
        tables[3].extend_from_slice(
            &KCallTableEntryV2 {
                kcall_id: count as u32 + 1,
                ..Default::default()
            }
            .to_le_bytes(),
        );
        assert!(encode_tables(&tables, &[]).is_err());

        tables[3].truncate(9 * KCallTableEntryV2::BYTE_LEN);
        // Eight core rows plus one extension fit, although the merged table has nine rows.
        tables[3][4..8].copy_from_slice(&4u32.to_le_bytes());
        tables[3][8..12].copy_from_slice(&1u32.to_le_bytes());
        tables[3][20..24].copy_from_slice(&KCALL_PROVIDER_FUNCTION.to_le_bytes());
        tables[4] = FunctionKCallAbiV1::default().to_le_bytes().to_vec();
        encode_tables(&tables, &[]).unwrap();
        for invalid_id in [0, HCALL_BIT] {
            tables[3][..4].copy_from_slice(&invalid_id.to_le_bytes());
            assert!(encode_tables(&tables, &[]).is_err());
        }
        tables[3][..4].copy_from_slice(&1u32.to_le_bytes());
        tables[4] = [FunctionKCallAbiV1::default().to_le_bytes(); 17].concat();
        assert!(
            encode_tables(&tables, &[]).is_err(),
            "function ABI rows still have their own capacity"
        );
        tables[4].clear();
        assert!(
            encode_tables(&tables, &[]).is_err(),
            "a core row cannot carry half a function binding"
        );
    }

    #[test]
    fn stable_kcall_security_slices_are_canonical_disjoint_and_bounded() {
        let mut tables = owned_tables();
        tables[0] = (1..=2)
            .flat_map(|id| {
                KernelModuleDescriptorV1 {
                    module_id: id,
                    module_kind: MODULE_KIND_SECURITY,
                    code_digest_ref: 1,
                    abi_version: crate::protocol::stable_v1::SECURITY_MODULE_ABI,
                    entry_offset: 4,
                    stack_budget: 512,
                    trace_requirement: 1,
                }
                .to_le_bytes()
            })
            .collect();
        tables[5] = (1..=2)
            .flat_map(|id| {
                KCallSecurityRuntimeEntryV1 {
                    module_descriptor_ref: id,
                    module_config_ref: 0,
                }
                .to_le_bytes()
            })
            .collect();
        tables[8] = SecurityModuleHelperTableV2::canonical()
            .to_le_bytes()
            .to_vec();
        for (slices, valid) in [
            ([(0, 1), (1, 1)], true),
            ([(0, 2), (0, 0)], true),
            ([(0, 1), (0, 1)], false),
            ([(0, 2), (1, 1)], false),
            ([(1, 1), (0, 1)], false), // Old unordered slices are no longer canonical.
            ([(7, 0), (0, 2)], false),
            ([(u32::MAX, 2), (0, 0)], false),
            ([(0, 1), (0, 0)], false), // Unreferenced security rows are forbidden.
        ] {
            tables[3] = slices
                .iter()
                .enumerate()
                .flat_map(|(index, &(first, count))| {
                    KCallTableEntryV2 {
                        kcall_id: index as u32 + 1,
                        security_first: first,
                        security_count: count,
                        ..Default::default()
                    }
                    .to_le_bytes()
                })
                .collect();
            assert_eq!(encode_tables(&tables, &[]).is_ok(), valid, "{slices:?}");
        }

        // A valid object target hook must not disappear through the current
        // direct Core adapter. Admission rejects until source-aware calls exist.
        let core = KCallTableEntryV2 {
            kcall_id: super::super::coin::basic::Service::Split as u32,
            provider_kind: KCALL_PROVIDER_CORE,
            ..Default::default()
        };
        tables[3] = KCallTableEntryV2 {
            kcall_id: super::super::kcall::KCALL_OBJECT_CREATE,
            security_count: 2,
            ..Default::default()
        }
        .to_le_bytes()
        .to_vec();
        assert!(encode_tables(&tables, &[]).is_ok());
        tables[3].extend_from_slice(&core.to_le_bytes());
        assert_eq!(encode_tables(&tables, &[]), Err(ProfileError::InvalidValue));
        tables[3] = KCallTableEntryV2 {
            security_count: 2,
            ..core
        }
        .to_le_bytes()
        .to_vec();
        assert_eq!(encode_tables(&tables, &[]), Err(ProfileError::InvalidValue));
    }

    #[test]
    fn stable_object_capacity_remains_page_aligned() {
        let mut tables = owned_tables();
        for (capacity, valid) in [
            (0, false),
            (4095, false),
            (4097, false),
            (4096, true),
            (8192, true),
        ] {
            tables[11] = ObjectTypeRuntimeEntryV1 {
                object_type_id: 1,
                delete_policy: OBJECT_DELETE_OWNER,
                max_logical_length: 1,
                capacity_length: capacity,
                ..Default::default()
            }
            .to_le_bytes()
            .to_vec();
            assert_eq!(encode_tables(&tables, &[]).is_ok(), valid, "{capacity}");
        }
    }

    #[test]
    fn config_rows_are_referenced_deduplicated_and_compact() {
        let mut tables = owned_tables();
        tables[0] = KernelModuleDescriptorV1 {
            module_id: 1,
            module_kind: MODULE_KIND_SECURITY,
            code_digest_ref: 1,
            abi_version: crate::protocol::stable_v1::SECURITY_MODULE_ABI,
            entry_offset: 4,
            stack_budget: 512,
            trace_requirement: 1,
        }
        .to_le_bytes()
        .to_vec();
        tables[6] = SystemHookRuntimeEntryV1 {
            event_kind: SYSTEM_HOOK_CALL_ENTER,
            module_descriptor_ref: 1,
            module_config_ref: 1,
        }
        .to_le_bytes()
        .to_vec();
        tables[8] = SecurityModuleHelperTableV2::canonical()
            .to_le_bytes()
            .to_vec();
        tables[12] = ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: 1,
        }
        .to_le_bytes()
        .to_vec();
        encode_tables(&tables, &[0, 0, 0, 0, 1]).unwrap();
        // A full live config reaches the decoder, including bytes beyond the
        // historical 512-byte import prefix. The 4-byte null prefix counts.
        for total in [513usize, 4097, PROFILE_MAX_MODULE_CONFIG_BYTES as usize] {
            tables[12] = ModuleConfigRuntimeEntryV1 {
                offset: 4,
                length: (total - 4) as u32,
            }
            .to_le_bytes()
            .to_vec();
            let mut config = alloc::vec![0x5a; total];
            config[..4].fill(0);
            let encoded = encode_tables(&tables, &config).unwrap();
            let decoded = ExecutionProfileV5::decode_and_validate(&encoded).unwrap();
            let start = decoded.config_bytes.offset as usize;
            assert_eq!(&encoded[start..start + total], &config);
        }
        let too_large = PROFILE_MAX_MODULE_CONFIG_BYTES as usize + 1;
        tables[12] = ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: (too_large - 4) as u32,
        }
        .to_le_bytes()
        .to_vec();
        let mut config = alloc::vec![0x5a; too_large];
        config[..4].fill(0);
        assert!(encode_tables(&tables, &config).is_err());
        tables[12] = ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: 1,
        }
        .to_le_bytes()
        .to_vec();
        assert_eq!(
            encode_tables(&tables, &[0, 0, 0, 0, 1, 0]),
            Err(ProfileError::NonCanonicalLayout)
        );
        tables[6][8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            encode_tables(&tables, &[0, 0, 0, 0, 1]),
            Err(ProfileError::NonCanonicalIndices)
        );
    }
}
