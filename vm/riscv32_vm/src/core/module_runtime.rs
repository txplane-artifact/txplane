//! Host-private Stable V1 module placement handed to the selected Kernel.
//!
//! The public authority is the sealed `ExecutionProfileV5`. `KMD0` remains a
//! Kernel-local placement/cache carrier and is accepted here only when every
//! row matches a public descriptor and canonical SHA-256 image digest.

use std::sync::Arc;
use txplane_abi::suite::stable_v1::execution_profile::{
    SystemHookRuntimeEntryV1, seal_execution_profile,
};
use txplane_abi::suite::stable_v1::hook::{
    SECURITY_EVENT_CALL_ENTER, SECURITY_EVENT_KCALL_REQUEST, SECURITY_EVENT_TX_EFFECT_CHECK,
};
use txplane_abi::suite::stable_v1::{
    artifact::canonical_module_digest,
    core::{PAGE_R, PAGE_W, PAGE_X},
    execution_profile::{CodeDigestV1, ExecutionProfileV5, ProfileTableRefV1},
    kernel_module::{
        KERNEL_MODULE_KIND_FUNCTION, KERNEL_MODULE_KIND_POLICY, KERNEL_MODULE_KIND_SECURITY,
        KernelModuleDescriptorV1,
    },
    layout::{
        KERNEL_BASE, KERNEL_IMAGE_LAYOUT_V1,
        shared::{POOL_ABI_RESERVATION_BASE, POOL_ABI_RESERVATION_END_EXCLUSIVE},
    },
};

use super::{
    memory_view::{KernelPageClass, MEMORY_PAGE_SIZE, bootstrap_identity_pages},
    vm_state::VMState,
};

/// Only fuses searches over the current bytes; this is not an admission cache.
/// Keep scanning after the current marker to reject mixed kernel images.
pub(super) fn kernel_has_current_abi_marker_only(kernel: &[u8]) -> bool {
    let prefix = b"TXPLANE_ABI_SUITE_";
    let mut found_current = false;
    for offset in memchr::memmem::find_iter(kernel, prefix) {
        match kernel.get(offset + prefix.len()) {
            Some(b'7') => found_current = true,
            Some(b'1'..=b'6') => return false,
            _ => {}
        }
    }
    found_current
}

// The Kernel owns this private placement contract; do not copy it into a
// public Suite or add a second encoder with an independently evolving layout.
#[path = "../../../../kernel/kernel_abi/src/l2/function_entries.rs"]
pub(crate) mod function_entries;
#[path = "../../../../kernel/kernel_abi/src/l2/module_image_seal.rs"]
pub(crate) mod image_seal;
#[path = "../../../../kernel/kernel_abi/src/l2/service_bindings.rs"]
pub(crate) mod service_bindings;
const _: () = assert!(service_bindings::OFFSET == image_seal::BYTE_LEN);
const _: () =
    assert!(function_entries::OFFSET == service_bindings::OFFSET + service_bindings::BYTE_LEN);
const _: () = assert!(function_entries::IMAGE_POOL_ADDRESS == MODULE_IMAGE_POOL_ADDRESS);

// Host-private Kernel L2 carrier. These are deliberately not public Stable V1 ABI exports.
const LOADED_MODULE_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"KMD0");
const LOADED_MODULE_TABLE_VERSION: u32 = 3;
const LOADED_MODULE_TABLE_OFFSET: u32 = 0x0001_1000;
const MODULE_IMAGE_POOL_OFFSET: u32 = 0x0001_2000;
pub const MODULE_IMAGE_POOL_SIZE: u32 = 0x0000_E000;
const LOADED_MODULE_MAX_ENTRIES: usize = 8;
const LOADED_MODULE_FLAG_PRESENT: u32 = 1;
const FUNCTION_MODULE_ABI_V1: u32 = 1;
const POLICY_MODULE_ABI_V1: u32 = 1;
const KERNEL_MODULE_STACK_SIZE: u32 = 0x400;

pub const LOADED_MODULE_TABLE_ADDRESS: u32 =
    POOL_ABI_RESERVATION_BASE + LOADED_MODULE_TABLE_OFFSET;
pub const MODULE_IMAGE_POOL_ADDRESS: u32 =
    POOL_ABI_RESERVATION_BASE + MODULE_IMAGE_POOL_OFFSET;
pub const ACTIVE_PROFILE_ADDRESS: u32 = POOL_ABI_RESERVATION_BASE
    + txplane_abi::suite::stable_v1::layout::shared::ACTIVE_PROFILE_BLOB_OFFSET;
pub const ACTIVE_PROFILE_CAPACITY: usize =
    txplane_abi::suite::stable_v1::resource_budget::PROFILE_BYTES as usize;

// S3-BARRIERS compile-time proof of module/Kernel boundaries and pool capacity (§8.5): the module pool is a fixed,
// page-aligned range above the Kernel image and control page, within the Kernel reservation. The loaded-module
// directory (0xFD01_1000, RW), control page (0xFD01_0000, R) and range before active-profile are non-executable.
// Sequential PC+4 execution traps at the pool boundary, precluding fall-through between the Kernel and pool. The
// factory loader also rejects Kernel overlap with the ABI reservation, including the pool, via
// KernelAbiReservationOverlap.
const _: () = assert!(MODULE_IMAGE_POOL_ADDRESS % MEMORY_PAGE_SIZE == 0);
const _: () = assert!(MODULE_IMAGE_POOL_SIZE % MEMORY_PAGE_SIZE == 0);
const _: () = assert!(MODULE_IMAGE_POOL_SIZE > 0);
// The pool end stays within the ABI reservation and the enclosing Kernel reservation.
const _: () = assert!(
    MODULE_IMAGE_POOL_ADDRESS as u64 + MODULE_IMAGE_POOL_SIZE as u64
        <= POOL_ABI_RESERVATION_END_EXCLUSIVE as u64
);
// The pool starts above the Kernel image's declared control page, with a non-executable gap before the pool.
const _: () = assert!(
    MODULE_IMAGE_POOL_ADDRESS
        >= KERNEL_BASE
            + KERNEL_IMAGE_LAYOUT_V1.control_page_offset
            + KERNEL_IMAGE_LAYOUT_V1.control_page_size
);

// MIGRATION validation rule version (§8.2): module abi_version identifies the frozen rules. There is no separate
// rules_version or admission table. Stricter rules require an ABI version bump. During upgrade preparation, chain
// check_artifact and VM activation via validate_module_code revalidate old artifacts once. Successful modules enter
// reusable_modules. On failure validate_module refuses to load them. Pin the three V1 constants at compile time to
// prevent accidental version drift.
const _: () = assert!(FUNCTION_MODULE_ABI_V1 == 1);
const _: () = assert!(POLICY_MODULE_ABI_V1 == 1);
const _: () = assert!(txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI == 3);

const LOADED_MODULE_HEADER_LEN: usize = 16;
const LOADED_MODULE_ROW_LEN: usize = 40;

/// Kernel-private empty placement header. Not part of the public wire surface.
pub(crate) fn loaded_module_header(count: u32) -> [u32; 4] {
    [
        LOADED_MODULE_TABLE_MAGIC,
        LOADED_MODULE_TABLE_VERSION,
        count,
        0,
    ]
}

/// One already-verified and deterministically placed module image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeModule {
    pub module_id: u32,
    pub module_kind: u32,
    pub abi_version: u32,
    /// Offset from [`MODULE_IMAGE_POOL_ADDRESS`].
    pub image_offset: u32,
    /// Entry offset within `image`.
    pub entry_offset: u32,
    /// All exports retained at cold construction, including unbound entries. The Guest cannot write this admission
    /// information.
    pub exported_entries: Arc<[u32]>,
    /// Host-validated artifact requirements; checked against the actual final
    /// FUNCTION image closure before the runtime can be published.
    pub required_hcalls: Arc<[txplane_abi::suite::stable_v1::artifact::HCallRequirementV1]>,
    pub required_services:
        Arc<[txplane_abi::suite::stable_v1::context::object_services::ServiceImportV1]>,
    pub stack_budget: u32,
    pub trace_requirement: u32,
    pub image: Arc<[u8]>,
    /// Host-derived PT_LOAD page classes, retained with the immutable image.
    /// This layout descriptor does not authorize skipping instruction CFI.
    pub executable_pages: Arc<[bool]>,
}

/// Complete Host-to-Kernel execution carrier for one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StableRuntimeImage {
    pub profile: Vec<u8>,
    /// Canonical order is `(module_kind, module_id)`.
    pub modules: Arc<[RuntimeModule]>,
}

/// Immutable derived runtime, validated once before candidate-cache publication.
///
/// This is a runtime carrier, not an artifact admission token. Raw artifacts
/// still enter through their existing validation paths. No mutable view of the
/// source bytes is exposed, including when an Arc has a unique owner.
///
/// ```compile_fail
/// use riscv32_vm::core::ValidatedStableRuntimeImage;
/// fn change(runtime: &mut ValidatedStableRuntimeImage) {
///     runtime.profile[0] ^= 1;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedStableRuntimeImage {
    image: StableRuntimeImage,
    /// The actual Kernel bound during cold construction is recorded only after SECURITY conditional analysis
    /// succeeds. A read-only borrow grants no independent helper permission or runtime check exemption.
    selected_kernel: Option<Arc<super::host_kernel_content::PreparedHostKernelContent>>,
    kernel_pages: Arc<
        [(
            u32,
            txplane_abi::suite::stable_v1::core::PagePermV1,
            super::guest_memory::SharedPage,
        )],
    >,
    profile_header: ExecutionProfileV5,
    module_table: Vec<u8>,
    module_digests: Vec<[u8; 32]>,
    service_bindings: Option<Arc<[u8]>>,
    function_entries: Option<Arc<[u8]>>,
    /// Page templates retained with the validated image. Installation can proceed without a caller-provided cache.
    module_pages: Vec<Arc<[super::guest_memory::SharedPage]>>,
    hook_flags: RuntimeHookFlags,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeHookFlags {
    pub call_enter: bool,
    pub kcall_request: bool,
    pub tx_effect_check: bool,
    pub kcall_security: bool,
}

impl std::ops::Deref for ValidatedStableRuntimeImage {
    type Target = StableRuntimeImage;

    fn deref(&self) -> &Self::Target {
        &self.image
    }
}

fn kernel_rx_capability_bytes(
    elf: &super::elf_loader::ElfFile,
    offset: u32,
    length: u32,
) -> Option<&[u8]> {
    let address = KERNEL_BASE + offset;
    elf.program_headers
        .iter()
        .filter(|p| p.r#type == 1 && p.flags & 1 != 0)
        .find_map(|p| {
            let offset = address.checked_sub(p.vaddr)?;
            if offset >= p.filesz {
                return None;
            }
            let start = p.offset.checked_add(offset)? as usize;
            let len = (p.filesz - offset).min(length) as usize;
            elf.data().get(start..start.checked_add(len)?)
        })
}
fn kernel_service_binding_capability(elf: &super::elf_loader::ElfFile) -> Result<bool, String> {
    let bytes = kernel_rx_capability_bytes(elf, service_bindings::MARKER_OFFSET, 16);
    service_bindings::marker_supported(bytes)
        .ok_or_else(|| "invalid selected Kernel service-binding capability".into())
}
fn kernel_function_entry_capability(elf: &super::elf_loader::ElfFile) -> Result<bool, String> {
    function_entries::marker_supported(kernel_rx_capability_bytes(
        elf,
        function_entries::MARKER_OFFSET,
        8,
    ))
    .ok_or_else(|| "invalid selected Kernel FUNCTION-entry capability".into())
}

impl ValidatedStableRuntimeImage {
    /// Read-only borrow prevents mutation of the bound Kernel entry via the getter.
    /// ```compile_fail
    /// use riscv32_vm::core::ValidatedStableRuntimeImage;
    /// fn replace(runtime: &mut ValidatedStableRuntimeImage) {
    ///     runtime.selected_kernel().unwrap().header.entry = 0;
    /// }
    /// ```
    pub fn selected_kernel(&self) -> Option<&super::elf_loader::ElfFile> {
        self.selected_kernel.as_deref().map(|kernel| kernel.elf())
    }

    /// Reuse the digest only for the exact immutable ELF owned by this runtime.
    /// Detached ELFs retain ordinary content hashing, even when byte-equal.
    #[cfg(not(feature = "host-mmu-only"))]
    pub(super) fn kernel_elf_digest(&self, elf: &super::elf_loader::ElfFile) -> Option<&[u8; 32]> {
        self.selected_kernel
            .as_deref()
            .and_then(|kernel| std::ptr::eq(kernel.elf(), elf).then(|| kernel.digest()))
    }

    pub fn selected_host_kernel(
        &self,
    ) -> Option<&super::host_kernel_content::PreparedHostKernelContent> {
        self.selected_kernel.as_deref()
    }

    /// Only the exact immutable selected ELF inherits this content fact.
    pub(super) fn kernel_configuration_matches(&self, elf: &super::elf_loader::ElfFile) -> bool {
        self.selected_kernel.as_deref().is_some_and(|kernel| {
            std::ptr::eq(kernel.elf(), elf) && kernel.execution_configuration_matches()
        })
    }

    /// Bind the complete canonical Kernel artifact to its Profile digest reference. The immutable runtime retains
    /// the parsed result, tying proof to these bytes and entries. SECURITY also requires conditional graph and
    /// stack analysis of every export. Bind the actual entry ABI separately and retain runtime checks.
    pub fn with_selected_kernel(self, artifact: &[u8]) -> Result<Self, String> {
        self.with_selected_kernel_reusing(artifact, None)
    }

    /// Reuse proofs for an identical Kernel and complete modules from an existing immutable runtime image. Ignore
    /// self-reported flags on raw artifacts. Validate the new Profile and any changed modules independently.
    pub fn with_selected_kernel_reusing(
        mut self,
        artifact: &[u8],
        previous: Option<&Self>,
    ) -> Result<Self, String> {
        use txplane_abi::suite::stable_v1::{
            artifact as wire,
            layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_IMAGE_LAYOUT_V1},
        };
        if artifact.len() > txplane_abi::support::rv32_verify::MAX_EXECUTABLE_BYTES as usize {
            return Err("selected Kernel artifact exceeds analysis input limit".into());
        }
        wire::validate_kernel_release_artifact(artifact)
            .map_err(|error| format!("selected Kernel artifact: {error:?}"))?;
        let expected = profile_row(
            &self.profile,
            self.profile_header.code_digest_table,
            self.profile_header
                .kernel_release_digest_ref
                .checked_sub(1)
                .ok_or("missing Kernel digest reference")?,
            CodeDigestV1::BYTE_LEN,
        )
        .and_then(CodeDigestV1::from_le_bytes)
        .ok_or("invalid Kernel digest reference")?;
        if wire::sha256_digest(artifact) != expected.sha256 {
            return Err("selected Kernel artifact differs from Profile digest".into());
        }
        if self.selected_kernel.is_some() {
            return Ok(self);
        }
        let header =
            wire::ArtifactObjectHeaderV1::from_le_bytes(artifact).ok_or("missing Kernel header")?;
        let end = header
            .payload_offset
            .checked_add(header.payload_length)
            .ok_or("Kernel payload wraps")?;
        let bytes = artifact
            .get(header.payload_offset as usize..end as usize)
            .ok_or("invalid Kernel payload")?;
        if !txplane_abi::suite::stable_v1::layout::kernel_layout_note_matches(bytes) {
            return Err("selected Kernel layout version mismatch: expected layout version 2".into());
        }
        let elf = super::elf_loader::ElfParser::parse_data(bytes)
            .map_err(|error| format!("selected Kernel ELF: {error}"))?;
        super::txplane_loader::validate_kernel_artifact(
            &ADDRESS_SPACE_PROFILE_V1,
            &KERNEL_IMAGE_LAYOUT_V1,
            &elf,
        )
        .map_err(|error| format!("selected Kernel layout: {error:?}"))?;
        for call_abi in [
            txplane_abi::suite::stable_v1::context::object_services::BYTE_ABI,
            txplane_abi::suite::stable_v1::context::object_services::ABI,
        ] {
            if self.modules.iter().any(|module| {
                module
                    .required_services
                    .iter()
                    .any(|row| row.abi == call_abi)
            }) {
                // The selected immutable Kernel is the provider. Bind the fixed
                // service trampoline to this actual RX image before publishing it.
                let gate = KERNEL_BASE
                    + if call_abi == txplane_abi::suite::stable_v1::context::object_services::ABI {
                        txplane_abi::suite::stable_v1::context::object_services::TYPED_GATE_OFFSET
                    } else {
                        txplane_abi::suite::stable_v1::context::object_services::GATE_OFFSET
                    };
                let word = elf
                    .program_headers
                    .iter()
                    .filter(|p| p.r#type == 1 && p.flags & 1 != 0)
                    .find_map(|p| {
                        gate.checked_sub(p.vaddr)
                            .filter(|offset| {
                                offset.checked_add(4).is_some_and(|end| end <= p.filesz)
                            })
                            .and_then(|offset| {
                                elf.data().get(
                                    (p.offset + offset) as usize..(p.offset + offset + 4) as usize,
                                )
                            })
                    })
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    .ok_or("selected Kernel lacks FUNCTION Core service RX gate")?;
                if word & 0xfff != 0x06f {
                    return Err("selected Kernel has an invalid FUNCTION service trampoline".into());
                }
            }
        }
        RuntimeImageRef::Validated(&self).validate_security_for_kernel_reusing(&elf, previous)?;
        if kernel_service_binding_capability(&elf)? {
            let mut bytes = vec![0; service_bindings::BYTE_LEN];
            service_bindings::encode(&self.image.profile, self.profile_header, &mut bytes)
                .ok_or("cannot bind FUNCTION imports to selected Kernel")?;
            self.service_bindings = Some(bytes.into());
        }
        self.function_entries = if kernel_function_entry_capability(&elf)? {
            if !kernel_service_binding_capability(&elf)? {
                return Err("FUNCTION-entry capability requires SIB1".into());
            }
            let mut bytes = vec![0; function_entries::BYTE_LEN];
            function_entries::encode(
                &self.image.profile,
                self.profile_header,
                &self.module_table,
                &mut bytes,
            )
            .ok_or("cannot bind FUNCTION entries to selected Kernel")?;
            Some(bytes.into())
        } else {
            None
        };
        self.kernel_pages = if let Some(old) = previous.filter(|old| {
            old.selected_kernel()
                .is_some_and(|selected| selected == &elf)
        }) {
            Arc::clone(&old.kernel_pages)
        } else {
            super::txplane_loader::immutable_kernel_pages(&elf)
                .map_err(|error| format!("selected Kernel page templates: {error:?}"))?
                .into()
        };
        let elf = super::host_kernel_content::PreparedHostKernelContent::from_selected_elf(elf);
        self.selected_kernel = Some(Arc::new(elf));
        Ok(self)
    }

    pub fn active_revision_digest(&self) -> [u8; 32] {
        self.profile_header.active_revision_digest
    }

    pub fn profile_seal_digest(&self) -> [u8; 32] {
        self.profile_header.profile_seal_digest
    }

    pub fn config_version(&self) -> u64 {
        u64::from(self.profile_header.config_version_lo)
            | (u64::from(self.profile_header.config_version_hi) << 32)
    }

    /// Rebind provenance without revalidating unchanged module images.
    ///
    /// The ABI rebinder validates the old Profile and computes its new seal.
    /// It changes only the configuration version and seal, so module bindings,
    /// the encoded directory and hook flags remain valid. The original runtime
    /// stays immutable and can still serve historical execution.
    pub fn rebind_config_version(&self, version: u64) -> Result<Self, String> {
        let mut rebound = self.clone();
        if version != self.config_version() {
            rebound.profile_header =
                txplane_abi::suite::stable_v1::execution_profile::rebind_config_version(
                    &mut rebound.image.profile,
                    version,
                )
                .map_err(|error| format!("cannot rebind Stable Profile: {error:?}"))?;
        }
        if let Some(bindings) = &self.service_bindings {
            if version != self.config_version() {
                let mut bytes = bindings.to_vec();
                bytes[..service_bindings::HEADER_LEN]
                    .copy_from_slice(&service_bindings::header(rebound.profile_header));
                rebound.service_bindings = Some(bytes.into());
            }
        }
        Ok(rebound)
    }

    pub fn hook_flags(&self) -> RuntimeHookFlags {
        self.hook_flags
    }

    /// After prelink loads the selected ELF, freeze the actual read-only backing before enabling CallGate. Verify
    /// source bytes and permissions for every page. Exclude the control page and RW state from templates.
    pub(crate) fn freeze_installed_kernel(&self, state: &mut VMState) -> Result<(), String> {
        if self.selected_kernel.is_none() {
            return Ok(());
        }
        if state.private_state().is_some()
            || state.memory.is_dense()
            || self.kernel_pages.is_empty()
        {
            return Err("Kernel immutable binding requires pre-gate sparse installation".into());
        }
        for (address, perm, page) in self.kernel_pages.iter() {
            let binding = state
                .memory_views
                .global_binding(*address)
                .ok_or("missing selected Kernel page")?;
            if binding.perm != *perm
                || binding.private_owner.is_some()
                || state.memory.copy_page(binding.backend_page).as_ref() != page.as_ref()
            {
                return Err("installed Kernel differs from selected helper proof".into());
            }
            if let Some(actual) = state.memory.shared_page(binding.backend_page) {
                if !Arc::ptr_eq(&actual, page) {
                    return Err("Kernel page already has another immutable source".into());
                }
            }
        }
        for (address, perm, page) in self.kernel_pages.iter() {
            let backend = state
                .memory_views
                .global_binding(*address)
                .unwrap()
                .backend_page;
            if !state.memory.is_shared_page(backend) {
                state.memory.release_page(backend);
                state.memory.adopt_shared_page(backend, Arc::clone(page))?;
            }
            if perm & PAGE_X != 0 {
                state.memory_views.mark_kernel_code(*address, 1)
            } else {
                state.memory_views.seal_kernel_read_only(*address, 1)
            }
            .map_err(|error| format!("seal selected Kernel: {error:?}"))?;
            state
                .memory_views
                .pin_kernel_mappings(*address, 1)
                .map_err(|error| format!("pin selected Kernel: {error:?}"))?;
        }
        Ok(())
    }

    /// At cold installation, verify the actual module pool. This proof grants no exemption from Kernel or helper
    /// checks.
    pub(crate) fn installed_module_pages_match(&self, state: &VMState) -> bool {
        if self.modules.is_empty() {
            return true;
        }
        for page in 0..MODULE_IMAGE_POOL_SIZE / MEMORY_PAGE_SIZE {
            let offset = page * MEMORY_PAGE_SIZE;
            let address = MODULE_IMAGE_POOL_ADDRESS + offset;
            let Some(binding) = state.memory_views.global_binding(address) else {
                return false;
            };
            let member = self.modules.iter().enumerate().find(|(_, module)| {
                offset >= module.image_offset
                    && offset - module.image_offset < module.image.len() as u32
            });
            let executable = member.is_some_and(|(_, module)| {
                module.executable_pages
                    [((offset - module.image_offset) / MEMORY_PAGE_SIZE) as usize]
            });
            let expected_class = if executable {
                KernelPageClass::Code
            } else {
                KernelPageClass::ReadOnly
            };
            let expected_perm = if executable { PAGE_R | PAGE_X } else { PAGE_R };
            if binding.kernel_page != Some(expected_class)
                || binding.perm != expected_perm
                || binding.private_owner.is_some()
            {
                return false;
            }
            if let Some((index, module)) = member {
                let expected = &self.module_pages[index]
                    [((offset - module.image_offset) / MEMORY_PAGE_SIZE) as usize];
                if !state
                    .memory
                    .shared_page(binding.backend_page)
                    .is_some_and(|actual| Arc::ptr_eq(&actual, expected))
                {
                    return false;
                }
            }
        }
        true
    }

    pub(crate) fn installed_kernel_code_page_matches(&self, state: &VMState, page: u32) -> bool {
        let Some((_, perm, expected)) = self
            .kernel_pages
            .iter()
            .find(|(address, _, _)| *address == page)
        else {
            return false;
        };
        *perm == PAGE_R | PAGE_X
            && state
                .memory_views
                .global_binding(page)
                .is_some_and(|binding| {
                    binding.perm == *perm
                        && binding.kernel_page == Some(KernelPageClass::Code)
                        && binding.private_owner.is_none()
                        && state
                            .memory
                            .shared_page(binding.backend_page)
                            .is_some_and(|actual| Arc::ptr_eq(&actual, expected))
                })
    }

    /// The production loader's factory cache can supply immutable pages for the same Kernel. At installation,
    /// compare all bytes and permissions before recording the actual Arc in a derived copy of this runtime carrier.
    pub(crate) fn with_installed_kernel_bindings(&self, state: &VMState) -> Option<Self> {
        if self.selected_kernel.is_none() || self.kernel_pages.is_empty() {
            return None;
        }
        let mut pages = Vec::with_capacity(self.kernel_pages.len());
        for (address, perm, expected) in self.kernel_pages.iter() {
            let binding = state.memory_views.global_binding(*address)?;
            if binding.perm != *perm || binding.private_owner.is_some() {
                return None;
            }
            let actual = state.memory.shared_page(binding.backend_page)?;
            if !Arc::ptr_eq(&actual, expected) && actual.as_ref() != expected.as_ref() {
                return None;
            }
            pages.push((*address, *perm, actual));
        }
        let mut bound = self.clone();
        bound.kernel_pages = pages.into();
        Some(bound)
    }
}

impl TryFrom<StableRuntimeImage> for ValidatedStableRuntimeImage {
    type Error = String;

    /// Raw sealed input must prove its claimed digest before it can be reused.
    fn try_from(image: StableRuntimeImage) -> Result<Self, Self::Error> {
        let selected = RuntimeImageRef::Raw(&image);
        let profile = selected.validated_profile()?;
        let module_digests = selected.validate_modules(profile)?;
        let profile_header = ExecutionProfileV5::from_le_bytes(&image.profile)
            .ok_or("invalid validated Stable V1 Profile header")?;
        Self::from_validated_parts(image, profile_header, module_digests)
    }
}

impl ValidatedStableRuntimeImage {
    /// Construct and seal a canonical Profile, retaining the encoder's validation.
    /// Unlike raw admission, this owns production of the Profile bytes: no caller
    /// can substitute a claimed digest between encoding and module validation.
    pub fn from_profile_parts(
        parts: &txplane_abi::suite::stable_v1::execution_profile::ExecutionProfilePartsV3<'_>,
        modules: Arc<[RuntimeModule]>,
    ) -> Result<Self, String> {
        Self::from_profile_parts_with_providers(parts, modules, &[])
    }

    pub fn from_profile_parts_with_providers(
        parts: &txplane_abi::suite::stable_v1::execution_profile::ExecutionProfilePartsV3<'_>,
        modules: Arc<[RuntimeModule]>,
        providers: &[txplane_abi::suite::stable_v1::hook::provider::SecurityProviderV1],
    ) -> Result<Self, String> {
        use txplane_abi::suite::stable_v1::execution_profile::{
            encode_execution_profile, encode_execution_profile_v6,
        };
        let profile = if providers.is_empty() {
            encode_execution_profile(parts)
        } else {
            encode_execution_profile_v6(parts, providers)
        }
        .map_err(|error| format!("cannot encode Stable Profile: {error:?}"))?;
        if profile.len() > ACTIVE_PROFILE_CAPACITY {
            return Err("Stable execution profile exceeds the Kernel reservation".into());
        }
        let profile_header = ExecutionProfileV5::from_le_bytes(&profile)
            .ok_or("canonical Profile encoder returned an invalid header")?;
        let image = StableRuntimeImage { profile, modules };
        let digests = RuntimeImageRef::Raw(&image)
            .validate_modules(ValidatedProfile::from_header(profile_header))?;
        Self::from_validated_parts(image, profile_header, digests)
    }

    /// Finish a newly constructed Profile whose digest slot is still zero.
    ///
    /// Compute the canonical digest once and validate all structure, references
    /// and module bindings. Existing sealed raw input must use `TryFrom`; this
    /// constructor never treats a caller-provided digest as proof.
    pub fn from_unsealed(mut image: StableRuntimeImage) -> Result<Self, String> {
        if image.profile.len() > ACTIVE_PROFILE_CAPACITY {
            return Err("Stable V1 execution profile exceeds the Kernel reservation".into());
        }
        let profile = ExecutionProfileV5::from_le_bytes(&image.profile)
            .ok_or_else(|| "invalid Stable V1 unsealed Profile header".to_owned())?;
        if profile.active_revision_digest != [0; 32] || profile.profile_seal_digest != [0; 32] {
            return Err(
                "Stable Profile construction requires both digest slots to be empty".into(),
            );
        }
        #[cfg(test)]
        VALIDATION_WORK.with(|work| {
            let (profiles, profile_bytes, modules, module_bytes) = work.get();
            work.set((
                profiles + 1,
                profile_bytes + image.profile.len(),
                modules,
                module_bytes,
            ));
        });
        let profile = seal_execution_profile(&mut image.profile)
            .map_err(|error| format!("cannot seal Stable Profile: {error:?}"))?;
        let module_digests =
            RuntimeImageRef::Raw(&image).validate_modules(ValidatedProfile::from_header(profile))?;
        Self::from_validated_parts(image, profile, module_digests)
    }

    fn from_validated_parts(
        image: StableRuntimeImage,
        profile_header: ExecutionProfileV5,
        module_digests: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        let module_table = RuntimeImageRef::Raw(&image).encode_loaded_module_table()?;
        let mut hook_flags = RuntimeHookFlags {
            kcall_security: profile_header.kcall_security_table.count != 0,
            ..RuntimeHookFlags::default()
        };
        for index in 0..profile_header.system_hook_table.count {
            let row = profile_row(
                &image.profile,
                profile_header.system_hook_table,
                index,
                SystemHookRuntimeEntryV1::BYTE_LEN,
            )
            .and_then(SystemHookRuntimeEntryV1::from_le_bytes)
            .ok_or_else(|| "invalid Stable V1 system-hook row".to_owned())?;
            match row.event_kind {
                SECURITY_EVENT_CALL_ENTER => hook_flags.call_enter = true,
                SECURITY_EVENT_KCALL_REQUEST => hook_flags.kcall_request = true,
                SECURITY_EVENT_TX_EFFECT_CHECK => hook_flags.tx_effect_check = true,
                _ => return Err("invalid Stable V1 system-hook event".into()),
            }
        }
        Ok(Self {
            module_pages: image
                .modules
                .iter()
                .map(|module| {
                    module
                        .image
                        .chunks(MEMORY_PAGE_SIZE as usize)
                        .map(|bytes| {
                            let mut page = [0; MEMORY_PAGE_SIZE as usize];
                            page[..bytes.len()].copy_from_slice(bytes);
                            Arc::new(page)
                        })
                        .collect()
                })
                .collect(),
            image,
            selected_kernel: None,
            kernel_pages: Arc::from([]),
            profile_header,
            module_table,
            module_digests,
            service_bindings: None,
            function_entries: None,
            hook_flags,
        })
    }
}

impl StableRuntimeImage {
    pub fn validate(&self) -> Result<(), String> {
        RuntimeImageRef::Raw(self).validate()
    }
}

/// V2 bytes remain V2 throughout installation. Modules are immutable shared leases.

/// Explicit Host selection; no magic guessing, blob conversion or retry fallback.
#[derive(Clone, Copy)]
pub enum RuntimeImageRef<'a> {
    Raw(&'a StableRuntimeImage),
    Validated(&'a ValidatedStableRuntimeImage),
}
/// Host-owned projection of the validated Profile. Guest memory cannot change it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmittedExecutionProfile {
    /// Derive authorization from the verified module role. Ignore authorization bits reported by the Guest.
    pub requires_canonical_dispatcher: bool,
    pub suite_id: u32,
    pub observe_limit: u32,
    pub observe_cost: txplane_abi::suite::stable_v1::execution_profile::HostWorkCostEntryV1,
}
#[derive(Clone, Copy)]
struct ValidatedProfile {
    module_descriptor_table: ProfileTableRefV1,
    kcall_table: ProfileTableRefV1,
    code_digest_table: ProfileTableRefV1,
    system_hook_table: ProfileTableRefV1,
    kcall_security_table: ProfileTableRefV1,
    resource_limits_table: ProfileTableRefV1,
    cost_schedule_table: ProfileTableRefV1,
    service_import_table: ProfileTableRefV1,
    object_type_table: ProfileTableRefV1,
    seal_header: [u8; image_seal::HEADER_LEN],
}
impl ValidatedProfile {
    fn from_header(p: ExecutionProfileV5) -> Self {
        Self {
            module_descriptor_table: p.module_descriptor_table,
            kcall_table: p.kcall_table,
            code_digest_table: p.code_digest_table,
            system_hook_table: p.system_hook_table,
            kcall_security_table: p.kcall_security_table,
            resource_limits_table: p.resource_limits_table,
            cost_schedule_table: p.cost_schedule_table,
            service_import_table: p.service_import_table,
            object_type_table: p.object_type_table,
            seal_header: image_seal::header(p),
        }
    }
}
impl<'a> RuntimeImageRef<'a> {
    pub(crate) fn object_types(self) -> Result<Vec<txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1>, String> {
        use txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1;
        let table = self.validated_profile()?.object_type_table;
        (0..table.count).map(|index| {
            profile_row(self.profile(), table, index, ObjectTypeRuntimeEntryV1::BYTE_LEN)
                .and_then(ObjectTypeRuntimeEntryV1::from_le_bytes)
                .ok_or_else(|| "invalid frozen object type row".to_owned())
        }).collect()
    }
    fn host_profile(self) -> Result<AdmittedExecutionProfile, String> {
        use txplane_abi::suite::stable_v1::execution_profile::{
            COST_KEY_EFFECT_OBSERVE_V1, HostWorkCostEntryV1, ResourceLimitsV1,
        };
        let p = self.validated_profile()?;
        let limits = profile_row(
            self.profile(),
            p.resource_limits_table,
            0,
            ResourceLimitsV1::BYTE_LEN,
        )
        .and_then(ResourceLimitsV1::from_le_bytes)
        .ok_or("missing Profile resource limits")?;
        let cost = (0..p.cost_schedule_table.count)
            .filter_map(|i| {
                profile_row(
                    self.profile(),
                    p.cost_schedule_table,
                    i,
                    HostWorkCostEntryV1::BYTE_LEN,
                )
                .and_then(HostWorkCostEntryV1::from_le_bytes)
            })
            .find(|row| row.cost_key == COST_KEY_EFFECT_OBSERVE_V1)
            .ok_or("missing Observe price")?;
        Ok(AdmittedExecutionProfile {
            requires_canonical_dispatcher: self.modules().iter().any(|module| {
                matches!(
                    module.module_kind,
                    KERNEL_MODULE_KIND_FUNCTION | KERNEL_MODULE_KIND_SECURITY
                )
            }),
            suite_id: self.suite_id(),
            observe_limit: limits.max_effect_candidate_count,
            observe_cost: cost,
        })
    }
    pub fn security_tables(self) -> Result<(ProfileTableRefV1, ProfileTableRefV1), String> {
        let p = self.validated_profile()?;
        Ok((p.system_hook_table, p.kcall_security_table))
    }
    /// The Kernel must declare the stable composition, without a legacy marker.
    pub fn validate_kernel_suite(self, kernel: &[u8]) -> Result<(), String> {
        // Content facts belong to the immutable selected image. Reuse them for
        // the same bytes, while detached/raw input still passes every check.
        if let Self::Validated(runtime) = self
            && let Some(selected) = runtime.selected_host_kernel()
        {
            if !std::ptr::eq(kernel, selected.data()) && kernel != selected.data() {
                return Err("execution Kernel differs from the bound Kernel image".into());
            }
            return selected.validate_runtime(self);
        }
        if !txplane_abi::suite::stable_v1::layout::gate::kernel_layout_note_matches(kernel) {
            return Err("Kernel layout version mismatch: expected layout version 2".into());
        }
        if !txplane_abi::configuration::execution_config_note_matches(kernel) {
            return Err("Kernel execution configuration identity mismatch".into());
        }
        #[cfg(not(feature = "host-mmu-only"))]
        {
            let own = b"TXPLANE_ABI_SUITE_7";
            if memchr::memmem::find(kernel, own).is_none()
                || (b'1'..=b'6').any(|id| {
                    let mut legacy = *own;
                    legacy[legacy.len() - 1] = id;
                    memchr::memmem::find(kernel, &legacy).is_some()
                })
            {
                return Err("Stable ABI V1 requires a kernel declaring only ABI compatibility ID 7".into());
            }
        }
        #[cfg(feature = "host-mmu-only")]
        if !kernel_has_current_abi_marker_only(kernel) {
            return Err("Stable ABI V1 requires a kernel declaring only ABI compatibility ID 7".into());
        }
        self.validate()
    }

    /// Bootstrap validated the Kernel layout and loaded the image through the same immutable borrow. Raw or unbound
    /// carriers need proof. Bound carriers only need to match the actual image.
    pub(crate) fn validate_for_boot_kernel(
        self,
        kernel: &super::elf_loader::ElfFile,
    ) -> Result<(), String> {
        self.validate_kernel_suite(kernel.data())?;
        if matches!(self, Self::Validated(runtime) if runtime.selected_kernel().is_some()) {
            return Ok(());
        }
        self.validate_security_for_kernel(kernel)
    }

    pub(super) fn validate_security_for_kernel(
        self,
        kernel: &super::elf_loader::ElfFile,
    ) -> Result<(), String> {
        self.validate_security_for_kernel_reusing(kernel, None)
    }

    fn validate_security_for_kernel_reusing(
        self,
        kernel: &super::elf_loader::ElfFile,
        previous: Option<&ValidatedStableRuntimeImage>,
    ) -> Result<(), String> {
        // Publish private selected_kernel only after all SECURITY conditional proofs succeed. Compare actual Kernel
        // bytes in this run, in addition to Profile IDs or digest references.
        let reusable = previous.filter(|old| {
            old.selected_kernel()
                .is_some_and(|selected| selected.data() == kernel.data())
        });
        // MIGRATION revalidation and reuse (§8.2): reuse requires identical Kernel and module bytes. A changed
        // module goes through validate_module_code once before entering reusable_modules, avoiding per-transaction
        // static analysis.
        let reusable_modules = reusable.map_or(&[][..], |old| old.modules.as_ref());
        if !self.modules().iter().any(|module| {
            module.module_kind == KERNEL_MODULE_KIND_SECURITY && !reusable_modules.contains(module)
        }) {
            return Ok(());
        }
        let profile = self.validated_profile()?;
        // A failed helper-free proof is inconclusive. Use the current Kernel's actual helper closure when needed.
        if self
            .validate_security_modules(profile, None, reusable_modules)
            .is_err()
        {
            super::txplane_loader::with_kernel_helper_proofs(kernel, |proof| {
                self.validate_security_modules(profile, Some(proof), reusable_modules)
            })?;
        }
        Ok(())
    }
    pub fn suite_id(self) -> u32 {
        txplane_abi::suite::stable_v1::SUITE_ID
    }
    pub fn profile(self) -> &'a [u8] {
        match self {
            Self::Raw(r) => &r.profile,
            Self::Validated(r) => &r.profile,
        }
    }
    pub fn modules(self) -> &'a [RuntimeModule] {
        match self {
            Self::Raw(r) => &r.modules,
            Self::Validated(r) => &r.modules,
        }
    }
    fn validated_profile(self) -> Result<ValidatedProfile, String> {
        match self {
            Self::Validated(r) => Ok(ValidatedProfile::from_header(r.profile_header)),
            Self::Raw(r) => {
                #[cfg(test)]
                VALIDATION_WORK.with(|work| {
                    let (profiles, bytes, modules, module_bytes) = work.get();
                    work.set((profiles + 1, bytes + r.profile.len(), modules, module_bytes));
                });
                let p = ExecutionProfileV5::decode_and_validate_with_digest(&r.profile)
                    .map_err(|e| format!("invalid Stable V1 Profile: {e:?}"))?;
                Ok(ValidatedProfile::from_header(p))
            }
        }
    }

    /// Validate both the public Profile and its private placement projection.
    pub fn validate(&self) -> Result<(), String> {
        if matches!(self, Self::Validated(_)) {
            return Ok(());
        }
        self.validated_module_digests().map(|_| ())
    }

    fn validated_module_digests(&self) -> Result<Vec<[u8; 32]>, String> {
        if self.profile().len() > ACTIVE_PROFILE_CAPACITY {
            return Err("Stable V1 execution profile exceeds the Kernel reservation".into());
        }
        let profile = self.validated_profile()?;
        self.validate_modules(profile)
    }

    fn validate_modules(&self, profile: ValidatedProfile) -> Result<Vec<[u8; 32]>, String> {
        if profile.module_descriptor_table.count as usize != self.modules().len()
            || self.modules().len() > LOADED_MODULE_MAX_ENTRIES
        {
            return Err("Stable V1 Profile/module carrier count mismatch".into());
        }

        let mut previous = None;
        let mut digests = Vec::with_capacity(self.modules().len());
        for module in self.modules() {
            if previous.is_some_and(|key| key >= (module.module_kind, module.module_id)) {
                return Err("Stable V1 runtime modules are not canonically ordered".into());
            }
            previous = Some((module.module_kind, module.module_id));
            digests.push(self.validate_module(profile, module)?);
        }
        for (index, left) in self.modules().iter().enumerate() {
            let left_end = left
                .image_offset
                .checked_add(page_aligned_len(&left.image)?)
                .ok_or_else(|| "Stable V1 module image range wraps".to_owned())?;
            if self.modules()[..index].iter().any(|right| {
                let right_end = right.image_offset.saturating_add(
                    u32::try_from(right.image.len())
                        .unwrap_or(u32::MAX)
                        .saturating_add(MEMORY_PAGE_SIZE - 1)
                        & !(MEMORY_PAGE_SIZE - 1),
                );
                left.image_offset < right_end && right.image_offset < left_end
            }) {
                return Err("Stable V1 module image pages overlap".into());
            }
        }
        validate_module_page_layout(self.modules())?;
        self.validate_executable_modules(profile)?;
        Ok(digests)
    }

    /// Digests and page maps cannot establish machine-code validity. Check actual F pages including final zero
    /// padding during raw validation or immutable image construction. The Validated path reuses the existing seal.
    fn validate_executable_modules(&self, profile: ValidatedProfile) -> Result<(), String> {
        self.validate_module_code(profile, None, false, &[])
    }

    fn validate_security_modules(
        &self,
        profile: ValidatedProfile,
        helpers: Option<&txplane_abi::support::rv32_module::ConditionalHelperSet<'_>>,
        reusable_modules: &[RuntimeModule],
    ) -> Result<(), String> {
        self.validate_module_code(profile, helpers, true, reusable_modules)
    }

    fn validate_module_code(
        &self,
        profile: ValidatedProfile,
        helpers: Option<&txplane_abi::support::rv32_module::ConditionalHelperSet<'_>>,
        security_only: bool,
        reusable_modules: &[RuntimeModule],
    ) -> Result<(), String> {
        #[cfg(test)]
        if security_only {
            SECURITY_ANALYSES.with(|count| count.set(count.get() + 1));
        }
        use txplane_abi::{
            suite::stable_v1::execution_profile::KCallTableEntryV2,
            support::rv32_verify::{ExecutableRegion, Isa, verify_regions},
        };
        let modules = self.modules();
        let mut entries: Vec<Vec<u32>> = modules
            .iter()
            .map(|module| module.exported_entries.to_vec())
            .collect();
        for index in 0..profile.kcall_table.count {
            let row = profile_row(
                self.profile(),
                profile.kcall_table,
                index,
                KCallTableEntryV2::BYTE_LEN,
            )
            .and_then(KCallTableEntryV2::from_le_bytes)
            .ok_or("invalid module KCALL entry")?;
            if row.handler_entry_offset == 0 {
                continue;
            }
            let address = KERNEL_BASE
                .checked_add(row.handler_entry_offset)
                .ok_or("module KCALL address wraps")?;
            let (index, offset) = modules
                .iter()
                .enumerate()
                .find_map(|(index, module)| {
                    let base = MODULE_IMAGE_POOL_ADDRESS.checked_add(module.image_offset)?;
                    let offset = address.checked_sub(base)?;
                    (module.module_kind == KERNEL_MODULE_KIND_FUNCTION
                        && (offset as usize) < module.image.len())
                    .then_some((index, offset))
                })
                .ok_or("module KCALL entry is outside a FUNCTION image")?;
            entries[index].push(offset);
        }
        for (module, mut entries) in modules.iter().zip(entries) {
            if security_only && module.module_kind != KERNEL_MODULE_KIND_SECURITY {
                continue;
            }
            // Eq covers code, final placement, RX pages, all exports, role and budget. Only the private path that
            // checked the actual Kernel can supply this slice.
            if security_only && reusable_modules.contains(module) {
                continue;
            }
            entries.sort_unstable();
            entries.dedup();
            let mut regions = Vec::new();
            let mut page = 0;
            while page < module.executable_pages.len() {
                if !module.executable_pages[page] {
                    page += 1;
                    continue;
                }
                let first = page;
                while page < module.executable_pages.len() && module.executable_pages[page] {
                    page += 1;
                }
                let start = first * MEMORY_PAGE_SIZE as usize;
                let end = page * MEMORY_PAGE_SIZE as usize;
                regions.push(ExecutableRegion {
                    address: start as u32,
                    bytes: &module.image[start..end.min(module.image.len())],
                    memory_size: (end - start) as u32,
                });
            }
            #[cfg(test)]
            MODULE_SCAN_WORDS.with(|count| {
                count.set(
                    count.get()
                        + regions
                            .iter()
                            .map(|r| r.memory_size as usize / 4)
                            .sum::<usize>(),
                )
            });
            verify_regions(&regions, &entries, Isa::Rv32im, true).map_err(|error| {
                format!(
                    "Stable V1 module {} executable verification: {error:?}",
                    module.module_id
                )
            })?;
            if security_only
                || matches!(
                    module.module_kind,
                    KERNEL_MODULE_KIND_POLICY | KERNEL_MODULE_KIND_FUNCTION
                )
            {
                #[cfg(test)]
                if module.module_kind == KERNEL_MODULE_KIND_POLICY {
                    POLICY_ANALYSES.with(|count| count.set(count.get() + 1));
                } else if module.module_kind == KERNEL_MODULE_KIND_FUNCTION {
                    FUNCTION_ANALYSES.with(|count| count.set(count.get() + 1));
                }
                use txplane_abi::support::rv32_module::{
                    ModuleInput, ReadOnlyRegion, StableHelperBinding, StableModuleRole,
                    analyze_stable_module,
                };
                // Use final mapped read-only contents. Avoid reparsing ELF or trusting the declared stack value.
                // FUNCTION analysis assumes the production Host contract. Installation authenticates the actual
                // Host binding, and runtime checks still apply. SECURITY analysis runs at cold binding to the
                // selected Kernel. Authenticate entry initialization provenance separately.
                let role = if module.module_kind == KERNEL_MODULE_KIND_POLICY {
                    StableModuleRole::Policy
                } else if module.module_kind == KERNEL_MODULE_KIND_SECURITY {
                    StableModuleRole::Security
                } else if !module.required_services.is_empty() {
                    StableModuleRole::FunctionServices
                } else {
                    StableModuleRole::Function
                };
                let readonly: Vec<_> = module
                    .executable_pages
                    .iter()
                    .enumerate()
                    .filter(|(_, executable)| !**executable)
                    .map(|(page, _)| {
                        let start = page * MEMORY_PAGE_SIZE as usize;
                        let end = (start + MEMORY_PAGE_SIZE as usize).min(module.image.len());
                        ReadOnlyRegion {
                            address: start as u32,
                            bytes: &module.image[start..end],
                        }
                    })
                    .collect();
                let proof = analyze_stable_module(
                    ModuleInput {
                        executable: &regions,
                        readonly: &readonly,
                        entries: &entries,
                        declared_stack: module.stack_budget,
                    },
                    role,
                    helpers.map(StableHelperBinding::Set),
                )
                .map_err(|error| {
                    format!(
                        "Stable V1 {role:?} {} static proof: {error:?}",
                        module.module_id
                    )
                })?;
                if matches!(
                    role,
                    StableModuleRole::Function | StableModuleRole::FunctionServices
                ) {
                    if proof.required_services.iter().any(|id| {
                        !module
                            .required_services
                            .iter()
                            .any(|row| row.valid() && row.import_id == *id)
                    }) {
                        return Err(format!(
                            "FUNCTION {} uses undeclared Core import",
                            module.module_id
                        ));
                    }
                    // The static proof is over the selected, finally placed
                    // immutable image. Metadata cannot authorize an extra
                    // operation; it only binds each actually reachable HCALL
                    // to the frozen Stable V1 per-call ABI.
                    let declared: std::collections::BTreeSet<_> = module
                        .required_hcalls
                        .iter()
                        .filter(|row| {
                            row.hcall_abi
                                == txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi
                        })
                        .map(|row| row.hcall_id)
                        .collect();
                    let missing: Vec<_> = proof
                        .required_hcalls
                        .iter()
                        .filter(|id| !declared.contains(id))
                        .map(|id| format!("{id:#010x}"))
                        .collect();
                    if !missing.is_empty() {
                        return Err(format!(
                            "Stable V1 FUNCTION {} reachable HCALL lacks a Stable V1 artifact requirement: {}",
                            module.module_id,
                            missing.join(", ")
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_module(
        &self,
        profile: ValidatedProfile,
        module: &RuntimeModule,
    ) -> Result<[u8; 32], String> {
        // MIGRATION activation boundary (§8.2): abi_version carries the validation rule version. Accept only frozen
        // V1 here (FUNCTION/POLICY=1, SECURITY=3). Reject incompatible layouts. Upgrade preparation uses
        // validate_module_code for one-time revalidation. No runtime entry accepts an old ABI.
        let image_len = u32::try_from(module.image.len())
            .map_err(|_| "Stable V1 module image length exceeds u32".to_owned())?;
        if module.module_id == 0
            || !matches!(
                module.module_kind,
                KERNEL_MODULE_KIND_POLICY
                    | KERNEL_MODULE_KIND_SECURITY
                    | KERNEL_MODULE_KIND_FUNCTION
            )
            || !(module.module_kind == KERNEL_MODULE_KIND_FUNCTION
                && module.abi_version == FUNCTION_MODULE_ABI_V1
                || module.module_kind == KERNEL_MODULE_KIND_POLICY
                    && module.abi_version == POLICY_MODULE_ABI_V1
                || module.module_kind == KERNEL_MODULE_KIND_SECURITY
                    && matches!(module.abi_version, 3 | 4))
            || module.image_offset % MEMORY_PAGE_SIZE != 0
            || image_len == 0
            || module.entry_offset % 4 != 0
            || module.entry_offset >= image_len
            || module.exported_entries.is_empty()
            || module.exported_entries.len() > txplane_abi::support::rv32_verify::MAX_ENTRIES
            || !module.exported_entries.contains(&module.entry_offset)
            || module
                .exported_entries
                .iter()
                .any(|entry| entry % 4 != 0 || *entry >= image_len)
            || module
                .image_offset
                .checked_add(image_len)
                .is_none_or(|end| end > MODULE_IMAGE_POOL_SIZE)
            || module.stack_budget == 0
            || module.stack_budget > KERNEL_MODULE_STACK_SIZE
        {
            return Err("invalid Stable V1 runtime module placement".into());
        }

        let descriptor = (0..profile.module_descriptor_table.count)
            .filter_map(|index| {
                profile_row(
                    &self.profile(),
                    profile.module_descriptor_table,
                    index,
                    KernelModuleDescriptorV1::BYTE_LEN,
                )
                .and_then(KernelModuleDescriptorV1::from_le_bytes)
            })
            .find(|descriptor| descriptor.module_id == module.module_id)
            .ok_or_else(|| "Stable V1 runtime module has no public descriptor".to_owned())?;
        let descriptor_ref = (0..profile.module_descriptor_table.count)
            .find(|index| {
                profile_row(
                    self.profile(),
                    profile.module_descriptor_table,
                    *index,
                    KernelModuleDescriptorV1::BYTE_LEN,
                )
                .and_then(KernelModuleDescriptorV1::from_le_bytes)
                .is_some_and(|row| row.module_id == module.module_id)
            })
            .ok_or("missing service owner descriptor")?
            + 1;
        use txplane_abi::suite::stable_v1::context::object_services::ServiceBindingV1;
        let frozen: Vec<_> = (0..profile.service_import_table.count)
            .filter_map(|index| {
                profile_row(
                    self.profile(),
                    profile.service_import_table,
                    index,
                    ServiceBindingV1::BYTE_LEN,
                )
                .and_then(ServiceBindingV1::from_le_bytes)
            })
            .filter(|row| row.module_descriptor_ref == descriptor_ref)
            .map(|row| row.import)
            .collect();
        if frozen.as_slice() != module.required_services.as_ref()
            || (!frozen.is_empty() && module.module_kind != KERNEL_MODULE_KIND_FUNCTION)
        {
            return Err("FUNCTION service imports differ from frozen Profile".into());
        }
        let image_address = MODULE_IMAGE_POOL_ADDRESS
            .checked_add(module.image_offset)
            .ok_or_else(|| "Stable V1 module image address wraps".to_owned())?;
        let handler_address = image_address
            .checked_add(module.entry_offset)
            .ok_or_else(|| "Stable V1 module entry address wraps".to_owned())?;
        let expected_digest = profile_row(
            &self.profile(),
            profile.code_digest_table,
            descriptor
                .code_digest_ref
                .checked_sub(1)
                .ok_or_else(|| "Stable V1 module has an invalid digest reference".to_owned())?,
            CodeDigestV1::BYTE_LEN,
        )
        .and_then(CodeDigestV1::from_le_bytes)
        .ok_or_else(|| "Stable V1 module digest reference is out of range".to_owned())?;
        if descriptor.module_kind != module.module_kind
            || descriptor.abi_version != module.abi_version
            || descriptor.entry_offset != handler_address.wrapping_sub(KERNEL_BASE)
            || descriptor.stack_budget != module.stack_budget
            || descriptor.trace_requirement != module.trace_requirement
            || expected_digest.sha256 != {
                #[cfg(test)]
                VALIDATION_WORK.with(|work| {
                    let (profiles, bytes, modules, module_bytes) = work.get();
                    work.set((
                        profiles,
                        bytes,
                        modules + 1,
                        module_bytes + module.image.len(),
                    ));
                });
                canonical_module_digest(&module.image, 0, &[])
            }
        {
            return Err("Stable V1 runtime module does not match its public descriptor".into());
        }
        Ok(expected_digest.sha256)
    }

    fn loaded_module_table(
        &self,
    ) -> Result<(std::borrow::Cow<'a, [u8]>, std::borrow::Cow<'a, [[u8; 32]]>), String> {
        if let Self::Validated(runtime) = *self {
            return Ok((
                std::borrow::Cow::Borrowed(&runtime.module_table),
                std::borrow::Cow::Borrowed(&runtime.module_digests),
            ));
        }
        let digests = self.validated_module_digests()?;
        Ok((self.encode_loaded_module_table()?.into(), digests.into()))
    }

    fn encode_loaded_module_table(&self) -> Result<Vec<u8>, String> {
        let mut table =
            vec![0; LOADED_MODULE_HEADER_LEN + LOADED_MODULE_MAX_ENTRIES * LOADED_MODULE_ROW_LEN];
        for (index, word) in [
            LOADED_MODULE_TABLE_MAGIC,
            LOADED_MODULE_TABLE_VERSION,
            u32::try_from(self.modules().len())
                .map_err(|_| "Stable V1 module count exceeds u32".to_owned())?,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            write_u32(&mut table, index * 4, word);
        }
        for (index, module) in self.modules().iter().enumerate() {
            let start = LOADED_MODULE_HEADER_LEN + index * LOADED_MODULE_ROW_LEN;
            let fields = [
                module.module_id,
                module.module_kind,
                LOADED_MODULE_FLAG_PRESENT,
                module.abi_version,
                0, // Retired local FNV key; KMS3 carries the full image digest.
                module.entry_offset,
                module.stack_budget,
                module.image_offset,
                u32::try_from(module.image.len())
                    .map_err(|_| "Stable V1 module image length exceeds u32".to_owned())?,
                module.trace_requirement,
            ];
            for (field, value) in fields.into_iter().enumerate() {
                write_u32(&mut table, start + field * 4, value);
            }
        }
        Ok(table)
    }
}

/// Publish the sealed Profile, private KMD0 carrier and immutable RX images.
#[cfg(test)]
pub(crate) fn publish_module_runtime(
    state: &mut VMState,
    runtime: &StableRuntimeImage,
) -> Result<(), String> {
    publish_runtime(state, RuntimeImageRef::Raw(runtime))
}

pub(crate) fn publish_runtime(
    state: &mut VMState,
    runtime: RuntimeImageRef<'_>,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("publish_runtime")?;
    if state.private_state().is_some() {
        return Err("runtime must be published before enabling the call gate".into());
    }
    let (table, digests) = runtime.loaded_module_table()?;
    // The sealed Stable V1 carrier owns the validated, immutable source bytes.
    // Checked backend writes preserve them; raw runtime images retain readback.
    let verify_readback = !matches!(runtime, RuntimeImageRef::Validated(_));
    let profile = runtime.validated_profile()?;
    let host_profile = runtime.host_profile()?;
    let helper_table =
        txplane_abi::suite::stable_v1::hook::SecurityModuleHelperTableV2::canonical();
    let helper_targets = [
        KERNEL_BASE + helper_table.ref_len_offset,
        KERNEL_BASE + helper_table.ref_read_offset,
        KERNEL_BASE + helper_table.authority_lookup_offset,
        KERNEL_BASE + helper_table.observe_effect_writes_offset,
    ];
    let security_ranges = runtime
        .modules()
        .iter()
        .filter(|module| {
            module.module_kind == KERNEL_MODULE_KIND_SECURITY && matches!(module.abi_version, 3 | 4)
        })
        .map(|module| {
            let lo = MODULE_IMAGE_POOL_ADDRESS + module.image_offset;
            (lo, lo + module.image.len() as u32, module.stack_budget)
        })
        .collect();
    state.configure_security_module_cfi(security_ranges, helper_targets)?;
    #[cfg(feature = "e06-sparse")]
    super::e06_sparse::loaded_modules(runtime.modules());
    #[cfg(feature = "transaction-breakdown")]
    super::transaction_breakdown::loaded_modules(runtime.modules().iter().map(|m| {
        let start = MODULE_IMAGE_POOL_ADDRESS + m.image_offset;
        let role = match m.module_kind {
            KERNEL_MODULE_KIND_FUNCTION => "module.function",
            KERNEL_MODULE_KIND_SECURITY => "module.security",
            KERNEL_MODULE_KIND_POLICY => "module.policy",
            _ => "module.other",
        };
        super::transaction_breakdown::ModuleRange {
            start,
            end: start + m.image.len() as u32,
            id: m.module_id,
            role,
        }
    }));
    #[cfg(feature = "workload-measurement")]
    if let Some(observer) = state.workload_observation.as_mut() {
        observer.function_images = runtime
            .modules()
            .iter()
            .filter(|m| m.module_kind == KERNEL_MODULE_KIND_FUNCTION)
            .flat_map(|m| {
                m.exported_entries.iter().map(move |entry| {
                    super::workload_observation::FunctionImage {
                        module_id: m.module_id,
                        start: MODULE_IMAGE_POOL_ADDRESS + m.image_offset,
                        end: MODULE_IMAGE_POOL_ADDRESS
                            + m.image_offset
                            + m.image.len() as u32,
                        entry: MODULE_IMAGE_POOL_ADDRESS + m.image_offset + *entry,
                    }
                })
            })
            .collect();
        observer.module_abis = runtime
            .modules()
            .iter()
            .filter(|m| m.module_kind == KERNEL_MODULE_KIND_SECURITY)
            .map(|m| {
                (
                    MODULE_IMAGE_POOL_ADDRESS + m.image_offset,
                    m.abi_version,
                )
            })
            .collect();
        observer.modules = runtime
            .modules()
            .iter()
            .filter(|m| m.module_kind == KERNEL_MODULE_KIND_SECURITY)
            .map(|m| {
                (
                    MODULE_IMAGE_POOL_ADDRESS + m.image_offset,
                    m.module_id,
                )
            })
            .collect();
    }
    if state
        .memory_views
        .global_binding(image_seal::ADDRESS)
        .is_some_and(|binding| binding.kernel_page == Some(KernelPageClass::ReadOnly))
    {
        return Err("Stable V1 runtime is already published; use a fresh VM".into());
    }
    let bound_imports = match runtime {
        RuntimeImageRef::Validated(image) => image.service_bindings.as_deref(),
        RuntimeImageRef::Raw(_) => None,
    };
    let mut seal = vec![0u8; image_seal::PAGE_SIZE as usize];
    let bound_entries = match runtime {
        RuntimeImageRef::Validated(image) => image.function_entries.as_deref(),
        RuntimeImageRef::Raw(_) => None,
    };
    if let Some(bytes) = bound_entries {
        seal[function_entries::OFFSET..function_entries::OFFSET + function_entries::BYTE_LEN]
            .copy_from_slice(bytes);
    }
    if let Some(bytes) = bound_imports {
        seal[service_bindings::OFFSET..service_bindings::OFFSET + service_bindings::BYTE_LEN]
            .copy_from_slice(bytes);
        seal[service_bindings::OFFSET + service_bindings::READY_OFFSET
            ..service_bindings::OFFSET + service_bindings::READY_OFFSET + 4]
            .fill(0);
    }
    seal[..image_seal::HEADER_LEN].copy_from_slice(&profile.seal_header);
    seal[image_seal::READY_OFFSET..image_seal::READY_OFFSET + 4].fill(0);
    // Clear publication before any backend mutation. A failed boot never
    // exposes a READY seal and its partially prepared VM is discarded.
    state
        .write_backend_bytes(image_seal::ADDRESS, &seal)
        .map_err(|error| format!("prepare Stable V1 image seal: {error}"))?;
    if !runtime.modules().is_empty() {
        let pages = MODULE_IMAGE_POOL_SIZE / MEMORY_PAGE_SIZE;
        let mut executable = vec![false; pages as usize];
        for module in runtime.modules() {
            let first = (module.image_offset / MEMORY_PAGE_SIZE) as usize;
            executable[first..first + module.executable_pages.len()]
                .copy_from_slice(&module.executable_pages);
        }
        for page in 0..pages {
            let address = MODULE_IMAGE_POOL_ADDRESS + page * MEMORY_PAGE_SIZE;
            if state.memory_views.global_binding(address).is_none() {
                bootstrap_identity_pages(
                    &mut state.memory_views,
                    address,
                    1,
                    if executable[page as usize] {
                        PAGE_R | PAGE_X
                    } else {
                        PAGE_R
                    },
                    None,
                )
                .map_err(|error| format!("bind Stable V1 module image page: {error:?}"))?;
            }
        }
        for (index, module) in runtime.modules().iter().enumerate() {
            let cache = state
                .image_page_cache
                .clone()
                .filter(|_| txplane_abi::suite::stable_v1::accepts_suite(runtime.suite_id()));
            let pages = match runtime {
                RuntimeImageRef::Validated(runtime) if !state.memory.is_dense() => {
                    Some(Arc::clone(&runtime.module_pages[index]))
                }
                _ => cache
                    .map(|cache| cache.module_pages(&module.image))
                    .transpose()
                    .map_err(|error| format!("prepare module pages: {error:?}"))?,
            };
            if let Some(pages) = pages {
                for (page, bytes) in pages.iter().enumerate() {
                    let address = MODULE_IMAGE_POOL_ADDRESS
                        + module.image_offset
                        + page as u32 * MEMORY_PAGE_SIZE;
                    let segments = state
                        .memory_views
                        .kernel_backend_address(address, MEMORY_PAGE_SIZE)
                        .map_err(|error| format!("resolve module page: {error:?}"))?;
                    if segments.len() != 1
                        || segments[0].1 != MEMORY_PAGE_SIZE
                        || segments[0].0 % MEMORY_PAGE_SIZE != 0
                    {
                        return Err("noncanonical module page mapping".into());
                    }
                    state
                        .memory
                        .adopt_shared_page(segments[0].0 / MEMORY_PAGE_SIZE, Arc::clone(bytes))?;
                }
            } else {
                state
                    .write_backend_bytes(
                        MODULE_IMAGE_POOL_ADDRESS + module.image_offset,
                        &module.image,
                    )
                    .map_err(|error| format!("write Stable V1 module image: {error}"))?;
            }
            if verify_readback {
                let image_address = MODULE_IMAGE_POOL_ADDRESS + module.image_offset;
                let image = read_backend_bytes(state, image_address, module.image.len())?;
                if image.as_slice() != module.image.as_ref() {
                    return Err("Stable V1 final module image differs from admitted bytes".into());
                }
            }
            // Reuse the admission digest; the source remains immutably borrowed
            // throughout copying and all installation errors propagate before READY.
            let digest = digests[index];
            let start = image_seal::HEADER_LEN + index * image_seal::ROW_LEN;
            let row = LOADED_MODULE_HEADER_LEN + index * LOADED_MODULE_ROW_LEN;
            seal[start..start + LOADED_MODULE_ROW_LEN]
                .copy_from_slice(&table[row..row + LOADED_MODULE_ROW_LEN]);
            seal[start + LOADED_MODULE_ROW_LEN..start + image_seal::ROW_LEN]
                .copy_from_slice(&digest);
        }
        // Do not mark the min/max envelope RX: data and gaps between code
        // runs remain NX. Seal and pin those pages as well as the code.
        for (page, is_executable) in executable.into_iter().enumerate() {
            let address = MODULE_IMAGE_POOL_ADDRESS + page as u32 * MEMORY_PAGE_SIZE;
            if is_executable {
                state.memory_views.mark_kernel_code(address, 1)
            } else {
                state.memory_views.seal_kernel_read_only(address, 1)
            }
            .map_err(|error| format!("seal Stable V1 module page: {error:?}"))?;
        }
        state
            .memory_views
            .pin_kernel_mappings(MODULE_IMAGE_POOL_ADDRESS, pages)
            .map_err(|error| format!("pin Stable V1 module image identity: {error:?}"))?;
    }
    state
        .write_backend_bytes(LOADED_MODULE_TABLE_ADDRESS, &table)
        .map_err(|error| format!("write Stable V1 loaded-module directory: {error}"))?;
    // The Kernel-only loader cannot know the selected Profile's actual length.
    // Admission above bounds and validates it before any pages are published.
    // Bootstrap/reclaim supplies fresh zero backing; do not map the unused
    // reservation tail or make a previous sealed Profile writable again.
    let profile_pages = (runtime.profile().len() as u32).div_ceil(MEMORY_PAGE_SIZE);
    for page in 0..profile_pages {
        let address = ACTIVE_PROFILE_ADDRESS + page * MEMORY_PAGE_SIZE;
        if state.memory_views.global_binding(address).is_none() {
            bootstrap_identity_pages(&mut state.memory_views, address, 1, PAGE_R | PAGE_W, None)
                .map_err(|error| format!("bind Stable V1 execution profile page: {error:?}"))?;
        }
    }
    state
        .write_backend_bytes(ACTIVE_PROFILE_ADDRESS, &runtime.profile())
        .map_err(|error| format!("write Stable V1 execution profile: {error}"))?;
    if verify_readback
        && (read_backend_bytes(
            state,
            ACTIVE_PROFILE_ADDRESS,
            runtime.profile().len(),
        )? != runtime.profile()
            || read_backend_bytes(state, LOADED_MODULE_TABLE_ADDRESS, table.len())?
                != table.as_ref())
    {
        return Err("Stable V1 final Profile/table bytes differ from admission".into());
    }
    state.write_backend_bytes(image_seal::ADDRESS, &seal)?;
    for (address, pages) in [
        (ACTIVE_PROFILE_ADDRESS, profile_pages),
        (image_seal::ADDRESS, 1),
    ] {
        state
            .memory_views
            .seal_kernel_read_only(address, pages)
            .map_err(|error| format!("seal Stable V1 runtime metadata: {error:?}"))?;
        state
            .memory_views
            .pin_kernel_mappings(address, pages)
            .map_err(|error| format!("pin Stable V1 runtime metadata: {error:?}"))?;
    }
    if verify_readback {
        let mut published = read_backend_bytes(state, image_seal::ADDRESS, image_seal::BYTE_LEN)?;
        published[image_seal::READY_OFFSET..image_seal::READY_OFFSET + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        if !image_seal::matches_table_header(&published, &profile.seal_header, &table) {
            return Err("Stable V1 published seal/table mismatch".into());
        }
        for index in 0..runtime.modules().len() {
            if image_seal::code_digest(&published, index) != image_seal::code_digest(&seal, index) {
                return Err("Stable V1 published image digest mismatch".into());
            }
        }
    }
    if let RuntimeImageRef::Validated(runtime) = runtime {
        if !state.memory.is_dense() && !runtime.installed_module_pages_match(state) {
            return Err("installed module mapping differs from validated immutable image".into());
        }
    }
    if let Some(expected) = bound_entries {
        if verify_readback
            && read_backend_bytes(
                state,
                image_seal::ADDRESS + function_entries::OFFSET as u32,
                function_entries::BYTE_LEN,
            )?
            .as_slice()
                != expected
        {
            return Err("published FUNCTION entry bindings differ from prepared image".into());
        }
    }
    if let Some(expected) = bound_imports {
        if verify_readback {
            let mut actual = read_backend_bytes(
                state,
                image_seal::ADDRESS + service_bindings::OFFSET as u32,
                service_bindings::BYTE_LEN,
            )?;
            actual[service_bindings::READY_OFFSET..service_bindings::READY_OFFSET + 4]
                .copy_from_slice(&1u32.to_le_bytes());
            if actual.as_slice() != expected {
                return Err(
                    "published FUNCTION service bindings differ from prepared image".into(),
                );
            }
        }
        state.write_backend_bytes(
            image_seal::ADDRESS
                + (service_bindings::OFFSET + service_bindings::READY_OFFSET) as u32,
            &1u32.to_le_bytes(),
        )?;
    }
    state.write_backend_bytes(
        image_seal::ADDRESS + image_seal::READY_OFFSET as u32,
        &1u32.to_le_bytes(),
    )?;
    state.execution_profile = Some(host_profile);
    if let RuntimeImageRef::Validated(runtime) = runtime {
        state.bind_security_runtime(runtime);
    }
    #[cfg(feature = "test-support")]
    {
        // Diagnostic hash of the successfully written seal, from its source buffer.
        seal[image_seal::READY_OFFSET..image_seal::READY_OFFSET + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        let published = &seal[..image_seal::BYTE_LEN];
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let digests = (0..runtime.modules().len())
            .map(|index| {
                hex(&image_seal::code_digest(&published, index).expect("validated image digest"))
            })
            .collect::<Vec<_>>()
            .join(",");
        eprintln!(
            "K20_IMAGE_SEAL profile_sha256={} seal_sha256={} module_sha256={digests} generation=1",
            hex(&profile.seal_header[32..64]),
            hex(&txplane_abi::suite::stable_v1::artifact::sha256_digest(
                &published
            ))
        );
    }
    Ok(())
}

fn read_backend_bytes(state: &VMState, address: u32, len: usize) -> Result<Vec<u8>, String> {
    #[cfg(test)]
    INSTALL_READBACK_BYTES.with(|bytes| bytes.set(bytes.get() + len));
    let length = u32::try_from(len).map_err(|_| "Stable V1 backend read length overflow")?;
    let segments = state
        .memory_views
        .kernel_backend_address(address, length)
        .map_err(|error| format!("read Stable V1 backing: {error:?}"))?;
    let mut bytes = Vec::with_capacity(len);
    for (backend, size) in segments {
        bytes.extend_from_slice(&state.memory.read_bytes(backend, size as usize)?);
    }
    Ok(bytes)
}

fn profile_row(
    blob: &[u8],
    table: ProfileTableRefV1,
    index: u32,
    expected_len: usize,
) -> Option<&[u8]> {
    if index >= table.count || table.entry_size as usize != expected_len {
        return None;
    }
    let start = table
        .offset
        .checked_add(index.checked_mul(table.entry_size)?)? as usize;
    blob.get(start..start.checked_add(expected_len)?)
}

fn page_aligned_len(image: &[u8]) -> Result<u32, String> {
    u32::try_from(image.len())
        .map_err(|_| "Stable V1 module image length exceeds u32".to_owned())?
        .checked_add(MEMORY_PAGE_SIZE - 1)
        .map(|length| length & !(MEMORY_PAGE_SIZE - 1))
        .ok_or_else(|| "Stable V1 module image alignment wraps".to_owned())
}

fn validate_module_page_layout(modules: &[RuntimeModule]) -> Result<(), String> {
    for module in modules {
        let length = page_aligned_len(&module.image)?;
        if module.executable_pages.len() != (length / MEMORY_PAGE_SIZE) as usize
            || !module
                .executable_pages
                .get((module.entry_offset / MEMORY_PAGE_SIZE) as usize)
                .copied()
                .unwrap_or(false)
        {
            return Err("invalid Stable V1 module executable page map".into());
        }
        let end = module
            .image_offset
            .checked_add(length)
            .ok_or("Stable V1 module page range wraps")?;
        // Canonical descriptor order is by kind/id, not by placement. Compare
        // actual addresses, including exact-page and multi-page images.
        if module.executable_pages.last() == Some(&true)
            && modules.iter().any(|next| next.image_offset == end)
        {
            return Err("Stable V1 module sequential barrier requires a non-executable gap".into());
        }
    }
    Ok(())
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// Test-local accounting is absent from production builds. Track actual full
// validators and their inputs, rather than inferring work from cache hits.
#[cfg(test)]
thread_local! {
    static SECURITY_ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FUNCTION_ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static POLICY_ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static MODULE_SCAN_WORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INSTALL_READBACK_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VALIDATION_WORK: std::cell::Cell<(usize, usize, usize, usize)> = const {
        std::cell::Cell::new((0, 0, 0, 0))
    };
}

#[cfg(test)]
mod tests {
    use super::super::base_vm::BaseVMImpl;
    use super::super::call_gate::{CallGateConfig, MemoryRange};
    use super::super::instruction_executor::ExecutionStrategy;
    use super::super::memory_view::{AccessKind, MemoryViewError};
    use super::*;
    include!("r02_coin_function_tests.rs");
    use txplane_abi::suite::stable_v1::{
        core::{PAGE_W, TXPLANE_ABI_V1},
        entry::KernelEntryConfigV1,
        execution_profile::{
            COST_KEY_EFFECT_OBSERVE_V1, HostWorkCostEntryV1, KCallTableEntryV2, ResourceLimitsV1,
            compute_active_revision_digest,
        },
        kcall::BUILTIN_KCALL_IDS,
    };

    #[cfg(feature = "host-mmu-only")]
    #[test]
    fn host_only_marker_scan_matches_legacy_search_for_binary_boundaries_and_suffixes() {
        fn reference(bytes: &[u8]) -> bool {
            let own = b"TXPLANE_ABI_SUITE_7";
            memchr::memmem::find(bytes, own).is_some()
                && !(b'1'..=b'6').any(|id| {
                    let mut legacy = *own;
                    legacy[legacy.len() - 1] = id;
                    memchr::memmem::find(bytes, &legacy).is_some()
                })
        }
        let prefix = b"TXPLANE_ABI_SUITE_";
        for padding in [0, 63, 4095, 4096, 8193, 262144] {
            for id in 0..=255u8 {
                let mut bytes = vec![0xa5; padding];
                bytes.extend_from_slice(prefix);
                bytes.push(id);
                assert_eq!(kernel_has_current_abi_marker_only(&bytes), reference(&bytes));
                // A current marker cannot hide any legacy marker, in either
                // order, even when the prefix straddles a protection page.
                bytes.extend_from_slice(b"TXPLANE_ABI_SUITE_7");
                assert_eq!(kernel_has_current_abi_marker_only(&bytes), reference(&bytes));
                let mut reversed = b"TXPLANE_ABI_SUITE_7".to_vec();
                reversed.extend_from_slice(&bytes[..bytes.len() - 19]);
                assert_eq!(
                    kernel_has_current_abi_marker_only(&reversed),
                    reference(&reversed)
                );
            }
        }
        for bytes in [
            b"".as_slice(),
            prefix,
            b"TXPLANE_ABI_SUITE_70",
            b"TXPLANE_ABI_SUITE_7TXPLANE_ABI_SUITE_10",
        ] {
            assert_eq!(kernel_has_current_abi_marker_only(bytes), reference(bytes));
        }
    }

    #[cfg(feature = "host-mmu-only")]
    #[test]
    fn host_only_marker_scan_does_not_memoize_bytes_or_skip_profile_validation() {
        let runtime = runtime_image_fixture(1);
        let selected = RuntimeImageRef::Raw(&runtime);
        let mut kernel = b"TXPLANE_ABI_SUITE_7".to_vec();
        kernel.extend_from_slice(&txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE);
        kernel.extend_from_slice(&txplane_abi::configuration::EXECUTION_CONFIG_NOTE);
        selected.validate_kernel_suite(&kernel).unwrap();
        kernel[b"TXPLANE_ABI_SUITE_7".len() - 1] = b'6';
        assert!(selected.validate_kernel_suite(&kernel).is_err());
        kernel[b"TXPLANE_ABI_SUITE_7".len() - 1] = b'7';
        let mut invalid = runtime;
        invalid.profile[0] ^= 1;
        assert!(
            RuntimeImageRef::Raw(&invalid)
                .validate_kernel_suite(&kernel)
                .is_err()
        );
    }

    fn runtime_fixture() -> StableRuntimeImage {
        let module = RuntimeModule {
            required_services: Arc::from([]),
            module_id: 7,
            module_kind: KERNEL_MODULE_KIND_SECURITY,
            abi_version: 3,
            image_offset: 0,
            entry_offset: 0,
            exported_entries: vec![0].into(),
            required_hcalls: Vec::new().into(),
            stack_budget: 256,
            trace_requirement: 1,
            image: vec![0x13, 0x05, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00].into(),
            executable_pages: vec![true].into(),
        };
        let descriptor = KernelModuleDescriptorV1 {
            module_id: module.module_id,
            module_kind: module.module_kind,
            code_digest_ref: 2,
            abi_version: 3,
            entry_offset: MODULE_IMAGE_POOL_ADDRESS - KERNEL_BASE,
            stack_budget: 256,
            trace_requirement: 1,
        };
        let mut blob = vec![0; ExecutionProfileV5::BYTE_LEN];
        let mut profile = ExecutionProfileV5::empty(0);
        profile.config_version_lo = 1;
        profile.kernel_release_digest_ref = 1;
        profile.module_descriptor_table = ProfileTableRefV1::new(
            blob.len() as u32,
            1,
            KernelModuleDescriptorV1::BYTE_LEN as u32,
        );
        blob.extend_from_slice(&descriptor.to_le_bytes());
        profile.code_digest_table =
            ProfileTableRefV1::new(blob.len() as u32, 2, CodeDigestV1::BYTE_LEN as u32);
        blob.extend_from_slice(&[0x71; 32]);
        blob.extend_from_slice(&canonical_module_digest(&module.image, 0, &[]));
        profile.kcall_table = ProfileTableRefV1::new(
            blob.len() as u32,
            BUILTIN_KCALL_IDS.len() as u32,
            KCallTableEntryV2::BYTE_LEN as u32,
        );
        for kcall_id in BUILTIN_KCALL_IDS {
            blob.extend_from_slice(
                &KCallTableEntryV2 {
                    kcall_id,
                    ..Default::default()
                }
                .to_le_bytes(),
            );
        }
        let helper = txplane_abi::suite::stable_v1::hook::SecurityModuleHelperTableV2::canonical();
        profile.helper_table = ProfileTableRefV1::new(
            blob.len() as u32,
            1,
            txplane_abi::suite::stable_v1::hook::SecurityModuleHelperTableV2::BYTE_LEN as u32,
        );
        blob.extend_from_slice(&helper.to_le_bytes());
        profile.cost_schedule_table =
            ProfileTableRefV1::new(blob.len() as u32, 1, HostWorkCostEntryV1::BYTE_LEN as u32);
        blob.extend_from_slice(
            &HostWorkCostEntryV1 {
                cost_key: COST_KEY_EFFECT_OBSERVE_V1,
                base: 64,
                per_input_unit: 8,
                per_output_byte: 4,
            }
            .to_le_bytes(),
        );
        profile.resource_limits_table =
            ProfileTableRefV1::new(blob.len() as u32, 1, ResourceLimitsV1::BYTE_LEN as u32);
        blob.extend_from_slice(&ResourceLimitsV1::demo_limits().to_le_bytes());
        profile.total_size = blob.len() as u32;
        blob[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
        txplane_abi::suite::stable_v1::execution_profile::seal_execution_profile(&mut blob)
            .unwrap();
        let runtime = StableRuntimeImage {
            profile: blob,
            modules: vec![module].into(),
        };
        runtime
            .validate()
            .expect("positive fixture must be valid before any corruption test");
        runtime
    }

    #[test]
    fn bound_import_publication_rebind_and_readonly_lifetime() {
        use super::super::memory_view::AccessKind;
        let mut runtime = ValidatedStableRuntimeImage::try_from(runtime_image_fixture(1)).unwrap();
        let mut bytes = vec![0; service_bindings::BYTE_LEN];
        service_bindings::encode(&runtime.profile, runtime.profile_header, &mut bytes).unwrap();
        runtime.service_bindings = Some(bytes.clone().into());
        let newer = runtime.rebind_config_version(2).unwrap();
        assert_ne!(runtime.profile_seal_digest(), newer.profile_seal_digest());
        assert_eq!(
            runtime.active_revision_digest(),
            newer.active_revision_digest()
        );
        assert_eq!(
            &runtime.service_bindings.as_ref().unwrap()[service_bindings::HEADER_LEN..],
            &newer.service_bindings.as_ref().unwrap()[service_bindings::HEADER_LEN..]
        );
        for image in [&runtime, &newer, &runtime] {
            let mut state = state_fixture();
            publish_runtime(&mut state, RuntimeImageRef::Validated(image)).unwrap();
            let address = image_seal::ADDRESS + service_bindings::OFFSET as u32;
            let installed =
                read_backend_bytes(&state, address, service_bindings::BYTE_LEN).unwrap();
            assert!(service_bindings::matches(
                &image.profile,
                image.profile_header,
                &installed
            ));
            assert!(
                state
                    .memory_views
                    .translate_kernel(address, 4, AccessKind::Write)
                    .is_err()
            );
            assert!(
                state
                    .memory_views
                    .unbind_global(image_seal::ADDRESS, 1)
                    .is_err()
            );
            assert!(publish_runtime(&mut state, RuntimeImageRef::Validated(image)).is_err());
            assert_eq!(
                read_backend_bytes(&state, address, service_bindings::BYTE_LEN).unwrap(),
                installed
            );
        }
        assert_eq!(
            runtime.service_bindings.as_ref().unwrap().as_ref(),
            bytes.as_slice()
        );
    }

    #[test]
    fn verified_profile_publication_reuses_validation_and_binds_selected_version() {
        use super::super::memory_view::AccessKind;
        let original = ValidatedStableRuntimeImage::try_from(runtime_image_fixture(1)).unwrap();
        let newer = original.rebind_config_version(2).unwrap();
        VALIDATION_WORK.with(|work| work.set((0, 0, 0, 0)));
        let mut previous: Option<Vec<u8>> = None;
        for image in [&original, &newer, &original] {
            let mut state = state_fixture();
            publish_runtime(&mut state, RuntimeImageRef::Validated(image)).unwrap();
            let header = read_backend_bytes(
                &state,
                ACTIVE_PROFILE_ADDRESS,
                ExecutionProfileV5::BYTE_LEN,
            )
            .unwrap();
            let seal =
                read_backend_bytes(&state, image_seal::ADDRESS, image_seal::BYTE_LEN).unwrap();
            let profile = image_seal::profile_from_verified_publication(&header, &seal).unwrap();
            assert_eq!(profile, image.profile_header);
            if let Some(old_seal) = &previous {
                assert!(image_seal::profile_from_verified_publication(&header, old_seal).is_none());
            }
            previous = Some(seal);
            assert!(
                state
                    .memory_views
                    .translate_kernel(ACTIVE_PROFILE_ADDRESS, 4, AccessKind::Write)
                    .is_err()
            );
            assert!(
                state
                    .memory_views
                    .unbind_global(ACTIVE_PROFILE_ADDRESS, 1)
                    .is_err()
            );
        }
        assert_eq!(VALIDATION_WORK.with(std::cell::Cell::get), (0, 0, 0, 0));
    }

    #[test]
    fn raw_profile_claimed_seal_never_bypasses_complete_validation() {
        let mut raw = runtime_image_fixture(1);
        let p = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
        // The selected object-type budget is now exact (64), so 8/16 are no
        // longer two valid alternatives. Change another valid header field.
        let at = core::mem::offset_of!(ExecutionProfileV5, config_version_lo);
        let changed = p.config_version_lo.checked_add(1).unwrap();
        raw.profile[at..at + 4].copy_from_slice(&changed.to_le_bytes());
        // A structurally valid body edit with the old seal is still rejected.
        ExecutionProfileV5::decode_and_validate(&raw.profile).unwrap();
        assert!(ExecutionProfileV5::decode_and_validate_with_digest(&raw.profile).is_err());
        assert!(ValidatedStableRuntimeImage::try_from(raw.clone()).is_err());
        let mut state = state_fixture();
        assert!(publish_runtime(&mut state, RuntimeImageRef::Raw(&raw)).is_err());
        assert!(state.execution_profile.is_none());
        assert!(
            !state
                .memory_views
                .global_binding(image_seal::ADDRESS)
                .is_some_and(|b| b.kernel_page == Some(KernelPageClass::ReadOnly))
        );
    }

    #[test]
    fn image_entry_bindings_publish_rebind_and_keep_historical_pages() {
        use super::super::memory_view::AccessKind;
        let raw = fixed_module_fixture(&[0x00008067], 16, KERNEL_MODULE_KIND_FUNCTION);
        let mut original = ValidatedStableRuntimeImage::try_from(raw).unwrap();
        let mut bytes = vec![0; function_entries::BYTE_LEN];
        function_entries::encode(
            &original.profile,
            original.profile_header,
            &original.module_table,
            &mut bytes,
        )
        .unwrap();
        original.function_entries = Some(bytes.clone().into());
        let newer = original.rebind_config_version(2).unwrap();
        assert_ne!(original.profile_seal_digest(), newer.profile_seal_digest());
        assert!(Arc::ptr_eq(
            original.function_entries.as_ref().unwrap(),
            newer.function_entries.as_ref().unwrap()
        ));
        let mut historical = state_fixture();
        publish_runtime(&mut historical, RuntimeImageRef::Validated(&original)).unwrap();
        let address = image_seal::ADDRESS + function_entries::OFFSET as u32;
        for image in [&original, &newer, &original] {
            let mut state = state_fixture();
            publish_runtime(&mut state, RuntimeImageRef::Validated(image)).unwrap();
            assert_eq!(
                read_backend_bytes(&state, address, bytes.len()).unwrap(),
                bytes
            );
            assert_eq!(
                read_backend_bytes(&historical, address, bytes.len()).unwrap(),
                bytes
            );
            assert!(
                state
                    .memory_views
                    .translate_kernel(address, 4, AccessKind::Write)
                    .is_err()
            );
            assert!(
                state
                    .memory_views
                    .unbind_global(image_seal::ADDRESS, 1)
                    .is_err()
            );
            assert!(publish_runtime(&mut state, RuntimeImageRef::Validated(image)).is_err());
            assert_eq!(
                read_backend_bytes(
                    &state,
                    image_seal::ADDRESS + image_seal::READY_OFFSET as u32,
                    4
                )
                .unwrap(),
                1u32.to_le_bytes()
            );
        }
    }

    #[test]
    fn policy_cannot_borrow_an_outer_functions_core_gateway() {
        use txplane_abi::support::rv32_module::{
            ModuleInput, StableModuleRole, analyze_stable_module,
        };
        use txplane_abi::support::rv32_verify::ExecutableRegion;
        // Same externally writing Core call admitted for FUNCTION services,
        // but no POLICY entry contract can invoke either Core trampoline.
        for target in [0x0e078793u32, 0x0e478793] {
            let words = [
                0xfd010113, 0x02112623, 0x00100513, 0x00000593, 0x00000613, 0x00010693, 0x02000713,
                0xfc0407b7, target, 0x000780e7, 0x02c12083, 0x03010113, 0x00008067,
            ];
            let code: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            let regions = [ExecutableRegion {
                address: 0,
                bytes: &code,
                memory_size: code.len() as u32,
            }];
            let input = ModuleInput {
                executable: &regions,
                readonly: &[],
                entries: &[0],
                declared_stack: 48,
            };
            assert!(analyze_stable_module(input, StableModuleRole::Policy, None).is_err());
            let input = ModuleInput {
                executable: &regions,
                readonly: &[],
                entries: &[0],
                declared_stack: 48,
            };
            assert!(analyze_stable_module(input, StableModuleRole::FunctionServices, None).is_ok());
        }
    }

    fn state_fixture() -> VMState {
        let mut state = VMState::new(0x1_0000_0000);
        configure_state_fixture(&mut state);
        state
    }

    fn configure_state_fixture(state: &mut VMState) {
        state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 1 << 20,
                alloc_base_page: 0x80000,
                alloc_limit_page: 0x90000,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 2,
            });
        for address in [
            ACTIVE_PROFILE_ADDRESS,
            LOADED_MODULE_TABLE_ADDRESS,
            image_seal::ADDRESS,
        ] {
            bootstrap_identity_pages(&mut state.memory_views, address, 1, PAGE_R | PAGE_W, None)
                .unwrap();
        }
    }

    fn runtime_with_config_bytes(config_len: usize) -> Result<StableRuntimeImage, String> {
        use txplane_abi::suite::stable_v1::execution_profile::{
            ExecutionProfilePartsV3, ModuleConfigRuntimeEntryV1, SYSTEM_HOOK_CALL_ENTER,
            encode_execution_profile,
        };
        let source = runtime_image_fixture(1);
        let p = ExecutionProfileV5::from_le_bytes(&source.profile).unwrap();
        let refs = [
            p.module_descriptor_table,
            p.code_digest_table,
            p.policy_table,
            p.kcall_table,
            p.function_abi_table,
            p.kcall_security_table,
            p.system_hook_table,
            p.error_code_table,
            p.helper_table,
            p.cost_schedule_table,
            p.resource_limits_table,
            p.object_type_table,
            p.module_config_table,
            p.service_import_table,
        ];
        let mut tables = refs.map(|r| {
            if r.count == 0 {
                &[][..]
            } else {
                &source.profile[r.offset as usize..(r.offset + r.count * r.entry_size) as usize]
            }
        });
        let hook = SystemHookRuntimeEntryV1 {
            event_kind: SYSTEM_HOOK_CALL_ENTER,
            module_descriptor_ref: 1,
            module_config_ref: 1,
        }
        .to_le_bytes();
        let row = ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: config_len as u32,
        }
        .to_le_bytes();
        let mut config = Vec::new();
        if config_len != 0 {
            config.resize(4 + config_len, 0xa5);
            config[..4].fill(0);
            tables[6] = &hook;
            tables[12] = &row;
        }
        let profile = encode_execution_profile(&ExecutionProfilePartsV3 {
            config_object_version: 1,
            trace_level: p.trace_level,
            kernel_release_digest_ref: p.kernel_release_digest_ref,
            tables,
            config_bytes: &config,
        })
        .map_err(|error| format!("{error:?}"))?;
        Ok(StableRuntimeImage {
            profile,
            modules: source.modules,
        })
    }

    #[test]
    fn profile_publication_maps_and_seals_actual_pages_across_reclaim() {
        use super::super::memory_view::AccessKind;
        let small = runtime_with_config_bytes(0).unwrap();
        let large = runtime_with_config_bytes(
            txplane_abi::suite::stable_v1::resource_budget::MODULE_CONFIG_BYTES as usize - 4,
        )
        .unwrap();
        assert!(large.profile.len() > MEMORY_PAGE_SIZE as usize);
        assert!(large.profile.len() < ACTIVE_PROFILE_CAPACITY);
        let mut state = state_fixture();
        for runtime in [&small, &large, &small] {
            let validated = ValidatedStableRuntimeImage::try_from(runtime.clone()).unwrap();
            publish_runtime(&mut state, RuntimeImageRef::Validated(&validated)).unwrap();
            assert_eq!(
                read_backend_bytes(&state, ACTIVE_PROFILE_ADDRESS, runtime.profile.len())
                    .unwrap(),
                runtime.profile
            );
            let pages = (runtime.profile.len() as u32).div_ceil(MEMORY_PAGE_SIZE);
            for page in 0..pages {
                let address = ACTIVE_PROFILE_ADDRESS + page * MEMORY_PAGE_SIZE;
                assert_eq!(
                    state
                        .memory_views
                        .global_binding(address)
                        .unwrap()
                        .kernel_page,
                    Some(KernelPageClass::ReadOnly)
                );
                assert!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Write)
                        .is_err()
                );
                assert!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Execute)
                        .is_err()
                );
                assert!(state.memory_views.unbind_global(address, 1).is_err());
            }
            for page in pages..ACTIVE_PROFILE_CAPACITY as u32 / MEMORY_PAGE_SIZE {
                assert!(
                    state
                        .memory_views
                        .global_binding(ACTIVE_PROFILE_ADDRESS + page * MEMORY_PAGE_SIZE)
                        .is_none()
                );
            }
            // A live sealed profile cannot be replaced, even by a smaller one.
            assert!(publish_module_runtime(&mut state, &small).is_err());
            state.reclaim().unwrap();
            assert!(state.execution_profile.is_none());
            for page in 0..ACTIVE_PROFILE_CAPACITY as u32 / MEMORY_PAGE_SIZE {
                assert!(
                    state
                        .memory_views
                        .global_binding(ACTIVE_PROFILE_ADDRESS + page * MEMORY_PAGE_SIZE)
                        .is_none()
                );
            }
            configure_state_fixture(&mut state);
        }
    }

    #[test]
    fn invalid_or_failed_profile_publication_never_exposes_ready_and_reclaims_old_tail() {
        let small = runtime_with_config_bytes(0).unwrap();
        let large = runtime_with_config_bytes(MEMORY_PAGE_SIZE as usize * 2).unwrap();
        assert!(
            runtime_with_config_bytes(
                txplane_abi::suite::stable_v1::resource_budget::MODULE_CONFIG_BYTES as usize - 3,
            )
            .is_err()
        );
        for bytes in [Vec::new(), vec![0; ACTIVE_PROFILE_CAPACITY + 1]] {
            let mut invalid = small.clone();
            invalid.profile = bytes;
            let mut state = state_fixture();
            assert!(publish_module_runtime(&mut state, &invalid).is_err());
            assert!(state.execution_profile.is_none());
            assert_eq!(
                read_backend_bytes(&state, image_seal::ADDRESS, 32).unwrap(),
                [0; 32]
            );
            assert!(
                state
                    .memory_views
                    .global_binding(ACTIVE_PROFILE_ADDRESS + MEMORY_PAGE_SIZE)
                    .is_none()
            );
        }
        let mut state = state_fixture();
        // Reject a backend write on a later page, after preparing multiple pages.
        state
            .memory
            .adopt_shared_page(
                ACTIVE_PROFILE_ADDRESS / MEMORY_PAGE_SIZE + 1,
                Arc::new([0x5a; MEMORY_PAGE_SIZE as usize]),
            )
            .unwrap();
        assert!(
            publish_module_runtime(&mut state, &large)
                .unwrap_err()
                .contains("write Stable V1 execution profile")
        );
        assert!(state.execution_profile.is_none());
        assert_eq!(
            read_backend_bytes(
                &state,
                image_seal::ADDRESS + image_seal::READY_OFFSET as u32,
                4
            )
            .unwrap(),
            [0; 4]
        );
        state.reclaim().unwrap();
        configure_state_fixture(&mut state);
        publish_module_runtime(&mut state, &small).unwrap();
        assert_eq!(
            read_backend_bytes(&state, ACTIVE_PROFILE_ADDRESS, small.profile.len()).unwrap(),
            small.profile
        );
        assert!(
            state
                .memory_views
                .global_binding(ACTIVE_PROFILE_ADDRESS + MEMORY_PAGE_SIZE)
                .is_none()
        );
    }

    fn runtime_image_fixture(version: u64) -> StableRuntimeImage {
        runtime_image_fixture_with_module_abi(version, 3)
    }

    fn runtime_image_fixture_with_module_abi(version: u64, abi_version: u32) -> StableRuntimeImage {
        use txplane_abi::suite::stable_v1::execution_profile::{
            ExecutionProfilePartsV3, encode_execution_profile,
        };
        // Reuse immutable fixture rows, not a runtime V1-to-V2 adapter.
        let mut source = runtime_fixture();
        let p = ExecutionProfileV5::from_le_bytes(&source.profile).unwrap();
        Arc::make_mut(&mut source.modules)[0].abi_version = abi_version;
        let offset = p.module_descriptor_table.offset as usize;
        let mut descriptor = KernelModuleDescriptorV1::from_le_bytes(
            &source.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN],
        )
        .unwrap();
        descriptor.abi_version = txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI;
        source.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN]
            .copy_from_slice(&descriptor.to_le_bytes());
        let refs = [
            p.module_descriptor_table,
            p.code_digest_table,
            p.policy_table,
            p.kcall_table,
            p.function_abi_table,
            p.kcall_security_table,
            p.system_hook_table,
            p.error_code_table,
            p.helper_table,
            p.cost_schedule_table,
            p.resource_limits_table,
            p.object_type_table,
            p.module_config_table,
            p.service_import_table,
        ];
        let tables = refs.map(|r| {
            if r.count == 0 {
                &[][..]
            } else {
                &source.profile[r.offset as usize..(r.offset + r.count * r.entry_size) as usize]
            }
        });
        let mut profile = encode_execution_profile(&ExecutionProfilePartsV3 {
            config_object_version: version,
            trace_level: p.trace_level,
            kernel_release_digest_ref: p.kernel_release_digest_ref,
            tables,
            config_bytes: &[],
        })
        .unwrap();
        if abi_version != txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI {
            // A hostile producer can recompute hashes, but cannot turn a retired
            // SECURITY descriptor into an admitted Stable module. The canonical
            // encoder now rejects it before VM publication, so mutate the raw
            // negative fixture after encoding rather than asking it to accept V2.
            use txplane_abi::suite::stable_v1::execution_profile::{
                compute_active_revision_digest, compute_profile_seal_digest,
            };
            profile[offset + 12..offset + 16].copy_from_slice(&abi_version.to_le_bytes());
            let active = compute_active_revision_digest(&profile).unwrap();
            profile[32..64].copy_from_slice(&active);
            let seal = compute_profile_seal_digest(&profile).unwrap();
            profile[256..288].copy_from_slice(&seal);
        }
        StableRuntimeImage {
            profile,
            modules: source.modules.into(),
        }
    }

    #[test]
    fn prepared_host_content_reuses_only_content_not_runtime_admission() {
        use crate::core::host_kernel_content::PreparedHostKernelContent;
        let mut bytes = vec![0; 84];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1]);
        for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32)] {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(b"TXPLANE_ABI_SUITE_7");
        bytes.extend_from_slice(&txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE);
        bytes.extend_from_slice(&txplane_abi::configuration::EXECUTION_CONFIG_NOTE);
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        let payload = bytes.len() as u32 - 84;
        for (offset, value) in [(52, 1u32), (56, 84), (60, 0xfc000000),
                               (68, payload), (72, payload), (76, 4), (80, 4)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let content = PreparedHostKernelContent::parse(&bytes).unwrap();
        for version in [1, 2] {
            let runtime = runtime_image_fixture(version);
            let validated = ValidatedStableRuntimeImage::try_from(runtime.clone()).unwrap();
            for input in [
                RuntimeImageRef::Raw(&runtime),
                RuntimeImageRef::Validated(&validated),
            ] {
                assert_eq!(
                    content.validate_runtime(input),
                    input.validate_kernel_suite(&bytes)
                );
                content.validate_runtime(input).unwrap();
            }
            // Host content reuse must retain the target branch's exact Kernel
            // binding, even when the replacement still has a valid Suite marker.
            let mut bound = validated.clone();
            bound.selected_kernel =
                Some(Arc::new(PreparedHostKernelContent::parse(&bytes).unwrap()));
            let bound = RuntimeImageRef::Validated(&bound);
            content.validate_runtime(bound).unwrap();
            let mut other_bytes = bytes.clone();
            other_bytes.extend_from_slice(&[0; 4]);
            let other = PreparedHostKernelContent::parse(&other_bytes).unwrap();
            assert_eq!(
                other.validate_runtime(bound),
                bound.validate_for_boot_kernel(other.elf())
            );
            assert!(
                other
                    .validate_runtime(bound)
                    .unwrap_err()
                    .contains("bound Kernel image")
            );
            // A content hit cannot memoize the old runtime's admission result.
            let mut invalid = runtime;
            invalid.profile[0] ^= 1;
            let input = RuntimeImageRef::Raw(&invalid);
            assert!(content.validate_runtime(input).is_err());
            assert_eq!(
                content.validate_runtime(input),
                input.validate_kernel_suite(&bytes)
            );
        }
    }

    pub(super) fn assert_publication_binds_full_seal_and_rejects_mixed_or_tampered_inputs() {
        let first = runtime_image_fixture(1);
        let second = runtime_image_fixture(2);
        let a = ExecutionProfileV5::decode_and_validate_with_digest(&first.profile).unwrap();
        let b = ExecutionProfileV5::decode_and_validate_with_digest(&second.profile).unwrap();
        assert_eq!(a.active_revision_digest, b.active_revision_digest);
        assert_ne!(a.profile_seal_digest, b.profile_seal_digest);
        for runtime in [&first, &second] {
            let selected = RuntimeImageRef::Raw(runtime);
            selected
                .validate_kernel_suite(
                    &[
                        b"TXPLANE_ABI_SUITE_7".as_slice(),
                        &txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE,
                        &txplane_abi::configuration::EXECUTION_CONFIG_NOTE,
                    ]
                    .concat(),
                )
                .unwrap();
            // Markers may occur anywhere in a binary, including at its last byte.
            let mut kernel = vec![0; 8193];
            kernel.extend_from_slice(
                &txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE,
            );
            kernel.extend_from_slice(&txplane_abi::configuration::EXECUTION_CONFIG_NOTE);
            kernel.extend_from_slice(b"TXPLANE_ABI_SUITE_7");
            selected.validate_kernel_suite(&kernel).unwrap();

            for incompatible in [
                b"TXPLANE_ABI_SUITE_1",
                b"TXPLANE_ABI_SUITE_2",
                b"TXPLANE_ABI_SUITE_3",
                b"TXPLANE_ABI_SUITE_4",
                b"TXPLANE_ABI_SUITE_5",
                b"TXPLANE_ABI_SUITE_6",
            ] {
                let mut mixed = kernel.clone();
                mixed.extend_from_slice(incompatible);
                assert!(selected.validate_kernel_suite(&mixed).is_err());
            }
            assert!(
                selected
                    .validate_kernel_suite(b"TXPLANE_ABI_SUITE_")
                    .is_err()
            );

            assert!(
                selected
                    .validate_kernel_suite(b"TXPLANE_ABI_SUITE_4")
                    .is_err()
            );
            let mut state = state_fixture();
            publish_runtime(&mut state, selected).unwrap();
            let seal =
                read_backend_bytes(&state, image_seal::ADDRESS, image_seal::HEADER_LEN).unwrap();
            assert_eq!(&seal[..4], b"KMS3");
            assert_eq!(
                &seal[32..64],
                &ExecutionProfileV5::from_le_bytes(&runtime.profile)
                    .unwrap()
                    .profile_seal_digest
            );
            assert_eq!(state.execution_profile.unwrap().suite_id, 7);
        }
        let mut old_profile = first.clone();
        old_profile.profile[..4].copy_from_slice(b"TFP1");
        assert!(old_profile.validate().is_err());
        // Old modules cannot be admitted by simply changing their suite label.
        let old_security = runtime_image_fixture_with_module_abi(1, 2);
        assert!(old_security.validate().is_err());
        for offset in [8, 16, 32, 256, 288] {
            let mut corrupt = first.clone();
            corrupt.profile[offset] ^= 1;
            let mut state = state_fixture();
            assert!(publish_runtime(&mut state, RuntimeImageRef::Raw(&corrupt)).is_err());
            assert!(state.execution_profile.is_none());
            assert_eq!(
                read_backend_bytes(&state, image_seal::ADDRESS, 32).unwrap(),
                [0; 32]
            );
        }
    }

    #[test]
    fn construction_seals_once_and_preserves_the_raw_validation_contract() {
        let sealed = runtime_fixture();
        let mut unsealed = sealed.clone();
        let mut header = ExecutionProfileV5::from_le_bytes(&unsealed.profile).unwrap();
        header.active_revision_digest = [0; 32];
        header.profile_seal_digest = [0; 32];
        unsealed.profile[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        VALIDATION_WORK.with(|work| work.set((0, 0, 0, 0)));
        let runtime = ValidatedStableRuntimeImage::from_unsealed(unsealed.clone()).unwrap();
        assert_eq!(runtime.image, sealed);
        assert_eq!(
            VALIDATION_WORK.with(std::cell::Cell::get),
            (1, sealed.profile.len(), 1, sealed.modules[0].image.len())
        );
        assert!(ValidatedStableRuntimeImage::from_unsealed(sealed.clone()).is_err());
        assert!(ValidatedStableRuntimeImage::try_from(unsealed.clone()).is_err());
        let mut wrong_digest = sealed;
        wrong_digest.profile[ExecutionProfileV5::BYTE_LEN] ^= 1;
        assert!(ValidatedStableRuntimeImage::try_from(wrong_digest).is_err());
        let mut wrong_structure = unsealed.clone();
        wrong_structure.profile[0] ^= 1;
        assert!(ValidatedStableRuntimeImage::from_unsealed(wrong_structure).is_err());
        Arc::make_mut(&mut Arc::make_mut(&mut unsealed.modules)[0].image)[0] ^= 1;
        assert!(ValidatedStableRuntimeImage::from_unsealed(unsealed).is_err());
    }

    #[test]
    fn profile_producer_reuses_encoder_validation_and_rejects_bad_bindings() {
        use txplane_abi::suite::stable_v1::execution_profile::ExecutionProfilePartsV3;
        let raw = runtime_fixture();
        let header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
        let refs = header.table_refs();
        let mut parts = ExecutionProfilePartsV3 {
            config_object_version: 1,
            trace_level: header.trace_level,
            kernel_release_digest_ref: header.kernel_release_digest_ref,
            tables: core::array::from_fn(|i| {
                refs[i]
                    .byte_range(header.total_size)
                    .map_or(&[][..], |(start, end)| &raw.profile[start..end])
            }),
            config_bytes: &[],
        };
        VALIDATION_WORK.with(|work| work.set((0, 0, 0, 0)));
        let runtime =
            ValidatedStableRuntimeImage::from_profile_parts(&parts, Arc::clone(&raw.modules))
                .unwrap();
        // Encoder work is not included in VM raw-admission counters. It still
        // validates/seals the Profile, while modules are checked exactly once.
        assert_eq!(
            VALIDATION_WORK.with(std::cell::Cell::get),
            (0, 0, 1, raw.modules[0].image.len())
        );
        assert_eq!(runtime.image, raw);
        assert_eq!(
            runtime,
            ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap()
        );

        let mut modules = raw.modules.to_vec();
        Arc::make_mut(&mut modules[0].image)[0] ^= 1;
        assert!(ValidatedStableRuntimeImage::from_profile_parts(&parts, modules.into()).is_err());
        let mut modules = raw.modules.to_vec();
        modules[0].image_offset = 1;
        assert!(ValidatedStableRuntimeImage::from_profile_parts(&parts, modules.into()).is_err());
        parts.trace_level = u32::MAX;
        assert!(
            ValidatedStableRuntimeImage::from_profile_parts(&parts, Arc::clone(&raw.modules))
                .is_err()
        );
        parts.trace_level = header.trace_level;
        parts.tables[1] = &[];
        assert!(
            ValidatedStableRuntimeImage::from_profile_parts(&parts, Arc::clone(&raw.modules))
                .is_err()
        );
    }

    #[test]
    fn provenance_rebind_reuses_modules_and_matches_full_raw_validation() {
        let original = ValidatedStableRuntimeImage::try_from(runtime_fixture()).unwrap();
        let original_bytes = original.profile.clone();
        let original_version = original.config_version();
        let mut current = original.clone();
        for version in [original_version, u64::MAX, 0, original_version] {
            VALIDATION_WORK.with(|work| work.set((0, 0, 0, 0)));
            let rebound = current.rebind_config_version(version).unwrap();
            // Counts cover VM admission only. The shared ABI rebinder still
            // checks the old Profile; no module bytes are rehashed here.
            assert_eq!(VALIDATION_WORK.with(std::cell::Cell::get), (0, 0, 0, 0));
            assert_eq!(rebound.config_version(), version);
            assert!(Arc::ptr_eq(&current.modules, &rebound.modules));
            assert_eq!(
                rebound.active_revision_digest(),
                original.active_revision_digest()
            );
            assert_eq!(rebound.module_table, original.module_table);
            assert_eq!(rebound.module_digests, original.module_digests);
            assert_eq!(rebound.hook_flags(), original.hook_flags());

            let mut raw = current.image.clone();
            txplane_abi::suite::stable_v1::execution_profile::rebind_config_version(
                &mut raw.profile,
                version,
            )
            .unwrap();
            let fully_validated = ValidatedStableRuntimeImage::try_from(raw).unwrap();
            assert_eq!(rebound, fully_validated);
            current = rebound;
        }
        assert_eq!(original.profile, original_bytes);
        assert_eq!(current, original);

        // Rebinding does not open an alternative admission path for forged raw
        // bytes, including copies made from a previously validated runtime.
        let mut forged = current.image.clone();
        Arc::make_mut(&mut Arc::make_mut(&mut forged.modules)[0].image)[0] ^= 1;
        assert!(ValidatedStableRuntimeImage::try_from(forged).is_err());
    }

    #[test]
    fn repeated_installation_reuses_validation_without_scanning_source_bytes() {
        let mut raw = runtime_fixture();
        let profile_len = raw.profile.len();
        let module_len = raw.modules[0].image.len();
        VALIDATION_WORK.with(|work| work.set((0, 0, 0, 0)));
        MODULE_SCAN_WORDS.with(|words| words.set(0));
        let runtime = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        let scanned_words = MODULE_SCAN_WORDS.with(std::cell::Cell::get);
        let rebound = runtime
            .rebind_config_version(runtime.config_version() + 1)
            .unwrap();
        assert!(Arc::ptr_eq(
            &runtime.module_pages[0],
            &rebound.module_pages[0]
        ));
        assert_eq!(scanned_words, MEMORY_PAGE_SIZE as usize / 4);
        let admitted = (1, profile_len, 1, module_len);
        assert_eq!(VALIDATION_WORK.with(std::cell::Cell::get), admitted);

        // Mutating a caller-owned raw copy cannot change the frozen carrier.
        Arc::make_mut(&mut Arc::make_mut(&mut raw.modules)[0].image)[0] ^= 1;
        raw.profile[0] ^= 1;
        for _ in 0..3 {
            let mut state = state_fixture();
            INSTALL_READBACK_BYTES.with(|bytes| bytes.set(0));
            publish_runtime(&mut state, RuntimeImageRef::Validated(&runtime)).unwrap();
            let backend = state
                .memory_views
                .global_binding(MODULE_IMAGE_POOL_ADDRESS)
                .unwrap()
                .backend_page;
            assert!(Arc::ptr_eq(
                &state.memory.shared_page(backend).unwrap(),
                &runtime.module_pages[0][0]
            ));
            assert!(
                state
                    .memory
                    .store_word(backend * MEMORY_PAGE_SIZE, 0x13)
                    .is_err()
            );
            assert_eq!(MODULE_SCAN_WORDS.with(std::cell::Cell::get), scanned_words);
            assert_eq!(INSTALL_READBACK_BYTES.with(std::cell::Cell::get), 0);
            assert_eq!(
                read_backend_bytes(&state, ACTIVE_PROFILE_ADDRESS, profile_len).unwrap(),
                runtime.profile
            );
            assert_eq!(
                read_backend_bytes(&state, MODULE_IMAGE_POOL_ADDRESS, module_len).unwrap(),
                runtime.modules[0].image.as_ref()
            );
            assert_eq!(
                runtime.active_revision_digest(),
                runtime.profile_header.active_revision_digest
            );
            let _ = runtime.hook_flags();
            assert_eq!(VALIDATION_WORK.with(std::cell::Cell::get), admitted);
            for address in [
                image_seal::ADDRESS,
                ACTIVE_PROFILE_ADDRESS,
                MODULE_IMAGE_POOL_ADDRESS,
            ] {
                assert!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Write)
                        .is_err()
                );
                assert!(state.memory_views.unbind_global(address, 1).is_err());
            }
            let seal =
                read_backend_bytes(&state, image_seal::ADDRESS, image_seal::BYTE_LEN).unwrap();
            assert!(publish_runtime(&mut state, RuntimeImageRef::Validated(&runtime)).is_err());
            assert_eq!(
                read_backend_bytes(&state, image_seal::ADDRESS, image_seal::BYTE_LEN).unwrap(),
                seal
            );
        }
        let mut diagnostic = state_fixture();
        INSTALL_READBACK_BYTES.with(|bytes| bytes.set(0));
        publish_module_runtime(&mut diagnostic, &runtime.image).unwrap();
        let expected = module_len + profile_len + runtime.module_table.len() + image_seal::BYTE_LEN;
        assert_eq!(INSTALL_READBACK_BYTES.with(std::cell::Cell::get), expected);
        eprintln!(
            "OPT001_INSTALL_READBACK raw_bytes={expected} validated_bytes=0 repeated_installs=3"
        );
        let mut installed = state_fixture();
        publish_runtime(&mut installed, RuntimeImageRef::Validated(&runtime)).unwrap();
        for (address, len) in [
            (MODULE_IMAGE_POOL_ADDRESS, module_len),
            (ACTIVE_PROFILE_ADDRESS, profile_len),
            (
                LOADED_MODULE_TABLE_ADDRESS,
                runtime.module_table.len(),
            ),
            (image_seal::ADDRESS, image_seal::BYTE_LEN),
        ] {
            assert_eq!(
                read_backend_bytes(&installed, address, len).unwrap(),
                read_backend_bytes(&diagnostic, address, len).unwrap()
            );
        }
        assert!(ValidatedStableRuntimeImage::try_from(raw).is_err());
        assert!(runtime.installed_module_pages_match(&installed));
        assert!(rebound.installed_module_pages_match(&installed));
        assert!(
            !runtime.installed_module_pages_match(&diagnostic),
            "a private copy cannot serve as an immutable template binding"
        );
        let backend = installed
            .memory_views
            .global_binding(MODULE_IMAGE_POOL_ADDRESS)
            .unwrap()
            .backend_page;
        let mut replacement = super::super::guest_memory::GuestMemory::new_sparse(0x1_0000_0000);
        replacement
            .adopt_shared_page(backend, Arc::new(*runtime.module_pages[0][0]))
            .unwrap();
        let original_memory = std::mem::replace(&mut installed.memory, replacement);
        assert!(
            !runtime.installed_module_pages_match(&installed),
            "identical bytes from a different physical source must not inherit the binding"
        );
        installed.memory = original_memory;
        assert!(runtime.installed_module_pages_match(&installed));
        installed.memory_views = state_fixture().memory_views;
        assert!(
            !runtime.installed_module_pages_match(&installed),
            "a missing module mapping must not inherit the binding"
        );
    }

    pub(super) fn assert_suite6_requires_explicit_kernel_and_never_downgrades_security_v3() {
        for abi in [1, 2, 3, 4] {
            let runtime = runtime_image_fixture_with_module_abi(1, abi);
            let selected = RuntimeImageRef::Raw(&runtime);
            assert_eq!(
                selected
                    .validate_kernel_suite(
                        &[
                            b"TXPLANE_ABI_SUITE_7".as_slice(),
                            &txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE,
                            &txplane_abi::configuration::EXECUTION_CONFIG_NOTE
                        ]
                        .concat()
                    )
                    .is_ok(),
                abi == 3
            );
            assert_eq!(RuntimeImageRef::Raw(&runtime).validate().is_ok(), abi == 3);
            for marker in [b"TXPLANE_ABI_SUITE_4", b"TXPLANE_ABI_SUITE_5"] {
                assert!(selected.validate_kernel_suite(marker).is_err());
            }
            assert_eq!(
                RuntimeImageRef::Raw(&runtime)
                    .validate_kernel_suite(
                        &[
                            b"TXPLANE_ABI_SUITE_7".as_slice(),
                            &txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE,
                            &txplane_abi::configuration::EXECUTION_CONFIG_NOTE
                        ]
                        .concat()
                    )
                    .is_ok(),
                abi == 3
            );
            if abi == 3 {
                let mut state = state_fixture();
                publish_runtime(&mut state, selected).unwrap();
                assert_eq!(state.execution_profile.unwrap().suite_id, 7);
            }
        }
    }

    fn reseal(raw: &mut StableRuntimeImage) {
        reseal_with_kernel_digest(raw, [0x71; 32]);
    }

    fn reseal_with_kernel_digest(raw: &mut StableRuntimeImage, kernel_digest: [u8; 32]) {
        let mut header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
        let module_digest = canonical_module_digest(&raw.modules[0].image, 0, &[]);
        let mut digests = [kernel_digest, module_digest];
        digests.sort_unstable();
        assert_ne!(digests[0], digests[1]);
        let offset = header.code_digest_table.offset as usize;
        for (index, digest) in digests.iter().enumerate() {
            let start = offset + index * CodeDigestV1::BYTE_LEN;
            raw.profile[start..start + CodeDigestV1::BYTE_LEN].copy_from_slice(digest);
        }
        // Digest entries sort by value. After recomputing a module digest, update both one-based references.
        header.kernel_release_digest_ref = digests
            .iter()
            .position(|digest| *digest == kernel_digest)
            .unwrap() as u32
            + 1;
        let offset = header.module_descriptor_table.offset as usize;
        let mut descriptor = KernelModuleDescriptorV1::from_le_bytes(
            &raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN],
        )
        .unwrap();
        descriptor.code_digest_ref = digests
            .iter()
            .position(|digest| *digest == module_digest)
            .unwrap() as u32
            + 1;
        raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN]
            .copy_from_slice(&descriptor.to_le_bytes());
        raw.profile[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        seal_execution_profile(&mut raw.profile).unwrap();
    }

    #[test]
    fn resealed_raw_runtime_cannot_bypass_full_executable_scan() {
        for (instruction, expected) in [(0xffffffffu32, "Instruction"), (0x0000206f, "DirectEdge")]
        {
            let mut raw = runtime_fixture();
            let mut code = vec![0; 12];
            code[..4].copy_from_slice(&0x00008067u32.to_le_bytes());
            code[4..8].copy_from_slice(&instruction.to_le_bytes());
            Arc::make_mut(&mut raw.modules)[0].image = code.into();
            reseal(&mut raw);
            assert!(raw.validate().unwrap_err().contains(expected));
            assert!(
                ValidatedStableRuntimeImage::try_from(raw.clone())
                    .unwrap_err()
                    .contains(expected)
            );
            let mut state = state_fixture();
            assert!(
                publish_runtime(&mut state, RuntimeImageRef::Raw(&raw))
                    .unwrap_err()
                    .contains(expected)
            );
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );
        }
        let mut raw = runtime_fixture();
        let mut code = vec![0; 2 * MEMORY_PAGE_SIZE as usize];
        code[..4].copy_from_slice(&0x00008067u32.to_le_bytes());
        code[MEMORY_PAGE_SIZE as usize..MEMORY_PAGE_SIZE as usize + 4].fill(0xff);
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        module.image = code.into();
        module.executable_pages = vec![true, false].into();
        reseal(&mut raw);
        raw.validate().unwrap(); // The same illegal instruction bytes are valid as NX data.
        Arc::make_mut(&mut raw.modules)[0].executable_pages = vec![true, true].into();
        assert!(raw.validate().unwrap_err().contains("Instruction"));
        Arc::make_mut(&mut raw.modules)[0].executable_pages = vec![true, false].into();
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        Arc::make_mut(&mut module.image)[MEMORY_PAGE_SIZE as usize - 4..MEMORY_PAGE_SIZE as usize]
            .copy_from_slice(&0x00000013u32.to_le_bytes());
        reseal(&mut raw);
        assert!(raw.validate().unwrap_err().contains("Continuation"));
    }

    fn fixed_module_fixture(words: &[u32], budget: u32, kind: u32) -> StableRuntimeImage {
        let mut raw = runtime_fixture();
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        module.module_kind = kind;
        module.abi_version = POLICY_MODULE_ABI_V1;
        module.stack_budget = budget;
        module.image = words
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>()
            .into();
        let header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
        let offset = header.module_descriptor_table.offset as usize;
        let mut descriptor = KernelModuleDescriptorV1::from_le_bytes(
            &raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN],
        )
        .unwrap();
        descriptor.module_kind = module.module_kind;
        descriptor.abi_version = module.abi_version;
        descriptor.stack_budget = budget;
        raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN]
            .copy_from_slice(&descriptor.to_le_bytes());
        reseal(&mut raw);
        raw
    }

    #[test]
    fn policy_raw_admission_requires_graph_and_stack_proof_once() {
        let policy =
            |words: &[u32], budget| fixed_module_fixture(words, budget, KERNEL_MODULE_KIND_POLICY);
        // The valid entry reserves a 16-byte frame and fully restores it after writing its decision. Reject a
        // 15-byte budget.
        let code = [0xff010113, 0x0005a023, 0x01010113, 0x00008067];
        let raw = policy(&code, 16);
        POLICY_ANALYSES.with(|count| count.set(0));
        let valid = ValidatedStableRuntimeImage::try_from(raw).unwrap();
        assert_eq!(POLICY_ANALYSES.with(std::cell::Cell::get), 1);
        for _ in 0..3 {
            let mut state = state_fixture();
            publish_runtime(&mut state, RuntimeImageRef::Validated(&valid)).unwrap();
        }
        assert_eq!(POLICY_ANALYSES.with(std::cell::Cell::get), 1);
        for invalid in [
            policy(&code, 15),
            policy(&[0x000000ef, 0x00008067], 16), // Direct recursion.
            policy(&[0x000680e7, 0x00008067], 16), // Unknown indirect call.
            policy(&[0x40a10133, 0x00008067], 16), // Dynamic SP.
            policy(&[0x00052023, 0x00008067], 16), // Write to read-only input.
        ] {
            assert!(invalid.validate().unwrap_err().contains("static proof"));
            assert!(
                ValidatedStableRuntimeImage::try_from(invalid.clone())
                    .unwrap_err()
                    .contains("static proof")
            );
            let mut header = ExecutionProfileV5::from_le_bytes(&invalid.profile).unwrap();
            let refs = header.table_refs();
            let parts = txplane_abi::suite::stable_v1::execution_profile::ExecutionProfilePartsV3 {
                config_object_version: 1,
                trace_level: header.trace_level,
                kernel_release_digest_ref: header.kernel_release_digest_ref,
                tables: core::array::from_fn(|i| {
                    refs[i]
                        .byte_range(header.total_size)
                        .map_or(&[][..], |(start, end)| &invalid.profile[start..end])
                }),
                config_bytes: &[],
            };
            assert!(
                ValidatedStableRuntimeImage::from_profile_parts(
                    &parts,
                    Arc::clone(&invalid.modules)
                )
                .unwrap_err()
                .contains("static proof")
            );
            let mut unsealed = invalid.clone();
            header.active_revision_digest = [0; 32];
            header.profile_seal_digest = [0; 32];
            unsealed.profile[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
            assert!(
                ValidatedStableRuntimeImage::from_unsealed(unsealed)
                    .unwrap_err()
                    .contains("static proof")
            );
            let mut state = state_fixture();
            assert!(
                publish_runtime(&mut state, RuntimeImageRef::Raw(&invalid))
                    .unwrap_err()
                    .contains("static proof")
            );
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );
        }
    }

    #[test]
    fn function_raw_admission_proves_capacity_stack_and_reuses_analysis() {
        let function = |words: &[u32], budget| {
            fixed_module_fixture(words, budget, KERNEL_MODULE_KIND_FUNCTION)
        };
        // Allow a one-byte write after checking actual capacity and a non-null pointer on that path.
        let code = [
            0x00d036b3, 0x00c037b3, 0x00d7f6b3, 0x00068663, 0x00060023, 0x00008067, 0x00008067,
        ];
        let raw = function(&code, 16);
        FUNCTION_ANALYSES.with(|count| count.set(0));
        let valid = ValidatedStableRuntimeImage::try_from(raw).unwrap();
        assert_eq!(FUNCTION_ANALYSES.with(std::cell::Cell::get), 1);
        for _ in 0..3 {
            let mut state = state_fixture();
            publish_runtime(&mut state, RuntimeImageRef::Validated(&valid)).unwrap();
            assert!(
                state
                    .execution_profile
                    .unwrap()
                    .requires_canonical_dispatcher
            );
        }
        assert_eq!(FUNCTION_ANALYSES.with(std::cell::Cell::get), 1);
        for invalid in [
            function(&[0x00060023, 0x00008067], 16), // Unproven result capacity.
            function(&[0x000680e7, 0x00008067], 16), // Unknown target.
            function(&[0x000000ef, 0x00008067], 16), // Recursion.
            function(&[0xff010113, 0x01010113, 0x00008067], 15),
        ] {
            assert!(invalid.validate().unwrap_err().contains("static proof"));
            assert!(
                ValidatedStableRuntimeImage::try_from(invalid.clone())
                    .unwrap_err()
                    .contains("static proof")
            );
            let mut state = state_fixture();
            assert!(
                publish_runtime(&mut state, RuntimeImageRef::Raw(&invalid))
                    .unwrap_err()
                    .contains("static proof")
            );
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );
        }
    }

    #[test]
    fn non_v1_module_abi_is_rejected_fail_closed() {
        // MIGRATION activation boundary negative case (§8.2): abi_version identifies the validation rules. Reject
        // an incompatible old or new layout during "placement", before "static proof" or descriptor checks ("does
        // not match"). An old ABI cannot enter reuse.
        for kind in [KERNEL_MODULE_KIND_POLICY, KERNEL_MODULE_KIND_FUNCTION] {
            let mut raw = fixed_module_fixture(&[0x00008067], 16, kind);
            Arc::make_mut(&mut raw.modules)[0].abi_version = 2;
            let header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
            let offset = header.module_descriptor_table.offset as usize;
            let mut descriptor = KernelModuleDescriptorV1::from_le_bytes(
                &raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN],
            )
            .unwrap();
            descriptor.abi_version = 2;
            raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN]
                .copy_from_slice(&descriptor.to_le_bytes());
            reseal(&mut raw);
            assert!(raw.validate().unwrap_err().contains("placement"));
            assert!(ValidatedStableRuntimeImage::try_from(raw.clone()).is_err());
            let mut state = state_fixture();
            assert!(publish_runtime(&mut state, RuntimeImageRef::Raw(&raw)).is_err());
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );
        }
    }

    #[test]
    fn runtime_cannot_be_published_after_private_gate_state_exists() {
        let raw = fixed_module_fixture(&[0x00008067], 16, KERNEL_MODULE_KIND_FUNCTION);
        let validated = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        for runtime in [
            RuntimeImageRef::Raw(&raw),
            RuntimeImageRef::Validated(&validated),
        ] {
            let mut state = state_fixture();
            let before =
                read_backend_bytes(&state, ACTIVE_PROFILE_ADDRESS, raw.profile.len())
                    .unwrap();
            state.install_private_state(super::super::call_gate::VmPrivateStateV1::new(100, 1));
            let scans = FUNCTION_ANALYSES.with(std::cell::Cell::get);
            assert!(
                publish_runtime(&mut state, runtime)
                    .unwrap_err()
                    .contains("before enabling")
            );
            assert_eq!(FUNCTION_ANALYSES.with(std::cell::Cell::get), scans);
            assert!(state.execution_profile.is_none());
            assert_eq!(
                read_backend_bytes(&state, ACTIVE_PROFILE_ADDRESS, raw.profile.len())
                    .unwrap(),
                before
            );
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );
        }
    }

    #[test]
    fn unbound_exports_participate_in_module_proof() {
        for kind in [KERNEL_MODULE_KIND_POLICY, KERNEL_MODULE_KIND_FUNCTION] {
            // The main entry returns immediately. The second entry uses 16 stack bytes despite being unbound to
            // KCALL.
            let mut raw =
                fixed_module_fixture(&[0x00008067, 0xff010113, 0x01010113, 0x00008067], 15, kind);
            raw.validate().unwrap();
            Arc::make_mut(&mut raw.modules)[0].exported_entries = vec![0, 4].into();
            assert!(raw.validate().unwrap_err().contains("static proof"));
            assert!(ValidatedStableRuntimeImage::try_from(raw.clone()).is_err());
            let mut state = state_fixture();
            assert!(publish_runtime(&mut state, RuntimeImageRef::Raw(&raw)).is_err());
            assert!(state.execution_profile.is_none());
            assert!(
                state
                    .memory_views
                    .translate_kernel(MODULE_IMAGE_POOL_ADDRESS, 4, AccessKind::Execute)
                    .is_err()
            );

            let mut valid =
                fixed_module_fixture(&[0x00008067, 0xff010113, 0x01010113, 0x00008067], 16, kind);
            Arc::make_mut(&mut valid.modules)[0].exported_entries = vec![0, 4].into();
            let checked = ValidatedStableRuntimeImage::try_from(valid.clone()).unwrap();
            assert_eq!(&*checked.modules[0].exported_entries, &[0, 4]);
            let rebound = checked.rebind_config_version(2).unwrap();
            assert!(Arc::ptr_eq(
                &checked.modules[0].exported_entries,
                &rebound.modules[0].exported_entries
            ));
            for entries in [vec![], vec![4], vec![0, 2], vec![0, 16]] {
                Arc::make_mut(&mut valid.modules)[0].exported_entries = entries.into();
                assert!(valid.validate().is_err());
            }
        }
        // The Kernel-bound SECURITY path also checks the graph and stack. First exercise the common RX and entry
        // rejection on an unbound runtime so hidden entries cannot bypass scanning.
        let mut raw = runtime_fixture();
        let mut code = vec![0; 2 * MEMORY_PAGE_SIZE as usize];
        code[..4].copy_from_slice(&0x00008067u32.to_le_bytes());
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        module.image = code.into();
        module.executable_pages = vec![true, false].into();
        module.exported_entries = vec![0, MEMORY_PAGE_SIZE].into();
        reseal(&mut raw);
        assert!(raw.validate().unwrap_err().contains("Entry"));
    }

    #[test]
    fn selected_security_analysis_checks_every_export_and_host_premise() {
        let mut raw = runtime_fixture();
        let profile =
            ValidatedProfile::from_header(ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap());
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        module.image = [0x00008067u32, 0x000680e7, 0x00008067]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>()
            .into();
        RuntimeImageRef::Raw(&raw)
            .validate_security_modules(profile, None, &[])
            .unwrap();
        Arc::make_mut(&mut raw.modules)[0].exported_entries = vec![0, 4].into();
        assert!(
            RuntimeImageRef::Raw(&raw)
                .validate_security_modules(profile, None, &[])
                .unwrap_err()
                .contains("static proof")
        );
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        Arc::make_mut(&mut module.image)[4..8].copy_from_slice(&0x00008067u32.to_le_bytes());
        RuntimeImageRef::Raw(&raw)
            .validate_security_modules(profile, None, &[])
            .unwrap();
        reseal(&mut raw);
        let mut state = state_fixture();
        publish_runtime(&mut state, RuntimeImageRef::Raw(&raw)).unwrap();
        assert!(
            state
                .execution_profile
                .unwrap()
                .requires_canonical_dispatcher
        );
    }

    #[cfg(all(
        not(feature = "host-mmu-only"),
        feature = "kernel-differential-tests",
        feature = "workload-measurement"
    ))]
    #[test]
    fn software_kernel_digest_binding_publication_and_invalidation() {
        use super::super::txplane_loader::{
            ImagePageCache, publish_cached_kernel_image, publish_runtime_kernel_image,
        };
        use txplane_abi::suite::stable_v1::{
            self as wire, artifact::*, layout::ADDRESS_SPACE_PROFILE_V1,
        };
        use txplane_abi::support::host_cost::Session;
        let bytes =
            std::fs::read(std::env::var("TXPLANE_RISCV32_KERNEL").expect("source Kernel ELF"))
                .unwrap();
        let make_runtime = |bytes: &[u8]| {
            let metadata = KernelReleaseMetadataV1 {
                metadata_version: KernelReleaseMetadataV1::VERSION,
                compatibility: KernelReleaseCompatibilityV1 {
                    txplane_abi: (1 << 16) | wire::SUITE_ID,
                    kcall_abi: (1 << 16) | u32::from(wire::KCALL_VERSION),
                    hcall_abi: (1 << 16) | u32::from(wire::HCALL_VERSION),
                    hook_abi: (1 << 16) | u32::from(wire::HOOK_VERSION),
                    kernel_module_abi: (1 << 16) | u32::from(wire::KERNEL_MODULE_VERSION),
                },
                image_layout: KERNEL_IMAGE_LAYOUT_V1,
            };
            let offset = ArtifactObjectHeaderV1::BYTE_LEN + KernelReleaseMetadataV1::BYTE_LEN;
            let mut artifact = vec![0; (offset + bytes.len() + 3) & !3];
            let header = ArtifactObjectHeaderV1::new(
                ARTIFACT_KIND_KERNEL_RELEASE_V1,
                artifact.len() as u32,
                ArtifactObjectHeaderV1::BYTE_LEN as u32,
                KernelReleaseMetadataV1::BYTE_LEN as u32,
                offset as u32,
                bytes.len() as u32,
            );
            artifact[..ArtifactObjectHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
            artifact[ArtifactObjectHeaderV1::BYTE_LEN..offset]
                .copy_from_slice(&metadata.to_le_bytes());
            artifact[offset..offset + bytes.len()].copy_from_slice(bytes);
            let mut raw = runtime_fixture();
            reseal_with_kernel_digest(&mut raw, sha256_digest(&artifact));
            let detached = ValidatedStableRuntimeImage::try_from(raw).unwrap();
            let cold = Session::start();
            let bound = detached.with_selected_kernel(&artifact).unwrap();
            let cold_rows = cold.finish();
            assert!(
                cold_rows["sha256.artifact_digest_preimage_bytes"].1
                    >= (artifact.len() + bytes.len()) as u64,
                "cold artifact validation and ELF digest must both execute"
            );
            assert_ne!(
                bound
                    .kernel_elf_digest(bound.selected_kernel().unwrap())
                    .unwrap(),
                &sha256_digest(&artifact),
                "release artifact and ELF payload are different digest domains"
            );
            bound
        };
        let bound = make_runtime(&bytes);
        let elf = bound.selected_kernel().unwrap();
        let expected = sha256_digest(&bytes);
        assert_eq!(bound.kernel_elf_digest(elf), Some(&expected));
        assert!(bound.kernel_configuration_matches(elf));
        let rebound = bound.rebind_config_version(2).unwrap();
        assert_eq!(rebound.kernel_elf_digest(elf), Some(&expected));
        let detached = elf.clone();
        assert!(!bound.kernel_configuration_matches(&detached));
        assert_eq!(
            bound.kernel_elf_digest(&detached),
            None,
            "foreign equal bytes are not this owner's ELF"
        );
        let mut changed_bytes = bytes.clone();
        changed_bytes.extend_from_slice(&[0; 4]);
        let changed = make_runtime(&changed_bytes);
        let changed_elf = changed.selected_kernel().unwrap();
        assert_ne!(changed.kernel_elf_digest(changed_elf), Some(&expected));
        assert_eq!(bound.kernel_elf_digest(changed_elf), None);
        assert!(!bound.kernel_configuration_matches(changed_elf));
        assert!(
            RuntimeImageRef::Validated(&bound)
                .validate_for_boot_kernel(changed_elf)
                .is_err()
        );

        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let cache = ImagePageCache::default();
        let fresh = || {
            let mut state = VMState::new(u32::MAX as usize + 1);
            state
                .memory_views
                .configure(super::super::memory_view::MemoryBackendConfig {
                    backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
                    alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
                    alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
                    user_arena_base: profile.user_arena_base,
                    slot_span: profile.slot_span,
                    max_slots: profile.max_slots(),
                });
            state
        };
        let mut first = fresh();
        let raw_session = Session::start();
        publish_cached_kernel_image(&mut first, &profile, &layout, elf, &cache).unwrap();
        let raw_hash = raw_session.finish()["sha256.artifact_digest_preimage_bytes"];
        assert_eq!(raw_hash.0, 2);
        let counts = cache.counters();
        let stack = profile.kernel_base + layout.stack_base_offset;
        let control = profile.kernel_base + layout.control_page_offset;
        first.write_backend_bytes(stack, &[0xa5; 32]).unwrap();
        first.write_backend_bytes(control, &[0x5a; 32]).unwrap();
        for runtime in [&bound, &rebound] {
            let mut warm = fresh();
            let session = Session::start();
            publish_runtime_kernel_image(&mut warm, &profile, &layout, elf, &cache, runtime)
                .unwrap();
            let reused_hash = session.finish()["sha256.artifact_digest_preimage_bytes"];
            assert_eq!(reused_hash.0, 1, "validated page-plan digest must remain");
            assert_eq!(raw_hash.1 - reused_hash.1, bytes.len() as u64);
            assert_eq!(cache.counters().0, counts.0);
            assert!(Arc::ptr_eq(
                &first
                    .memory
                    .shared_page(profile.kernel_base / MEMORY_PAGE_SIZE)
                    .unwrap(),
                &warm
                    .memory
                    .shared_page(profile.kernel_base / MEMORY_PAGE_SIZE)
                    .unwrap()
            ));
            assert_eq!(warm.memory.read_bytes(stack, 32).unwrap(), [0; 32]);
            assert_eq!(warm.memory.read_bytes(control, 32).unwrap(), [0; 32]);
            assert!(warm.memory.write_bytes(profile.kernel_base, &[1]).is_err());
            assert_eq!(
                warm.memory_views
                    .global_binding(control)
                    .unwrap()
                    .kernel_page,
                Some(super::super::memory_view::KernelPageClass::ReadOnly)
            );
        }
        assert_eq!(first.memory.read_bytes(control, 32).unwrap(), [0x5a; 32]);
        let raw_session = Session::start();
        publish_runtime_kernel_image(&mut fresh(), &profile, &layout, &detached, &cache, &bound)
            .unwrap();
        assert_eq!(
            raw_session.finish()["sha256.artifact_digest_preimage_bytes"],
            raw_hash
        );

        // Content changes and valid publication-plan changes must miss the old cache key.
        publish_runtime_kernel_image(
            &mut fresh(),
            &profile,
            &layout,
            changed_elf,
            &cache,
            &changed,
        )
        .unwrap();
        assert_eq!(cache.counters().0, counts.0 + 1);
        let mut moved_stack = layout;
        moved_stack.stack_base_offset += 0x0200_0000;
        publish_runtime_kernel_image(&mut fresh(), &profile, &moved_stack, elf, &cache, &bound)
            .unwrap();
        assert_eq!(cache.counters().0, counts.0 + 2);
        let mut invalid_layout = layout;
        invalid_layout.control_page_size = 2048;
        let before_reject = cache.counters();
        let mut rejected = fresh();
        assert!(
            publish_runtime_kernel_image(
                &mut rejected,
                &profile,
                &invalid_layout,
                elf,
                &cache,
                &bound
            )
            .is_err()
        );
        assert_eq!(cache.counters(), before_reject);
        assert!(
            rejected
                .memory_views
                .global_binding(profile.kernel_base)
                .is_none()
        );
        let mut invalid_elf = detached;
        invalid_elf.header.entry += 4;
        assert!(
            publish_runtime_kernel_image(
                &mut fresh(),
                &profile,
                &layout,
                &invalid_elf,
                &cache,
                &bound
            )
            .is_err()
        );
        assert_eq!(cache.counters(), before_reject);
    }

    #[cfg(feature = "kernel-differential-tests")]
    #[test]
    fn source_kernel_boot_rejects_unproved_raw_security_and_reuses_bound_analysis() {
        let path = std::env::var("TXPLANE_RISCV32_KERNEL").expect("TXPLANE_RISCV32_KERNEL must point to a source-built kernel ELF");
        let kernel =
            super::super::elf_loader::ElfParser::parse_data(&std::fs::read(path).unwrap()).unwrap();
        let raw = runtime_fixture();
        RuntimeImageRef::Raw(&raw)
            .validate_for_boot_kernel(&kernel)
            .unwrap();
        let mut unbound = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        SECURITY_ANALYSES.with(|count| count.set(0));
        RuntimeImageRef::Validated(&unbound)
            .validate_for_boot_kernel(&kernel)
            .unwrap();
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 1);
        // After the same static checks, simulate private cold construction in the test. External callers cannot
        // write this field.
        let selected =
            super::super::host_kernel_content::PreparedHostKernelContent::from_selected_elf(
                kernel.clone(),
            );
        unbound.selected_kernel = Some(Arc::new(selected));
        unbound.kernel_pages = super::super::txplane_loader::immutable_kernel_pages(&kernel)
            .unwrap()
            .into();
        let mut installed = state_fixture();
        super::super::elf_loader::ElfParser::load_into_memory(&kernel, &mut installed).unwrap();
        for (address, perm, _) in unbound.kernel_pages.iter() {
            bootstrap_identity_pages(&mut installed.memory_views, *address, 1, *perm, None)
                .unwrap();
        }
        let (first, _, template) = &unbound.kernel_pages[0];
        let original = installed.memory.load_word(*first).unwrap();
        installed.memory.store_word(*first, original ^ 1).unwrap();
        assert!(
            unbound
                .freeze_installed_kernel(&mut installed)
                .unwrap_err()
                .contains("differs")
        );
        assert!(!installed.memory.is_shared_page(*first / MEMORY_PAGE_SIZE));
        installed.memory.store_word(*first, original).unwrap();
        unbound.freeze_installed_kernel(&mut installed).unwrap();
        assert!(Arc::ptr_eq(
            &installed
                .memory
                .shared_page(*first / MEMORY_PAGE_SIZE)
                .unwrap(),
            template
        ));
        let code_page = unbound
            .kernel_pages
            .iter()
            .find(|(_, perm, _)| perm & PAGE_X != 0)
            .unwrap()
            .0;
        installed
            .configure_security_module_cfi(
                vec![(
                    MODULE_IMAGE_POOL_ADDRESS,
                    MODULE_IMAGE_POOL_ADDRESS + 4096,
                    512,
                )],
                [0; 4],
            )
            .unwrap();
        installed.bind_security_runtime(&unbound);
        assert!(installed.kernel_cfi_page_is_bound(code_page));
        assert!(installed.has_security_cfi_binding_source());
        let mut other_cache = super::super::guest_memory::GuestMemory::new_sparse(0x1_0000_0000);
        for (address, _, page) in unbound.kernel_pages.iter() {
            other_cache
                .adopt_shared_page(*address / MEMORY_PAGE_SIZE, Arc::new(**page))
                .unwrap();
        }
        let source_memory = std::mem::replace(&mut installed.memory, other_cache);
        assert!(
            !installed.kernel_cfi_page_is_bound(code_page),
            "an old binding must not follow a new shared source"
        );
        installed.bind_security_runtime(&unbound);
        assert!(
            installed.kernel_cfi_page_is_bound(code_page),
            "the factory cache can bind after verifying all bytes at installation"
        );
        installed.memory = source_memory;
        assert!(!installed.kernel_cfi_page_is_bound(code_page));
        installed.bind_security_runtime(&unbound);
        assert!(installed.kernel_cfi_page_is_bound(code_page));
        installed
            .configure_security_module_cfi(vec![(code_page, code_page + 4096, 512)], [0; 4])
            .unwrap();
        assert!(
            !installed.kernel_cfi_page_is_bound(code_page),
            "reconfiguration must discard the old carrier"
        );
        assert!(!installed.has_security_cfi_binding_source());
        installed.bind_security_runtime(&unbound);
        assert!(
            !installed.kernel_cfi_page_is_bound(code_page),
            "kernel pages must not overlap the module directory"
        );
        assert!(installed.memory.store_word(*first, original).is_err());
        assert!(installed.memory_views.unbind_global(*first, 1).is_err());
        unbound.freeze_installed_kernel(&mut installed).unwrap();
        for _ in 0..3 {
            RuntimeImageRef::Validated(&unbound)
                .validate_for_boot_kernel(&kernel)
                .unwrap();
            #[cfg(feature = "host-mmu-only")]
            unbound
                .selected_host_kernel()
                .unwrap()
                .validate_runtime(RuntimeImageRef::Validated(&unbound))
                .unwrap();
        }
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 1);
        let mut different = kernel.clone();
        different.data.push(0);
        assert!(
            RuntimeImageRef::Validated(&unbound)
                .validate_for_boot_kernel(&different)
                .unwrap_err()
                .contains("bound Kernel image")
        );

        SECURITY_ANALYSES.with(|count| count.set(0));
        RuntimeImageRef::Raw(&raw)
            .validate_security_for_kernel_reusing(&kernel, Some(&unbound))
            .unwrap();
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 0);
        let rebound = unbound.rebind_config_version(2).unwrap();
        RuntimeImageRef::Validated(&rebound)
            .validate_security_for_kernel_reusing(&kernel, Some(&unbound))
            .unwrap();
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 0);
        let mut not_bound = unbound.clone();
        not_bound.selected_kernel = None;
        RuntimeImageRef::Raw(&raw)
            .validate_security_for_kernel_reusing(&kernel, Some(&not_bound))
            .unwrap();
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 1);
        RuntimeImageRef::Raw(&raw)
            .validate_security_for_kernel_reusing(&different, Some(&unbound))
            .unwrap();
        assert_eq!(SECURITY_ANALYSES.with(std::cell::Cell::get), 2);
        // MIGRATION one-time revalidation negative matrix (§8.2): changing the budget, placement, exports or
        // abi_version breaks the reusable_modules key through full RuntimeModule equality and forces fresh static
        // analysis. A rule version bump (+1) requires one revalidation: reuse after success and reject loading
        // after failure.
        for change in 0..4 {
            let mut changed = raw.clone();
            let module = &mut Arc::make_mut(&mut changed.modules)[0];
            match change {
                0 => module.stack_budget += 1,
                1 => module.image_offset += MEMORY_PAGE_SIZE,
                2 => module.exported_entries = vec![0, 4].into(),
                _ => module.abi_version = txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI + 1,
            }
            let before = SECURITY_ANALYSES.with(std::cell::Cell::get);
            RuntimeImageRef::Raw(&changed)
                .validate_security_for_kernel_reusing(&kernel, Some(&unbound))
                .unwrap();
            assert!(SECURITY_ANALYSES.with(std::cell::Cell::get) > before);
        }

        let mut invalid = raw;
        let module = &mut Arc::make_mut(&mut invalid.modules)[0];
        module.image = [0x00008067u32, 0x000680e7, 0x00008067]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>()
            .into();
        module.exported_entries = vec![0, 4].into();
        reseal(&mut invalid);
        // Container and encoding checks can construct an unbound carrier. Production startup must still check
        // secondary entries.
        let invalid_validated = ValidatedStableRuntimeImage::try_from(invalid.clone()).unwrap();
        for runtime in [
            RuntimeImageRef::Raw(&invalid),
            RuntimeImageRef::Validated(&invalid_validated),
        ] {
            assert!(
                runtime
                    .validate_for_boot_kernel(&kernel)
                    .unwrap_err()
                    .contains("static proof")
            );
            #[cfg(feature = "host-mmu-only")]
            assert!(
                unbound
                    .selected_host_kernel()
                    .unwrap()
                    .validate_runtime(runtime)
                    .unwrap_err()
                    .contains("static proof"),
                "cached Host content cannot bypass unbound SECURITY analysis"
            );
            assert!(
                runtime
                    .validate_security_for_kernel_reusing(&kernel, Some(&unbound))
                    .unwrap_err()
                    .contains("static proof")
            );
        }
    }

    #[cfg(feature = "kernel-differential-tests")]
    /// Construct a VM with a deployed real SECURITY module bound to a real Kernel.
    ///
    /// Place the pool at MODULE_IMAGE_POOL_ADDRESS and the control and stack pages in holes outside the ABI
    /// reservation (0xFD03_0000 / 0xFD03_1000). Avoid the Kernel image, pool, Profile and image seal. The entry is
    /// the module start. enable_call_gate checks that publish_runtime marked it as kernel code. Load and freeze the
    /// Kernel, publish the runtime, and establish active module state with canonical return ra == source + 4 before
    /// starting the loop.
    fn security_bound_vm(
        strategy: ExecutionStrategy,
        kernel: &super::super::elf_loader::ElfFile,
        valid: &ValidatedStableRuntimeImage,
    ) -> BaseVMImpl {
        const CONTROL_PAGE: u32 = 0xFD03_0000;
        const STACK_PAGE: u32 = 0xFD03_1000;
        const STACK_TOP: u32 = STACK_PAGE + MEMORY_PAGE_SIZE;
        let mut vm = BaseVMImpl::new(
            "sec-bound".to_string(),
            "1".to_string(),
            "SECURITY CFI elision differential".to_string(),
            strategy,
            0x1_0000_0000,
        );
        vm.state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 1 << 20,
                alloc_base_page: 0x80000,
                alloc_limit_page: 0x90000,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 2,
            });
        for address in [
            ACTIVE_PROFILE_ADDRESS,
            LOADED_MODULE_TABLE_ADDRESS,
            image_seal::ADDRESS,
        ] {
            bootstrap_identity_pages(
                &mut vm.state.memory_views,
                address,
                1,
                PAGE_R | PAGE_W,
                None,
            )
            .unwrap();
        }
        super::super::elf_loader::ElfParser::load_into_memory(kernel, &mut vm.state).unwrap();
        for (address, perm, _) in valid.kernel_pages.iter() {
            bootstrap_identity_pages(&mut vm.state.memory_views, *address, 1, *perm, None).unwrap();
        }
        valid.freeze_installed_kernel(&mut vm.state).unwrap();
        publish_runtime(&mut vm.state, RuntimeImageRef::Validated(valid)).unwrap();
        // publish_runtime configures the SECURITY CFI directory from the actual module image. The minimal module is
        // only 8 bytes. Page-level check elision requires an entire page in the directory, so expand the range to a
        // full page and rebind the runtime carrier.
        vm.state
            .configure_security_module_cfi(
                vec![(
                    MODULE_IMAGE_POOL_ADDRESS,
                    MODULE_IMAGE_POOL_ADDRESS + MEMORY_PAGE_SIZE,
                    512,
                )],
                [0; 4],
            )
            .unwrap();
        vm.state.bind_security_runtime(valid);
        assert!(vm.state.has_security_cfi_binding_source());
        assert!(
            vm.state
                .module_cfi_page_is_bound(MODULE_IMAGE_POOL_ADDRESS)
        );
        bootstrap_identity_pages(&mut vm.state.memory_views, CONTROL_PAGE, 1, PAGE_R, None)
            .unwrap();
        vm.state
            .memory_views
            .seal_kernel_read_only(CONTROL_PAGE, 1)
            .unwrap();
        bootstrap_identity_pages(
            &mut vm.state.memory_views,
            STACK_PAGE,
            1,
            PAGE_R | PAGE_W,
            None,
        )
        .unwrap();
        vm.state
            .memory_views
            .mark_kernel_only(STACK_PAGE, 1)
            .unwrap();
        let view = vm
            .state
            .memory_views
            .create_view(super::super::memory_view::MemoryViewMetadata::kernel_boot())
            .unwrap();
        vm.state.pc = MODULE_IMAGE_POOL_ADDRESS;
        vm.enable_call_gate(CallGateConfig {
            kernel_entry: KernelEntryConfigV1 {
                abi_version: TXPLANE_ABI_V1,
                entry_pc: MODULE_IMAGE_POOL_ADDRESS,
                stack_top: STACK_TOP,
                control_page_va: CONTROL_PAGE,
            },
            initial_memory_view: view,
            user_slot_span: 0x4000,
            user_range: MemoryRange::new(0x1000, 0x8000),
            kernel_range: MemoryRange::new(KERNEL_BASE, u32::MAX),
            initial_gas: 1_000_000,
        })
        .unwrap();
        // Establish active module state with the canonical Kernel return address (ra = source + 4) before starting
        // the loop. The SECURITY bound_module_local fast path requires this state.
        vm.state.set_register(1, MODULE_IMAGE_POOL_ADDRESS);
        vm.state.set_register(2, STACK_TOP);
        vm.state
            .validate_security_control_flow(
                MODULE_IMAGE_POOL_ADDRESS - 4,
                MODULE_IMAGE_POOL_ADDRESS,
            )
            .unwrap();
        vm.state.pc = MODULE_IMAGE_POOL_ADDRESS;
        vm.state.preserve_guest_sp = true;
        vm
    }

    #[cfg(feature = "kernel-differential-tests")]
    /// Mirror private fetch_instruction_after_gate: try the fetch cache, then fall back to full translation through
    /// VMState::fetch_instruction.
    fn fetch_after_gate(vm: &BaseVMImpl) -> Result<(u32, bool), String> {
        if let Some(physical) = vm.instruction_executor.validated_fetch_physical(&vm.state) {
            let word = vm.state.memory.load_word(physical)?;
            if (word & 0x3) != 0x3 {
                return Ok((word & 0xFFFF, true));
            }
            return Ok((word, false));
        }
        vm.state.fetch_instruction()
    }

    #[cfg(feature = "kernel-differential-tests")]
    /// Single-step reference: always use the fully checked public single-step API without a bound flag.
    fn step_reference(reference: &mut BaseVMImpl, steps: u32) -> Result<(), String> {
        for _ in 0..steps {
            if reference.state.execution_stopped() {
                break;
            }
            assert!(
                !reference
                    .instruction_executor
                    .prepare_instruction_fetch_active(&mut reference.state)?
            );
            let (word, compressed) = fetch_after_gate(reference)?;
            reference.execute_instruction(word, compressed)?;
        }
        Ok(())
    }

    #[cfg(feature = "kernel-differential-tests")]
    #[test]
    fn security_bound_loop_matches_checked_single_steps() {
        let path = std::env::var("TXPLANE_RISCV32_KERNEL").expect("TXPLANE_RISCV32_KERNEL must point to a source-built kernel ELF");
        let kernel =
            super::super::elf_loader::ElfParser::parse_data(&std::fs::read(path).unwrap()).unwrap();
        let raw = runtime_fixture();
        let mut valid = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        let selected =
            super::super::host_kernel_content::PreparedHostKernelContent::from_selected_elf(
                kernel.clone(),
            );
        valid.selected_kernel = Some(Arc::new(selected));
        valid.kernel_pages = super::super::txplane_loader::immutable_kernel_pages(&kernel)
            .unwrap()
            .into();
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for steps in [2u32, 16, 64] {
                let mut candidate = security_bound_vm(strategy.clone(), &kernel, &valid);
                let mut reference = security_bound_vm(strategy.clone(), &kernel, &valid);
                let candidate_result = candidate.run_execution_loop_quiet(steps);
                let reference_result = step_reference(&mut reference, steps);
                assert_eq!(
                    candidate_result.is_ok(),
                    reference_result.is_ok(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.pc, reference.state.pc,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.registers, reference.state.registers,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.private_state(),
                    reference.state.private_state(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(candidate.state.exit_code, reference.state.exit_code);
                assert_eq!(
                    candidate.state.kernel_fail_stop,
                    reference.state.kernel_fail_stop
                );
                assert_eq!(
                    candidate.state.csrs.cycle, reference.state.csrs.cycle,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.csrs.instret, reference.state.csrs.instret,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate
                        .state
                        .memory
                        .load_word(MODULE_IMAGE_POOL_ADDRESS),
                    reference
                        .state
                        .memory
                        .load_word(MODULE_IMAGE_POOL_ADDRESS),
                    "strategy={strategy:?} steps={steps}"
                );
            }
        }
    }

    #[cfg(feature = "kernel-differential-tests")]
    #[test]
    fn module_jalr_boundary_keeps_full_checks_under_elision() {
        // S4-MODULE boundary: JALR/ret (0x67) is outside the ordinary|0x63|0x6f elision set, so bound_module_local
        // is always false for JALR. Point ret's ra at 0x8000, outside the module and neither kernel_return nor a
        // helper. The security-cfi-elision candidate must run the full state machine, reject the non-helper
        // Kernel target and match the reference at every step.
        let path = std::env::var("TXPLANE_RISCV32_KERNEL").expect("TXPLANE_RISCV32_KERNEL must point to a source-built kernel ELF");
        let kernel =
            super::super::elf_loader::ElfParser::parse_data(&std::fs::read(path).unwrap()).unwrap();
        let raw = runtime_fixture();
        let mut valid = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        let selected =
            super::super::host_kernel_content::PreparedHostKernelContent::from_selected_elf(
                kernel.clone(),
            );
        valid.selected_kernel = Some(Arc::new(selected));
        valid.kernel_pages = super::super::txplane_loader::immutable_kernel_pages(&kernel)
            .unwrap()
            .into();
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for steps in [2u32, 16, 64] {
                let mut candidate = security_bound_vm(strategy.clone(), &kernel, &valid);
                let mut reference = security_bound_vm(strategy.clone(), &kernel, &valid);
                for vm in [&mut candidate, &mut reference] {
                    vm.state.set_register(1, 0x8000);
                }
                let candidate_result = candidate.run_execution_loop_quiet(steps);
                let reference_result = step_reference(&mut reference, steps);
                assert_eq!(
                    candidate_result.is_ok(),
                    reference_result.is_ok(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.pc, reference.state.pc,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.registers, reference.state.registers,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.private_state(),
                    reference.state.private_state(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(candidate.state.exit_code, reference.state.exit_code);
                assert_eq!(
                    candidate.state.kernel_fail_stop,
                    reference.state.kernel_fail_stop
                );
                assert_eq!(
                    candidate.state.csrs.cycle, reference.state.csrs.cycle,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate.state.csrs.instret, reference.state.csrs.instret,
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    candidate
                        .state
                        .memory
                        .load_word(MODULE_IMAGE_POOL_ADDRESS),
                    reference
                        .state
                        .memory
                        .load_word(MODULE_IMAGE_POOL_ADDRESS),
                    "strategy={strategy:?} steps={steps}"
                );
            }
        }
    }

    #[test]
    fn executable_scan_checks_kcall_entries_not_only_the_primary_entry() {
        let mut raw = runtime_fixture();
        Arc::make_mut(&mut raw.modules)[0].module_kind = KERNEL_MODULE_KIND_FUNCTION;
        let mut profile =
            ValidatedProfile::from_header(ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap());
        let offset = raw.profile.len();
        profile.kcall_table =
            ProfileTableRefV1::new(offset as u32, 1, KCallTableEntryV2::BYTE_LEN as u32);
        let base = MODULE_IMAGE_POOL_ADDRESS - KERNEL_BASE;
        let entry = KCallTableEntryV2 {
            kcall_id: 1,
            handler_entry_offset: base + 4,
            function_abi_ref: 1,
            ..Default::default()
        };
        raw.profile.extend_from_slice(&entry.to_le_bytes());
        RuntimeImageRef::Raw(&raw)
            .validate_executable_modules(profile)
            .unwrap();
        // Even with a safe main entry, static analysis must reject an unknown indirect target in a secondary KCALL
        // entry.
        Arc::make_mut(&mut Arc::make_mut(&mut raw.modules)[0].image)[4..8]
            .copy_from_slice(&0x00068067u32.to_le_bytes());
        assert!(
            RuntimeImageRef::Raw(&raw)
                .validate_executable_modules(profile)
                .unwrap_err()
                .contains("static proof")
        );
        Arc::make_mut(&mut Arc::make_mut(&mut raw.modules)[0].image)[4..8]
            .copy_from_slice(&0x00008067u32.to_le_bytes());
        for bad in [base + 2, base + 8, 4] {
            raw.profile[offset..].copy_from_slice(
                &KCallTableEntryV2 {
                    handler_entry_offset: bad,
                    ..entry
                }
                .to_le_bytes(),
            );
            assert!(
                RuntimeImageRef::Raw(&raw)
                    .validate_executable_modules(profile)
                    .is_err()
            );
        }
        raw.profile[offset..].copy_from_slice(&entry.to_le_bytes());
        // Secondary entries must lie in actual executable contents. Neither page-tail padding nor NX data
        // qualifies.
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        let mut code = module.image.to_vec();
        code.resize(MEMORY_PAGE_SIZE as usize + 4, 0);
        code[MEMORY_PAGE_SIZE as usize..].copy_from_slice(&0x00008067u32.to_le_bytes());
        module.image = code.into();
        module.executable_pages = vec![true, false].into();
        for bad in [base + 8, base + MEMORY_PAGE_SIZE] {
            raw.profile[offset..].copy_from_slice(
                &KCallTableEntryV2 {
                    handler_entry_offset: bad,
                    ..entry
                }
                .to_le_bytes(),
            );
            assert!(
                RuntimeImageRef::Raw(&raw)
                    .validate_executable_modules(profile)
                    .unwrap_err()
                    .contains("Entry")
            );
        }
        raw.profile[offset..].copy_from_slice(
            &KCallTableEntryV2 {
                handler_entry_offset: base + MEMORY_PAGE_SIZE,
                ..entry
            }
            .to_le_bytes(),
        );
        Arc::make_mut(&mut raw.modules)[0].executable_pages = vec![true, true].into();
        RuntimeImageRef::Raw(&raw)
            .validate_executable_modules(profile)
            .unwrap();
        raw.profile[offset..].copy_from_slice(&entry.to_le_bytes());
        Arc::make_mut(&mut raw.modules)[0].module_kind = KERNEL_MODULE_KIND_SECURITY;
        assert!(
            RuntimeImageRef::Raw(&raw)
                .validate_executable_modules(profile)
                .is_err()
        );
    }

    #[test]
    fn module_page_layout_rejects_bad_maps_and_adjacent_executable_tails() {
        let runtime = runtime_fixture();
        for map in [vec![], vec![false], vec![true, true]] {
            let mut invalid = runtime.clone();
            Arc::make_mut(&mut invalid.modules)[0].executable_pages = map.into();
            assert!(invalid.validate().unwrap_err().contains("page map"));
        }
        for length in [8, 4096, 4097, 8192] {
            let mut first = runtime.modules[0].clone();
            first.image = vec![0; length].into();
            first.executable_pages = vec![true; length.div_ceil(4096)].into();
            let mut second = runtime.modules[0].clone();
            second.image_offset = page_aligned_len(&first.image).unwrap();
            for pair in [
                [first.clone(), second.clone()],
                [second.clone(), first.clone()],
            ] {
                assert!(
                    validate_module_page_layout(&pair)
                        .unwrap_err()
                        .contains("barrier")
                );
            }
            second.image_offset += MEMORY_PAGE_SIZE;
            validate_module_page_layout(&[second, first]).unwrap();
        }
    }

    #[test]
    fn module_pool_is_separated_from_kernel_main_image_by_a_non_executable_gap() {
        // Module/Kernel boundaries and pool capacity (§8.5): the fixed, page-aligned module pool lies inside the
        // Kernel reservation. The loaded-module directory and control page precede it, and a gap separates it from
        // active-profile. These non-executable neighbors trap sequential execution at the pool boundary, preventing
        // fall-through between Kernel and pool. Const assertions pin this geometry. Check the actual addresses here
        // as evidence for the barrier.
        assert_eq!(MODULE_IMAGE_POOL_ADDRESS % MEMORY_PAGE_SIZE, 0);
        assert_eq!(MODULE_IMAGE_POOL_SIZE % MEMORY_PAGE_SIZE, 0);
        assert!(MODULE_IMAGE_POOL_SIZE > 0);
        assert!(
            u64::from(MODULE_IMAGE_POOL_ADDRESS) + u64::from(MODULE_IMAGE_POOL_SIZE)
                <= u64::from(POOL_ABI_RESERVATION_END_EXCLUSIVE)
        );
        assert!(
            MODULE_IMAGE_POOL_ADDRESS
                >= KERNEL_BASE
                    + KERNEL_IMAGE_LAYOUT_V1.control_page_offset
                    + KERNEL_IMAGE_LAYOUT_V1.control_page_size
        );
        // The loaded-module directory immediately before the pool and the gap up to active-profile after it are
        // non-executable.
        assert!(MODULE_IMAGE_POOL_ADDRESS > LOADED_MODULE_TABLE_ADDRESS);
        assert!(
            MODULE_IMAGE_POOL_ADDRESS + MODULE_IMAGE_POOL_SIZE
                < ACTIVE_PROFILE_ADDRESS
        );
    }

    #[test]
    fn publication_preserves_nx_holes_and_pins_data_for_raw_and_cached_images() {
        let mut raw = runtime_fixture();
        let module = &mut Arc::make_mut(&mut raw.modules)[0];
        let mut image = vec![0; 3 * MEMORY_PAGE_SIZE as usize];
        image[..8].copy_from_slice(&module.image);
        image[MEMORY_PAGE_SIZE as usize..MEMORY_PAGE_SIZE as usize + 4]
            .copy_from_slice(&0x00000013u32.to_le_bytes());
        module.image = image.into();
        module.executable_pages = vec![true, false, true].into();
        let header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
        let digest_offset = header.code_digest_table.offset as usize + CodeDigestV1::BYTE_LEN;
        raw.profile[digest_offset..digest_offset + CodeDigestV1::BYTE_LEN]
            .copy_from_slice(&canonical_module_digest(&module.image, 0, &[]));
        txplane_abi::suite::stable_v1::execution_profile::seal_execution_profile(&mut raw.profile)
            .unwrap();
        let validated = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
        for selected in [
            RuntimeImageRef::Raw(&raw),
            RuntimeImageRef::Validated(&validated),
        ] {
            let mut state = state_fixture();
            publish_runtime(&mut state, selected).unwrap();
            for (page, executable) in [(0, true), (1, false), (2, true), (3, false)] {
                let address = MODULE_IMAGE_POOL_ADDRESS + page * MEMORY_PAGE_SIZE;
                assert_eq!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Execute)
                        .is_ok(),
                    executable
                );
                assert!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Read)
                        .is_ok()
                );
                assert!(
                    state
                        .memory_views
                        .translate_kernel(address, 4, AccessKind::Write)
                        .is_err()
                );
                assert!(state.memory_views.unbind_global(address, 1).is_err());
                let binding = state.memory_views.global_binding(address).unwrap();
                let alias = state
                    .memory_views
                    .adopt_backend_span(binding.backend_page, 1)
                    .unwrap();
                assert!(
                    state
                        .memory_views
                        .bind_global(0x8000, 1, alias, 0, PAGE_R | PAGE_W)
                        .is_err()
                );
                if !executable {
                    assert!(
                        state
                            .memory_views
                            .bind_global(0x8000, 1, alias, 0, PAGE_R | PAGE_X)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn publication_seals_exact_sha_and_rejects_writes_aliases_rebinding_and_republication() {
        let runtime = runtime_fixture();
        let mut state = state_fixture();
        publish_module_runtime(&mut state, &runtime).unwrap();
        let seal = read_backend_bytes(&state, image_seal::ADDRESS, image_seal::BYTE_LEN).unwrap();
        assert_eq!(
            image_seal::code_digest(&seal, 0),
            Some(canonical_module_digest(&runtime.modules[0].image, 0, &[]))
        );
        for address in [
            image_seal::ADDRESS,
            ACTIVE_PROFILE_ADDRESS,
            MODULE_IMAGE_POOL_ADDRESS,
        ] {
            let binding = state.memory_views.global_binding(address).unwrap();
            assert!(
                state
                    .memory_views
                    .translate_kernel(address, 4, AccessKind::Write)
                    .is_err()
            );
            assert!(state.memory_views.unbind_global(address, 1).is_err());
            assert!(state.memory_views.zero_span(binding.span, 0, 1).is_err());
            // A fresh span wrapper must not launder the physical page's authority.
            let alias = state
                .memory_views
                .adopt_backend_span(binding.backend_page, 1)
                .unwrap();
            assert!(
                state
                    .memory_views
                    .bind_global(0x8000, 1, alias, 0, PAGE_R | PAGE_W)
                    .is_err()
            );
            assert!(state.memory_views.zero_span(alias, 0, 1).is_err());
        }
        assert!(publish_module_runtime(&mut state, &runtime).is_err());
        assert_eq!(
            read_backend_bytes(&state, image_seal::ADDRESS, image_seal::BYTE_LEN).unwrap(),
            seal
        );
    }

    #[test]
    fn bad_sha_descriptor_and_failed_rx_seal_never_publish_ready() {
        let runtime = runtime_fixture();
        let mut state = state_fixture();
        for field in 0..6 {
            let mut corrupt = runtime.clone();
            match field {
                0 => Arc::make_mut(&mut Arc::make_mut(&mut corrupt.modules)[0].image)[0] ^= 1,
                1 => Arc::make_mut(&mut corrupt.modules)[0].entry_offset = 4,
                2 => {
                    let mut image = corrupt.modules[0].image.to_vec();
                    image.push(0);
                    Arc::make_mut(&mut corrupt.modules)[0].image = image.into();
                }
                3 => {
                    Arc::make_mut(&mut corrupt.modules)[0].module_kind = KERNEL_MODULE_KIND_FUNCTION
                }
                4 => {
                    let mut profile = ExecutionProfileV5::from_le_bytes(&corrupt.profile).unwrap();
                    let descriptor = KernelModuleDescriptorV1::from_le_bytes(
                        profile_row(
                            &corrupt.profile,
                            profile.module_descriptor_table,
                            0,
                            KernelModuleDescriptorV1::BYTE_LEN,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    let offset = profile.code_digest_table.offset as usize
                        + (descriptor.code_digest_ref as usize - 1) * CodeDigestV1::BYTE_LEN;
                    corrupt.profile[offset] ^= 1;
                    profile.active_revision_digest =
                        compute_active_revision_digest(&corrupt.profile).unwrap();
                    corrupt.profile[..ExecutionProfileV5::BYTE_LEN]
                        .copy_from_slice(&profile.to_le_bytes());
                }
                _ => corrupt.profile[0] ^= 1,
            }
            assert!(
                publish_module_runtime(&mut state, &corrupt).is_err(),
                "field {field}"
            );
            assert_eq!(
                read_backend_bytes(&state, image_seal::ADDRESS, 32).unwrap(),
                [0; 32]
            );
        }
        let validated = ValidatedStableRuntimeImage::try_from(runtime.clone()).unwrap();
        for selected in [
            RuntimeImageRef::Raw(&runtime),
            RuntimeImageRef::Validated(&validated),
        ] {
            let mut state = state_fixture();
            bootstrap_identity_pages(
                &mut state.memory_views,
                MODULE_IMAGE_POOL_ADDRESS,
                1,
                PAGE_R | PAGE_W,
                None,
            )
            .unwrap();
            assert!(publish_runtime(&mut state, selected).is_err());
            assert_eq!(
                read_backend_bytes(
                    &state,
                    image_seal::ADDRESS + image_seal::READY_OFFSET as u32,
                    4
                )
                .unwrap(),
                [0; 4]
            );
            // Fail a checked backend write after module/table copying has begun.
            let mut write_failure = state_fixture();
            write_failure
                .memory
                .adopt_shared_page(
                    ACTIVE_PROFILE_ADDRESS / MEMORY_PAGE_SIZE,
                    Arc::new([0; MEMORY_PAGE_SIZE as usize]),
                )
                .unwrap();
            let error = publish_runtime(&mut write_failure, selected).unwrap_err();
            assert!(error.contains("write Stable V1 execution profile"), "{error}");
            assert_eq!(
                read_backend_bytes(
                    &write_failure,
                    image_seal::ADDRESS + image_seal::READY_OFFSET as u32,
                    4,
                )
                .unwrap(),
                [0; 4]
            );
            assert!(write_failure.execution_profile.is_none());
        }
    }

    #[test]
    fn read_only_seal_covers_existing_aliases_and_pins_the_selected_mapping() {
        let mut state = state_fixture();
        let span = state
            .memory_views
            .global_binding(image_seal::ADDRESS)
            .unwrap()
            .span;
        state
            .memory_views
            .bind_global(0x8000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .seal_kernel_read_only(image_seal::ADDRESS, 1)
            .unwrap();
        state
            .memory_views
            .pin_kernel_mappings(image_seal::ADDRESS, 1)
            .unwrap();
        assert_eq!(
            state.memory_views.global_binding(0x8000).unwrap().perm,
            PAGE_R
        );
        assert_eq!(
            state.memory_views.unbind_global(image_seal::ADDRESS, 1),
            Err(MemoryViewError::PermissionDenied)
        );
        assert!(
            state
                .memory_views
                .mark_kernel_only(image_seal::ADDRESS, 1)
                .is_err()
        );
    }

    #[test]
    fn publication_uses_full_digest_without_legacy_fnv() {
        let runtime = runtime_fixture();
        let (table, digests) = RuntimeImageRef::Raw(&runtime)
            .loaded_module_table()
            .unwrap();
        assert_eq!(
            &table[LOADED_MODULE_HEADER_LEN + 16..LOADED_MODULE_HEADER_LEN + 20],
            &[0; 4]
        );
        assert_eq!(
            digests,
            vec![canonical_module_digest(&runtime.modules[0].image, 0, &[])]
        );
        let mut corrupt = runtime;
        Arc::make_mut(&mut Arc::make_mut(&mut corrupt.modules)[0].image)[0] ^= 1;
        assert!(
            RuntimeImageRef::Raw(&corrupt)
                .loaded_module_table()
                .is_err()
        );
    }
}

#[cfg(test)]
pub(crate) fn assert_suite6_runtime_admission() {
    tests::assert_suite6_requires_explicit_kernel_and_never_downgrades_security_v3();
}

#[cfg(test)]
pub(super) fn assert_runtime_publication() {
    tests::assert_publication_binds_full_seal_and_rejects_mixed_or_tampered_inputs();
}
