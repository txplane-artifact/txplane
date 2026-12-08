//! Pure content facts, not transaction admission or execution authority.
//!
//! Construct only from bytes, so parsed metadata cannot be independently changed
//! before it is sealed. No mutable/owned access to the inner ELF is exposed.

use super::elf_loader::{ElfFile, ElfParser};
use super::txplane_loader::{LoadError, PlannedPage, plan_kernel_image};
use txplane_abi::suite::stable_v1::layout::{
    ADDRESS_SPACE_PROFILE_V1, AddressSpaceProfileV1, KERNEL_IMAGE_LAYOUT_V1, KernelImageLayoutV1,
};

#[derive(Debug, PartialEq, Eq)]
pub struct PreparedHostKernelContent {
    elf: ElfFile,
    digest: [u8; 32],
    configuration_matches: bool,
    suite: KernelSuiteFact,
    page_plan: Result<Vec<PlannedPage>, LoadError>,
}

#[derive(Debug, PartialEq, Eq)]
enum KernelSuiteFact {
    UnmixedSeven,
    Rejected,
    LayoutRejected,
    ConfigurationRejected,
}

impl PreparedHostKernelContent {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let elf = ElfParser::parse_data(bytes).map_err(|error| error.to_string())?;
        Ok(Self::from_selected_elf(elf))
    }

    /// Consume the parsed ELF owned by the immutable runtime. The runtime has
    /// already bound its bytes, layout and security proofs to the selected
    /// artifact; this carrier adds content facts without another ELF parse.
    pub(super) fn from_selected_elf(elf: ElfFile) -> Self {
        let configuration_matches =
            super::txplane_loader::validate_kernel_configuration(&elf).is_ok();
        let suite =
            if !txplane_abi::suite::stable_v1::layout::gate::kernel_layout_note_matches(elf.data())
            {
                KernelSuiteFact::LayoutRejected
            } else if !configuration_matches {
                KernelSuiteFact::ConfigurationRejected
            } else if super::module_runtime::kernel_has_current_abi_marker_only(elf.data()) {
                KernelSuiteFact::UnmixedSeven
            } else {
                KernelSuiteFact::Rejected
            };
        Self {
            configuration_matches,
            digest: txplane_abi::suite::stable_v1::artifact::sha256_digest(elf.data()),
            page_plan: plan_kernel_image(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, &elf),
            elf,
            suite,
        }
    }

    pub fn data(&self) -> &[u8] {
        self.elf.data()
    }

    pub fn elf(&self) -> &ElfFile {
        &self.elf
    }

    pub(crate) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(super) fn execution_configuration_matches(&self) -> bool {
        self.configuration_matches
    }

    /// Pure layout facts about this exact immutable ELF. A different geometry
    /// must pass the ordinary validator; no transaction mappings are cached.
    pub(crate) fn page_plan(
        &self,
        profile: &AddressSpaceProfileV1,
        layout: &KernelImageLayoutV1,
    ) -> Result<std::borrow::Cow<'_, [PlannedPage]>, LoadError> {
        if profile == &ADDRESS_SPACE_PROFILE_V1 && layout == &KERNEL_IMAGE_LAYOUT_V1 {
            self.page_plan
                .as_ref()
                .map(|pages| std::borrow::Cow::Borrowed(pages.as_slice()))
                .map_err(Clone::clone)
        } else {
            plan_kernel_image(profile, layout, &self.elf).map(std::borrow::Cow::Owned)
        }
    }

    pub(crate) fn validate_runtime(
        &self,
        runtime: super::module_runtime::RuntimeImageRef<'_>,
    ) -> Result<(), String> {
        if matches!(self.suite, KernelSuiteFact::LayoutRejected) {
            return Err("Kernel layout version mismatch: expected layout version 2".into());
        }
        if matches!(self.suite, KernelSuiteFact::ConfigurationRejected) {
            return Err("Kernel execution configuration identity mismatch".into());
        }
        if let super::module_runtime::RuntimeImageRef::Validated(image) = runtime
            && let Some(selected) = image.selected_kernel()
            && !std::ptr::eq(self.data(), selected.data())
            && self.data() != selected.data()
        {
            return Err("execution Kernel differs from the bound Kernel image".into());
        }
        if matches!(self.suite, KernelSuiteFact::Rejected) {
            return Err("Stable ABI V1 requires a kernel declaring only ABI compatibility ID 7".into());
        }
        runtime.validate()?;
        if matches!(runtime, super::module_runtime::RuntimeImageRef::Validated(image)
            if image.selected_kernel().is_some())
        {
            return Ok(());
        }
        runtime.validate_security_for_kernel(self.elf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_abi::suite::stable_v1::layout::KERNEL_BASE;

    fn bytes(marker: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 52];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1]);
        for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32)] {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&KERNEL_BASE.to_le_bytes());
        bytes.extend_from_slice(marker);
        bytes
    }

    #[test]
    fn prepared_host_kernel_content_owns_exact_bytes_and_metadata() {
        let mut source = bytes(b"TXPLANE_ABI_SUITE_7");
        let content = PreparedHostKernelContent::parse(&source).unwrap();
        let original = source.clone();
        source[24..28].copy_from_slice(&(KERNEL_BASE + 4).to_le_bytes());
        source.push(1);
        assert_eq!(content.data(), original);
        assert_eq!(content.elf().header.entry, KERNEL_BASE);
        assert_eq!(
            content.digest(),
            &txplane_abi::suite::stable_v1::artifact::sha256_digest(&original)
        );
        let other = PreparedHostKernelContent::parse(&source).unwrap();
        assert_ne!(other.digest(), content.digest());
        assert_eq!(other.elf().header.entry, KERNEL_BASE + 4);
    }

    #[test]
    fn prepared_host_kernel_content_rejects_mixed_missing_and_invalid_elf() {
        use crate::core::module_runtime::{RuntimeImageRef, StableRuntimeImage};
        let runtime = StableRuntimeImage {
            profile: Vec::new(),
            modules: std::sync::Arc::from([]),
        };
        let raw = RuntimeImageRef::Raw(&runtime);
        for suffix in [
            b"".as_slice(),
            b"TXPLANE_ABI_SUITE_",
            b"TXPLANE_ABI_SUITE_6",
        ] {
            let content = PreparedHostKernelContent::parse(&bytes(suffix)).unwrap();
            assert!(content.validate_runtime(raw).is_err());
            assert_eq!(
                content.validate_runtime(raw),
                raw.validate_kernel_suite(content.data())
            );
        }
        for id in b'1'..=b'6' {
            let mut mixed = bytes(b"TXPLANE_ABI_SUITE_7");
            mixed.extend_from_slice(b"TXPLANE_ABI_SUITE_");
            mixed.push(id);
            let content = PreparedHostKernelContent::parse(&mixed).unwrap();
            assert!(content.validate_runtime(raw).is_err());
            assert_eq!(
                content.validate_runtime(raw),
                raw.validate_kernel_suite(content.data())
            );
        }
        assert!(PreparedHostKernelContent::parse(b"TXPLANE_ABI_SUITE_7").is_err());
    }

    #[test]
    fn prepared_host_kernel_content_does_not_admit_invalid_runtime() {
        use crate::core::module_runtime::{RuntimeImageRef, StableRuntimeImage};
        let content = PreparedHostKernelContent::parse(&bytes(b"TXPLANE_ABI_SUITE_7")).unwrap();
        let runtime = StableRuntimeImage {
            profile: Vec::new(),
            modules: std::sync::Arc::from([]),
        };
        let raw = RuntimeImageRef::Raw(&runtime);
        assert!(content.validate_runtime(raw).is_err());
        assert_eq!(
            content.validate_runtime(raw),
            raw.validate_kernel_suite(content.data())
        );
    }
}
