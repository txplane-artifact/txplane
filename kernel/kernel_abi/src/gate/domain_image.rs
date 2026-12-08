//! Domain Image facade; wire, PCB projection and integrity checks share one owner.

pub use crate::selected_suite::domain_image::{
    DOMAIN_EXPORT_ENTRY_SIZE, DOMAIN_GPR_OFFSET_UNSET, DOMAIN_IMAGE_FLAG_CLAIM_PIC, DOMAIN_IMAGE_FLAGS_KNOWN,
    DOMAIN_IMAGE_FORMAT_V1, DOMAIN_IMAGE_FORMAT_VERSION, DOMAIN_IMAGE_HANDLE_INVALID, DOMAIN_IMAGE_HEADER_SIZE,
    DOMAIN_IMAGE_MAGIC, DOMAIN_IMAGE_SECTION_ENTRY_SIZE, DOMAIN_LAYOUT_VERSION, DOMAIN_LAYOUT_VERSION_V1,
    DOMAIN_RELOC_BASE32, DOMAIN_RELOC_ENTRY_SIZE, DOMAIN_SECTION_CODE, DOMAIN_SECTION_DATA_TEMPLATE,
    DOMAIN_SECTION_EXPORT_TABLE, DOMAIN_SECTION_RELOCATION_TABLE, DOMAIN_SECTION_RODATA, DomainExportV1,
    DomainImageError, DomainImageGprOffsetsV1, DomainImageHandle, DomainImageHeaderV1, DomainImageSectionV1,
    DomainLayoutV1, DomainPicClassV1, DomainRelocV1, MAX_SECTIONS, apply_domain_layout_to_pcb,
    compute_domain_image_hash, domain_entry_va, domain_image_handle, domain_pic_class, find_domain_image_section,
    header_claims_pic, is_domain_image, parse_domain_image_header, read_domain_image_section, section_kind,
    stamp_domain_image_handle, validate_domain_image, validate_domain_image_against_hash, validate_domain_image_header,
    validate_domain_image_integrity, validate_domain_image_layout_sections,
};

#[cfg(test)]
mod tests {
    use core::any::TypeId;

    use crate::selected_suite::domain_image as shared;

    #[test]
    fn public_records_are_the_selected_shared_types() {
        assert_eq!(
            TypeId::of::<super::DomainImageHeaderV1>(),
            TypeId::of::<shared::DomainImageHeaderV1>()
        );
        assert_eq!(
            TypeId::of::<super::DomainLayoutV1>(),
            TypeId::of::<shared::DomainLayoutV1>()
        );
    }
}
