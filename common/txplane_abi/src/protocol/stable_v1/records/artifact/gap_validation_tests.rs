use super::*;
extern crate std;

impl ArtifactObjectHeaderV1 {
    fn validate_bytewise_oracle(&self, object: &[u8]) -> Result<(), ArtifactError> {
        if self.magic != ARTIFACT_OBJECT_MAGIC
            || self.format_version != ARTIFACT_FORMAT_VERSION_V1
            || self.header_size != Self::BYTE_LEN as u32
            || self.flags != 0
        {
            return Err(ArtifactError::InvalidHeader);
        }
        if !matches!(
            self.artifact_kind,
            ARTIFACT_KIND_MODULE_V1 | ARTIFACT_KIND_KERNEL_RELEASE_V1
        ) {
            return Err(ArtifactError::InvalidKind);
        }
        if usize::try_from(self.total_size).ok() != Some(object.len())
            || object.len() < Self::BYTE_LEN
        {
            return Err(ArtifactError::InvalidTotalSize);
        }
        if self.total_size % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset % 4 != 0 || self.payload_offset % 4 != 0 {
            return Err(ArtifactError::Misaligned);
        }
        if self.metadata_offset < self.header_size || self.payload_offset < self.header_size {
            return Err(ArtifactError::InvalidRange);
        }
        if self.payload_length == 0 {
            return Err(ArtifactError::InvalidRange);
        }
        if !range_ok(self.metadata_offset, self.metadata_length, self.total_size)
            || !range_ok(self.payload_offset, self.payload_length, self.total_size)
        {
            return Err(ArtifactError::InvalidRange);
        }
        if ranges_overlap(
            self.metadata_offset,
            self.metadata_length,
            self.payload_offset,
            self.payload_length,
        ) {
            return Err(ArtifactError::OverlappingRanges);
        }
        let metadata_end = self
            .metadata_offset
            .checked_add(self.metadata_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let payload_end = self
            .payload_offset
            .checked_add(self.payload_length)
            .ok_or(ArtifactError::ArithmeticOverflow)?;
        let mut cursor = self.header_size;
        while cursor < self.total_size {
            let in_metadata = cursor >= self.metadata_offset && cursor < metadata_end;
            let in_payload = cursor >= self.payload_offset && cursor < payload_end;
            if !in_metadata && !in_payload && object[cursor as usize] != 0 {
                return Err(ArtifactError::InvalidRange);
            }
            cursor += 1;
        }
        Ok(())
    }
}

fn validate_gap_only(h: &ArtifactObjectHeaderV1, bytes: &[u8]) -> Result<(), ArtifactError> {
    #[cfg(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    return h.validate_host_gap(bytes);
    #[cfg(not(all(
        feature = "host-artifact-gap-validation",
        target_os = "linux",
        target_arch = "x86_64"
    )))]
    h.validate(bytes)
}

mod tests {
    use super::*;
    use crate::suite::stable_v1::artifact::{
        KernelReleaseCompatibilityV1, KernelReleaseMetadataV1, validate_kernel_release_artifact,
        validate_module_artifact,
    };
    use crate::suite::stable_v1::layout::gate::{CONTROL_PAGE_V1_SIZE, KernelImageLayoutV1};
    use std::vec;

    fn header(total: u32, mo: u32, ml: u32, po: u32, pl: u32) -> ArtifactObjectHeaderV1 {
        ArtifactObjectHeaderV1::new(ARTIFACT_KIND_KERNEL_RELEASE_V1, total, mo, ml, po, pl)
    }

    fn same(h: &ArtifactObjectHeaderV1, bytes: &[u8]) {
        let compare = |h: &ArtifactObjectHeaderV1| {
            let expected = h.validate_bytewise_oracle(bytes);
            assert_eq!(h.validate(bytes), expected, "public validate: {h:?}");
            assert_eq!(
                validate_gap_only(h, bytes),
                expected,
                "selected path: {h:?}"
            );
        };
        compare(h);
        if matches!(
            h.artifact_kind,
            ARTIFACT_KIND_MODULE_V1 | ARTIFACT_KIND_KERNEL_RELEASE_V1
        ) {
            let mut other = *h;
            other.artifact_kind = if h.artifact_kind == ARTIFACT_KIND_MODULE_V1 {
                ARTIFACT_KIND_KERNEL_RELEASE_V1
            } else {
                ARTIFACT_KIND_MODULE_V1
            };
            compare(&other);
        }
    }

    #[test]
    fn exhaustive_small_ranges_and_every_byte_mutation_match_real_oracle() {
        let mut layouts = 0;
        let mut accepted = 0;
        let mut mutations = 0;
        for total in (40..=64u32).step_by(4) {
            let mut bytes = vec![0; total as usize];
            for mo in (40..=total + 4).step_by(4) {
                for po in (40..=total + 4).step_by(4) {
                    for ml in 0..=total - 40 {
                        for pl in 0..=total - 40 {
                            let h = header(total, mo, ml, po, pl);
                            same(&h, &bytes);
                            layouts += 1;
                            if h.validate_bytewise_oracle(&bytes).is_ok() {
                                accepted += 1;
                                for index in 0..bytes.len() {
                                    bytes[index] = 0x80;
                                    same(&h, &bytes);
                                    bytes[index] = 0;
                                    mutations += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        std::println!("layouts={layouts} accepted={accepted} byte_mutations={mutations}");
        assert!(layouts > 50_000 && accepted > 1000 && mutations > 50_000);
    }

    #[test]
    fn empty_metadata_and_range_order_preserve_oracle_overlap_rule() {
        let bytes = [0; 80];
        for (mo, expected) in [
            (40, Ok(())),
            (44, Err(ArtifactError::OverlappingRanges)),
            (48, Ok(())),
            (80, Ok(())),
        ] {
            let h = header(80, mo, 0, 40, 8);
            assert_eq!(validate_gap_only(&h, &bytes), expected);
            same(&h, &bytes);
        }
        for h in [
            header(80, 40, 8, 48, 32),
            header(80, 72, 8, 40, 32),
            header(80, 48, 8, 64, 8),
        ] {
            same(&h, &bytes);
        }
    }

    #[test]
    fn malformed_fields_and_error_precedence_match() {
        let base = header(80, 40, 8, 48, 32);
        let bytes = [0; 80];
        for field in 0..10 {
            for value in [0, 1, 2, 3, 39, 40, 41, 79, 80, 81, u32::MAX - 3, u32::MAX] {
                let mut h = base;
                match field {
                    0 => h.magic = value,
                    1 => h.format_version = value,
                    2 => h.artifact_kind = value,
                    3 => h.header_size = value,
                    4 => h.total_size = value,
                    5 => h.metadata_offset = value,
                    6 => h.metadata_length = value,
                    7 => h.payload_offset = value,
                    8 => h.payload_length = value,
                    _ => h.flags = value,
                }
                same(&h, &bytes);
            }
        }
        let mut h = base;
        h.magic = 0;
        h.artifact_kind = 0;
        h.total_size = 81;
        assert_eq!(
            validate_gap_only(&h, &bytes),
            Err(ArtifactError::InvalidHeader)
        );
        h.magic = ARTIFACT_OBJECT_MAGIC;
        assert_eq!(
            validate_gap_only(&h, &bytes),
            Err(ArtifactError::InvalidKind)
        );
        h.artifact_kind = ARTIFACT_KIND_KERNEL_RELEASE_V1;
        assert_eq!(
            validate_gap_only(&h, &bytes),
            Err(ArtifactError::InvalidTotalSize)
        );
        h = base;
        h.metadata_offset = u32::MAX - 3;
        h.metadata_length = 8;
        assert_eq!(
            validate_gap_only(&h, &bytes),
            Err(ArtifactError::InvalidRange)
        );
        same(&h, &bytes);
    }

    #[test]
    fn deterministic_random_headers_and_bytes_match() {
        let mut seed = 0x43b1_821du32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..100_000 {
            let mut bytes = [0; 128];
            let len = (next() % 89 + 40) as usize;
            for byte in &mut bytes[..len] {
                if next() % 16 == 0 {
                    *byte = 1;
                }
            }
            let mut h = header(
                len as u32,
                (next() % 40) * 4,
                next() % 90,
                (next() % 40) * 4,
                next() % 90,
            );
            if next() % 8 == 0 {
                h.metadata_offset = u32::MAX - 3;
            }
            if next() % 8 == 0 {
                h.payload_length = u32::MAX;
            }
            if next() % 16 == 0 {
                h.flags = 1;
            }
            if next() % 16 == 0 {
                h.artifact_kind = 0;
            }
            same(&h, &bytes[..len]);
        }
    }

    #[test]
    fn complete_kind_validators_still_reject_bad_metadata_after_header_acceptance() {
        let h = header(104, 40, 60, 100, 4);
        let mut bytes = vec![0; 104];
        bytes[..40].copy_from_slice(&h.to_le_bytes());
        let metadata = KernelReleaseMetadataV1 {
            metadata_version: KernelReleaseMetadataV1::VERSION,
            compatibility: KernelReleaseCompatibilityV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 1,
                kernel_module_abi: 1,
            },
            image_layout: KernelImageLayoutV1 {
                version: KernelImageLayoutV1::VERSION,
                kernel_span: 0x10_000,
                entry_offset: 0x100,
                stack_base_offset: 0x8000,
                stack_size: 0x1000,
                control_page_offset: 0x9000,
                control_page_size: CONTROL_PAGE_V1_SIZE,
                reserved: 0,
            },
        };
        bytes[40..96].copy_from_slice(&metadata.to_le_bytes());
        same(&h, &bytes);
        assert!(validate_kernel_release_artifact(&bytes).is_ok());
        bytes[96] = 1;
        assert!(validate_gap_only(&h, &bytes).is_ok());
        assert_eq!(
            validate_kernel_release_artifact(&bytes),
            Err(ArtifactError::InvalidMetadata)
        );
        let h = ArtifactObjectHeaderV1::new(ARTIFACT_KIND_MODULE_V1, 44, 40, 0, 40, 4);
        let mut bytes = [0; 44];
        bytes[..40].copy_from_slice(&h.to_le_bytes());
        assert!(validate_gap_only(&h, &bytes).is_ok());
        assert_eq!(
            validate_module_artifact(&bytes),
            Err(ArtifactError::InvalidMetadata)
        );
    }

    #[test]
    fn large_contiguous_payload_has_no_padding_to_scan() {
        let total = 354_796;
        let h = header(total, 40, 56, 96, 354_700);
        let mut bytes = vec![0xa5; total as usize];
        bytes[..40].copy_from_slice(&h.to_le_bytes());
        assert!(h.validate_bytewise_oracle(&bytes).is_ok());
        assert!(validate_gap_only(&h, &bytes).is_ok());
        // Covered ranges exactly fill the body; no timing or hardware count claim.
        assert_eq!(
            h.total_size - h.header_size - h.metadata_length - h.payload_length,
            0
        );
    }
    #[test]
    fn all_gap_positions_and_covered_bytes_preserve_exact_results_and_input() {
        let mut checks = 0;
        for total in [80u32, 4096] {
            for h in [
                header(total, 44, 5, 56, 7),
                header(total, 64, 7, 44, 9),
                header(total, 40, 0, 40, total - 40),
                header(total, total, 0, 40, total - 40),
            ] {
                let mut bytes = vec![0; total as usize];
                same(&h, &bytes);
                for at in 0..bytes.len() {
                    bytes[at] = 0xff;
                    let before = bytes.clone();
                    same(&h, &bytes);
                    assert_eq!(bytes, before);
                    bytes[at] = 0;
                    checks += 1;
                }
            }
        }
        std::println!("GAP_DIRECTED_BYTE_MUTATIONS={checks};kinds_per_case=2");
    }

    #[test]
    fn combined_bad_fields_and_extreme_ranges_preserve_first_error() {
        let base = header(80, 40, 8, 48, 32);
        let bytes = [0; 80];
        let mut checks = 0;
        let bad = [0, 1, 3, 39, 41, 79, 81, u32::MAX - 3, u32::MAX];
        for field_a in 0..10 {
            for field_b in field_a + 1..10 {
                for a in bad {
                    for b in bad {
                        let mut words = [
                            base.magic,
                            base.format_version,
                            base.artifact_kind,
                            base.header_size,
                            base.total_size,
                            base.metadata_offset,
                            base.metadata_length,
                            base.payload_offset,
                            base.payload_length,
                            base.flags,
                        ];
                        words[field_a] = a;
                        words[field_b] = b;
                        let encoded: std::vec::Vec<_> =
                            words.iter().flat_map(|w| w.to_le_bytes()).collect();
                        let h = ArtifactObjectHeaderV1::from_le_bytes(&encoded).unwrap();
                        same(&h, &bytes);
                        checks += 1;
                    }
                }
            }
        }
        for len in [0, 1, 39, 40, 41, 79, 80] {
            same(&base, &bytes[..len]);
        }
        std::println!("GAP_COMBINED_HEADERS={checks}");
    }

    #[test]
    fn frozen_artifact_containers_and_metadata_failures() {
        use crate::suite::stable_v1 as abi;
        use sha2::Digest;
        let sha256 = |bytes: &[u8]| {
            sha2::Sha256::digest(bytes)
                .iter()
                .map(|byte| std::format!("{byte:02x}"))
                .collect::<std::string::String>()
        };
        let frozen_coin = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/coin-typed-v2.txar"
        ));
        assert_eq!(
            sha256(frozen_coin),
            "193104e14f7ad826498bc3bf6ed5c3aac0d34438007547858a3c58609595510f"
        );
        let metadata = KernelReleaseMetadataV1 {
            metadata_version: KernelReleaseMetadataV1::VERSION,
            compatibility: KernelReleaseCompatibilityV1 {
                txplane_abi: (1 << 16) | abi::SUITE_ID,
                kcall_abi: (1 << 16) | u32::from(abi::KCALL_VERSION),
                hcall_abi: (1 << 16) | u32::from(abi::HCALL_VERSION),
                hook_abi: (1 << 16) | u32::from(abi::HOOK_VERSION),
                kernel_module_abi: (1 << 16) | u32::from(abi::KERNEL_MODULE_VERSION),
            },
            image_layout: abi::layout::KERNEL_IMAGE_LAYOUT_V1,
        };
        let check = |name: &str, bytes: &[u8]| {
            let h = ArtifactObjectHeaderV1::from_le_bytes(bytes).unwrap();
            same(&h, bytes);
            let result = validate_artifact(bytes);
            std::println!("GAP_FIXTURE {name} {result:?}");
            std::println!(
                "GAP_KIND {name} module={:?} kernel={:?}",
                validate_module_artifact(bytes),
                validate_kernel_release_artifact(bytes)
            );
            result
        };
        // This validator checks the release container and treats image bytes as opaque.
        // Exercise every trailing padding length with the ELF from the checked-in RV32 fixture.
        let module = ArtifactObjectHeaderV1::from_le_bytes(frozen_coin).unwrap();
        let start = module.payload_offset as usize;
        let elf = &frozen_coin[start..start + module.payload_length as usize];
        assert!(elf.starts_with(b"\x7fELF"));
        for extra in 0..4 {
            let payload_len = elf.len() + extra;
            let length = ((96 + payload_len + 3) & !3) as u32;
            let h = header(length, 40, 56, 96, payload_len as u32);
            let mut bytes = vec![0; length as usize];
            bytes[..40].copy_from_slice(&h.to_le_bytes());
            bytes[40..96].copy_from_slice(&metadata.to_le_bytes());
            bytes[96..96 + elf.len()].copy_from_slice(elf);
            assert!(check("kernel", &bytes).is_ok());
            assert_eq!(validate_kernel_release_artifact(&bytes), Ok(metadata));
            bytes[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(
                check("kernel-bad-metadata", &bytes),
                Err(ArtifactError::InvalidMetadata)
            );
        }
        let mut coin = frozen_coin.to_vec();
        assert!(check("Coin", &coin).is_ok());
        let h = ArtifactObjectHeaderV1::from_le_bytes(&coin).unwrap();
        let mut metadata = validate_module_artifact(&coin).unwrap();
        metadata.export_table.offset = u32::MAX - 3;
        let start = h.metadata_offset as usize;
        coin[start..start + ModuleArtifactMetadataV2::BYTE_LEN]
            .copy_from_slice(&metadata.to_le_bytes());
        assert!(check("Coin-bad-export-range", &coin).is_err());
        let mut coin = frozen_coin.to_vec();
        coin[start..start + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            check("Coin-bad-metadata", &coin),
            Err(ArtifactError::InvalidMetadata)
        );
    }
}
