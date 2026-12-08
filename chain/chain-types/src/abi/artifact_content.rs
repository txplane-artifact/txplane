//! Shared storage for the original artifact bytes. Mutation invalidates the digest, which is independent of
//! admission.
use sha2::{Digest, Sha256};
use std::{
    fmt,
    ops::{Deref, DerefMut},
    sync::{Arc, OnceLock},
};
use txplane_abi::suite::stable_v1::artifact::{
    ArtifactError, ArtifactObjectHeaderV1, KernelReleaseMetadataV1,
    validate_kernel_release_artifact,
};

#[derive(Clone)]
struct Content {
    bytes: Vec<u8>,
    sha256: OnceLock<[u8; 32]>,
    stable_digest: OnceLock<u64>,
    kernel_release: OnceLock<Result<KernelReleaseInfo, ArtifactError>>,
    execution_config: OnceLock<bool>,
}

#[derive(Clone)]
struct KernelReleaseInfo {
    metadata: KernelReleaseMetadataV1,
    payload: std::ops::Range<usize>,
}

#[derive(Clone)]
pub struct ArtifactContent(Arc<Content>);

impl ArtifactContent {
    /// A content fact only. Mutating or decoding bytes invalidates this fact;
    /// ledger activation and VM admission remain separate checks.
    pub fn kernel_execution_config_matches(&self) -> bool {
        *self.0.execution_config.get_or_init(|| {
            self.checked_kernel_release().is_ok_and(|(_, payload)| {
                txplane_abi::configuration::kernel_execution_config_matches(payload)
            })
        })
    }
    /// Validate raw TXAR input once for this immutable content version. Clones
    /// share the result; decoding new bytes or any mutable access cannot inherit
    /// it. This proves static V1 container facts only, never ledger admission,
    /// artifact identity, active configuration or runtime mapping authority.
    pub fn checked_kernel_release(
        &self,
    ) -> Result<(KernelReleaseMetadataV1, &[u8]), ArtifactError> {
        let checked = self.0.kernel_release.get_or_init(|| {
            let metadata = validate_kernel_release_artifact(&self.0.bytes)?;
            let header = ArtifactObjectHeaderV1::from_le_bytes(&self.0.bytes)
                .ok_or(ArtifactError::InvalidHeader)?;
            let end = header
                .payload_offset
                .checked_add(header.payload_length)
                .ok_or(ArtifactError::ArithmeticOverflow)?;
            Ok(KernelReleaseInfo {
                metadata,
                payload: header.payload_offset as usize..end as usize,
            })
        });
        match checked {
            Ok(info) => Ok((info.metadata, &self.0.bytes[info.payload.clone()])),
            Err(error) => Err(*error),
        }
    }

    /// Hash each immutable byte version once. Protocol, layout and call eligibility are checked separately.
    pub fn sha256(&self) -> &[u8; 32] {
        self.0
            .sha256
            .get_or_init(|| Sha256::digest(&self.0.bytes).into())
    }

    /// Cache the digest of the actual immutable bytes. Neither a caller-supplied digest nor an admission decision
    /// belongs here.
    pub(super) fn stable_digest(&self) -> u64 {
        *self
            .0
            .stable_digest
            .get_or_init(|| super::stable_digest(&self.0.bytes))
    }
}

impl From<Vec<u8>> for ArtifactContent {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Content {
            bytes,
            sha256: OnceLock::new(),
            stable_digest: OnceLock::new(),
            kernel_release: OnceLock::new(),
            execution_config: OnceLock::new(),
        }))
    }
}

impl Deref for ArtifactContent {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0.bytes
    }
}

impl DerefMut for ArtifactContent {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        let content = Arc::make_mut(&mut self.0);
        content.sha256.take();
        content.stable_digest.take();
        content.kernel_release.take();
        content.execution_config.take();
        &mut content.bytes
    }
}

impl AsRef<[u8]> for ArtifactContent {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl PartialEq for ArtifactContent {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0.bytes == other.0.bytes
    }
}
impl Eq for ArtifactContent {}

impl fmt::Debug for ArtifactContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.bytes.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel_content() -> ArtifactContent {
        use txplane_abi::suite::stable_v1::{
            artifact::*,
            layout::{CONTROL_PAGE_V1_SIZE, KernelImageLayoutV1},
        };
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
                kernel_span: 0x10000,
                entry_offset: 0x100,
                stack_base_offset: 0x8000,
                stack_size: 0x1000,
                control_page_offset: 0x9000,
                control_page_size: CONTROL_PAGE_V1_SIZE,
                reserved: 0,
            },
        };
        // Explicit padding before metadata, before payload and after payload.
        let header =
            ArtifactObjectHeaderV1::new(ARTIFACT_KIND_KERNEL_RELEASE_V1, 116, 44, 56, 104, 8);
        let mut bytes = vec![0; 116];
        bytes[..40].copy_from_slice(&header.to_le_bytes());
        bytes[44..100].copy_from_slice(&metadata.to_le_bytes());
        bytes[104..112].fill(7);
        bytes.into()
    }

    #[test]
    fn kernel_static_validation_is_shared_but_never_survives_mutation_or_decode() {
        use txplane_abi::support::host_cost::Session;
        let original = kernel_content();
        let session = Session::start();
        for _ in 0..100 {
            let clone = original.clone();
            assert_eq!(clone.checked_kernel_release().unwrap().1, &[7; 8]);
        }
        let rows = session.finish();
        assert_eq!(rows["validate.kernel_release_input_bytes"], (1, 116, 0));
        assert_eq!(rows["scan.kernel_txar_padding_pass"].0, 1);
        let original_sha256 = *original.sha256();
        let original_stable = original.stable_digest();
        let mut changed = original.clone();
        changed[40] = 1;
        assert!(changed.0.sha256.get().is_none());
        assert!(changed.0.stable_digest.get().is_none());
        assert!(changed.0.kernel_release.get().is_none());
        assert!(changed.checked_kernel_release().is_err());
        assert_eq!(*original.sha256(), original_sha256);
        assert_eq!(original.stable_digest(), original_stable);
        assert!(original.checked_kernel_release().is_ok());
        changed.sha256();
        changed.stable_digest();
        assert_eq!(Arc::strong_count(&changed.0), 1);
        changed[40] = 0;
        assert!(changed.0.sha256.get().is_none());
        assert!(changed.0.stable_digest.get().is_none());
        assert!(changed.0.kernel_release.get().is_none());
        assert!(changed.checked_kernel_release().is_ok());
        let fresh = ArtifactContent::from(original.to_vec());
        assert!(fresh.0.kernel_release.get().is_none());
        let session = Session::start();
        assert!(fresh.checked_kernel_release().is_ok());
        assert_eq!(session.finish()["validate.kernel_release_input_bytes"].0, 1);
    }

    #[test]
    fn kernel_static_cache_rejects_malformed_raw_inputs() {
        let good = kernel_content();
        good.checked_kernel_release().unwrap();
        let mut bad = Vec::new();
        for offset in [40, 100, 112, 44] {
            let mut content = good.clone();
            content[offset] = 0xff;
            bad.push(content);
        }
        let mut truncated = good.clone();
        truncated.truncate(112);
        bad.push(truncated);
        for (offset, value) in [(28, 96u32), (32, u32::MAX)] {
            let mut content = good.clone();
            content[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            bad.push(content);
        }
        for content in bad {
            assert!(validate_kernel_release_artifact(&content).is_err());
            assert!(content.checked_kernel_release().is_err());
        }
    }

    #[test]
    fn clone_shares_digest_and_mutation_detaches_without_stale_hash() {
        let original = ArtifactContent::from(vec![1, 2, 3]);
        let hash = *original.sha256();
        let stable = original.stable_digest();
        let mut changed = original.clone();
        assert!(Arc::ptr_eq(&original.0, &changed.0));
        assert!(std::ptr::eq(original.sha256(), changed.sha256()));
        assert!(std::ptr::eq(
            original.0.stable_digest.get().unwrap(),
            changed.0.stable_digest.get().unwrap()
        ));
        changed[0] ^= 1;
        assert!(!Arc::ptr_eq(&original.0, &changed.0));
        assert!(changed.0.sha256.get().is_none());
        assert!(changed.0.stable_digest.get().is_none());
        assert_eq!(original.as_ref(), &[1, 2, 3]);
        assert_eq!(*original.sha256(), hash);
        assert_eq!(original.stable_digest(), stable);
        assert_ne!(*changed.sha256(), hash);
        assert_ne!(changed.stable_digest(), stable);
        assert_eq!(
            changed.stable_digest(),
            super::super::stable_digest(&changed)
        );
        let first = *changed.sha256();
        let first_stable = changed.stable_digest();
        assert_eq!(Arc::strong_count(&changed.0), 1);
        changed.push(4);
        assert!(changed.0.sha256.get().is_none());
        assert!(changed.0.stable_digest.get().is_none());
        assert_ne!(*changed.sha256(), first);
        assert_ne!(changed.stable_digest(), first_stable);
        assert_eq!(
            changed.stable_digest(),
            super::super::stable_digest(&changed)
        );
        let same = ArtifactContent::from(changed.to_vec());
        assert_eq!(same, changed);
        assert!(same.0.sha256.get().is_none());
        assert!(same.0.stable_digest.get().is_none());
        assert_eq!(same.sha256(), changed.sha256());
        assert_eq!(same.stable_digest(), changed.stable_digest());
    }

    #[test]
    fn content_digest_cache_is_not_part_of_artifact_wire_or_equality() {
        use super::super::{
            Artifact, ArtifactFormat, ArtifactKind, decode_artifact, encode_artifact,
        };
        for format in [
            ArtifactFormat::RiscvElf32Le,
            ArtifactFormat::TxPlaneMemberImageV1,
        ] {
            let artifact = Artifact::new(17, ArtifactKind::UserContract, format, vec![1, 2, 3]);
            assert_eq!(
                artifact.content.0.stable_digest.get(),
                Some(&artifact.digest)
            );
            let cold = encode_artifact(&artifact).unwrap();
            let hash = *artifact.content.sha256();
            assert_eq!(encode_artifact(&artifact).unwrap(), cold);
            let decoded = decode_artifact(&cold).unwrap();
            assert!(decoded.content.0.sha256.get().is_none());
            assert!(decoded.content.0.stable_digest.get().is_none());
            assert!(decoded.content.0.kernel_release.get().is_none());
            assert_eq!(decoded, artifact);
            assert!(decoded.has_valid_digest());
            assert_eq!(
                decoded.content.0.stable_digest.get(),
                Some(&artifact.digest)
            );
            assert_eq!(*decoded.content.sha256(), hash);
            assert_eq!(encode_artifact(&decoded).unwrap(), cold);
        }
    }

    #[test]
    fn digest_verification_never_trusts_declared_digest_or_artifact_identity() {
        use super::super::{
            Artifact, ArtifactFormat, ArtifactKind, decode_artifact, encode_artifact,
        };
        let original = Artifact::new(
            17,
            ArtifactKind::KernelImage,
            ArtifactFormat::TxPlaneArtifactV1,
            kernel_content(),
        );
        assert!(original.has_valid_digest());
        original.content.checked_kernel_release().unwrap();

        let mut forged = original.clone();
        forged.digest ^= 1;
        assert!(!forged.has_valid_digest());
        let decoded = decode_artifact(&encode_artifact(&forged).unwrap()).unwrap();
        assert!(decoded.content.0.stable_digest.get().is_none());
        assert!(!decoded.has_valid_digest());
        assert_eq!(decoded.content.stable_digest(), original.digest);

        // Different bytes cannot inherit the previous digest even with the same ID, length and container format.
        let mut changed = original.clone();
        changed.content[104] ^= 1;
        assert_eq!(changed.id, original.id);
        assert_eq!(changed.content.len(), original.content.len());
        assert!(changed.content.checked_kernel_release().is_ok());
        assert!(!changed.has_valid_digest());
        changed.digest = super::super::stable_digest(&changed.content);
        assert!(changed.has_valid_digest());
        assert!(original.has_valid_digest());

        // A correct content digest still requires TXAR format validation.
        changed.content[40] = 1;
        changed.digest = super::super::stable_digest(&changed.content);
        assert!(changed.has_valid_digest());
        assert!(changed.content.checked_kernel_release().is_err());
    }

    #[test]
    fn concurrent_readers_share_the_same_actual_digest() {
        let content = ArtifactContent::from(vec![9; 4096]);
        assert!(content.0.stable_digest.get().is_none());
        let expected = super::super::stable_digest(&content);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..8 {
                let reader = content.clone();
                let barrier = &barrier;
                workers.push(scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..100 {
                        assert_eq!(reader.stable_digest(), expected);
                    }
                    reader
                }));
            }
            for worker in workers {
                let reader = worker.join().unwrap();
                assert!(Arc::ptr_eq(&reader.0, &content.0));
                assert!(std::ptr::eq(
                    reader.0.stable_digest.get().unwrap(),
                    content.0.stable_digest.get().unwrap()
                ));
            }
        });
    }

    #[test]
    fn background_reader_keeps_original_content_when_owner_mutates() {
        let mut content = ArtifactContent::from(vec![9; 64]);
        let reader = content.clone();
        let worker = std::thread::spawn(move || (*reader.sha256(), reader.stable_digest(), reader));
        content.fill(7);
        let (hash, stable, reader) = worker.join().unwrap();
        assert_eq!(reader.as_ref(), &[9; 64]);
        assert_eq!(content.as_ref(), &[7; 64]);
        assert_ne!(*content.sha256(), hash);
        assert_eq!(*reader.sha256(), hash);
        assert_ne!(content.stable_digest(), stable);
        assert_eq!(reader.stable_digest(), stable);
    }
}
