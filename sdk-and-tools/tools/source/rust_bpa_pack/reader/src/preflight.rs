//! Explicit Stable V1 signature checks. Transaction capacity needs a resolved
//! ledger invocation and is deliberately not inferred from BPA directory size.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{fs, path::Path};
use txplane_artifact::{
    preflight::{check_stable_manifest, ManifestPreflight},
    ContractManifestEnvelopeV1, CONTRACT_MANIFEST_METADATA_KEY, CONTRACT_MANIFEST_SCHEMA,
};

#[derive(Deserialize)]
struct AbiModule {
    #[serde(default)]
    metadata: Vec<Metadata>,
}
#[derive(Deserialize)]
struct Metadata {
    key: Vec<u8>,
    value: Vec<u8>,
}

fn check_abi(bytes: &[u8], package: &str) -> Result<ManifestPreflight> {
    let modules: Vec<AbiModule> =
        serde_json::from_slice(bytes).context("decode target JSON ABI")?;
    ensure!(
        modules.len() == 1,
        "stable-v1 user target requires exactly one logical module per member"
    );
    let manifests: Vec<_> = modules[0]
        .metadata
        .iter()
        .filter(|item| item.key == CONTRACT_MANIFEST_METADATA_KEY)
        .collect();
    ensure!(
        manifests.len() == 1,
        "{package}: stable-v1 target requires exactly one contract manifest"
    );
    let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&manifests[0].value)
        .with_context(|| format!("decode contract manifest for {package}"))?;
    ensure!(
        envelope.schema == CONTRACT_MANIFEST_SCHEMA
            && envelope.manifest.schema == CONTRACT_MANIFEST_SCHEMA,
        "{package}: unsupported contract manifest schema"
    );
    ensure!(
        envelope.package == package && envelope.manifest.member == package,
        "contract manifest package/member does not match '{package}'"
    );
    Ok(check_stable_manifest(&envelope.manifest)?)
}

/// ABI-only target check. Normal pack/check-module validation still checks ELF,
/// layout and provenance; this check also works immediately after collection.
pub fn check_module(root: &Path) -> Result<ManifestPreflight> {
    let package = crate::artifacts::read_package_name(&root.join("Cargo.toml"))?;
    let abi = root.join("out/package.abi");
    check_abi(
        &fs::read(&abi).with_context(|| format!("read {}", abi.display()))?,
        &package,
    )
}

/// Verify a BPA's integrity before checking its user-contract signatures.
pub fn check_bundle(path: &Path) -> Result<Vec<ManifestPreflight>> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let bundle = crate::reader::read_verified(&bytes)?;
    bundle
        .members
        .iter()
        .map(|member| check_abi(&member.abi_bytes, &member.package_name))
        .collect()
}
