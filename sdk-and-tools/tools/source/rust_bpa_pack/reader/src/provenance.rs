//! Sidecar that records the ABI/SDK compilation inputs of a finished artifact.
//!
//! The file sits next to the artifact (`foo.bpa` → `foo.bpa.provenance.json`)
//! and is not part of the BPA or ELF bytes.

use std::fs;
use std::io::Read;
#[cfg(test)]
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

pub(crate) fn provenance_path(artifact: &Path) -> PathBuf {
    let mut name = artifact.file_name().unwrap_or_default().to_os_string();
    name.push(".provenance.json");
    artifact.with_file_name(name)
}

/// Every packed member must carry the same ABI/SDK dependency identity.
pub(crate) fn shared_member_depend_compile_id(members: &[(&str, &str)]) -> Result<String> {
    let mut distinct = std::collections::BTreeSet::new();
    for (_, depend_compile_id) in members {
        distinct.insert(*depend_compile_id);
    }
    if distinct.len() == 1 {
        return Ok(members[0].1.to_string());
    }
    let listed = members
        .iter()
        .map(|(name, depend_compile_id)| format!("{name}={depend_compile_id}"))
        .collect::<Vec<_>>()
        .join(", ");
    bail!("packed modules do not share one depend_compile_id: {listed}");
}

#[cfg(test)]
pub(crate) fn write_artifact_provenance(artifact: &Path, depend_compile_id: &str) -> Result<()> {
    let path = provenance_path(artifact);
    let hash = artifact_hash(artifact)?;
    let bytes = provenance_bytes(depend_compile_id, None, &hash)?;
    let output = txplane_build::output::OutputTransaction::new(path.parent().unwrap())?;
    let name = Path::new(path.file_name().context("provenance filename")?);
    output.create(name)?.write_all(&bytes)?;
    output.publish(&[name.to_owned()])?;
    Ok(())
}

pub(crate) fn provenance_bytes(
    depend_compile_id: &str,
    input_digest: Option<&str>,
    hash: &str,
) -> Result<Vec<u8>> {
    if !is_digest(depend_compile_id) {
        bail!("depend_compile_id must be 64 lowercase hex, got '{depend_compile_id}'");
    }
    if !is_digest(hash) {
        bail!("invalid artifact SHA-256");
    }
    let mut value = serde_json::json!({
        "schema": 2,
        "depend_compile_id": depend_compile_id,
        "artifact_sha256": hash,
    });
    if let Some(input_digest) = input_digest {
        if !is_digest(input_digest) {
            bail!("input_digest must be 64 lowercase hex, got '{input_digest}'");
        }
        value["input_digest"] = serde_json::Value::String(input_digest.to_string());
    }
    Ok(format!("{}\n", serde_json::to_string(&value)?).into_bytes())
}

pub(crate) fn bundle_is_current(
    artifact: &Path,
    depend_compile_id: &str,
    input_digest: &str,
) -> bool {
    let Ok(text) = fs::read_to_string(provenance_path(artifact)) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value.get("schema").and_then(serde_json::Value::as_u64) == Some(2)
        && value
            .get("depend_compile_id")
            .and_then(serde_json::Value::as_str)
            == Some(depend_compile_id)
        && value
            .get("input_digest")
            .and_then(serde_json::Value::as_str)
            == Some(input_digest)
        && artifact_hash(artifact).ok().as_deref()
            == value
                .get("artifact_sha256")
                .and_then(serde_json::Value::as_str)
}

/// Validate the sidecar against the exact ELF snapshot that will be packed.
pub(crate) fn validate_artifact_provenance(
    artifact: &Path,
    bytes: &[u8],
    actual_hash: &str,
) -> Result<String> {
    let path = provenance_path(artifact);
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .with_context(|| format!("parse provenance {}", path.display()))?;
    let schema = value.get("schema").and_then(serde_json::Value::as_u64);
    let depend_compile_id = value
        .get("depend_compile_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let hash = value
        .get("artifact_sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if schema != Some(2) || !is_digest(depend_compile_id) || !is_digest(hash) || hash != actual_hash
    {
        bail!(
            "provenance {} must have schema 2, a valid depend_compile_id and matching artifact_sha256",
            path.display()
        );
    }
    Ok(depend_compile_id.to_string())
}

fn is_digest(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn artifact_hash(artifact: &Path) -> Result<String> {
    let mut file =
        fs::File::open(artifact).with_context(|| format!("read {}", artifact.display()))?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
