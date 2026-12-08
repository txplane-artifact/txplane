//! Stable, read-only BPA bundle access.

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::{
    bundle::{read_bundle, read_shared_assets, resolve_module_payload, verify_bundle},
    format::DatatypeKind,
};

/// Package identifier cell recorded in the BPA dependency table. A canonical
/// sequential ledger ID occupies the low eight big-endian bytes and leaves the
/// high 24 bytes zero.
pub type BpaPackageIdCell = [u8; 32];

/// Kind of a package-local type declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BpaDatatypeKind {
    Struct,
    Enum,
}

impl From<DatatypeKind> for BpaDatatypeKind {
    fn from(value: DatatypeKind) -> Self {
        match value {
            DatatypeKind::Struct => Self::Struct,
            DatatypeKind::Enum => Self::Enum,
        }
    }
}

/// A type declaration from the BPA package directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BpaTypeDeclaration {
    pub owner_unit_index: u32,
    pub kind: BpaDatatypeKind,
    pub logical_module_name: String,
    pub datatype_name: String,
}

/// A verified BPA member with the assets needed by deployment verifiers.
#[derive(Debug, Clone)]
pub struct BpaMember {
    /// Cargo package/member name stored in the BPA directory.
    pub package_name: String,
    pub unit_index: u32,
    /// SHA-256 content hash stored in the BPA directory.
    pub content_hash: [u8; 32],
    pub abi_bytes: Vec<u8>,
    pub layout_bytes: Vec<u8>,
    pub elf_bytes: Vec<u8>,
}

/// Verified, decoded BPA bundle.
#[derive(Debug, Clone)]
pub struct BpaBundle {
    pub format_version: u32,
    /// SHA-256 of the complete BPA file.
    pub hash: [u8; 32],
    pub dependencies: Vec<BpaPackageIdCell>,
    pub local_types: Vec<BpaTypeDeclaration>,
    pub members: Vec<BpaMember>,
}

/// Parse and fully verify a BPA v1/v2 file before returning its member assets.
pub fn read_verified(bytes: &[u8]) -> Result<BpaBundle> {
    let view = read_bundle(bytes)?;
    verify_bundle(&view, bytes)?;
    let assets = read_shared_assets(&view, bytes)?;
    let members = view
        .modules
        .iter()
        .map(|entry| {
            let (_, abi_bytes, layout_bytes, elf_bytes) =
                resolve_module_payload(bytes, entry, view.header.version, &assets)?;
            Ok(BpaMember {
                package_name: entry.module_name.clone(),
                unit_index: entry.unit_index,
                content_hash: entry.hash,
                abi_bytes,
                layout_bytes,
                elf_bytes,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(BpaBundle {
        format_version: view.header.version,
        hash: Sha256::digest(bytes).into(),
        dependencies: view.dependencies,
        local_types: view
            .local_types
            .into_iter()
            .map(|declaration| BpaTypeDeclaration {
                owner_unit_index: declaration.owner_unit_index,
                kind: declaration.kind.into(),
                logical_module_name: declaration.logic_module_name,
                datatype_name: declaration.datatype_name,
            })
            .collect(),
        members,
    })
}
