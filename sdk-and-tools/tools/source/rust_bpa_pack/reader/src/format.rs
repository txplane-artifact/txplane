use std::path::PathBuf;

use anyhow::{bail, Result};

pub(crate) const BPA_MAGIC: [u8; 4] = *b"BPA\0";
pub(crate) const BPA_VERSION_V1: u32 = 1;
pub(crate) const BPA_VERSION_V2: u32 = 2;
pub(crate) const BPA_VERSION: u32 = BPA_VERSION_V1;
pub(crate) const FILE_HEADER_SIZE: u32 = 40;
pub(crate) const MODULE_PAYLOAD_HEADER_SIZE: u32 = 20;

pub(crate) const MODULE_PAYLOAD_LAYOUT_REF: u16 = 1 << 0;
pub(crate) const MODULE_PAYLOAD_ELF_REF: u16 = 1 << 1;

pub(crate) const ASSET_KIND_LAYOUT: u8 = 1;
pub(crate) const ASSET_KIND_ELF: u8 = 2;

pub(crate) type ObjectId = [u8; 32];
pub(crate) type Hash256 = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DatatypeKind {
    Struct = 0,
    Enum = 1,
}

impl DatatypeKind {
    pub(crate) fn to_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_u8(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Struct),
            1 => Ok(Self::Enum),
            _ => bail!("unknown DatatypeKind value {value}"),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Struct => "struct",
            Self::Enum => "enum",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbiEncoding {
    JsonUtf8 = 1,
}

impl AbiEncoding {
    pub(crate) fn to_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::JsonUtf8),
            _ => bail!("unknown AbiEncoding value {value}"),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::JsonUtf8 => "json",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LayoutEncoding {
    MsgpackZlib = 1,
}

impl LayoutEncoding {
    pub(crate) fn to_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MsgpackZlib),
            _ => bail!("unknown LayoutEncoding value {value}"),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MsgpackZlib => "msgpack+zlib",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FileHeaderV1 {
    pub(crate) magic: [u8; 4],
    pub(crate) version: u32,
    pub(crate) header_size: u32,
    pub(crate) dependency_count: u32,
    pub(crate) type_count: u32,
    pub(crate) module_count: u32,
    pub(crate) dependency_offset: u32,
    pub(crate) type_offset: u32,
    pub(crate) directory_offset: u32,
    pub(crate) module_data_offset: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TypeDeclaration {
    pub(crate) owner_unit_index: u32,
    pub(crate) kind: DatatypeKind,
    pub(crate) logic_module_name: String,
    pub(crate) datatype_name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ModuleEntry {
    pub(crate) unit_index: u32,
    /// Cargo `package.name` for this BPA member (directory / crate), not the on-chain module id string.
    pub(crate) module_name: String,
    pub(crate) offset: u32,
    pub(crate) size: u32,
    pub(crate) hash: Hash256,
}

#[derive(Debug, Clone)]
pub(crate) struct ModulePayloadHeader {
    pub(crate) unit_index: u32,
    pub(crate) abi_encoding: AbiEncoding,
    pub(crate) layout_encoding: LayoutEncoding,
    pub(crate) flags: u16,
    pub(crate) abi_len: u32,
    pub(crate) layout_len: u32,
    pub(crate) elf_len: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ModuleSource {
    pub(crate) cargo_toml: PathBuf,
    pub(crate) package_name: String,
    pub(crate) abi_path: PathBuf,
    pub(crate) layout_yaml_path: PathBuf,
    pub(crate) elf_path: PathBuf,
    /// ABI/SDK dependency digest recorded beside this member's final `.so`.
    pub(crate) depend_compile_id: String,
    /// One immutable snapshot shared by fingerprinting, validation and assembly.
    pub(crate) cargo: toml::Value,
    pub(crate) abi_bytes: Vec<u8>,
    pub(crate) layout_yaml_bytes: Vec<u8>,
    pub(crate) elf_bytes: Vec<u8>,
    pub(crate) input_digest: Hash256,
}

#[derive(Debug, Clone)]
pub(crate) struct ModuleBuildInput {
    pub(crate) unit_index: u32,
    pub(crate) module_name: String,
    pub(crate) immediate_dependencies: Vec<ObjectId>,
    pub(crate) local_types: Vec<TypeDeclaration>,
    pub(crate) abi_encoding: AbiEncoding,
    pub(crate) abi_bytes: Vec<u8>,
    pub(crate) layout_encoding: LayoutEncoding,
    pub(crate) layout_bytes: Vec<u8>,
    pub(crate) elf_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct BuiltModuleBlob {
    pub(crate) entry: ModuleEntry,
    pub(crate) blob_bytes: Vec<u8>,
    /// Logical module name decoded from this member's `package.abi`. Not stored in the file on disk.
    pub(crate) logic_module_name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct BundleView {
    pub(crate) header: FileHeaderV1,
    pub(crate) dependencies: Vec<ObjectId>,
    pub(crate) local_types: Vec<TypeDeclaration>,
    pub(crate) modules: Vec<ModuleEntry>,
}
