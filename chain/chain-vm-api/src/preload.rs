//! Transaction-owned preparation lease. These are host types, not a wire ABI.
use std::sync::Arc;
pub type PreparedObjectPages = Arc<[Arc<[u8; 4096]>]>;

/// Stable ledger identity. Transaction handles never participate in this key.
#[derive(Clone, Hash, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct ObjectBackingKey {
    pub canonical_identity: Vec<u8>,
    pub version: u64,
    pub type_id: u32,
    pub layout_ref: u32,
    pub codec_version: u32,
}

#[derive(Debug)]
pub enum PreparedObjectBacking {
    Shared(Arc<[u8]>),
    /// Eager private copy; never publish it to a committed-material cache.
    Private(Vec<u8>),
}

impl PreparedObjectBacking {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Private(bytes) => bytes,
        }
    }
}

#[derive(Debug)]
pub struct PreparedObjectInput {
    pub key: ObjectBackingKey,
    /// Zero-based ObjectTable index, distinct from persistent ObjectId.
    pub object_id: u32,
    pub host_object_handle: u32,
    pub backing: PreparedObjectBacking,
    /// Canonical immutable pages. Writable execution must clone, never mutate them.
    pub canonical_pages: PreparedObjectPages,
}

/// The backend consumes this lease into a fresh transaction session and holds
/// it through effect reads and cleanup. It must not silently ignore this input.
#[derive(Debug)]
pub struct PreparedExecutionMaterials {
    pub transaction_id: u64,
    pub abi_suite_id: u32,
    pub objects: Vec<PreparedObjectInput>,
    pub domains: Vec<PreparedDomainInput>,
}

/// No transaction handles, views, slots, grants, frames or gas are cached here.
/// Relocations/entry tables remain in the validated slot-independent TXMI bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedDomainTemplate {
    pub domain_load_key: [u8; 32],
    pub domain_binding_id: u64,
    pub members: Vec<chain_types::abi::DomainLoadMember>,
    pub links: Vec<chain_types::abi::LinkBindingV1>,
    pub load_member_set: Vec<u32>,
    pub link_span: u32,
    pub domain_span: u32,
    pub member_images: Vec<(u32, Arc<[u8]>)>,
}

#[derive(Debug)]
pub struct PreparedDomainInput {
    pub domain_id: u32,
    pub domain_load_handle: u32,
    pub template: Arc<PreparedDomainTemplate>,
    /// Prepare backing for this domain only. Kernel still owns actual activation.
    pub prepare_initial_staging: bool,
}
