//! Tested compositions of independently versioned protocol families.

/// Build-time identity of one reviewed family-version composition.
///
/// This is release metadata, not a guest wire record. A future runtime negotiation
/// record must be introduced as its own versioned protocol instead of changing this
/// structure into an implicit wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiSuiteDescriptor {
    pub suite_id: u32,
    pub abi_image: u16,
    /// `0` means the persistent artifact family is not part of the suite.
    pub artifact: u16,
    pub buffer: u16,
    pub call_id: u16,
    pub core: u16,
    pub compute: u16,
    pub context: u16,
    pub contract_table: u16,
    pub domain: u16,
    /// `0` means this optional family is not part of the suite.
    pub domain_table: u16,
    pub domain_image: u16,
    pub effect: u16,
    pub entry: u16,
    pub entry_abi: u16,
    pub envelope: u16,
    /// `0` means this optional family is not part of the suite.
    pub execution_profile: u16,
    pub frame_history: u16,
    pub hcall: u16,
    pub hrac: u16,
    /// `0` means this optional family is not part of the suite.
    pub hook: u16,
    pub kcall: u16,
    /// `0` means the chain configuration family is not part of the suite.
    pub kernel_config: u16,
    /// `0` means this optional family is not part of the suite.
    pub kernel_module: u16,
    pub layout: u16,
    pub ledger: u16,
    pub memory: u16,
    /// `0` means this optional family is not part of the suite.
    pub policy_hook: u16,
    pub pool: u16,
    pub resource_ledger: u16,
    pub saved_context: u16,
    /// `0` means this optional family is not part of the suite.
    pub service_cap: u16,
    pub settle: u16,
    pub slot: u16,
    pub slot_user_views: u16,
    pub status: u16,
    pub term: u16,
    pub trap: u16,
    /// `0` means this optional family is not part of the suite.
    pub trust_group: u16,
    pub view: u16,
}

/// The only runtime suite. Candidate status precedes the formal freeze.
pub use crate::protocol::stable_v1;
pub const CURRENT_SUITE_ID: u32 = stable_v1::SUITE_ID;
