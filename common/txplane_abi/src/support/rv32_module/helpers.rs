//! Conditional helper summaries. These borrow the exact selected image and
//! cannot be constructed from a declared stack number or guest target list.
//! Runtime installation must still bind the image, disjoint ABI layout and
//! canonical dispatcher; this is not a self-authorizing admission token.
use super::*;
use crate::suite::stable_v1::{
    hcall::HCALL_EFFECT_OBSERVE,
    hook::{
        SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
        SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2, SECURITY_HELPER_REF_LEN_OFFSET_V2,
        SECURITY_HELPER_REF_READ_OFFSET_V2,
    },
    layout::KERNEL_BASE,
};

pub struct ConditionalHelperProof<'a> {
    image: ModuleInput<'a>,
    writable: &'a [KernelWritableRegion],
    summary: HelperSummary,
}

/// Prove the entire helper set against the same borrowed image. Independent proofs cannot be merged. Installation
/// must still bind the kernel, host and ABI identities.
///
/// ```
/// use txplane_abi::support::rv32_module::ConditionalHelperSet;
/// fn count(set: &ConditionalHelperSet<'_>) -> usize { set.entries().count() }
/// ```
///
/// ```compile_fail,E0451
/// use txplane_abi::support::rv32_module::{ConditionalHelperSet, ConditionalHelperProof};
/// fn mix<'a>(a: ConditionalHelperProof<'a>, b: ConditionalHelperProof<'a>) -> ConditionalHelperSet<'a> {
///     ConditionalHelperSet { proofs: vec![a, b] }
/// }
/// ```
pub struct ConditionalHelperSet<'a> {
    proofs: Vec<ConditionalHelperProof<'a>>,
}

/// At most four canonical entries. Each closure retains its independent resource limit and caller analysis shares
/// one total budget. All borrow the same immutable RX/R/RW layout, avoiding image comparison or rehashing.
pub fn prove_security_helpers<'a>(
    image: ModuleInput<'a>,
    writable: &'a [KernelWritableRegion],
    entries: &[u32],
    host: KernelHostProfile,
) -> Result<ConditionalHelperSet<'a>, ModuleError> {
    if entries.is_empty() || entries.len() > 4 {
        return Err(ModuleError::Limit);
    }
    let mut unique = BTreeSet::new();
    for &entry in entries {
        if !unique.insert(entry) {
            return Err(ModuleError::Layout);
        }
        if !matches!(
            entry.checked_sub(KERNEL_BASE),
            Some(
                SECURITY_HELPER_REF_LEN_OFFSET_V2
                    | SECURITY_HELPER_REF_READ_OFFSET_V2
                    | SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2
                    | SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2
            )
        ) {
            return Err(ModuleError::Target {
                pc: entry,
                target: entry,
            });
        }
    }
    let proofs = unique
        .into_iter()
        .map(|entry| prove_security_helper(image, writable, entry, host))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ConditionalHelperSet { proofs })
}

impl ConditionalHelperSet<'_> {
    pub fn entries(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.proofs
            .iter()
            .map(|proof| (proof.entry(), proof.peak_stack()))
    }

    pub fn analyze_caller_with_entry_contracts(
        &self,
        input: ModuleInput<'_>,
        contracts: &[EntryContract<'_>],
    ) -> Result<ModuleAnalysis, ModuleError> {
        let summaries: Vec<_> = self
            .proofs
            .iter()
            .map(|proof| proof.summary.clone())
            .collect();
        self.proofs[0].analyze_caller_with_summaries(input, contracts, &summaries)
    }
}

/// Prove the real selected helper's complete reachable closure. ABI constants
/// supply output capabilities, never implementation addresses beyond the
/// canonical trampoline, target lists, or a guessed stack peak.
pub fn prove_security_helper<'a>(
    image: ModuleInput<'a>,
    writable: &'a [KernelWritableRegion],
    entry: u32,
    host: KernelHostProfile,
) -> Result<ConditionalHelperProof<'a>, ModuleError> {
    if host != KernelHostProfile::StableV1Production {
        return Err(ModuleError::UnsupportedEcall { pc: entry });
    }
    let (output, bytes, capacity) = match entry.checked_sub(KERNEL_BASE) {
        Some(SECURITY_HELPER_REF_LEN_OFFSET_V2) => (12, 4, None),
        Some(SECURITY_HELPER_REF_READ_OFFSET_V2) => (13, 16, None),
        Some(SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2) => (12, 32, None),
        Some(SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2) => (
            10,
            crate::suite::stable_v1::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8),
            Some(11),
        ),
        _ => {
            return Err(ModuleError::Target {
                pc: entry,
                target: entry,
            });
        }
    };
    let regions = [EntryRegion {
        register: output as u8,
        bytes: if capacity.is_some() { 0 } else { bytes },
        writable: true,
    }];
    let lengths: Vec<_> = capacity
        .into_iter()
        .map(|register| EntryLength {
            register: register as u8,
            region: 0,
        })
        .collect();
    let entries = [entry];
    let analysis = analyze_kernel_closure(
        ModuleInput {
            entries: &entries,
            ..image
        },
        writable,
        Some(EntryContract {
            entry,
            regions: &regions,
            host_hcalls: &[HCALL_EFFECT_OBSERVE],
            lengths: &lengths,
            stable_v1_host: true,
            function_user_buffers: false,
            constants: &[],
        }),
        host,
    )?
    .analysis;
    let peak = analysis
        .functions
        .iter()
        .find(|f| f.entry == entry)
        .ok_or(ModuleError::Layout)?
        .peak_stack;
    Ok(ConditionalHelperProof {
        image,
        writable,
        summary: HelperSummary {
            entry,
            output,
            bytes,
            capacity,
            peak,
            hcalls: analysis.required_hcalls,
        },
    })
}

impl ConditionalHelperProof<'_> {
    pub fn entry(&self) -> u32 {
        self.summary.entry
    }
    pub fn peak_stack(&self) -> u32 {
        self.summary.peak
    }

    /// Analyze one member with this actual helper summary, preserving the
    /// member-local direct-edge domain. The borrowed source cannot be mutated
    /// or replaced while this proof is live. Installation identity and physical
    /// disjointness of entry buffers / module stack remain adapter obligations.
    pub fn analyze_caller(
        &self,
        input: ModuleInput<'_>,
        contract: Option<EntryContract<'_>>,
    ) -> Result<ModuleAnalysis, ModuleError> {
        self.analyze_caller_with_entry_contracts(input, contract.as_slice())
    }

    /// Entries share the selected helper but keep their own entry assumptions and leaf summaries. Installation must
    /// authenticate the actual exports and kernel/host identities.
    pub fn analyze_caller_with_entry_contracts(
        &self,
        input: ModuleInput<'_>,
        contracts: &[EntryContract<'_>],
    ) -> Result<ModuleAnalysis, ModuleError> {
        self.analyze_caller_with_summaries(input, contracts, core::slice::from_ref(&self.summary))
    }

    fn analyze_caller_with_summaries(
        &self,
        input: ModuleInput<'_>,
        contracts: &[EntryContract<'_>],
        summaries: &[HelperSummary],
    ) -> Result<ModuleAnalysis, ModuleError> {
        if input.executable.len() > rv32_verify::MAX_EXECUTABLE_REGIONS
            || input.readonly.len() > rv32_verify::MAX_EXECUTABLE_REGIONS
        {
            return Err(ModuleError::Limit);
        }
        let kernel_spans: Vec<_> = self
            .image
            .executable
            .iter()
            .map(|r| (r.address, r.memory_size))
            .chain(
                self.image
                    .readonly
                    .iter()
                    .map(|r| (r.address, r.bytes.len() as u32)),
            )
            .chain(self.writable.iter().map(|r| (r.address, r.memory_size)))
            .collect();
        for (start, size) in input
            .executable
            .iter()
            .map(|r| (r.address, r.memory_size))
            .chain(
                input
                    .readonly
                    .iter()
                    .map(|r| (r.address, r.bytes.len() as u32)),
            )
        {
            let end = start.checked_add(size).ok_or(ModuleError::Layout)?;
            if kernel_spans
                .iter()
                .any(|(other, size)| start < other.saturating_add(*size) && *other < end)
            {
                return Err(ModuleError::Layout);
            }
        }
        analyze_image(
            input,
            contracts,
            None,
            KernelHostProfile::Unbound,
            summaries,
        )
    }
}
