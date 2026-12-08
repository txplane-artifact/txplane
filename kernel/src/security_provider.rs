//! Admitted provider dispatch. Builtin identities resolve once against this
//! KernelRelease's typed registry; they never fabricate a loaded-module row.
use kernel_abi::wire::hook::{borrowed::*, provider::*};

use crate::policy::module::{SecurityModuleError as Error, TypedSecurityDecision as Decision};

macro_rules! registry {
    ($(#[cfg($condition:meta)] $variant:ident = ($module:expr,$mask:expr,$position:expr,$handler:path)),* $(,)?) => {
        #[derive(Clone,Copy)]
        pub(crate) enum Builtin { $(#[cfg($condition)] $variant,)* }
        #[used]
        #[gkostd::link_section(".txplane.builtin_security_exports")]
        static EXPORTS: [BuiltinSecurityExportV1; 0 $(+ cfg!($condition) as usize)*] = [
            $(#[cfg($condition)] BuiltinSecurityExportV1 {
            version:1,row_size:64,module_id:$module,rule_contract_version:1,hook_mask:1,
            fact_mask: $mask, config_schema_version: 1,
            config_min_bytes:if $module==91 {8}else{0},config_max_bytes:if $module==91 {8}else{0},
            error_code_first:0,error_code_count:1,contract_selectable:1,
            semantic_position:$position,reserved:[0;3],
        },)*];
        #[used]
        #[gkostd::link_section(".txplane.builtin_security_errors")]
        static ERRORS: [u32; ((0 $(+ cfg!($condition) as usize)*) != 0) as usize] =
            [77; ((0 $(+ cfg!($condition) as usize)*) != 0) as usize];
        fn resolve(module: u32) -> Option<Builtin> {
            match module { $(#[cfg($condition)] $module => Some(Builtin::$variant),)* _ => None }
        }
        fn execute(builtin:Builtin, header:BorrowedHookHeaderV4, facts:CallFactsV4)->Result<Decision,Error> {
            match builtin { $(#[cfg($condition)] Builtin::$variant=>$handler(header,facts),)* }
        }
    }
}
registry! {
    #[cfg(feature="e07-nr-builtin")] NoReentry=(91,FACT_ANCESTORS,SEMANTIC_KERNEL_BUILTIN,no_reentry),
    #[cfg(any(feature="e07-host",feature="e07-nr-host"))]
    HostNoReentry = (91,FACT_ANCESTORS,
        SEMANTIC_HOST_REFERENCE,host_no_reentry),
    #[cfg(feature="e07-gs-builtin")] GrantShape=(93,FACT_PROPOSED_GRANTS,SEMANTIC_KERNEL_BUILTIN,grant_shape),
    #[cfg(any(feature="e07-host",feature="e07-gs-host"))]
    HostGrantShape = (93,FACT_PROPOSED_GRANTS,
        SEMANTIC_HOST_REFERENCE,host_grant_shape),
    #[cfg(feature="e07-synth-builtin")] Synthetic=(94,FACT_ARGUMENTS,SEMANTIC_KERNEL_BUILTIN,synthetic),
    #[cfg(feature="e07-synth-host")] HostSynthetic=(94,FACT_ARGUMENTS,SEMANTIC_HOST_REFERENCE,host_synthetic),
    #[cfg(feature="e07-mixed-builtin")]
    Mixed = (95,FACT_ARGUMENTS|FACT_ANCESTORS|FACT_PROPOSED_GRANTS|FACT_OBJECT_BODIES,
        SEMANTIC_KERNEL_BUILTIN,crate::e07_mixed::builtin),
    #[cfg(feature="e07-mixed-host")]
    HostMixed = (95,FACT_ARGUMENTS|FACT_ANCESTORS|FACT_PROPOSED_GRANTS|FACT_OBJECT_BODIES,
        SEMANTIC_HOST_REFERENCE,crate::e07_mixed::host),
}

/// Bound handles contain no addresses supplied by governance/USER. Admission
/// validates every export property before installing the typed alternative.
#[derive(Clone, Copy)]
enum Target {
    Empty,
    Builtin(Builtin),
    Module(kernel_abi::kernel_module::LoadedKernelModuleEntryL2),
}
const MAX: usize = kernel_abi::kernel_module::LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES;
#[derive(Clone, Copy)]
struct CachedProvider {
    target: Target,
    module_id: u32,
    fact_mask: u32,
}
const EMPTY_PROVIDER: CachedProvider = CachedProvider {
    target: Target::Empty,
    module_id: u32::MAX,
    fact_mask: 0,
};
#[derive(Clone, Copy)]
struct ProviderCache {
    rows: [CachedProvider; MAX],
    count: u32,
}
static TARGETS: gkostd::cell::SingleHartCell<ProviderCache> = gkostd::cell::SingleHartCell::new(ProviderCache {
    rows: [EMPTY_PROVIDER; MAX],
    count: 0,
});

pub(crate) fn admit(blob: &[u8], profile: kernel_abi::wire::execution_profile::ExecutionProfileV5) -> bool {
    if !profile.has_security_providers() {
        return true;
    }
    // Publish no cache rows while admission is incomplete. Old unreachable
    // metadata has no invocation data; only actual new rows are overwritten.
    TARGETS.with_mut(|cache| cache.count = 0);
    if profile.security_provider_table().count as usize > MAX {
        return false;
    }
    for i in 0..profile.security_provider_table().count {
        let Some(provider) = profile.security_provider(blob, i + 1) else {
            return false;
        };
        let target = match provider.provider_kind {
            KERNEL_BUILTIN => {
                let Some(export) = EXPORTS.iter().find(|e| e.module_id == provider.module_id) else {
                    return false;
                };
                if !export_matches_provider(*export, provider) {
                    return false;
                }
                for config in provider.config_first..provider.config_first + provider.config_count {
                    let offset = profile.module_config_table.offset as usize
                        + config as usize * profile.module_config_table.entry_size as usize;
                    let Some(row) = blob.get(offset..offset + 8) else {
                        return false;
                    };
                    let length = u32::from_le_bytes(row[4..8].try_into().unwrap());
                    if length < export.config_min_bytes || length > export.config_max_bytes {
                        return false;
                    }
                }
                let Some(builtin) = resolve(provider.module_id) else {
                    return false;
                };
                Target::Builtin(builtin)
            }
            SECURITY_MODULE => {
                // Match the already verified loaded directory by semantic ID;
                // the Profile descriptor is independently verified at bind.
                let Some(entry) = crate::policy::module::lookup_v4_security_entry(provider.module_id) else {
                    return false;
                };
                if entry.abi_version != SECURITY_HOOK_ABI_V4 {
                    return false;
                }
                Target::Module(entry)
            }
            _ => return false,
        };
        TARGETS.with_mut(|cache| {
            cache.rows[i as usize] = CachedProvider {
                target,
                module_id: provider.module_id,
                fact_mask: provider.fact_mask,
            }
        });
    }
    TARGETS.with_mut(|cache| cache.count = profile.security_provider_table().count);
    true
}
pub(crate) fn invoke(index: u32, pointer: u32) -> Result<Decision, Error> {
    let _stage = gkostd::measurement::StageGuard::<3>::enter();
    let header = crate::borrowed_dispatch::header(pointer).ok_or(Error::BadReference)?;
    let target = TARGETS
        .with(|cache| {
            if index >= cache.count {
                return None;
            }
            let row = &cache.rows[index as usize];
            // select already validated geometry. Every execution position must
            // receive this admitted provider's required facts before dispatch.
            (header.fact_mask & row.fact_mask == row.fact_mask).then(|| row.target)
        })
        .ok_or(Error::BadReference)?;
    match target {
        Target::Builtin(builtin) => {
            let facts = crate::borrowed_dispatch::call(pointer).ok_or(Error::BadReference)?;
            let result = execute(builtin, header, facts)?;
            // Identical output/error validation to independent SECURITY modules.
            crate::policy::module::validate_provider_decision(result)
        }
        Target::Module(entry) => crate::policy::module::invoke_v4_security_entry(entry, pointer),
        Target::Empty => Err(Error::BadReference),
    }
}
#[cfg(any(
    feature = "e07-nr-builtin",
    feature = "e07-gs-builtin",
    feature = "e07-synth-builtin"
))]
fn decision(allow: bool) -> Decision {
    if allow { Decision::Allow } else { Decision::Deny(77) }
}
#[cfg(feature = "e07-nr-builtin")]
mod nr {
    include!("../../experiments/workloads/w-security-placement-v1/rule.rs");
    pub(super) fn check(target: u32, ancestors: impl Iterator<Item = u32>) -> bool {
        allows(target, ancestors)
    }
}
#[cfg(feature = "e07-gs-builtin")]
mod gs {
    include!("../../experiments/workloads/w-grant-shape-v1/rule.rs");
    pub(super) fn check(entry: u32, n: u32, rows: impl FnMut(u32) -> Option<[u32; 9]>) -> bool {
        gs_allows(entry, n, rows)
    }
}
#[cfg(feature = "e07-synth-builtin")]
mod synth {
    include!("../../experiments/workloads/w-synthetic-guard-v1/rule.rs");
}
#[cfg(feature = "e07-nr-builtin")]
fn no_reentry(_: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    Ok(decision(gkostd::measurement::StageGuard::<5>::measure(|| {
        nr::check(
            f.callee_contract_handle,
            (0..f.ancestors.count).map(|i| gkostd::mm::guest::read_u32(f.ancestors.guest_va + i * 16 + 8)),
        )
    })))
}
#[cfg(feature = "e07-gs-builtin")]
fn grant_shape(_: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    Ok(decision(gkostd::measurement::StageGuard::<5>::measure(|| {
        gs::check(f.entry_id, f.proposed_grants.count, |i| {
            let mut row = [0; 9];
            for (j, word) in row.iter_mut().enumerate() {
                *word = gkostd::mm::guest::read_u32(f.proposed_grants.guest_va + i * 36 + j as u32 * 4)
            }
            Some(row)
        })
    })))
}
#[cfg(any(feature = "e07-synth-builtin", feature = "e07-synth-host"))]
fn synthetic_suffix(f: CallFactsV4) -> Result<ByteSpanV4, Error> {
    let args = f.arguments;
    if args.object_ranges.count != 1
        || args.raw.byte_len < 24
        || gkostd::mm::guest::read_u32(args.object_ranges.guest_va) != 0
        || gkostd::mm::guest::read_u32(args.object_ranges.guest_va + 4) != 24
    {
        return Err(Error::BadReference);
    }
    Ok(ByteSpanV4 {
        guest_va: args.raw.guest_va.checked_add(24).ok_or(Error::BadReference)?,
        byte_len: args.raw.byte_len - 24,
    })
}
#[cfg(feature = "e07-synth-builtin")]
fn synthetic(_: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    let span = synthetic_suffix(f)?;
    gkostd::mm::guest::with_synchronous_read_only_bytes(span.guest_va, span.byte_len, |bytes| {
        decision(gkostd::measurement::StageGuard::<5>::measure(|| {
            synth::synthetic_guard(bytes)
        }))
    })
    .ok_or(Error::BadReference)
}
#[cfg(any(
    feature = "e07-host",
    feature = "e07-nr-host",
    feature = "e07-gs-host",
    feature = "e07-synth-host"
))]
fn host_result(raw: (u32, u32)) -> Result<Decision, Error> {
    match raw {
        (0, 0) => Ok(Decision::Allow),
        (1, 77) => Ok(Decision::Deny(77)),
        _ => Err(Error::BadReturn),
    }
}
#[cfg(any(feature = "e07-host", feature = "e07-nr-host"))]
fn host_no_reentry(_: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    let request = gkostd::cell::PinnedBuffer::new([0u8; 268]);
    if f.ancestors.count > 64 {
        return Err(Error::BadReference);
    }
    {
        let _stage = gkostd::measurement::StageGuard::<7>::enter();
        request.with_mut(|b| {
            for (i, v) in [1, f.callee_contract_handle, f.ancestors.count].into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
            }
            for i in 0..f.ancestors.count {
                b[12 + i as usize * 4..16 + i as usize * 4]
                    .copy_from_slice(&gkostd::mm::guest::read_u32(f.ancestors.guest_va + i * 16 + 8).to_le_bytes())
            }
        });
    }
    let _stage = gkostd::measurement::StageGuard::<8>::enter();
    host_result(gkostd::hcall::invoke_input(
        gkostd::hcall::Operation::E07_NO_REENTRY,
        &request,
        12 + f.ancestors.count * 4,
    ))
}
#[cfg(any(feature = "e07-host", feature = "e07-gs-host"))]
fn host_grant_shape(h: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    static REQUEST: gkostd::cell::PinnedBuffer<[u8; 16 + 64 * 36]> = gkostd::cell::PinnedBuffer::new([0; 16 + 64 * 36]);
    if f.proposed_grants.count > 64 {
        return Err(Error::BadReference);
    }
    {
        let _stage = gkostd::measurement::StageGuard::<7>::enter();
        REQUEST
            .with_mut(|b| {
                for (i, v) in [2, f.entry_id, f.proposed_grants.count, h.current_frame_id]
                    .into_iter()
                    .enumerate()
                {
                    b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
                }
                gkostd::mm::guest::copy_in(
                    f.proposed_grants.guest_va,
                    &mut b[16..16 + f.proposed_grants.count as usize * 36],
                )
            })
            .map_err(|_| Error::BadReference)?;
    }
    let _stage = gkostd::measurement::StageGuard::<8>::enter();
    host_result(gkostd::hcall::invoke_input(
        gkostd::hcall::Operation::E07_GRANT_SHAPE,
        &REQUEST,
        16 + f.proposed_grants.count * 36,
    ))
}
#[cfg(feature = "e07-synth-host")]
fn host_synthetic(_: BorrowedHookHeaderV4, f: CallFactsV4) -> Result<Decision, Error> {
    let span = synthetic_suffix(f)?;
    let _stage = gkostd::measurement::StageGuard::<8>::enter();
    gkostd::mm::guest::with_synchronous_read_only_bytes(span.guest_va, span.byte_len, |bytes| {
        host_result(gkostd::hcall::invoke_borrowed_input(
            gkostd::hcall::Operation::E07_SYNTHETIC,
            bytes,
        ))
    })
    .ok_or(Error::BadReference)?
}

pub(crate) fn admit_entry_binding(module: u32, hooks: u32, config_bytes: u32) -> bool {
    let Some((_, provider)) = crate::execution_profile::security_provider(module) else {
        return false;
    };
    if provider.contract_selectable != 1 || hooks & !provider.hook_mask != 0 {
        return false;
    }
    if provider.provider_kind == KERNEL_BUILTIN {
        let Some(export) = EXPORTS.iter().find(|e| e.module_id == module) else {
            return false;
        };
        if config_bytes < export.config_min_bytes || config_bytes > export.config_max_bytes {
            return false;
        }
    }
    true
}

/// Capability belongs to these KernelRelease bytes even when no builtin is
/// compiled or activated. Old releases lacking the section retain family 1.8.
#[used]
#[gkostd::link_section(".txplane.security_abi")]
static BORROWED_ABI_CAPABILITY: [u32; 2] = [4, (1 << 16) | 9];

fn export_matches_provider(export: BuiltinSecurityExportV1, provider: SecurityProviderV1) -> bool {
    export.valid_shape()
        && provider.valid_shape()
        && provider.provider_kind == KERNEL_BUILTIN
        && provider.module_id == export.module_id
        && provider.rule_contract_version == export.rule_contract_version
        && provider.fact_mask == export.fact_mask
        && provider.hook_mask == export.hook_mask
        && provider.config_schema_version == export.config_schema_version
        && provider.semantic_position == export.semantic_position
        && provider.contract_selectable <= export.contract_selectable
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_resolution_rejects_changed_identity_contract_and_execution_position() {
        let export = BuiltinSecurityExportV1 {
            version: 1,
            row_size: 64,
            module_id: 91,
            rule_contract_version: 1,
            hook_mask: 1,
            fact_mask: FACT_ANCESTORS,
            config_schema_version: 1,
            config_min_bytes: 8,
            config_max_bytes: 8,
            error_code_first: 0,
            error_code_count: 1,
            contract_selectable: 1,
            semantic_position: SEMANTIC_KERNEL_BUILTIN,
            reserved: [0; 3],
        };
        let provider = SecurityProviderV1 {
            version: 1,
            row_size: 64,
            module_id: 91,
            provider_kind: KERNEL_BUILTIN,
            module_descriptor_ref: 0,
            abi_version: 4,
            hook_mask: 1,
            fact_mask: FACT_ANCESTORS,
            rule_contract_version: 1,
            contract_selectable: 1,
            config_first: 0,
            config_count: 1,
            config_schema_version: 1,
            semantic_position: SEMANTIC_KERNEL_BUILTIN,
            reserved: [0; 2],
        };
        assert!(export_matches_provider(export, provider));
        for bad in [
            SecurityProviderV1 {
                module_id: 93,
                ..provider
            },
            SecurityProviderV1 {
                rule_contract_version: 2,
                ..provider
            },
            SecurityProviderV1 {
                abi_version: 3,
                ..provider
            },
            SecurityProviderV1 {
                fact_mask: FACT_ARGUMENTS,
                ..provider
            },
            SecurityProviderV1 {
                hook_mask: 5,
                ..provider
            },
            SecurityProviderV1 {
                config_schema_version: 2,
                ..provider
            },
            SecurityProviderV1 {
                semantic_position: SEMANTIC_HOST_REFERENCE,
                ..provider
            },
            SecurityProviderV1 {
                module_descriptor_ref: 1,
                ..provider
            },
            SecurityProviderV1 {
                contract_selectable: 2,
                ..provider
            },
        ] {
            assert!(!export_matches_provider(export, bad));
        }
        assert!(!export_matches_provider(
            BuiltinSecurityExportV1 {
                contract_selectable: 0,
                ..export
            },
            provider
        ));
        assert!(export_matches_provider(
            export,
            SecurityProviderV1 {
                contract_selectable: 0,
                ..provider
            }
        ));
    }
}

/// Installed from the admitted immutable Profile, never a request-provided mask.
pub(crate) fn fact_mask(index: u32) -> Option<u32> {
    TARGETS.with(|cache| (index < cache.count).then(|| cache.rows[index as usize].fact_mask))
}
pub(crate) fn provider_index(module: u32) -> Option<u32> {
    TARGETS.with(|cache| {
        let mut lo = 0;
        let mut hi = cache.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let id = cache.rows[mid as usize].module_id;
            if id < module {
                lo = mid + 1
            } else if id > module {
                hi = mid
            } else {
                return Some(mid);
            }
        }
        None
    })
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    #[test]
    fn cached_rows_are_bounded_and_failed_readmission_unpublishes_old_rows() {
        let saved = TARGETS.with(|cache| *cache);
        TARGETS.with_mut(|cache| {
            for (i, row) in cache.rows.iter_mut().enumerate() {
                *row = CachedProvider {
                    target: Target::Empty,
                    module_id: 20 + i as u32,
                    fact_mask: FACT_ANCESTORS,
                };
            }
            cache.count = MAX as u32;
        });
        assert_eq!(fact_mask(MAX as u32 - 1), Some(FACT_ANCESTORS));
        assert_eq!(fact_mask(MAX as u32), None);
        assert_eq!(fact_mask(u32::MAX), None);
        assert_eq!(provider_index(20), Some(0));
        assert_eq!(provider_index(19 + MAX as u32), Some(MAX as u32 - 1));
        assert_eq!(provider_index(0), None);
        assert_eq!(provider_index(u32::MAX), None);
        let mut profile = kernel_abi::wire::execution_profile::ExecutionProfileV5::empty(300);
        profile.magic = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_MAGIC;
        profile.version = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_VERSION;
        profile.reserved[1] = MAX as u32 + 1;
        assert!(!admit(&[], profile));
        assert_eq!(fact_mask(0), None);
        assert_eq!(provider_index(20), None);
        // A smaller next profile must not expose rows from the old larger one.
        profile.reserved[1] = 0;
        assert!(admit(&[], profile));
        assert_eq!(provider_index(20), None);
        TARGETS.with_mut(|cache| *cache = saved);
    }
}

// Build with e07-nr-builtin and --test-threads=1. No RV32 pointer is dereferenced:
// both control and corrupt descriptors contain a present-but-empty ancestor list.
#[cfg(all(test, feature = "e07-nr-builtin"))]
mod required_fact_invocation_tests {
    use super::*;
    #[test]
    fn provider_invocation_rejects_missing_required_facts_before_builtin() {
        struct RestoreCache(ProviderCache);
        impl Drop for RestoreCache {
            fn drop(&mut self) {
                TARGETS.with_mut(|cache| *cache = self.0);
            }
        }
        let _restore_cache = RestoreCache(TARGETS.with(|cache| *cache));
        crate::borrowed_dispatch::with_saved_descriptor_for_test(|| {
            TARGETS.with_mut(|cache| {
                cache.count = 1;
                cache.rows[0] = CachedProvider {
                    target: Target::Builtin(resolve(91).expect("NR export compiled")),
                    module_id: 91,
                    fact_mask: FACT_ANCESTORS,
                };
            });
            let facts = CallFactsV4 {
                callee_contract_handle: 1,
                ancestors: RecordSpanV4 {
                    guest_va: 0,
                    count: 0,
                    stride: 16,
                    record_version: 1,
                },
                ..Default::default()
            };
            let pointer = crate::borrowed_dispatch::publish(1, 0, FACT_ANCESTORS, &facts.to_le_bytes())
                .expect("valid borrowed producer geometry");
            let control = invoke(0, pointer);
            let pointer = crate::borrowed_dispatch::publish(1, 0, 0, &facts.to_le_bytes())
                .expect("a missing required bit still has valid structural geometry");
            let header = crate::borrowed_dispatch::header(pointer).unwrap();
            assert!(header.valid_geometry());
            assert!(!header.supplies(FACT_ANCESTORS));
            let missing = invoke(0, pointer);
            assert_eq!(control, Ok(Decision::Allow));
            // Valid geometry alone cannot satisfy a provider's declared facts.
            // The SDK rejects the same missing requirement before resolving data.
            assert_eq!(missing, Err(Error::BadReference));
        });
    }
}
