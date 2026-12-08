//! K24 offline composition preflight, not governance admission or a ledger simulator.
//!
//! Reads the actual BPA members and Suite4 TXAR through their existing verified
//! readers. The JSON is a test/handoff manifest, never a new wire container.
//! Configuration formats below describe the two example handlers, not a global
//! SDK policy. Expected decisions are test oracles; no execution PASS is emitted.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::hook::{SECURITY_HOOK_CALL_ENTER, SECURITY_HOOK_KCALL_REQUEST};
use txplane_artifact::{
    AccessModeV1, ContractManifestEnvelopeV1, ContractManifestV1, EntryV1, ObjectDirectionV1,
    ObjectSourceV1, SecurityModuleArtifactManifestV1, CONTRACT_MANIFEST_METADATA_KEY,
};
use txplane_kernel_module::{
    decode_suite4_security_artifact, encode_suite4_security_artifact, validate_suite4_module_elf,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Composition {
    pub schema: u32,
    pub governance: Governance,
    pub security: BTreeMap<String, Security>,
    pub businesses: BTreeMap<String, Business>,
    pub scenarios: Vec<Scenario>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Governance {
    pub bpa: PathBuf,
    pub member: String,
    pub entry: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    pub txar: PathBuf,
    pub module_id: u32,
    pub hook_mask: u32,
    pub error_codes: Vec<u32>,
    pub configuration: Configuration,
    pub contract_selectable: bool,
    pub activate_at_height: u64,
    pub kcall_bindings: Vec<KcallBinding>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Configuration {
    U32Range,
    KcallLimit,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KcallBinding {
    pub kcall_id: u32,
    pub module_config_index: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Business {
    pub bpa: PathBuf,
    pub member: String,
    /// Only this exact negative is permitted; malformed artifacts never pass.
    pub expected_binding_error: Option<BindingError>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingError {
    NotContractSelectable,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub business: String,
    pub entry: String,
    /// Each scenario lineage installs this update via the Governance BPA.
    pub security: String,
    pub snapshot_height: u64,
    pub execute_height: u64,
    pub replay_of: Option<String>,
    pub parameters: Vec<u32>,
    pub expected_config: Vec<u8>,
    pub kcall_input_bytes: Option<u32>,
    pub expected: Outcome,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allow,
    Deny,
    Inactive,
    NotContractSelectable,
}

#[derive(Debug, Serialize)]
pub struct Report {
    schema: u32,
    scope: &'static str,
    artifact_validation: &'static str,
    chain_execution: &'static str,
    manifest_sha256: String,
    artifacts: BTreeMap<String, serde_json::Value>,
    pub scenarios: Vec<serde_json::Value>,
}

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

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_contract(base: &Path, path: &Path, member: &str) -> Result<(ContractManifestV1, String)> {
    let bytes =
        fs::read(base.join(path)).with_context(|| format!("read BPA {}", path.display()))?;
    let bundle = crate::reader::read_verified(&bytes)?;
    // One isolated BPA per role avoids admitting unrelated negative bindings.
    ensure!(
        bundle.members.len() == 1,
        "composition BPA must contain exactly one member"
    );
    let actual = &bundle.members[0];
    ensure!(
        actual.package_name == member,
        "BPA member mismatch: expected {member}"
    );
    let modules: Vec<AbiModule> = serde_json::from_slice(&actual.abi_bytes)?;
    let rows: Vec<_> = modules
        .iter()
        .flat_map(|m| &m.metadata)
        .filter(|m| m.key == CONTRACT_MANIFEST_METADATA_KEY)
        .collect();
    ensure!(
        rows.len() == 1,
        "composition BPA requires exactly one contract manifest"
    );
    let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&rows[0].value)?;
    ensure!(
        envelope.schema == 1
            && envelope.manifest.schema == 1
            && envelope.package == member
            && envelope.manifest.member == member,
        "contract manifest identity mismatch"
    );
    Ok((envelope.manifest, sha(&bytes)))
}

fn entry<'a>(manifest: &'a ContractManifestV1, name: &str) -> Result<&'a EntryV1> {
    manifest
        .entries
        .iter()
        .find(|e| e.name == name)
        .with_context(|| format!("missing entry {name}"))
}

fn config_at(module: &SecurityModuleArtifactManifestV1, index: u32) -> Result<&[u8]> {
    let row = module
        .config_table
        .get(index as usize)
        .context("module config index out of range")?;
    let end = row
        .offset
        .checked_add(row.length)
        .context("module config range overflow")?;
    module
        .config_bytes
        .get(row.offset as usize..end as usize)
        .context("module config range out of bounds")
}

fn words(bytes: &[u8]) -> Option<(u32, u32)> {
    (bytes.len() == 8).then(|| {
        (
            u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            u32::from_le_bytes(bytes[4..].try_into().unwrap()),
        )
    })
}

fn validate_security(
    spec: &Security,
    actual: &SecurityModuleArtifactManifestV1,
    errors: &[u32],
) -> Result<()> {
    ensure!(
        actual.module_id == spec.module_id,
        "security ModuleID mismatch"
    );
    ensure!(
        actual.security_hook_mask == spec.hook_mask,
        "security HookMask mismatch"
    );
    ensure!(
        errors == spec.error_codes && errors.len() == 1,
        "security error table mismatch (fixture requires one deny code)"
    );
    ensure!(
        (1..=1024).contains(&actual.stack_budget),
        "security stack exceeds stable-v1 target limit"
    );
    let abi = actual.abi_requirement;
    let v = |minor: u16| (1u32 << 16) | u32::from(minor);
    ensure!(
        abi.txplane_abi == txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.txplane_abi
            && abi.kcall_abi == v(txplane_abi::suite::stable_v1::KCALL_VERSION)
            && abi.hcall_abi == v(txplane_abi::suite::stable_v1::HCALL_VERSION)
            && abi.hook_abi == v(txplane_abi::suite::stable_v1::HOOK_VERSION)
            && abi.kernel_module_abi == v(txplane_abi::suite::stable_v1::KERNEL_MODULE_VERSION),
        "security ABI requirements do not match stable-v1 fixture"
    );
    ensure!(
        spec.activate_at_height > 1,
        "activation must be after the fixture governance block (height 1)"
    );
    let mut ids = BTreeSet::new();
    for binding in &spec.kcall_bindings {
        ensure!(ids.insert(binding.kcall_id), "duplicate KCALL binding");
        ensure!(
            spec.hook_mask & SECURITY_HOOK_KCALL_REQUEST != 0,
            "KCALL binding requires KCALL_REQUEST"
        );
        ensure!(
            binding.kcall_id == txplane_abi::suite::stable_v1::kcall::KCALL_EVENT,
            "K24 KCALL workload must bind KCALL_EVENT"
        );
        let config = config_at(actual, binding.module_config_index)?;
        let (id, _) = words(config).context("KCALL config must contain exactly two u32 values")?;
        ensure!(
            id == binding.kcall_id,
            "KCALL config ID differs from governance binding"
        );
    }
    match spec.configuration {
        Configuration::U32Range => {
            ensure!(
                spec.contract_selectable
                    && spec.hook_mask == SECURITY_HOOK_CALL_ENTER
                    && spec.kcall_bindings.is_empty()
                    && actual.config_table.is_empty(),
                "range fixture must be entry-selectable only, with entry-local config"
            );
        }
        Configuration::KcallLimit => {
            ensure!(
                !spec.contract_selectable
                    && spec.kcall_bindings.len() == 1
                    && spec.hook_mask == (SECURITY_HOOK_CALL_ENTER | SECURITY_HOOK_KCALL_REQUEST),
                "KCALL-only fixture must support both hooks but remain not contract-selectable"
            );
        }
    }
    Ok(())
}

fn validate_bindings(
    manifest: &ContractManifestV1,
    business: &Business,
    plan: &Composition,
) -> Result<()> {
    let mut violations = Vec::new();
    for entry in &manifest.entries {
        for binding in &entry.security_bindings {
            let security = plan
                .security
                .values()
                .find(|s| s.module_id == binding.module_id)
                .context("entry references unknown security ModuleID")?;
            ensure!(
                binding.hook_mask & !security.hook_mask == 0,
                "entry HookMask unsupported by SECURITY TXAR"
            );
            if !security.contract_selectable {
                violations.push(BindingError::NotContractSelectable);
            }
        }
    }
    match business.expected_binding_error {
        None => ensure!(
            violations.is_empty(),
            "entry module is not contract-selectable"
        ),
        Some(expected) => ensure!(
            violations == [expected],
            "expected exactly one not-contract-selectable binding violation"
        ),
    }
    Ok(())
}

fn scenario_outcome(
    scene: &Scenario,
    entry: &EntryV1,
    security: &Security,
    actual: &SecurityModuleArtifactManifestV1,
) -> Result<Outcome> {
    ensure!(
        entry.parameters == ["u32"] && entry.returns == ["u32"] && scene.parameters.len() == 1,
        "K24 business signature must be u32 -> u32"
    );
    ensure!(
        scene.snapshot_height >= 1 && scene.execute_height >= scene.snapshot_height,
        "invalid frozen/execution heights"
    );
    ensure!(
        entry.security_bindings.len() <= 1,
        "K24 workload requires at most one entry binding"
    );
    let binding = entry.security_bindings.first();
    ensure!(
        scene.kcall_input_bytes == if binding.is_none() { Some(19) } else { None },
        "K24 event input must be 19 bytes only for the unbound KCALL workload"
    );
    let config = if let Some(binding) = binding {
        ensure!(
            binding.module_id == security.module_id,
            "scenario security differs from entry binding"
        );
        &binding.config[..]
    } else {
        ensure!(
            security.configuration == Configuration::KcallLimit,
            "range scenario requires an entry binding"
        );
        config_at(actual, security.kcall_bindings[0].module_config_index)?
    };
    ensure!(
        config == scene.expected_config,
        "scenario configuration bytes differ from packaged artifact"
    );
    if binding.is_some() && !security.contract_selectable {
        return Ok(Outcome::NotContractSelectable);
    }
    if scene.snapshot_height < security.activate_at_height {
        // An unbound business entry can run before a KCALL-only module activates.
        // This provides a valid old frozen transaction with a different outcome.
        return Ok(if binding.is_some() {
            Outcome::Inactive
        } else {
            Outcome::Allow
        });
    }
    let allowed = match security.configuration {
        Configuration::U32Range => {
            ensure!(
                scene.kcall_input_bytes.is_none(),
                "range scenario cannot declare KCALL input"
            );
            words(config)
                .is_some_and(|(min, max)| min <= scene.parameters[0] && scene.parameters[0] <= max)
        }
        Configuration::KcallLimit => {
            let size = scene
                .kcall_input_bytes
                .context("KCALL scenario requires expected input byte count")?;
            // EventRequestV1 + b"k24" + value:u32 from kcall_business::emit_marker.
            ensure!(size == 19, "K24 event input must be 19 bytes");
            words(config).is_some_and(|(_, max)| size <= max)
        }
    };
    Ok(if allowed {
        Outcome::Allow
    } else {
        Outcome::Deny
    })
}

/// Verify a composition and build a deterministic report from the bytes read.
/// No active catalog, candidates, transactions or historical state are fabricated.
pub fn verify_file(path: &Path) -> Result<Report> {
    verify_with_report(path, None)
}

/// Verify and safely publish PASS/FAIL. If manifest decoding fails, no output
/// is touched because the complete set of protected inputs is not known.
pub fn verify_with_report(path: &Path, output: Option<&Path>) -> Result<Report> {
    let source = fs::read(path).context("read composition; report not updated")?;
    let plan: Composition = serde_json::from_slice(&source)
        .context("decode composition manifest; report not updated")?;
    let base = path.parent().unwrap_or(Path::new("."));
    let mut inputs = vec![
        (path.to_owned(), "composition input"),
        (base.join(&plan.governance.bpa), "Governance BPA input"),
    ];
    inputs.extend(
        plan.businesses
            .values()
            .map(|b| (base.join(&b.bpa), "business BPA input")),
    );
    inputs.extend(
        plan.security
            .values()
            .map(|s| (base.join(&s.txar), "SECURITY TXAR input")),
    );
    crate::report_output::verify(output, inputs, "K24_ARTIFACTS_ONLY", || {
        verify_source(path, &source, &plan)
    })
}

fn verify_source(path: &Path, source: &[u8], plan: &Composition) -> Result<Report> {
    ensure!(plan.schema == 1, "unsupported composition schema");
    ensure!(
        !plan.scenarios.is_empty() && !plan.security.is_empty() && !plan.businesses.is_empty(),
        "empty composition"
    );
    let base = path.parent().unwrap_or(Path::new("."));
    let mut artifacts = BTreeMap::new();
    let (governance, hash) = read_contract(base, &plan.governance.bpa, &plan.governance.member)?;
    let gov_entry = entry(&governance, &plan.governance.entry)?;
    ensure!(
        gov_entry.name == "extend_security_module"
            && gov_entry.parameters.is_empty()
            && gov_entry.returns.is_empty()
            && gov_entry.object_slots.len() == 4,
        "governance security entry signature/slots mismatch"
    );
    ensure!(
        gov_entry
            .object_slots
            .iter()
            .enumerate()
            .all(|(i, s)| s.position == i as u32
                && s.direction == ObjectDirectionV1::Input
                && s.source
                    == if i == 1 {
                        ObjectSourceV1::DomainBound
                    } else {
                        ObjectSourceV1::SenderProvided
                    }),
        "governance artifact/config/capability/proposal slot order mismatch"
    );
    ensure!(
        governance.bound_objects.iter().any(|b| b.bound_state_key
            == gov_entry.object_slots[1].bound_state_key
            && b.access == AccessModeV1::Write),
        "governance config is not a writable bound object"
    );
    artifacts.insert(
        "governance".into(),
        serde_json::json!({"path": plan.governance.bpa, "sha256":hash,
        "member": governance.member, "entry":gov_entry, "bound_objects":governance.bound_objects}),
    );
    let mut modules = BTreeMap::new();
    let mut module_ids = BTreeSet::new();
    for (name, spec) in &plan.security {
        ensure!(
            module_ids.insert(spec.module_id),
            "duplicate security ModuleID"
        );
        let bytes =
            fs::read(base.join(&spec.txar)).with_context(|| format!("read SECURITY {name}"))?;
        let (module, errors, elf) = decode_suite4_security_artifact(&bytes)?;
        let offsets: Vec<_> = module.exports.iter().map(|e| e.entry_offset).collect();
        validate_suite4_module_elf(elf, &offsets)?;
        ensure!(
            encode_suite4_security_artifact(&module, &errors, elf)? == bytes,
            "noncanonical SECURITY TXAR round trip"
        );
        validate_security(spec, &module, &errors).with_context(|| format!("SECURITY {name}"))?;
        artifacts.insert(format!("security/{name}"), serde_json::json!({"path":spec.txar, "sha256":sha(&bytes),
            "elf_sha256":sha(elf), "module_id":module.module_id, "hook_mask":module.security_hook_mask,
            "error_codes":errors, "contract_selectable":spec.contract_selectable,
            "activate_at_height":spec.activate_at_height, "kcall_bindings":spec.kcall_bindings,
            "module_config_table":module.config_table, "module_config_bytes":module.config_bytes}));
        modules.insert(name.clone(), module);
    }
    let mut businesses = BTreeMap::new();
    for (name, spec) in &plan.businesses {
        let (manifest, hash) = read_contract(base, &spec.bpa, &spec.member)?;
        validate_bindings(&manifest, spec, plan).with_context(|| format!("business {name}"))?;
        artifacts.insert(format!("business/{name}"), serde_json::json!({"path":spec.bpa,"sha256":hash,
            "member":manifest.member,"entries":manifest.entries,"expected_binding_error":spec.expected_binding_error}));
        businesses.insert(name.clone(), manifest);
    }
    let mut seen = BTreeMap::<&str, &Scenario>::new();
    let mut scenarios = Vec::new();
    for scene in &plan.scenarios {
        ensure!(
            !scene.id.is_empty() && !seen.contains_key(scene.id.as_str()),
            "empty/duplicate scenario ID"
        );
        let business = businesses
            .get(&scene.business)
            .context("scenario references unknown business")?;
        let security = plan
            .security
            .get(&scene.security)
            .context("scenario references unknown security")?;
        let actual = &modules[&scene.security];
        let target = entry(business, &scene.entry)?;
        let outcome = scenario_outcome(scene, target, security, actual)
            .with_context(|| format!("scenario {}", scene.id))?;
        ensure!(
            outcome == scene.expected,
            "scenario {} expected outcome contradicts configuration/activation: {:?}",
            scene.id,
            outcome
        );
        if let Some(prior) = &scene.replay_of {
            let old = seen
                .get(prior.as_str())
                .context("replay references unknown/later scenario")?;
            ensure!(
                old.business == scene.business
                    && old.entry == scene.entry
                    && old.security == scene.security
                    && old.parameters == scene.parameters
                    && old.expected_config == scene.expected_config
                    && old.snapshot_height == scene.snapshot_height
                    && old.kcall_input_bytes == scene.kcall_input_bytes
                    && old.execute_height <= scene.execute_height
                    && old.expected == scene.expected,
                "replay must preserve frozen inputs/configuration/outcome"
            );
        }
        seen.insert(&scene.id, scene);
        let active = scene.snapshot_height >= security.activate_at_height;
        let stage = match outcome {
            Outcome::Allow => "business_commit",
            Outcome::Deny => "security_hook",
            _ => "entry_admission",
        };
        scenarios.push(serde_json::json!({"scenario":scene, "execution_status":"NOT_RUN",
            "entry_id":target.entry_id,"entry_symbol":target.rva_symbol,
            "config_sha256":sha(&scene.expected_config), "config_source": if !active || outcome == Outcome::NotContractSelectable {"not_dispatched"}
                else if target.security_bindings.is_empty() {"txar_config_table"} else {"entry_metadata_bundle"},
            "expected_stage":stage, "expected_failure_code":if outcome == Outcome::Deny {Some(security.error_codes[0])} else {None},
            "expected_committed_business_events":if outcome == Outcome::Allow {1} else {0},
            "expected_return_u32":if outcome == Outcome::Allow {Some(scene.parameters[0])} else {None}}));
    }
    // Every provided role must be exercised by the inventory, not just built.
    for name in plan.security.keys() {
        ensure!(
            plan.scenarios.iter().any(|s| &s.security == name),
            "unused security {name}"
        );
    }
    for name in plan.businesses.keys() {
        ensure!(
            plan.scenarios.iter().any(|s| &s.business == name),
            "unused business {name}"
        );
    }
    Ok(Report {
        schema: 1,
        scope: "K24_ARTIFACTS_ONLY",
        artifact_validation: "PASS",
        chain_execution: "NOT_RUN",
        manifest_sha256: sha(source),
        artifacts,
        scenarios,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_decoder_requires_exactly_two_words() {
        assert_eq!(words(&[0; 7]), None);
        assert_eq!(words(&[0; 9]), None);
        assert_eq!(words(&[]), None);
        assert_eq!(words(&[255; 8]), Some((u32::MAX, u32::MAX)));
    }

    #[test]
    fn rejects_unknown_manifest_fields() {
        assert!(serde_json::from_str::<Governance>(
            r#"{"bpa":"a","member":"b","entry":"c","activate_now":true}"#
        )
        .is_err());
    }
}
