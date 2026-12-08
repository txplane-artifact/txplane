//! Offline oracle checks for the capacity contract fixtures, not a load planner.
//!
//! Only self-contained BPA-local declarations are supported here. No ledger,
//! artifact registry, ExecutionPackage or DomainLoadPlan is constructed. The
//! expected member set must be compared with real chain loading by its owner.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::domain_table::DOMAIN_TABLE_MAX_DOMAINS;
use txplane_artifact::{
    CONTRACT_MANIFEST_METADATA_KEY, ContractManifestEnvelopeV1, ContractManifestV1,
    EntryVisibilityV1,
};
use txplane_kernel_module::capacity::{
    CONTRACT_TABLE_MAX_ENTRIES, CapacityError, ENTRY_METADATA_MAX_ENTRIES,
    check_demo_transaction_capacity,
};

const CASE_IDS: [&str; 5] = [
    "members-small-8",
    "members-small-9",
    "entries-small-16",
    "entries-small-17",
    "recursive-group-hole",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: u32,
    scope: String,
    scenarios: Vec<Scenario>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    id: String,
    bpa: PathBuf,
    root_member: String,
    function: String,
    parameters: Vec<u32>,
    expected_members: Vec<String>,
    expected_entry_count: usize,
    expected_domain_count: usize,
    expected_outcome: Outcome,
    expected_return: Option<u32>,
    expected_event: Option<String>,
    required_absent_members: Vec<String>,
    required_group_only_members: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Accept,
    MemberLimit,
    EntryLimit,
}

#[derive(Serialize)]
pub struct Report {
    schema: u32,
    scope: &'static str,
    artifact_validation: &'static str,
    chain_admission: &'static str,
    chain_execution: &'static str,
    handoff_sha256: String,
    limits: serde_json::Value,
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

fn sorted_set<'a>(names: &'a [String], label: &str) -> Result<BTreeSet<&'a str>> {
    ensure!(
        names.windows(2).all(|w| w[0] < w[1]),
        "{label} must be sorted and unique"
    );
    Ok(names.iter().map(String::as_str).collect())
}

/// This deliberately rejects any fixture requiring external ledger resolution.
/// It validates a declared test oracle against local dependency edges only.
fn fixture_edges(manifest: &ContractManifestV1) -> Result<BTreeSet<String>> {
    ensure!(
        manifest.dependencies.is_empty(),
        "capacity fixtures cannot use manifest dependencies"
    );
    ensure!(
        manifest
            .entries
            .iter()
            .all(|entry| entry.caller_contracts.is_empty()
                && entry.object_slots.is_empty()
                && entry.security_bindings.is_empty()),
        "capacity fixture entry requires unsupported context"
    );
    let mut edges: BTreeSet<_> = manifest
        .group_imports
        .iter()
        .map(|import| import.target_member.clone())
        .collect();
    for import in &manifest.call_imports {
        let target = import
            .target_contract
            .strip_prefix("self::")
            .context("capacity fixture requires BPA-local self:: call imports")?;
        edges.insert(target.to_owned());
    }
    Ok(edges)
}

fn validate_scenario(s: &Scenario, manifests: &BTreeMap<String, ContractManifestV1>) -> Result<()> {
    let selected = sorted_set(&s.expected_members, "expected_members")?;
    let absent = sorted_set(&s.required_absent_members, "required_absent_members")?;
    let group_only = sorted_set(
        &s.required_group_only_members,
        "required_group_only_members",
    )?;
    let root = manifests
        .get(&s.root_member)
        .context("missing root member")?;
    let entry = root
        .entries
        .iter()
        .find(|entry| entry.name == s.function)
        .context("missing root entry")?;
    ensure!(
        s.parameters.is_empty()
            && entry.parameters.is_empty()
            && entry.returns == ["u32"]
            && entry.visibility == EntryVisibilityV1::Public,
        "capacity root must be public () -> u32 with no parameters"
    );
    // Check the fixture's rooted local graph, not a runtime/chain closure API.
    let mut reachable = BTreeSet::new();
    let mut pending = vec![s.root_member.clone()];
    while let Some(name) = pending.pop() {
        if !reachable.insert(name.clone()) {
            continue;
        }
        let manifest = manifests
            .get(&name)
            .with_context(|| format!("missing local member {name}"))?;
        pending.extend(fixture_edges(manifest)?);
    }
    ensure!(
        reachable
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == selected,
        "expected_members differ from rooted fixture declarations"
    );
    let actual_absent: BTreeSet<_> = manifests
        .keys()
        .map(String::as_str)
        .filter(|name| !selected.contains(name))
        .collect();
    ensure!(
        actual_absent == absent,
        "required_absent_members differ from unused BPA members"
    );
    let actual_group_only: BTreeSet<_> = selected
        .iter()
        .copied()
        .filter(|name| {
            manifests[*name].entries.is_empty() && !manifests[*name].group_exports.is_empty()
        })
        .collect();
    ensure!(
        actual_group_only == group_only,
        "required_group_only_members mismatch"
    );
    let counts: Vec<_> = selected
        .iter()
        .map(|name| manifests[*name].entries.len())
        .collect();
    let domains: BTreeSet<_> = selected
        .iter()
        .map(|name| manifests[*name].domain_id)
        .collect();
    ensure!(
        domains.len() == s.expected_domain_count,
        "expected_domain_count mismatch"
    );
    ensure!(
        domains.len() <= DOMAIN_TABLE_MAX_DOMAINS,
        "member boundary must not also exceed the domain limit"
    );
    ensure!(
        counts.iter().sum::<usize>() == s.expected_entry_count,
        "expected_entry_count mismatch"
    );
    let outcome = match check_demo_transaction_capacity(&counts) {
        Ok(()) => Outcome::Accept,
        Err(CapacityError::MemberCount { .. }) => Outcome::MemberLimit,
        Err(CapacityError::EntryCount { .. }) => Outcome::EntryLimit,
        Err(error) => return Err(error.into()),
    };
    ensure!(
        s.expected_outcome == outcome,
        "expected_outcome contradicts fixture capacity"
    );
    match s.id.as_str() {
        "members-small-8" | "members-small-9" => ensure!(
            counts.len() == (if s.id == "members-small-8" { 8 } else { 9 })
                && counts.iter().all(|n| *n == 1),
            "small member fixture mismatch"
        ),
        "entries-small-16" | "entries-small-17" => ensure!(
            counts.len() == 2
                && s.expected_entry_count == (if s.id == "entries-small-16" { 16 } else { 17 }),
            "small entry fixture mismatch"
        ),
        "members-at-limit" => ensure!(
            counts.len() == CONTRACT_TABLE_MAX_ENTRIES && counts.iter().all(|n| *n == 1),
            "members-at-limit boundary mismatch"
        ),
        "members-over-limit" => ensure!(
            counts.len() == CONTRACT_TABLE_MAX_ENTRIES + 1 && counts.iter().all(|n| *n == 1),
            "members-over-limit boundary mismatch"
        ),
        "entries-at-limit" => ensure!(
            counts.len() == 2 && s.expected_entry_count == ENTRY_METADATA_MAX_ENTRIES,
            "entries-at-limit boundary mismatch"
        ),
        "entries-over-limit" => ensure!(
            counts.len() == 2 && s.expected_entry_count == ENTRY_METADATA_MAX_ENTRIES + 1,
            "entries-over-limit boundary mismatch"
        ),
        "recursive-group-hole" => {
            ensure!(
                counts.len() == 4
                    && s.expected_entry_count == 2
                    && group_only.len() == 2
                    && absent.len() == 1,
                "group-hole boundary mismatch"
            );
            let unused = &manifests[*absent.first().unwrap()];
            let mut group_indices = BTreeSet::from([root.member_index, unused.member_index]);
            ensure!(
                unused.domain_id == root.domain_id,
                "unused group member must share the declared domain"
            );
            for name in &group_only {
                let member = &manifests[*name];
                ensure!(
                    member.domain_id == root.domain_id,
                    "group-only member must share the declared domain"
                );
                group_indices.insert(member.member_index);
            }
            ensure!(
                group_indices.len() == 4
                    && root.member_index < unused.member_index
                    && unused.member_index < *group_indices.last().unwrap(),
                "unused group member must leave an index hole"
            );
            ensure!(
                root.group_imports
                    .iter()
                    .any(|i| group_only.contains(i.target_member.as_str())
                        && manifests[&i.target_member]
                            .group_imports
                            .iter()
                            .any(|next| next.target_member != i.target_member
                                && group_only.contains(next.target_member.as_str()))),
                "fixture must include recursive group imports"
            );
            ensure!(
                root.call_imports.iter().any(|i| i
                    .target_contract
                    .strip_prefix("self::")
                    .and_then(|name| manifests.get(name))
                    .is_some_and(|member| member.domain_id != root.domain_id)),
                "fixture must include a cross-domain call"
            );
        }
        _ => bail!("unknown capacity scenario ID {}", s.id),
    }
    if outcome == Outcome::Accept {
        ensure!(
            s.expected_return.is_some() && s.expected_event.as_ref().is_some_and(|e| !e.is_empty()),
            "accepted scenario requires return and event oracles"
        );
    } else {
        ensure!(
            s.expected_return.is_none() && s.expected_event.is_none(),
            "rejected scenario must not expect a business return or event"
        );
    }
    Ok(())
}

pub fn verify_file(input: &Path) -> Result<Report> {
    verify_with_report(input, None)
}

fn protected_inputs(input: &Path, handoff: &Handoff) -> Vec<crate::report_output::Input> {
    let base = input.parent().unwrap_or(Path::new("."));
    let mut inputs = vec![(input.to_owned(), "handoff input")];
    inputs.extend(
        handoff
            .scenarios
            .iter()
            .map(|s| (base.join(&s.bpa), "BPA input")),
    );
    inputs
}

/// Safely replace the report after verification, including a FAIL report on
/// artifact errors. Undecodable manifests leave output untouched.
pub fn verify_with_report(input: &Path, output: Option<&Path>) -> Result<Report> {
    let bytes = fs::read(input).context("read capacity handoff; report not updated")?;
    let handoff: Handoff =
        serde_json::from_slice(&bytes).context("decode capacity handoff; report not updated")?;
    crate::report_output::verify(
        output,
        protected_inputs(input, &handoff),
        "capacity-artifacts-only",
        || verify_source(input, &bytes, &handoff),
    )
}

fn verify_source(input: &Path, bytes: &[u8], handoff: &Handoff) -> Result<Report> {
    ensure!(
        handoff.schema == 1 && handoff.scope == "capacity-contract-handoff",
        "unsupported capacity handoff schema/scope"
    );
    let ids: BTreeSet<_> = handoff.scenarios.iter().map(|s| s.id.as_str()).collect();
    ensure!(
        handoff.scenarios.len() == CASE_IDS.len() && ids == BTreeSet::from(CASE_IDS),
        "capacity scenario inventory must contain five unique canonical IDs"
    );
    let base = input.parent().unwrap_or(Path::new("."));
    let mut scenarios = Vec::new();
    for s in &handoff.scenarios {
        let bytes =
            fs::read(base.join(&s.bpa)).with_context(|| format!("read BPA {}", s.bpa.display()))?;
        let bundle = crate::reader::read_verified(&bytes)
            .with_context(|| format!("verify BPA for {}", s.id))?;
        let mut manifests = BTreeMap::new();
        let mut members = BTreeMap::new();
        for member in bundle.members {
            let abi: Vec<AbiModule> = serde_json::from_slice(&member.abi_bytes)?;
            let rows: Vec<_> = abi
                .iter()
                .flat_map(|module| &module.metadata)
                .filter(|row| row.key == CONTRACT_MANIFEST_METADATA_KEY)
                .collect();
            ensure!(
                rows.len() == 1,
                "capacity BPA member requires exactly one manifest"
            );
            let envelope: ContractManifestEnvelopeV1 = serde_json::from_slice(&rows[0].value)?;
            ensure!(
                envelope.schema == 1
                    && envelope.manifest.schema == 1
                    && envelope.package == member.package_name
                    && envelope.manifest.member == member.package_name,
                "capacity manifest identity mismatch"
            );
            members.insert(member.package_name.clone(), json!({
                "unit_index": member.unit_index, "declared_member_index": envelope.manifest.member_index,
                "declared_domain_id": envelope.manifest.domain_id,
                "elf_sha256": sha(&member.elf_bytes), "abi_sha256": sha(&member.abi_bytes),
                "entries": envelope.manifest.entries, "group_exports": envelope.manifest.group_exports,
                "group_imports": envelope.manifest.group_imports, "call_imports": envelope.manifest.call_imports,
            }));
            ensure!(
                manifests
                    .insert(member.package_name, envelope.manifest)
                    .is_none(),
                "duplicate capacity member"
            );
        }
        validate_scenario(s, &manifests).with_context(|| format!("capacity scenario {}", s.id))?;
        scenarios.push(json!({
            "scenario": s, "bpa_sha256": sha(&bytes), "catalog_member_count": manifests.len(),
            "members": members, "expected_loaded_member_count": s.expected_members.len(),
            "artifact_validation": "PASS", "chain_admission": "NOT_RUN", "chain_execution": "NOT_RUN",
        }));
    }
    scenarios.sort_by(|a, b| {
        a["scenario"]["id"]
            .as_str()
            .cmp(&b["scenario"]["id"].as_str())
    });
    Ok(Report {
        schema: 1,
        scope: "capacity-artifacts-only",
        artifact_validation: "PASS",
        chain_admission: "NOT_RUN",
        chain_execution: "NOT_RUN",
        handoff_sha256: sha(bytes),
        limits: json!({"profile": "stable-v1", "members": CONTRACT_TABLE_MAX_ENTRIES,
                "combined_entries": ENTRY_METADATA_MAX_ENTRIES, "domains": DOMAIN_TABLE_MAX_DOMAINS}),
        scenarios,
    })
}

/// Reports may replace an older report, but never their own input or a BPA.
/// Consumers must require a successful command exit before using the report.
pub fn write_report(input: &Path, output: &Path, report: &Report) -> Result<()> {
    let handoff: Handoff = serde_json::from_slice(&fs::read(input)?)?;
    crate::report_output::ReportOutput::new(output, protected_inputs(input, &handoff))?
        .write(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_artifact::{CallImportV1, EntryV1};

    fn member(name: &str, entries: usize) -> ContractManifestV1 {
        ContractManifestV1 {
            schema: 1,
            member: name.into(),
            domain_id: if name == "root" { 1 } else { 2 },
            entries: (0..entries)
                .map(|i| EntryV1 {
                    name: if i == 0 {
                        "run".into()
                    } else {
                        format!("extra_{i}")
                    },
                    entry_id: i as u32,
                    rva_symbol: format!("entry_{name}_{i}"),
                    parameters: vec![],
                    returns: vec!["u32".into()],
                    object_slots: vec![],
                    visibility: EntryVisibilityV1::Public,
                    caller_contracts: vec![],
                    security_bindings: vec![],
                })
                .collect(),
            ..Default::default()
        }
    }

    fn case() -> (Scenario, BTreeMap<String, ContractManifestV1>) {
        let mut root = member("root", ENTRY_METADATA_MAX_ENTRIES / 2);
        root.call_imports.push(CallImportV1 {
            import_id: 0,
            target_contract: "self::bank".into(),
            target_entry_id: 0,
            parameters: vec![],
            returns: vec!["u32".into()],
            object_slots: vec![],
        });
        let manifests = BTreeMap::from([
            ("root".into(), root),
            (
                "bank".into(),
                member("bank", ENTRY_METADATA_MAX_ENTRIES / 2),
            ),
        ]);
        let s = Scenario {
            id: "entries-at-limit".into(),
            bpa: "fixture.bpa".into(),
            root_member: "root".into(),
            function: "run".into(),
            parameters: vec![],
            expected_members: vec!["bank".into(), "root".into()],
            expected_entry_count: ENTRY_METADATA_MAX_ENTRIES,
            expected_domain_count: 2,
            expected_outcome: Outcome::Accept,
            expected_return: Some(40),
            expected_event: Some("result=40".into()),
            required_absent_members: vec![],
            required_group_only_members: vec![],
        };
        (s, manifests)
    }

    #[test]
    fn combined_boundary_and_overflow_have_distinct_oracles() {
        let (mut s, mut manifests) = case();
        validate_scenario(&s, &manifests).unwrap();
        manifests.insert(
            "bank".into(),
            member("bank", ENTRY_METADATA_MAX_ENTRIES / 2 + 1),
        );
        assert!(
            validate_scenario(&s, &manifests)
                .unwrap_err()
                .to_string()
                .contains("expected_entry_count")
        );
        s.expected_entry_count = ENTRY_METADATA_MAX_ENTRIES + 1;
        assert!(
            validate_scenario(&s, &manifests)
                .unwrap_err()
                .to_string()
                .contains("expected_outcome")
        );
        s.id = "entries-over-limit".into();
        s.expected_outcome = Outcome::EntryLimit;
        s.expected_return = None;
        s.expected_event = None;
        validate_scenario(&s, &manifests).unwrap();
    }

    #[test]
    fn missing_dependency_extra_member_and_fake_group_only_are_rejected() {
        let (s, mut manifests) = case();
        let mut bad = s.clone();
        bad.expected_members.remove(0);
        assert!(
            validate_scenario(&bad, &manifests)
                .unwrap_err()
                .to_string()
                .contains("rooted fixture")
        );
        manifests.insert("unused".into(), member("unused", 1));
        assert!(
            validate_scenario(&s, &manifests)
                .unwrap_err()
                .to_string()
                .contains("required_absent")
        );
        let mut bad = s;
        bad.required_absent_members = vec!["unused".into()];
        bad.required_group_only_members = vec!["bank".into()];
        assert!(
            validate_scenario(&bad, &manifests)
                .unwrap_err()
                .to_string()
                .contains("group_only")
        );
    }

    #[test]
    fn fixture_checker_does_not_guess_external_ledger_dependencies() {
        let (_, mut manifests) = case();
        let root = manifests.get_mut("root").unwrap();
        root.call_imports[0].target_contract = "0x123::bank".into();
        assert!(
            fixture_edges(root)
                .unwrap_err()
                .to_string()
                .contains("BPA-local")
        );
    }
}
