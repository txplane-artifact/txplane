use std::collections::BTreeSet;
use t9_validation_contracts::profiles::Profile;

#[test]
fn planned_cases_have_versioned_inputs_and_no_unearned_passes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let data: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("../contracts/cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(data["version"], 1);
    // Independent coverage requirements: the execution catalog is not its own oracle.
    let requirements: serde_json::Value = serde_json::from_str(include_str!(
        "../../contracts/case-requirements.json"
    )).unwrap();
    assert_eq!(requirements["schema_version"], 1);
    let required = requirements["case_ids"].as_array().unwrap();
    let planned: BTreeSet<String> = required.iter()
        .map(|id| id.as_str().unwrap().to_owned()).collect();
    assert_eq!(planned.len(), required.len(), "duplicate required case");
    let mut actual = BTreeSet::new();
    for case in data["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        assert!(actual.insert(id.to_owned()), "duplicate {id}");
        assert_eq!(
            case["execution_status"], "NOT_RUN",
            "catalog is not an execution report: {id}"
        );
        let mode: u32 = case["input"]["mode"].as_u64().unwrap().try_into().unwrap();
        let expected_hex: String = mode
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(case["input"]["arguments_le_hex"], expected_hex, "{id}");
        let profiles = case["profiles"].as_array().unwrap();
        assert!(!profiles.is_empty());
        for p in profiles {
            let name = p.as_str().unwrap();
            assert!(
                Profile::parse(name).is_some()
                    || (id.starts_with("NR-") && name == id.to_ascii_lowercase())
                    || (id == "N17" && name == "fault-injection"),
                "{id}: unknown profile {name}"
            );
        }
        assert!(matches!(
            case["trace_level"].as_str().unwrap(),
            "LINEAGE" | "EFFECT"
        ));
        let deps = case["dependencies"].as_array().unwrap();
        for dep in ["vm-evidence", "chain-evidence"] {
            assert!(deps.iter().any(|d| d == dep), "{id}: missing {dep}");
        }
        if matches!(id, "N08" | "H04a" | "H04b") {
            assert!(deps.iter().any(|d| d == "typed-effect"), "{id}");
        }
    }
    assert!(!planned.is_empty());
    assert_eq!(
        actual, planned,
        "case catalog must exactly cover the independent coverage requirements"
    );
}

#[test]
fn negative_cases_isolate_the_intended_policy_stage() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../contracts/cases.json")).unwrap();
    for (id, mode, stage, result) in [
        ("N02a", 4, "CALL_ENTER", "DENY"),
        ("N02b", 5, "CALL_ENTER", "DENY"),
        ("N02c", 6, "CALL_ENTER", "DENY"),
        ("N03", 2, "CALL_ENTER", "DENY"),
        ("N04", 3, "CALL_ENTER", "DENY"),
        ("N05a", 30, "CALL_ENTER", "DENY"),
        ("N05b", 31, "CALL_ENTER", "DENY"),
        ("N05c", 32, "CALL_ENTER", "DENY"),
        ("N08", 33, "TX_EFFECT_CHECK", "DENY"),
        ("N15a", 2, "COMMIT", "ALLOW"),
        ("N15b", 3, "COMMIT", "ALLOW"),
    ] {
        let c = data["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        assert_eq!(c["input"]["mode"], mode, "{id}");
        assert_eq!(c["expected"]["stage"], stage, "{id}");
        assert_eq!(c["expected"]["result"], result, "{id}");
    }
    let n05c = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "N05c")
        .unwrap();
    assert_eq!(
        n05c["expected"]["current_error"],
        "GrantTypeFactUnavailable"
    );
    assert_eq!(n05c["expected"]["future_error"], "GrantTypeMismatch");
    assert_eq!(
        n05c["acceptance_status"],
        "BLOCKED_T7_TRUSTED_OBJECT_TYPE_PROJECTION"
    );
}

#[test]
fn acceptance_mapping_classifies_every_case_without_promoting_blockers() {
    let catalog: serde_json::Value =
        serde_json::from_str(include_str!("../../contracts/cases.json")).unwrap();
    let mapping: serde_json::Value =
        serde_json::from_str(include_str!("../../contracts/acceptance-map.json")).unwrap();
    assert_eq!(mapping["schema_version"], 1);

    let catalog_ids: BTreeSet<_> = catalog["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["id"].as_str().unwrap())
        .collect();
    let mut classified = BTreeSet::new();
    let mut suite_names = BTreeSet::new();
    let integration_source = include_str!(
        "../../../../chain/txplane-chain/tests/serial_callbacks.rs"
    );
    for suite in mapping["integration_suites"].as_array().unwrap() {
        let name = suite["name"].as_str().unwrap();
        assert!(suite_names.insert(name), "duplicate suite {name}");
        let test = suite["test"].as_str().unwrap();
        assert!(
            integration_source.contains(&format!("fn {test}()")),
            "mapped test is missing: {test}"
        );
        for case in suite["cases"].as_array().unwrap() {
            classified.insert(case.as_str().unwrap());
        }
    }
    for section in ["blocked", "not_run"] {
        for case in mapping[section].as_object().unwrap().keys() {
            assert!(
                !classified.contains(case.as_str()),
                "{case} cannot be both executable and {section}"
            );
            classified.insert(case);
        }
    }
    for case in mapping["performance_cases"].as_array().unwrap() {
        let case = case.as_str().unwrap();
        assert!(
            !classified.contains(case),
            "{case} cannot use both integration and performance status"
        );
        classified.insert(case);
    }
    assert_eq!(classified, catalog_ids);
    assert_eq!(mapping["blocked"]["N05c"], "T7_TRUSTED_OBJECT_TYPE_PROJECTION");
}
