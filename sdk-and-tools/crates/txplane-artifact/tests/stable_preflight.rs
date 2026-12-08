use txplane_artifact::{
    preflight::check_stable_manifest, ContractManifestV1, EntryV1, EntryVisibilityV1,
    ObjectDirectionV1, ObjectSlotV1, ObjectSourceV1,
};

fn manifest(parameters: &[&str], returns: &[&str]) -> ContractManifestV1 {
    ContractManifestV1 {
        schema: 1,
        member: "business".into(),
        entries: vec![EntryV1 {
            name: "run".into(),
            entry_id: 0,
            rva_symbol: "__txplane_domain_entry".into(),
            parameters: parameters.iter().map(|s| (*s).into()).collect(),
            returns: returns.iter().map(|s| (*s).into()).collect(),
            object_slots: vec![],
            visibility: EntryVisibilityV1::Public,
            caller_contracts: vec![],
            security_bindings: vec![],
        }],
        ..ContractManifestV1::default()
    }
}

fn object(position: u32, direction: ObjectDirectionV1) -> ObjectSlotV1 {
    ObjectSlotV1 {
        position,
        direction,
        policy_id: 1,
        source: ObjectSourceV1::SenderProvided,
        bound_state_key: 0,
        object_type_id: 7,
        layout_ref: 1,
    }
}

#[test]
fn unkeyed_linear_return_is_admitted_but_cannot_declare_callers_key() {
    let mut m = manifest(&[], &[]);
    let slot: ObjectSlotV1 = serde_json::from_value(serde_json::json!({
        "position": 0, "direction": "return", "policy_id": 3,
        "source": "sender_provided", "object_type_id": 7, "layout_ref": 1
    })).unwrap();
    assert_eq!(slot.bound_state_key, 0);
    m.entries[0].object_slots.push(slot);
    assert_eq!(check_stable_manifest(&m).unwrap().entries[0].return_bytes, 24);
    m.entries[0].object_slots[0].bound_state_key = 42;
    assert!(check_stable_manifest(&m).is_err());
}

#[test]
fn scalar_positions_accept_128_and_reject_129_in_each_direction() {
    for count in [4, 5, 128] {
        let report = check_stable_manifest(&manifest(&vec!["u32"; count], &vec!["u32"; count])).unwrap();
        assert_eq!(report.entries[0].argument_bytes, (4 * count) as u32);
        assert_eq!(report.entries[0].return_bytes, (4 * count) as u32);
    }
    for m in [manifest(&["u32"; 129], &[]), manifest(&[], &["u32"; 129])] {
        let error = check_stable_manifest(&m).unwrap_err().to_string();
        assert!(error.contains("business::run"), "{error}");
        assert!(error.contains("129") && error.contains("128"), "{error}");
    }
}

#[test]
fn unsupported_wire_types_fail_before_publication() {
    for ty in ["u64", "vector<u8>", "&vector<u8>", "address"] {
        assert!(
            check_stable_manifest(&manifest(&[ty], &["u32"])).is_err(),
            "{ty}"
        );
    }
    assert!(check_stable_manifest(&manifest(&[], &["bytes256"])).is_ok());
    let mut incompatible = manifest(&[], &[]);
    incompatible.schema = 2;
    assert!(check_stable_manifest(&incompatible).is_err());
}

#[test]
fn fixed_bytes_consumes_the_argument_budget() {
    let report = check_stable_manifest(&manifest(&["bytes256"], &["u32"])).unwrap();
    assert_eq!(report.entries[0].argument_bytes, 256);
    assert_eq!(check_stable_manifest(&manifest(&["bytes256", "u32"], &[])).unwrap().entries[0].argument_bytes, 260);
    assert_eq!(check_stable_manifest(&manifest(&["bytes256"; 64], &[])).unwrap().entries[0].argument_bytes, 16384);
    let mut over = vec!["bytes256"; 64];
    over.push("u32");
    assert!(check_stable_manifest(&manifest(&over, &[])).is_err());
}

#[test]
fn object_inputs_and_returns_have_independent_64_slot_budgets() {
    let mut m = manifest(&[], &[]);
    m.entries[0].object_slots = (0..64)
        .flat_map(|i| [object(i, ObjectDirectionV1::Input), object(i, ObjectDirectionV1::Return)])
        .collect();
    let report = check_stable_manifest(&m).unwrap();
    assert_eq!(report.entries[0].argument_bytes, 64 * 24);
    assert_eq!(report.entries[0].return_bytes, 64 * 24);
    assert_eq!(report.entries[0].object_slots, 128);
    for direction in [ObjectDirectionV1::Input, ObjectDirectionV1::Return] {
        let mut over = m.clone();
        over.entries[0].object_slots.push(object(64, direction));
        assert!(check_stable_manifest(&over).is_err());
    }
}

#[test]
fn malformed_object_paths_and_domain_bound_returns_are_rejected() {
    let mut m = manifest(&[], &[]);
    m.entries[0].object_slots = vec![object(1, ObjectDirectionV1::Input)];
    assert!(check_stable_manifest(&m).is_err());
    m.entries[0].object_slots = vec![object(0, ObjectDirectionV1::Input); 2];
    assert!(check_stable_manifest(&m).is_err());
    let mut bound = object(0, ObjectDirectionV1::Return);
    bound.source = ObjectSourceV1::DomainBound;
    bound.policy_id = 0;
    bound.bound_state_key = 8;
    m.entries[0].object_slots = vec![bound];
    assert!(check_stable_manifest(&m).is_err());
}

#[test]
fn per_entry_checks_do_not_impose_a_transaction_limit_on_the_package() {
    let mut m = manifest(&[], &[]);
    m.entries = (0..17)
        .map(|i| {
            let mut e = m.entries[0].clone();
            e.entry_id = i;
            e.name = format!("entry{i}");
            e
        })
        .collect();
    assert_eq!(check_stable_manifest(&m).unwrap().entries.len(), 17);
}

#[test]
fn imported_signatures_are_checked_as_well_as_exports() {
    let mut m = manifest(&[], &[]);
    m.call_imports.push(txplane_artifact::CallImportV1 {
        import_id: 0,
        target_contract: "self::callee".into(),
        target_entry_id: 0,
        parameters: vec!["u64".into()],
        returns: vec![],
        object_slots: vec![],
    });
    assert!(check_stable_manifest(&m)
        .unwrap_err()
        .to_string()
        .contains("call_import[0]"));
}

#[test]
fn creatable_type_budget_reports_the_member_without_limiting_publication_entries() {
    let mut m = manifest(&[], &[]);
    let limit = txplane_abi::suite::stable_v1::domain_table::CREATE_TYPE_SET_CAP;
    m.creatable_object_types = (1..=limit as u32 + 1).collect();
    let error = check_stable_manifest(&m).unwrap_err().to_string();
    assert!(error.contains("business"), "{error}");
    assert!(error.contains(&format!("requires {} types, limit {limit}", limit + 1)), "{error}");
    m.creatable_object_types.pop();
    let report = check_stable_manifest(&m).unwrap();
    assert_eq!(report.creatable_type_limit, limit);
    assert_eq!(report.creatable_object_types.len(), limit);
}

#[test]
fn user_instruction_budget_is_optional_legacy_metadata() {
    let base = manifest(&[], &[]);
    let json = serde_json::to_value(&base).unwrap();
    assert!(json.get("instruction_budget").is_none());
    assert_eq!(serde_json::from_value::<ContractManifestV1>(json.clone()).unwrap(), base);
    for value in [0u64, 1, 5_000_000] {
        let mut legacy = json.clone();
        legacy["instruction_budget"] = value.into();
        let parsed: ContractManifestV1 = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.instruction_budget, value);
        assert!(check_stable_manifest(&parsed).is_ok());
    }
}

#[test]
fn fixed_bytes_are_supported_in_both_directions_at_the_shared_boundary() {
    let report = check_stable_manifest(&manifest(&["bytes256"; 64], &["bytes256"; 64])).unwrap();
    assert_eq!(report.entries[0].argument_bytes, 16384);
    assert_eq!(report.entries[0].return_bytes, 16384);
    let mut over = vec!["bytes256"; 64];
    over.push("u32");
    assert!(check_stable_manifest(&manifest(&[], &over)).is_err());
    assert!(check_stable_manifest(&manifest(&over, &[])).is_err());
}

#[test]
fn event_declaration_count_is_independent_of_local_id() {
    let mut m = manifest(&[], &[]);
    m.event_types = (2..=65).collect();
    assert!(check_stable_manifest(&m).is_ok());
    for types in [(1..=65).collect(), vec![0], vec![65,65], vec![65,1]] {
        m.event_types = types;
        assert!(check_stable_manifest(&m).is_err());
    }
}
