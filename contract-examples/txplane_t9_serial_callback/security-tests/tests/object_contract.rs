use serde_json::{Value, json};
use std::collections::BTreeSet;

fn spec() -> Value {
    serde_json::from_str(include_str!("../../contracts/objects.json")).unwrap()
}

#[test]
fn object_layout_and_authority_are_explicit() {
    let s = spec();
    assert_eq!(s["version"], 2);
    assert_eq!(s["status"], "REGISTERED_TYPE_FIXTURE_SPECIFICATION");
    let mut roles = BTreeSet::new();
    for o in s["objects"].as_array().unwrap() {
        assert!(roles.insert(o["role"].as_str().unwrap()));
        assert_eq!(o["version"], 1);
        let ty = &s["types"][o["type"].as_str().unwrap()];
        assert_eq!(
            ty["size"].as_u64().unwrap(),
            o["words"].as_array().unwrap().len() as u64 * 4
        );
        for w in o["words"].as_array().unwrap() {
            u32::try_from(w.as_u64().unwrap()).unwrap();
        }
        assert!(!o["authority"].as_str().unwrap().is_empty());
    }
    assert_eq!(roles.len(), 9);
    assert_eq!(s["callback_rows"][0]["source"], "DOMAIN_BOUND");
    assert_eq!(s["callback_rows"][1]["source"], "DERIVED_FROM_B");
    let temporary = s["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["role"] == "a1_temporary")
        .unwrap();
    assert_eq!(temporary["authority"], "A1_ROOT_ARGUMENT_RW_NOT_DOMAIN");
    assert_eq!(s["cases"]["N14"]["source"], "NONE");
    assert_eq!(s["cases"]["N14"]["stage"], "AUTHORIZATION");
}

#[test]
fn registered_types_keep_cross_domain_writes_and_read_only_callbacks_distinct() {
    let s = spec();
    let types = &s["types"];
    let order = s["registration_order"].as_array().unwrap();
    assert_eq!(order.len(), 5);
    for (index, name) in order.iter().enumerate() {
        assert_eq!(
            types[name.as_str().unwrap()]["registered_type_id"],
            0x8000_0000u64 + index as u64
        );
    }
    assert_eq!(types["Position"]["defining_member"], "lending_market");
    assert_eq!(types["Amount"]["defining_member"], "liquidation_adapter");
    assert_eq!(
        types["AltAmount"]["defining_member"],
        "liquidation_adapter_alt_domain"
    );
    let objects = s["objects"].as_array().unwrap();
    let writable = objects.iter().find(|o| o["id"] == 59004).unwrap();
    let callback = objects.iter().find(|o| o["id"] == 59015).unwrap();
    assert_eq!(writable["words"], callback["words"]);
    assert_eq!(writable["type"], "AltAmount");
    assert_eq!(callback["type"], "Amount");
    assert_eq!(callback["authority"], "ALT_DOMAIN_READ_DERIVE_A2_READ");
    assert_eq!(callback["bound_state_key"], 6);
    let ids: BTreeSet<_> = objects.iter().map(|o| o["id"].as_u64().unwrap()).collect();
    assert_eq!(
        ids,
        BTreeSet::from([
            59001, 59002, 59003, 59004, 59005, 59006, 59007, 59008, 59015
        ])
    );
    assert!(
        s["deferred_model_objects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["status"] == "NOT_IN_NATIVE_FIXTURE")
    );
}

// Independent oracle for specification mutations, not production grant facts.
fn violations(rows: &[Value], expected: &[Value]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if rows.len() != expected.len() {
        out.push("count");
    }
    if rows
        .iter()
        .zip(expected)
        .any(|(a, b)| a["rights"].as_u64().unwrap() & !b["rights"].as_u64().unwrap() != 0)
    {
        out.push("rights");
    }
    if rows
        .iter()
        .zip(expected)
        .any(|(a, b)| a["type"] != b["type"])
    {
        out.push("type");
    }
    out
}

#[test]
fn n05_mutations_violate_one_policy_dimension_only() {
    let s = spec();
    let baseline = s["callback_rows"].as_array().unwrap();
    assert!(violations(baseline, baseline).is_empty());
    for id in ["N05a", "N05b", "N05c"] {
        let c = &s["cases"][id];
        let mut rows = baseline.clone();
        match c["mutation"].as_str().unwrap() {
            "append" => rows.push(c["row"].clone()),
            "replace_rights" => {
                rows[c["ordinal"].as_u64().unwrap() as usize]["rights"] = c["rights"].clone()
            }
            "replace_object" => {
                let row = &mut rows[c["ordinal"].as_u64().unwrap() as usize];
                row["role"] = c["role"].clone();
                row["type"] = c["type"].clone();
            }
            _ => panic!("unknown mutation"),
        }
        assert_eq!(json!(violations(&rows, baseline)), c["violates"], "{id}");
        assert_eq!(c["stage"], "CALL_ENTER");
    }
    assert_eq!(
        s["types"]["Amount"]["size"],
        s["types"]["OtherAmount"]["size"]
    );
    assert_eq!(
        s["cases"]["N05c"]["requires"],
        "trusted_object_type_projection"
    );
}

#[test]
fn n08_has_write_authority_but_no_commitment() {
    let s = spec();
    let case = &s["cases"]["N08"];
    let obj = s["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["role"] == case["role"])
        .unwrap();
    assert_eq!(obj["authority"], "ALT_DOMAIN_RW");
    assert_ne!(obj["words"], case["write_words"]);
    assert!(
        !case["commitment_transaction_local_object_refs"]
            .as_array()
            .unwrap()
            .contains(&case["uncommitted_transaction_local_object_ref"])
    );
    assert_eq!(case["stage"], "TX_EFFECT_CHECK");
}
