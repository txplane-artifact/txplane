use txplane_build::entry::{EntryMode, MAX_SCALAR_POSITIONS, entry_table};

#[test]
fn scalar_entries_preserve_the_business_signature_in_both_modes() {
    for count in [4, 5, MAX_SCALAR_POSITIONS] {
        for (mode, expected_mode, symbol) in [
            ("shared", EntryMode::Shared, "__txplane_domain_entry"),
            (
                "independent",
                EntryMode::Independent,
                "__txplane_entry_probe_run",
            ),
        ] {
            let parameters = vec!["u32"; count].join(", ");
            let syntax = syn::parse_file(&format!(
                "txplane_domain_entry!(module = \"probe\", mode = {mode}, entries {{
                0 => run({parameters})
            }});"
            ))
            .unwrap();
            let table = entry_table(&syntax)
                .expect("scalar arguments fit the Stable ABI")
                .unwrap();
            assert_eq!(table.mode, expected_mode);
            assert_eq!(table.entries.len(), 1);
            let entry = &table.entries[0];
            assert_eq!(entry.id, 0);
            assert_eq!(entry.name, "run");
            assert_eq!(entry.parameters, vec!["u32"; count]);
            assert_eq!(table.symbol(entry), symbol);
        }
    }
}

#[test]
fn over_budget_arguments_and_unsupported_scalar_types_remain_rejected() {
    for mode in ["shared", "independent"] {
        let excess = vec!["u32"; MAX_SCALAR_POSITIONS + 1].join(", ");
        for parameters in [excess.as_str(), "u32, u32, u32, u64", "u64", "bytes, u32"] {
            let syntax = syn::parse_file(&format!(
                "txplane_domain_entry!(module = \"probe\", mode = {mode}, entries {{
                    0 => run({parameters})
                }});"
            ))
            .unwrap();
            assert!(
                entry_table(&syntax).is_err(),
                "must reject {parameters} in {mode} mode"
            );
        }
    }
}
