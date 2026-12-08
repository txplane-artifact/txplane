//! Emit deterministic host boundary inputs. Not a linked executable Profile,
//! RV32 budget measurement, or proof of candidate-publication atomicity.
use std::{env, fs, path::Path};
use txplane_abi::suite::stable_v1::{
    entry_abi::{EntryAbiRecordV1, EntryAbiWireView, validate_entry_metadata_bundle_v2},
    execution_profile::*,
    hook::{ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1},
};
use txplane_kernel_module::{
    EntryMetadataSpec, build_entry_metadata_bundle,
    capacity::{
        CONTRACT_TABLE_MAX_ENTRIES, ENTRY_METADATA_MAX_ENTRIES, check_demo_transaction_capacity,
    },
};

fn append<const N: usize>(blob: &mut Vec<u8>, rows: &[[u8; N]]) -> ProfileTableRefV1 {
    let reference = ProfileTableRefV1::new(blob.len() as u32, rows.len() as u32, N as u32);
    for row in rows {
        blob.extend_from_slice(row);
    }
    reference
}

// Eight single-module slices at the END of the KCALL directory maximize the
// prior-row rescan for this fixed layout. Same module across different slices
// is legal; duplicate modules inside a single slice are not.
fn profile(kcall_count: usize, config_len: usize) -> Vec<u8> {
    profile_tables(
        kcall_count,
        config_len,
        PROFILE_MAX_KCALL_HOOK_COUNT as usize,
        1,
    )
}

fn profile_tables(kcall_count: usize, config_len: usize, hooks: usize, modules: usize) -> Vec<u8> {
    assert!(kcall_count >= hooks && config_len >= 4);
    let mut bytes = vec![0; EXECUTION_PROFILE_HEADER_SIZE];
    let mut header = ExecutionProfileV5::empty(0);
    header.active_revision_digest = [1; 32]; // Structural fixture, deliberately NOT a cryptographic seal.
    header.kernel_release_digest_ref = 1;
    let descriptors: Vec<_> = (0..modules)
        .map(|i| {
            KernelModuleDescriptorV1 {
                module_id: i as u32 + 1,
                module_kind: MODULE_KIND_SECURITY,
                code_digest_ref: 1,
                abi_version: 3,
                entry_offset: 0x100,
                stack_budget: 1024,
                trace_requirement: TRACE_REQUIREMENT_EFFECT,
            }
            .to_le_bytes()
        })
        .collect();
    header.module_descriptor_table = append(&mut bytes, &descriptors);
    header.code_digest_table = append(&mut bytes, &[[1u8; CodeDigestV1::BYTE_LEN]]);
    let rows: Vec<_> = (0..kcall_count)
        .map(|i| {
            KCallTableEntryV2 {
                kcall_id: i as u32 + 1,
                security_first: if i >= kcall_count - hooks {
                    (i - (kcall_count - hooks)) as u32
                } else {
                    0
                },
                security_count: u32::from(i >= kcall_count - hooks),
                ..Default::default()
            }
            .to_le_bytes()
        })
        .collect();
    header.kcall_table = append(&mut bytes, &rows);
    header.kcall_security_table = append(
        &mut bytes,
        &vec![
            KCallSecurityRuntimeEntryV1 {
                module_descriptor_ref: 1,
                module_config_ref: 1,
            }
            .to_le_bytes();
            hooks
        ],
    );
    header.helper_table = append(
        &mut bytes,
        &[SecurityModuleHelperTableV2::canonical().to_le_bytes()],
    );
    header.cost_schedule_table = append(
        &mut bytes,
        &[HostWorkCostEntryV1 {
            cost_key: COST_KEY_EFFECT_OBSERVE_V1,
            base: 64,
            per_input_unit: 8,
            per_output_byte: 4,
        }
        .to_le_bytes()],
    );
    header.resource_limits_table =
        append(&mut bytes, &[ResourceLimitsV1::demo_limits().to_le_bytes()]);
    header.module_config_table = append(
        &mut bytes,
        &[ModuleConfigRuntimeEntryV1 {
            offset: 4,
            length: (config_len - 4) as u32,
        }
        .to_le_bytes()],
    );
    header.config_bytes = ProfileSpanRefV1 {
        offset: bytes.len() as u32,
        length: config_len as u32,
    };
    bytes.extend_from_slice(&vec![0; config_len]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    header.total_size = bytes.len() as u32;
    bytes[..EXECUTION_PROFILE_HEADER_SIZE].copy_from_slice(&header.to_le_bytes());
    bytes
}

fn entries(count: usize) -> Vec<u8> {
    let specs: Vec<_> = (0..count)
        .map(|id| {
            let abi = EntryAbiRecordV1 {
                contract_handle: 0,
                entry_id: id as u32,
                ..Default::default()
            };
            // Exercise the entry-count boundary with the current compact wire.
            // Fixed carriers reserve all type/object slots even for an empty
            // signature and hit the independent byte budget before this count.
            let fixed = abi.to_le_bytes();
            let view = EntryAbiWireView::parse(&fixed).unwrap();
            let mut entry_abi = vec![0; view.compact_abi_len()];
            let mut access_plan = vec![0; view.compact_plan_len()];
            view.write_compact_abi(|offset, value| {
                entry_abi[offset..offset + value.len()].copy_from_slice(value)
            });
            view.write_compact_plan(|offset, value| {
                access_plan[offset..offset + value.len()].copy_from_slice(value)
            });
            EntryMetadataSpec {
                entry_id: id as u32,
                external_entry_offset: 0x100 + id as u32 * 4,
                visibility: ENTRY_VISIBILITY_PUBLIC,
                caller_handles: vec![],
                entry_abi,
                access_plan,
                bindings: vec![],
            }
        })
        .collect();
    build_entry_metadata_bundle(&specs).unwrap()
}

struct Fixture {
    name: &'static str,
    family: &'static str,
    bytes: Vec<u8>,
    error: Option<&'static str>,
}

fn fixtures() -> Vec<Fixture> {
    let hooks = PROFILE_MAX_KCALL_HOOK_COUNT as usize;
    let baseline = profile(hooks, 8).len() - hooks * KCallTableEntryV2::BYTE_LEN;
    let count = (EXECUTION_PROFILE_MAX_BYTES - baseline) / KCallTableEntryV2::BYTE_LEN;
    let maximal = profile(count, 8);
    let header = ExecutionProfileV5::from_le_bytes(&maximal).unwrap();
    let mut overlap = maximal.clone();
    let final_row = header.kcall_table.offset as usize + (count - 1) * KCallTableEntryV2::BYTE_LEN;
    // security_first of the last row aliases the preceding slice.
    overlap[final_row + 12..final_row + 16].copy_from_slice(&((hooks - 2) as u32).to_le_bytes());
    let mut bad_slice = maximal.clone();
    bad_slice[final_row + 12..final_row + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut bad_config = maximal.clone();
    let config_ref = header.module_config_table.offset as usize;
    bad_config[config_ref..config_ref + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut at_byte_limit = maximal.clone();
    // The exact-byte fixture must extend its referenced config payload. Raw
    // trailing zeros are not canonical padding beyond the final aligned span.
    let slack = EXECUTION_PROFILE_MAX_BYTES - at_byte_limit.len();
    let mut exact_header = header;
    exact_header.config_bytes.length += slack as u32;
    exact_header.total_size = EXECUTION_PROFILE_MAX_BYTES_U32;
    let config_length_offset = header.module_config_table.offset as usize + 4;
    let config_length = u32::from_le_bytes(
        at_byte_limit[config_length_offset..config_length_offset + 4]
            .try_into()
            .unwrap(),
    );
    at_byte_limit[config_length_offset..config_length_offset + 4]
        .copy_from_slice(&(config_length + slack as u32).to_le_bytes());
    at_byte_limit.resize(EXECUTION_PROFILE_MAX_BYTES, 0);
    at_byte_limit[..EXECUTION_PROFILE_HEADER_SIZE].copy_from_slice(&exact_header.to_le_bytes());
    let mut over_byte_limit = at_byte_limit.clone();
    over_byte_limit.push(0);
    over_byte_limit[12..16].copy_from_slice(&(EXECUTION_PROFILE_MAX_BYTES_U32 + 1).to_le_bytes());
    let mut over_aligned_limit = over_byte_limit.clone();
    over_aligned_limit.resize(EXECUTION_PROFILE_MAX_BYTES + 4, 0);
    over_aligned_limit[12..16]
        .copy_from_slice(&(EXECUTION_PROFILE_MAX_BYTES_U32 + 4).to_le_bytes());
    let entry_limit = entries(ENTRY_METADATA_MAX_ENTRIES);
    let entry_header = EntryMetadataBundleHeaderV1::from_le_bytes(
        &entry_limit[..EntryMetadataBundleHeaderV1::BYTE_LEN],
    )
    .unwrap();
    let first = entry_header.entry_records_offset as usize;
    let entry_record = EntryMetadataRecordV1::from_le_bytes(
        &entry_limit[first..first + EntryMetadataRecordV1::BYTE_LEN],
    )
    .unwrap();
    let mut wrong_target = entry_limit.clone();
    let abi_entry = entry_record.entry_abi_offset as usize + 4;
    wrong_target[abi_entry..abi_entry + 4].copy_from_slice(&999u32.to_le_bytes());
    let mut wrong_plan = entry_limit.clone();
    let plan_entry = entry_record.access_plan_offset as usize + 4;
    wrong_plan[plan_entry..plan_entry + 4].copy_from_slice(&999u32.to_le_bytes());
    vec![
        Fixture {
            name: "profile-nonempty-slices-max-rows",
            family: "profile",
            bytes: maximal,
            error: None,
        },
        Fixture {
            name: "profile-one-more-row",
            family: "profile",
            bytes: profile(count + 1, 8),
            error: Some("InvalidTotalSize"),
        },
        Fixture {
            name: "profile-byte-limit",
            family: "profile",
            bytes: at_byte_limit,
            error: None,
        },
        Fixture {
            name: "profile-byte-limit-plus-one",
            family: "profile",
            bytes: over_byte_limit,
            error: Some("InvalidTotalSize"),
        },
        Fixture {
            name: "profile-byte-limit-aligned-overflow",
            family: "profile",
            bytes: over_aligned_limit,
            error: Some("InvalidTotalSize"),
        },
        Fixture {
            name: "profile-modules-limit",
            family: "profile",
            bytes: profile_tables(hooks, 8, hooks, PROFILE_MAX_MODULE_COUNT as usize),
            error: None,
        },
        Fixture {
            name: "profile-modules-limit-plus-one",
            family: "profile",
            bytes: profile_tables(hooks, 8, hooks, PROFILE_MAX_MODULE_COUNT as usize + 1),
            error: Some("CapacityExceeded"),
        },
        Fixture {
            name: "profile-hooks-limit",
            family: "profile",
            bytes: profile_tables(hooks, 8, hooks, 1),
            error: None,
        },
        Fixture {
            name: "profile-hooks-limit-plus-one",
            family: "profile",
            bytes: profile_tables(hooks + 1, 8, hooks + 1, 1),
            error: Some("CapacityExceeded"),
        },
        Fixture {
            name: "profile-config-limit",
            family: "profile",
            bytes: profile(hooks, PROFILE_MAX_MODULE_CONFIG_BYTES as usize),
            error: None,
        },
        Fixture {
            name: "profile-config-limit-plus-one",
            family: "profile",
            bytes: profile(hooks, PROFILE_MAX_MODULE_CONFIG_BYTES as usize + 1),
            error: Some("CapacityExceeded"),
        },
        Fixture {
            name: "profile-overlapping-slices",
            family: "profile",
            bytes: overlap,
            error: Some("OverlappingSlices"),
        },
        Fixture {
            name: "profile-slice-overflow",
            family: "profile",
            bytes: bad_slice,
            error: Some("InvalidValue"),
        },
        Fixture {
            name: "profile-config-overflow",
            family: "profile",
            bytes: bad_config,
            error: Some("OutOfRange"),
        },
        Fixture {
            name: "entries-limit",
            family: "entry-metadata",
            bytes: entry_limit,
            error: None,
        },
        Fixture {
            name: "entries-limit-plus-one",
            family: "entry-metadata",
            bytes: {
                let mut bytes = entries(ENTRY_METADATA_MAX_ENTRIES);
                bytes[12..16]
                    .copy_from_slice(&((ENTRY_METADATA_MAX_ENTRIES + 1) as u32).to_le_bytes());
                bytes
            },
            error: Some("Layout"),
        },
        Fixture {
            name: "entries-wrong-target",
            family: "entry-metadata",
            bytes: wrong_target,
            error: Some("Abi"),
        },
        Fixture {
            name: "entries-wrong-plan",
            family: "entry-metadata",
            bytes: wrong_plan,
            error: Some("DerivedPlanMismatch"),
        },
    ]
}

fn validate(fixture: &Fixture) -> Result<(), String> {
    match fixture.family {
        "profile" => ExecutionProfileV5::decode_and_validate(&fixture.bytes)
            .map(|_| ())
            .map_err(|e| format!("{e:?}")),
        "entry-metadata" => validate_entry_metadata_bundle_v2(&fixture.bytes)
            .map(|_| ())
            .map_err(|e| format!("{e:?}")),
        _ => unreachable!(),
    }
}

fn run(output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(output)?;
    fs::write(
        output.join("report.json"),
        "{\"status\":\"IN_PROGRESS\",\"scope\":\"host-structural-only\"}\n",
    )?;
    let fixtures = fixtures();
    // Validate all outcomes before emitting any input or success report.
    for fixture in &fixtures {
        assert_eq!(
            validate(fixture).err().as_deref(),
            fixture.error,
            "{}",
            fixture.name
        );
    }
    let plans = [
        ("members-limit", vec![1; CONTRACT_TABLE_MAX_ENTRIES], true),
        (
            "members-limit-plus-one",
            vec![1; CONTRACT_TABLE_MAX_ENTRIES + 1],
            false,
        ),
        (
            "combined-entry-limit",
            vec![2; ENTRY_METADATA_MAX_ENTRIES / 2],
            true,
        ),
        (
            "combined-entry-limit-plus-one",
            vec![ENTRY_METADATA_MAX_ENTRIES, 1],
            false,
        ),
    ];
    let mut cases = Vec::new();
    for (name, counts, should_pass) in plans {
        let result = check_demo_transaction_capacity(&counts);
        assert_eq!(result.is_ok(), should_pass, "{name}");
        cases.push(serde_json::json!({"name": name, "family": "transaction-capacity", "member_entry_counts": counts,
            "expected": if should_pass {"ACCEPT"} else {"REJECT"}, "error": result.err().map(|e| e.to_string())}));
    }
    for fixture in &fixtures {
        let file = format!("{}.bin", fixture.name);
        fs::write(output.join(&file), &fixture.bytes)?;
        cases.push(serde_json::json!({"name": fixture.name, "family": fixture.family, "file": file,
            "bytes": fixture.bytes.len(), "expected": if fixture.error.is_none() {"ACCEPT"} else {"REJECT"}, "error": fixture.error}));
    }
    let header = ExecutionProfileV5::from_le_bytes(&fixtures[0].bytes).unwrap();
    let scans: u32 = (header.kcall_table.count - header.kcall_security_table.count
        ..header.kcall_table.count)
        .sum();
    let report = serde_json::json!({
        "schema": "txplane.capacity-fixtures.v1", "scope": "host-structural-only", "status": "PASS",
        "limits": {"members": CONTRACT_TABLE_MAX_ENTRIES, "combined_entries": ENTRY_METADATA_MAX_ENTRIES,
            "profile_bytes": EXECUTION_PROFILE_MAX_BYTES, "config_bytes": PROFILE_MAX_MODULE_CONFIG_BYTES},
        "nonempty_slice_layout": {"kcall_rows": header.kcall_table.count, "security_rows": header.kcall_security_table.count,
            "prior_row_scans": scans, "maximality": "max KCALL rows for this fixed layout, not a global worst-case proof"},
        "runtime_budget": "NOT_RUN", "candidate_failure_publication": "NOT_RUN",
        "profile_link_and_digest_admission": "NOT_RUN", "cases": cases,
    });
    fs::write(
        output.join("report.json"),
        format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    println!(
        "capacity fixtures: {} cases PASS (host structural only); {}",
        cases.len(),
        output.display()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let output = args
        .next()
        .ok_or("usage: capacity-fixtures <output-directory>")?;
    if args.next().is_some() {
        return Err("usage: capacity-fixtures <output-directory>".into());
    }
    run(Path::new(&output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_boundaries_use_common_validation_with_precise_errors() {
        for fixture in fixtures() {
            assert_eq!(
                validate(&fixture).err().as_deref(),
                fixture.error,
                "{}",
                fixture.name
            );
        }
    }

    #[test]
    fn fixture_bytes_are_deterministic() {
        for (first, second) in fixtures().iter().zip(fixtures()) {
            assert_eq!(first.bytes, second.bytes, "{}", first.name);
        }
    }
}
