//! Independent Stable V1 golden vectors verify that the chain facade and shared Effect V2 reject identically.
//! Missing vectors, missing rows or wrong error classes fail acceptance.

use std::collections::BTreeSet;
use txplane_chain::ledger_abi::{AbiError, decode_effect_stage_request, decode_failure_material};

const VECTORS: &str =
    include_str!("../../../common/txplane_abi/test-vectors/effect-stable-v1.vectors");

fn category(error: Option<AbiError>) -> &'static str {
    match error {
        None => "Ok",
        Some(AbiError::WrongSize { .. }) => "WrongSize",
        Some(AbiError::Truncated) => "Truncated",
        Some(AbiError::TrailingBytes) => "TrailingBytes",
        Some(AbiError::IntegerOverflow) => "IntegerOverflow",
        Some(AbiError::InvalidField(_)) => "InvalidField",
        Some(AbiError::InvalidOffset(_)) => "InvalidOffset",
        Some(AbiError::InvalidReference(_)) => "InvalidReference",
        Some(AbiError::NonCanonicalOrder(_)) => "NonCanonicalOrder",
        Some(AbiError::NonZeroPadding) => "NonZeroPadding",
    }
}

// Public chain classification for shared errors. Expected values come from independent vectors.
fn chain_category(expected: &str) -> &str {
    match expected {
        "InvalidHeaderSize" | "InvalidRecord" | "InvalidRootResult" | "InvalidEvent"
        | "InvalidRecipient" => "InvalidField",
        "InvalidEpochPartition" | "InvalidOwnershipReference" => "InvalidReference",
        "NonCanonicalObjectOrder" | "NonCanonicalProjectionOrder" => "NonCanonicalOrder",
        other => other,
    }
}

fn check_vectors(kind: &str, expected_counts: (usize, usize)) {
    assert!(
        VECTORS.starts_with("# txplane-effect-vectors-stable-v1\n# suite_id=7; effect_version=3\n")
    );
    let mut names = BTreeSet::new();
    let (mut legal, mut malformed) = (0, 0);
    for (line_no, line) in VECTORS.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 4, "line {}", line_no + 1);
        assert!(matches!(fields[0], "stage" | "abort"));
        assert!(names.insert((fields[0], fields[1])), "duplicate vector");
        if fields[0] != kind {
            continue;
        }
        let hex = fields[3];
        assert!(hex.is_ascii() && hex.len() % 2 == 0);
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("invalid golden hex"))
            .collect();
        let error = match kind {
            "stage" => decode_effect_stage_request(&bytes).err(),
            "abort" => decode_failure_material(&bytes).err(),
            _ => unreachable!(),
        };
        assert_eq!(
            category(error),
            chain_category(fields[2]),
            "line {}: {}",
            line_no + 1,
            fields[1]
        );
        if fields[2] == "Ok" {
            legal += 1;
        } else {
            malformed += 1;
        }
    }
    assert_eq!(
        (legal, malformed),
        expected_counts,
        "{kind} coverage changed"
    );
}

#[test]
fn this_chain_agrees_with_the_neutral_abort_vectors() {
    check_vectors("abort", (4, 7));
}

#[test]
fn this_chain_agrees_with_the_neutral_stage_vectors() {
    check_vectors("stage", (2, 23));
}
