"""Replay the bounded R02 checkpoint against a relocated batch and its source catalog."""
import argparse
import csv
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from build_storage import verify_provenance
from control_closeout import directed_verdict
from control_h0 import verify as verify_h0
from control_inventory import coverage_targets, require
from control_r02 import APPLICATION_SCOPE
from control_workloads import sha
from release_index import contained, read


def verify(checkpoint, batch):
    report = read(checkpoint)
    batch = batch.resolve()
    require(batch.name == report["run_id"], "batch ID differs from checkpoint")
    table = contained(checkpoint.parent, report["checkpoint"]["target_table"])
    require(sha(table) == report["checkpoint"]["target_table_sha256"], "target table digest changed")
    source = verify_provenance(batch / "build")
    require(source["base_commit"] == report["source_commit"] and not source["dirty"],
            "checkpoint expects the recorded clean source")
    catalog = Path("experiments/workloads/control-security/v1/inventory.json")
    root = Path(__file__).resolve().parents[2]
    catalog_path = root / catalog
    require(sha(catalog_path) == source["files"][catalog.as_posix()], "source target catalog changed")
    decision = report["checkpoint"]["application_selection"]
    for application, selection in APPLICATION_SCOPE.items():
        require(decision[application] == selection, "application scope differs from the registered decision")
    denominators = coverage_targets(read(catalog_path))

    observations = {}
    for role in ("targets", "h0", "directed"):
        ref = report[role]
        path = batch / Path(ref["path"]).name
        require(sha(path) == ref["sha256"], "checkpoint evidence differs: " + role)
        observations[role] = read(path)
    require(observations["targets"]["source_commit"] == source["base_commit"],
            "target observations name a different source")
    require(verify_h0(batch) == observations["h0"], "H0 replay differs")
    directed = directed_verdict(batch, source["files"])
    require(directed["status"] == "PASS" and directed == observations["directed"], "directed replay differs")
    tests = directed["tests"]
    witnessed = set()
    with table.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    keyed = {(row["case_id"], row["target_id"]): row for row in rows}
    expected = {(case, target) for case, targets in denominators.items() for target in targets}
    require(len(rows) == len(keyed) and set(keyed) == expected, "missing or duplicate catalog row")
    counts = {}
    for case, targets in denominators.items():
        recorded = observations["targets"]["cases"][case]
        require(len(recorded) == len(targets) and {x["target_id"] for x in recorded} == set(targets),
                "recorded target IDs differ: " + case)
        covered = 0
        for item in recorded:
            target = item["target_id"]
            row = keyed[case, target]
            require(row["status"] == item["status"] and row["responsible_role"] and row["evidence_or_gap"],
                    "target disposition differs: " + target)
            evidence = (row["source_test"], row["raw_relative_to_batch"], row["raw_sha256"])
            if item["status"] == "directed-test-verified":
                actual = tests[target]
                require(evidence == (actual["test"], "directed/" + actual["log"], actual["log_sha256"])
                        and evidence == (item["test"], item["evidence"], item["evidence_sha256"])
                        and sha(contained(batch, row["raw_relative_to_batch"])) == row["raw_sha256"],
                        "target witness differs: " + target)
                covered += 1
                witnessed.add(target)
            else:
                require(item["status"] == "unverified-in-this-run" and not any(evidence),
                        "unverified row contains a witness: " + target)
        counts[case] = dict(required=len(targets), directed_verified=covered)
    require(counts == report["cases"], "per-case counts differ")
    verified = sum(row["directed_verified"] for row in counts.values())
    extensions = set(tests) - witnessed
    require(all(target.startswith("extension/") for target in extensions),
            "unclassified directed test outside checkpoint")
    totals = dict(original_targets=len(rows), original_targets_with_directed_evidence=verified,
                  original_targets_without_evidence_in_this_batch=len(rows)-verified,
                  extension_bindings_outside_denominators=len(extensions))
    require(all(report["checkpoint"][key] == number for key, number in totals.items()), "checkpoint totals differ")
    require(report["h0_cases"] == len(observations["h0"]["cases"])
            and report["directed_tests"] == len({row["test"] for row in tests.values()})
            and report["directed_target_bindings"] == len(tests), "checkpoint witness counts differ")
    require(report["full_e04"] == observations["targets"]["full_e04"] == "INCOMPLETE"
            and report["full_c2"] == observations["targets"]["full_c2"] == "INCOMPLETE",
            "bounded checkpoint qualification differs")
    return dict(status="PASS", source_commit=source["base_commit"], full_e04=report["full_e04"],
                full_c2=report["full_c2"], cases=counts, **totals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("batch", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.checkpoint.resolve(), args.batch), indent=2, sort_keys=True))
