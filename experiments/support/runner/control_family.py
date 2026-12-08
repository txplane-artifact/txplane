"""E04 supplemental boundary checks on the real paired E02 ownership callbacks."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from control_inventory import require
from performance_host import exclusive, inherited_lease

ROOT = Path(__file__).resolve().parents[3]
SELECTION = "E02-FAMILY"
NATIVE = {
    "family/logical-close-before-resume": ("minikernel", "grant::family_tests::callback_transfer_closes_old_family_without_touching_dormant_pte", "kernel/tests/grant_families.rs"),
    "family/ownership-round-trip": ("minikernel", "grant::family_tests::ownership_round_trip_does_not_resurrect_old_family_or_slot_identity", "kernel/tests/grant_families.rs"),
    "family/derived-status": ("minikernel", "grant::family_tests::family_aggregation_matches_eager_status_oracle_through_retire_and_suspend", "kernel/tests/grant_families.rs"),
    "family/independent-read-root": ("minikernel", "grant::family_tests::independent_read_survives_address_transfer_and_blocks_conflicting_new_owner", "kernel/tests/grant_families.rs"),
}


def boundary(case, execution):
    from family import family_timeline, identity
    from oracle import accounting, failure, failure_reference, returned
    from real_evidence import cleanup
    calls, resume = family_timeline(case, execution)
    obs, receipt = execution["observations"], execution["receipt"]
    op = case["op"]
    terminal = obs["termination"]
    require(len(terminal) == 1 and terminal[0]["transaction"] == receipt["transaction"]
            and terminal[0]["class"] == case["terminal"], "wrong terminal boundary")
    cleanup(execution)
    fee = accounting(execution, case)
    require(receipt["fee"]["amount"] == fee["actual_gas"], "fee settlement differs from execution")
    host = [row["kind"] for row in obs["host"]]
    if op == 31:
        attempt = calls[-1]
        require(identity(attempt) == identity(resume) and attempt["sequence"] > resume["sequence"]
                and (attempt["request_selector"], attempt["request_value"]) == (1, 1)
                and not any(row["kind"] == "ContextInstalled" and row["mode"] == "User"
                            and row["sequence"] > attempt["sequence"] for row in obs["vm"]),
                "denied CALL entered a new user frame")
        require(failure(execution) == failure_reference(case) and returned(execution) is None
                and receipt["status"].startswith("Rejected(") and not obs["effects"]
                and not any(receipt[k] for k in ("changed", "created", "deleted", "events"))
                and host.count("LedgerAbort") == 1 and "LedgerStage" not in host and "ChainCommitFinish" not in host
                and all(execution["after"][k] == execution["before"][k] for k in ("objects", "bindings")),
                "denied CALL changed business state or reached staging")
        label = "old-loan-call-rejected"
    else:
        require(receipt["status"] == "Committed" and receipt["changed"] == [101]
                and not receipt["events"] and host.count("LedgerStage") == host.count("ChainCommitFinish") == 1
                and host.index("LedgerStage") < host.index("ChainCommitFinish") and "LedgerAbort" not in host,
                "handoff did not reach one stage and one commit")
        require(len(obs["effects"]) == 1 and len(obs["effects"][0]["objects"]) == 1, "missing ownership effect")
        staged = obs["effects"][0]["objects"][0]
        final = execution["after"]["objects"][0]
        expected = [42 if op == 30 else 7] + [0] * (case["length"] - 1)
        require(final["id"] == 101 and final["value"]["bytes"] == staged["data"] == expected
                and staged["operation"] == "Update" and staged["id"] == 0
                and staged["ownership"]["recipient"] == {"address": [77] + [0]*31}
                and final["value"]["owner"] == "address:0x" + (bytes([77]) + bytes(31)).hex(),
                "staged handoff differs from independently expected ledger result")
        if op == 30:
            stores = [row for row in obs["vm"] if row["kind"] == "ObjectStore" and row["mode"] == "User"]
            handle = execution["source_pages"][0]["handle"]
            require(len(stores) == 1, "successor must perform exactly one observed object store")
            store = stores[0]
            require(identity(store) == identity(resume) and store["owner"] == resume["owner"]
                    and store["ids"] == [handle] and store["output"] == [42, 0, 0, 0]
                    and calls[5]["sequence"] < store["sequence"] < calls[6]["sequence"],
                    "object store is outside the resumed successor's lookup and handoff")
        label = "successor-write-committed" if op == 30 else "released-borrower-resumed"
    return dict(boundary=label, resume_sequence=resume["sequence"], gas=fee["actual_gas"])


def inspect_transactions(batch):
    import pipeline as e02
    from contract import manifest
    source = e02.verify_source(batch)
    for name in ("experiments/support/runner/control_family.py", "experiments/support/runner/control_closeout.py",
                 "experiments/support/runner/real_evidence.py", "experiments/support/runner/control_inventory.py",
                 "experiments/e02-authorization/family.py", "experiments/e02-authorization/pipeline.py",
                 "experiments/e02-authorization/contract.py", "experiments/e02-authorization/oracle.py"):
        require(e02.sha(ROOT/name) == source["files"][name], "verifier differs from the recorded source: " + name)
    e02.verify_artifacts(batch)
    index, frozen = e02.read(batch/"batch.json"), e02.read(batch/"contract.json")
    require(index["batch"] == batch.name and index["contract"] == e02.CONTRACT
            and frozen == manifest(index["profile"], index["selection"])
            and all(e02.sha(batch/path) == digest for path, digest in index["frozen"].items()),
            "E02 contract or source binding changed")
    cases = [c for c in frozen["cases"] if c["unit"] == SELECTION]
    require(len(cases) == 6, "all three pairs are required")
    rows = {}
    for case in cases:
        task = dict(case=case, condition="fresh")
        record, raw = e02.load_record(batch, task, recheck=True)
        require(record["oracle"]["status"] == "pass", "native family evidence failed")
        rows[case["id"]] = dict(raw_sha256=record["raw_sha256"], **boundary(case, raw["execution"]))
    return dict(status="PASS", cases=rows, source_commit=source["base_commit"],
                source_patch_sha256=source["patch_sha256"], source_sha256=e02.sha(batch/"source.json"))


def native_command(batch):
    import pipeline as e02
    tool = e02.read(batch/"toolchains.json")["toolchains"]["kernel"]
    return ["cargo", "+" + tool["toolchain"], "test", "--offline", "--locked", "--lib", "--no-run",
            "--message-format=json", "--manifest-path", "kernel/Cargo.toml", "--target", tool["rustc"]["host"]]


def evaluate_group(directory, action, *, jobs, resume, parent_source):
    import pipeline as e02
    from contract import manifest
    from control_closeout import directed_verdict, run_directed
    batch = directory / ("e02-" + directory.parent.name)
    if action in ("prepare", "run", "all"):
        directory.mkdir(parents=True, exist_ok=True)
        if not batch.exists():
            e02.initialize_batch(ROOT, batch, manifest("quick", SELECTION), SELECTION)
        else:
            require(resume, "use --resume for an existing authority batch")
    index = e02.read(batch/"batch.json")
    require(index["selection"] == SELECTION and index["profile"] == "quick"
            and e02.read(batch/"contract.json") == manifest("quick", SELECTION), "wrong supplemental workload")
    source = e02.verify_source(batch)
    if parent_source:
        other = e02.read(parent_source)
        require(all(other[k] == source[k] for k in ("base_commit", "patch_sha256", "files", "layout")),
                "E04 and authorization evidence have different source identities")
    if action in ("prepare", "run", "all"):
        with exclusive():
            e02.internal(batch, "prepare" if action == "prepare" else "run", jobs, resume)
        if not (directory/"directed/seal.json").is_file():
            run_directed(ROOT, directory/"directed", source["files"], tests=NATIVE, command=native_command(batch))
        if action == "prepare":
            return {"status": "PREPARED"}
    report = inspect_transactions(batch)
    native = directed_verdict(directory, source["files"], tests=NATIVE, command=native_command(batch))
    require(native["status"] == "PASS", "required native grant-family evidence missing")
    report.update(native=native["targets"], fixed_catalog_contribution=0)
    saved = directory/"authority-report.json"
    if saved.exists():
        require(e02.read(saved) == report, "saved supplemental verdict differs from recomputation")
    elif action == "verify":
        raise ValueError("missing supplemental verdict")
    else:
        e02.dump(saved, report)
    return report


def launch(directory, action, *, jobs=1, resume=False, parent_source=None):
    # Isolate the E02 modules named build/oracle/contract from the E04 runner.
    cmd = [sys.executable, "-B", __file__, action, str(directory), "--jobs", str(jobs)]
    if resume:
        cmd.append("--resume")
    if parent_source is not None:
        cmd.extend(("--parent-source", str(parent_source)))
    subprocess.run(cmd, check=True, pass_fds=inherited_lease() or ())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run", "all", "verify", "collect"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 5))
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--parent-source", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT/"experiments/e02-authorization"))
    result = evaluate_group(args.directory.resolve(), args.action, jobs=args.jobs,
                            resume=args.resume, parent_source=args.parent_source)
    print(json.dumps(result, sort_keys=True))
