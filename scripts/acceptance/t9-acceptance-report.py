#!/usr/bin/env python3
"""Build a machine-readable T9 acceptance report from independent suite results."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from acceptance.t9_suite_inventory import mapped_suites

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments/support/runner"))
from workspace_paths import experiment_status


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    require(isinstance(value, dict), f"{path}: root must be an object")
    return value


def sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def read_status(path: Path) -> tuple[list[dict], dict[str, str]]:
    rows = []
    lookup = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        fields = line.split("\t")
        require(len(fields) == 4, f"{path}:{number}: expected four TSV fields")
        kind, name, status, log = fields
        require(kind in {"GATE", "SUITE"}, f"{path}:{number}: invalid kind")
        require(status in {"PASS", "FAIL", "SKIP"}, f"{path}:{number}: invalid status")
        key = f"{kind}:{name}"
        require(key not in lookup, f"duplicate status row: {key}")
        lookup[key] = status
        rows.append({"kind": kind, "name": name, "status": status, "log": log})
    return rows, lookup


def write_new(path: Path, value: dict) -> None:
    require(not path.exists(), f"output already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=path.name + ".tmp-", delete=False
        ) as target:
            temporary = Path(target.name)
            json.dump(value, target, ensure_ascii=False, sort_keys=True, indent=2)
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def acceptance_overall(
    results: list[dict],
    performance_cases: set[str],
    correctness_only: bool,
    counts: dict[str, int],
    invariant_counts: dict[str, int],
    gate_failed: bool,
    suite_failed: bool,
) -> str:
    """Return the strict verdict while allowing only mode-selected performance omissions."""
    expected_performance_not_run = (
        sum(result["case_id"] in performance_cases and result["status"] == "NOT_RUN"
            for result in results)
        if correctness_only else 0
    )
    unexpected_not_run = counts["NOT_RUN"] - expected_performance_not_run
    if gate_failed or suite_failed or counts["FAIL"] or invariant_counts["FAIL"]:
        return "FAIL"
    if counts["BLOCKED"] or unexpected_not_run or invariant_counts["PASS"] != 10:
        return "INCOMPLETE"
    return "PASS"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--catalog", required=True, type=Path)
    parser.add_argument("--mapping", required=True, type=Path)
    parser.add_argument("--status-tsv", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--performance-report", type=Path)
    parser.add_argument("--correctness-only", action="store_true")
    parser.add_argument("--allow-incomplete", action="store_true")
    parser.add_argument("--logs-retained", action="store_true")
    parser.add_argument("--abi-suite", type=int, choices=(7,), default=7)
    args = parser.parse_args()

    try:
        root = args.repo_root.resolve()
        require(not (args.correctness_only and args.performance_report),
                "correctness-only cannot consume a performance report")
        catalog = read_json(args.catalog)
        mapping = read_json(args.mapping)
        require(catalog.get("version") == 1, "unsupported case catalog")
        cases = catalog.get("cases")
        require(isinstance(cases, list), "case catalog is missing cases")
        case_by_id = {case["id"]: case for case in cases}
        require(len(case_by_id) == len(cases), "duplicate case ID")
        rows, statuses = read_status(args.status_tsv)

        requirements: dict[str, list[str]] = {case_id: [] for case_id in case_by_id}
        selected_suites = mapped_suites(mapping)
        suite_names = {suite["name"] for suite in selected_suites}
        for suite in selected_suites:
            name = suite["name"]
            for case_id in suite["cases"]:
                require(case_id in case_by_id, f"unknown mapped case: {case_id}")
                requirements[case_id].append(name)
        observed_suite_names = {
            row["name"] for row in rows if row["kind"] == "SUITE"
        }
        require(
            observed_suite_names == suite_names,
            "suite execution/mapping drift: "
            f"missing={sorted(suite_names - observed_suite_names)} "
            f"unexpected={sorted(observed_suite_names - suite_names)}",
        )

        blocked = dict(mapping.get("blocked", {}))
        typed_evidence = []
        if args.abi_suite == 7:
            for case_id in mapping["stable_v1"]["unblocked"]:
                require(case_id in blocked, "unknown candidate unblock")
                del blocked[case_id]
            # Only this invocation's logs and current Kernel are eligible.
            # Missing/invalid records become a failed gate, never synthetic PASS.
            evidence_error = None
            try:
                kernel_hash = sha256(root / "kernel/kernel.elf")
                require(kernel_hash is not None, "missing candidate Kernel")
                for row in rows:
                    if row["kind"] != "SUITE" or row["status"] != "PASS":
                        continue
                    log = Path(row["log"]).read_text(encoding="utf-8")
                    # libtest may prefix the first stderr line with `test ...`.
                    kernels = re.findall(r"T9_SMOKE kernel_path=[^\n]* kernel_sha256=([0-9a-f]{64})(?=\s|$)", log)
                    require(kernels and set(kernels) == {kernel_hash}, "mixed/stale Kernel evidence")
                    if row["name"] == "typed-grant-projection":
                        typed_evidence = [json.loads(line.split("=", 1)[1]) for line in log.splitlines()
                                          if line.startswith("T9_TYPE_EVIDENCE=")]
                verify = runpy.run_path(str(Path(__file__).with_name("t9-type-evidence.py")))["verify_type_evidence"]
                verify(typed_evidence)
            except (OSError, ValueError, KeyError, TypeError) as error:
                evidence_error = str(error)
            rows.append({"kind": "GATE", "name": "typed-projection-evidence",
                         "status": "FAIL" if evidence_error else "PASS",
                         "log": "embedded:typed_projection_evidence", "error": evidence_error})
            statuses["GATE:typed-projection-evidence"] = rows[-1]["status"]
        not_run = mapping.get("not_run", {})
        performance_cases = set(mapping.get("performance_cases", []))
        for group in (blocked, not_run):
            require(set(group) <= set(case_by_id), "mapping references unknown cases")
        require(performance_cases <= set(case_by_id), "unknown performance case")
        classified = {case_id for case_id, suites in requirements.items() if suites}
        classified |= set(blocked) | set(not_run) | performance_cases
        require(classified == set(case_by_id), f"unclassified cases: {sorted(set(case_by_id) - classified)}")

        # The selected mode is authoritative. A reused or malformed status file
        # cannot smuggle formal performance evidence into correctness-only output.
        performance_ok = (
            not args.correctness_only
            and statuses.get("GATE:performance-report") == "PASS"
        )
        performance_digest = sha256(args.performance_report) if args.performance_report else None
        results = []
        for case in cases:
            case_id = case["id"]
            evidence = requirements[case_id]
            if case_id in blocked:
                status, reason = "BLOCKED", blocked[case_id]
            elif case_id in not_run:
                status, reason = "NOT_RUN", not_run[case_id]
            elif case_id in performance_cases:
                status = "PASS" if performance_ok else "NOT_RUN"
                if performance_ok:
                    reason = "PERFORMANCE_REPORT_VERIFIED"
                elif args.correctness_only:
                    reason = "PERFORMANCE_SKIPPED_BY_MODE"
                else:
                    reason = "VERIFIED_PERFORMANCE_REPORT_NOT_PROVIDED"
            else:
                suite_states = [statuses.get(f"SUITE:{name}") for name in evidence]
                if args.abi_suite == 7 and case_id == "N05c":
                    suite_states += [statuses.get(f"GATE:{name}") for name in mapping["stable_v1"]["required_gates"]]
                if any(value == "FAIL" for value in suite_states):
                    status, reason = "FAIL", "REQUIRED_SUITE_FAILED"
                elif suite_states and all(value == "PASS" for value in suite_states):
                    status, reason = "PASS", "ALL_REQUIRED_SUITES_PASSED"
                else:
                    status, reason = "NOT_RUN", "REQUIRED_SUITE_NOT_COMPLETED"
            result = {
                "case_id": case_id,
                "abi_suite_id": args.abi_suite,
                "status": status,
                "reason": reason,
                "expected_stage": case["expected"]["stage"],
                "expected_result": case["expected"]["result"],
                "profiles": case["profiles"],
                "evidence_suites": evidence,
            }
            results.append(result)

        counts = {name: sum(result["status"] == name for result in results) for name in ("PASS", "FAIL", "BLOCKED", "NOT_RUN")}
        invariant_path = args.mapping.with_name("invariant-map.json")
        evaluate = runpy.run_path(str(Path(__file__).with_name("t9-invariant-report.py")))["evaluate_invariants"]
        invariants, invariant_counts = evaluate(read_json(invariant_path), results, rows, args.abi_suite)
        gate_failed = any(row["kind"] == "GATE" and row["status"] == "FAIL" for row in rows)
        suite_failed = any(row["kind"] == "SUITE" and row["status"] == "FAIL" for row in rows)
        overall = acceptance_overall(
            results, performance_cases, args.correctness_only, counts,
            invariant_counts, gate_failed, suite_failed)

        artifacts = {
            "kernel_symbol_companion_sha256": sha256(root / "kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel"),
            "lifecycle_observation_sources_sha256": {
                path: sha256(root / path) for path in (
                    "vm/riscv32_vm/src/core/test_support.rs",
                    "vm/riscv32_vm/src/core/vm_state.rs",
                    "chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs",
                    "chain/txplane-chain/tests/serial_callbacks.rs",
                    "chain/txplane-chain/tests/t9_grant_observation/mod.rs",
                    "kernel/src/grant.rs",
                )
            },
            "fault_probe_sha256": sha256(root / "contract-examples/txplane_t9_serial_callback/security-modules/out/fault_probe.txar"),
            "kernel_sha256": sha256(root / "kernel/kernel.elf"),
            "bpa_sha256": sha256(root / "contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa"),
            "security_modules_sha256": {
                name: sha256(root / f"contract-examples/txplane_t9_serial_callback/security-modules/out/{name}")
                for name in (
                    "callback_topology_guard.txar",
                    "no_reentry.txar",
                    "grant_shape_guard.txar",
                    "effect_commitment_guard.txar",
                )
            },
            "performance_report_sha256": performance_digest,
            "performance_workloads_sha256": {
                "w-callback-v1.json": sha256(root / "experiments/workloads/w-callback-v1.json"),
                "w-app-liquidation-v1.json": sha256(root / "experiments/workloads/w-app-liquidation-v1.json"),
            },
        }
        source_status = os.fsdecode(experiment_status(root, acceptance=True)).strip()
        if args.abi_suite == 7:
            artifacts["security_modules_sha256"]["grant_shape_guard.txar"] = sha256(
                root / "contract-examples/txplane_t9_serial_callback/security-modules/out/grant_shape_guard.txar")
            artifacts["type_projection_sources_sha256"] = {path: sha256(root / path) for path in (
                "common/txplane_abi/src/protocol/stable_v1/records/hook/mod.rs",
                "kernel/src/call_enter_facts.rs", "kernel/src/object_table.rs",
                "kernel/src/policy/module.rs",
                "sdk-and-tools/crates/txplane-security-sdk/src/lib.rs",
                "contract-examples/txplane_t9_serial_callback/security-modules/grant_shape_guard/src/lib.rs",
                "vm/riscv32_vm/src/core/memory_txn.rs",
            )}
        report = {
            "schema_version": 1,
            "abi_suite_id": args.abi_suite,
            "candidate": args.abi_suite == 7,
            "active_grant_shape_artifact": "grant_shape_guard.txar" if args.abi_suite == 7 else "grant_shape_guard.txar",
            "typed_projection_evidence": typed_evidence,
            "typed_projection_oracle_sha256": sha256(Path(__file__).with_name("t9-type-evidence.py")),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": "correctness" if args.correctness_only else "full",
            "performance_status": "SKIPPED_BY_MODE" if args.correctness_only else (
                "PASS" if performance_ok else "NOT_RUN"),
            "overall_status": overall,
            "source": {
                "branch": git(root, "branch", "--show-current"),
                "commit": git(root, "rev-parse", "HEAD"),
                "dirty": bool(source_status),
                "status_sha256": hashlib.sha256(source_status.encode()).hexdigest(),
            },
            "catalog_sha256": sha256(args.catalog),
            "mapping_sha256": sha256(args.mapping),
            "invariant_mapping_sha256": sha256(invariant_path),
            "invariant_oracle_sha256": sha256(Path(__file__).with_name("t9-invariant-report.py")),
            "artifacts": artifacts,
            "logs_retained": args.logs_retained,
            "execution": rows,
            "summary": counts,
            "cases": results,
            "invariants": invariants,
            "invariant_summary": invariant_counts,
        }
        write_new(args.output, report)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"T9_ACCEPTANCE_REPORT_FAIL: {error}", file=sys.stderr)
        return 1

    for result in results:
        print(
            "TXPLANE_T9_CASE_RESULT "
            f"case={result['case_id']} status={result['status']} "
            f"expected_stage={result['expected_stage']} expected_result={result['expected_result']} "
            f"reason={result['reason']}"
        )
    for invariant in invariants:
        print("TXPLANE_T9_INVARIANT_RESULT "
              f"id={invariant['invariant_id']} status={invariant['status']} "
              f"blocked_cases={','.join(invariant['blocked_cases']) or 'none'} "
              f"pending_evidence={','.join(invariant['pending_evidence']) or 'none'}")
    print("TXPLANE_T9_INVARIANT_SUMMARY " + " ".join(f"{k.lower()}={v}" for k, v in invariant_counts.items()))
    print(
        "TXPLANE_T9_ACCEPTANCE_SUMMARY "
        f"mode={'correctness' if args.correctness_only else 'full'} "
        f"performance={'SKIPPED_BY_MODE' if args.correctness_only else ('PASS' if performance_ok else 'NOT_RUN')} "
        f"overall={overall} pass={counts['PASS']} fail={counts['FAIL']} "
        f"blocked={counts['BLOCKED']} not_run={counts['NOT_RUN']} output={args.output.resolve()}"
    )
    if overall == "FAIL":
        return 1
    if overall == "INCOMPLETE" and not args.allow_incomplete:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
