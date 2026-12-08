#!/usr/bin/env python3
"""Write one immutable-audit-oriented manifest for a verify.sh result directory.

The scheduler deliberately permits small component-only runs.  This writer
keeps those runs useful without upgrading them into deployment evidence: fields
which require a real Host smoke remain explicitly ``not-run`` / ``null``.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Any


TEST_RESULT = re.compile(
    r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
)
KERNEL_RELEASE = re.compile(rb"TXPLANE_KERNEL_RELEASE_([12])")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def read_metadata(path: Path) -> dict[str, str]:
    metadata: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        metadata[key] = value
    return metadata


def parse_test_result(path: Path) -> dict[str, int] | None:
    if not path.is_file():
        return None
    matches = TEST_RESULT.findall(path.read_text(encoding="utf-8", errors="replace"))
    if not matches:
        return None
    passed, failed, ignored = matches[-1]
    return {"passed": int(passed), "failed": int(failed), "ignored": int(ignored)}


def log_record(path: Path, root: Path) -> dict[str, Any]:
    record: dict[str, Any] = {"path": relative(path, root)}
    if path.is_file():
        record["sha256"] = sha256(path)
        result = parse_test_result(path)
        if result is not None:
            record["test_result"] = result
    else:
        record["missing"] = True
    return record


def read_stages(path: Path, root: Path) -> list[dict[str, Any]]:
    stages: list[dict[str, Any]] = []
    if not path.is_file():
        return stages
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.reader(source, delimiter="\t"):
            if len(row) != 6:
                raise ValueError(f"invalid stage row: {row!r}")
            name, status, command_exit, tee_exit, seconds, logfile = row
            log_path = Path(logfile)
            stages.append(
                {
                    "name": name,
                    "status": status,
                    "command_exit": int(command_exit),
                    "tee_exit": int(tee_exit),
                    "seconds": int(seconds),
                    "raw_log": log_record(log_path, root),
                }
            )
    return stages


def read_component_cases(path: Path, root: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    required = {
        "label",
        "profile",
        "inventory_tests",
        "required_test",
        "passed",
        "failed",
        "ignored",
        "raw_log",
    }
    if rows and set(rows[0]) != required:
        raise ValueError(
            "unexpected component inventory header; expected case and raw-log accounting"
        )
    result: list[dict[str, Any]] = []
    for row in rows:
        raw_log = root / row["raw_log"]
        result.append(
            {
                "label": row["label"],
                "profile": row["profile"],
                "inventory_tests": int(row["inventory_tests"]),
                "required_test": row["required_test"],
                "passed": int(row["passed"]),
                "failed": int(row["failed"]),
                "ignored": int(row["ignored"]),
                "raw_log": log_record(raw_log, root),
            }
        )
    return result


def kernel_release(artifact_manifest: dict[str, Any], artifact_root: Path) -> tuple[int, str]:
    artifacts = artifact_manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("artifact manifest has no artifact list")
    kernels = [item for item in artifacts if item.get("role") == "kernel"]
    if len(kernels) != 1:
        raise ValueError("artifact manifest must contain exactly one kernel")
    path = artifact_root / kernels[0]["path"]
    declared_sha256 = kernels[0].get("sha256")
    if not isinstance(declared_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", declared_sha256):
        raise ValueError("kernel artifact has no valid SHA-256")
    actual_sha256 = sha256(path)
    if actual_sha256 != declared_sha256:
        raise ValueError("kernel artifact SHA-256 does not match its manifest")
    markers = {int(item) for item in KERNEL_RELEASE.findall(path.read_bytes())}
    if len(markers) != 1:
        raise ValueError(f"kernel has ambiguous/missing release marker: {sorted(markers)}")
    return markers.pop(), actual_sha256


def read_smoke(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "evidence" / "host-smoke.json"
    if not path.is_file():
        return {
            "status": "not-run",
            "reason": "no real Host smoke evidence was produced",
            "requested_backends": [],
            "actual_backends": [],
            "suite_id": None,
            "kernel_release": None,
            "artifacts": [],
        }
    evidence = json.loads(path.read_text(encoding="utf-8"))
    if evidence.get("status") != "PASS" or evidence.get("execution_kind") != "real_vm":
        raise ValueError("Host smoke evidence is not a successful real-VM result")
    runs = evidence.get("runs")
    if not isinstance(runs, list) or len(runs) != 2:
        raise ValueError("Host smoke evidence must contain exactly two backend runs")
    requested = [item.get("requested_backend") for item in runs]
    actual = [item.get("actual_backend") for item in runs]
    if requested != ["software-mmu", "host-mmu"] or actual != requested:
        raise ValueError("Host smoke requested/actual backend attestation is incomplete")
    artifacts = evidence.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError("Host smoke evidence has no artifact manifest")
    suite_id = evidence.get("suite_id")
    profile_version = evidence.get("profile_version")
    transactions_per_backend = evidence.get("transactions_per_backend")
    if (
        not isinstance(suite_id, int)
        or isinstance(suite_id, bool)
        or suite_id <= 0
        or not isinstance(profile_version, int)
        or isinstance(profile_version, bool)
        or profile_version <= 0
        or not isinstance(transactions_per_backend, int)
        or isinstance(transactions_per_backend, bool)
        or transactions_per_backend <= 0
        or evidence.get("backend_results_equal") is not True
    ):
        raise ValueError("Host smoke is missing suite/profile/count/equality attestation")
    release, kernel_elf_sha256 = kernel_release(
        artifacts, run_dir / "evidence" / "host-smoke-artifacts"
    )
    return {
        "status": "PASS",
        "raw_evidence": log_record(path, run_dir),
        "requested_backends": requested,
        "actual_backends": actual,
        "suite_id": suite_id,
        "kernel_release": release,
        "kernel_elf_sha256": kernel_elf_sha256,
        "profile_version": profile_version,
        "transactions_per_backend": transactions_per_backend,
        "backend_results_equal": True,
        "artifacts": artifacts.get("artifacts", []),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True, type=Path)
    arguments = parser.parse_args()
    run_dir = arguments.run_dir.resolve()
    metadata = read_metadata(run_dir / "run-metadata.txt")
    stages = read_stages(run_dir / "stages.tsv", run_dir)
    component_cases = read_component_cases(
        run_dir / "evidence" / "host-mmu-components-inventory.tsv", run_dir
    )
    smoke = read_smoke(run_dir)
    manifest = {
        "schema": "txplane.host-mmu.verification-manifest.v1",
        "run": metadata,
        "source_inputs": {
            "status": log_record(run_dir / "source-status.txt", run_dir),
            "patch": log_record(run_dir / "source.patch", run_dir),
            "untracked": log_record(run_dir / "untracked-files.zlist", run_dir),
        },
        "stages": stages,
        "host_mmu_components": {
            "evidence_level": "component",
            "requested_backend": "host-mmu",
            "actual_backend": "not-recorded-by-component-job",
            "cases": component_cases,
            "case_totals": {
                "inventory": sum(item["inventory_tests"] for item in component_cases),
                "passed": sum(item["passed"] for item in component_cases),
                "failed": sum(item["failed"] for item in component_cases),
                "ignored": sum(item["ignored"] for item in component_cases),
            },
        },
        "real_host_smoke": smoke,
        "quick_performance": {
            "scope": "serial engineering survey; no automatic performance threshold or T9 acceptance",
            "artifacts": [log_record(run_dir / "performance" / name, run_dir) for name in
                          ("summary.json", "analysis.html", "overview.png", "performance-report.zip")]
                if (run_dir / "performance").is_dir() else [],
        },
        "limitations": [
            "A component-only result is not a real-engine backend attestation.",
            "Fields under real_host_smoke are evidence only when that job was selected and passed.",
            "This manifest records execution; it does not claim final T1-T10 or deployment acceptance.",
        ],
    }
    output = run_dir / "verification-manifest.json"
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"TXPLANE_VERIFICATION_MANIFEST path={output}")


if __name__ == "__main__":
    main()
