#!/usr/bin/env python3
"""Validate a T9 P01-P07 report against frozen, runner-independent workloads."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_WORKLOADS = (
    REPO_ROOT / "experiments/workloads/w-callback-v1.json",
    REPO_ROOT / "experiments/workloads/w-app-liquidation-v1.json",
)
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_MODULES = {
    "callback_topology_guard.txar",
    "effect_commitment_guard.txar",
    "grant_shape_guard.txar",
    "no_reentry.txar",
}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    require(isinstance(value, dict), f"{path}: root must be an object")
    return value


def expected_variants(paths: list[Path]) -> dict[tuple[str, str], dict]:
    expected: dict[tuple[str, str], dict] = {}
    for path in paths:
        workload = read_json(path)
        require(workload.get("schema_version") == 1, f"{path}: unsupported schema")
        for case in workload.get("variants", []):
            key = (case.get("case_id"), case.get("variant"))
            require(all(isinstance(value, str) and value for value in key), f"{path}: invalid variant key")
            require(case.get("expected_outcome") in {"allow", "deny"}, f"{path}: invalid expected outcome for {key}")
            require(type(case.get("mode")) is int and 0 <= case["mode"] <= 0xFFFFFFFF, f"{path}: invalid mode for {key}")
            require(key not in expected, f"duplicate frozen variant: {key}")
            expected[key] = case
    return expected


def validate(report: dict, expected: dict[tuple[str, str], dict], allow_diagnostic: bool,
             expected_suite: int | None = None) -> None:
    require(report.get("schema_version") == 1, "unsupported report schema")
    # Historical schema-1 reports predate candidate selection and belong only
    # to Suite 4. Stable V1 must be explicit and hash its actual ABI V3 module.
    suite = report.get("abi_suite_id")
    require(type(suite) is int and suite == 7, "unsupported abi_suite_id")
    require(expected_suite is None or suite == expected_suite, "performance report Suite does not match selected Suite")
    measurement_class = report.get("measurement_class")
    if allow_diagnostic:
        require(measurement_class in {"diagnostic", "formal-candidate"}, "invalid measurement_class")
    else:
        require(measurement_class == "formal-candidate", "report is not a formal-candidate")

    repetitions = report.get("repetitions")
    warmup = report.get("warmup")
    require(type(repetitions) is int and repetitions > 0, "repetitions must be positive")
    require(type(warmup) is int and warmup >= 0, "warmup must be non-negative")

    hardware = report.get("hardware", {})
    if measurement_class == "formal-candidate":
        require(hardware.get("single_cpu_pinned") is True, "formal report is not single-CPU pinned")
        require(re.fullmatch(r"[0-9]+", hardware.get("cpus_allowed_list", "")), "formal CPU affinity is not one CPU")

    artifacts = report.get("artifacts", {})
    require(SHA256.fullmatch(artifacts.get("kernel_sha256", "")), "invalid Kernel digest")
    module_hashes = artifacts.get("security_modules_sha256", {})
    required_modules = REQUIRED_MODULES
    require(set(module_hashes) == required_modules, "security-module digest set is incomplete or unexpected")
    require(all(SHA256.fullmatch(value or "") for value in module_hashes.values()), "invalid security-module digest")

    samples = report.get("samples")
    require(isinstance(samples, list), "samples must be an array")
    require(len(samples) == len(expected) * repetitions, "unexpected sample count")
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for sample in samples:
        require(isinstance(sample, dict), "sample must be an object")
        key = (sample.get("case_id"), sample.get("variant"))
        require(key in expected, f"unexpected variant: {key}")
        require(sample.get("outcome") == expected[key]["expected_outcome"], f"wrong outcome for {key}")
        expected_input = hashlib.sha256(expected[key]["mode"].to_bytes(4, "little")).hexdigest()
        require(sample.get("input_sha256") == expected_input, f"wrong frozen input mode for {key}")
        require(type(sample.get("elapsed_ns")) is int and sample["elapsed_ns"] > 0, f"invalid elapsed_ns for {key}")
        require(sample.get("native_unit") == "RiscvInstruction", f"wrong native unit for {key}")
        for field in ("native_instructions", "kcalls", "hcalls", "copied_bytes", "cross_domain_calls", "peak_memory_bytes"):
            require(type(sample.get(field)) is int and sample[field] >= 0, f"invalid {field} for {key}")
        for field in ("input_sha256", "profile_sha256", "bpa_sha256", "semantic_sha256"):
            require(SHA256.fullmatch(sample.get(field, "")), f"invalid {field} for {key}")
        grouped[key].append(sample)

    require(set(grouped) == set(expected), "one or more frozen variants are missing")
    for key, values in grouped.items():
        require(sorted(item["repetition"] for item in values) == list(range(repetitions)), f"bad repetition sequence for {key}")
        for field in ("input_sha256", "profile_sha256", "bpa_sha256", "semantic_sha256", "outcome"):
            require(len({item[field] for item in values}) == 1, f"{field} drift across repetitions for {key}")


def validate_current_artifacts(report: dict, root: Path, kernel: Path | None = None) -> None:
    artifacts = report["artifacts"]
    kernel = kernel if kernel is not None else root / "kernel/kernel.elf"
    require(kernel.is_file(), f"current Kernel not found: {kernel}")
    require(
        file_sha256(kernel) == artifacts["kernel_sha256"],
        "performance report Kernel digest does not match current build",
    )
    bpa = root / "contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa"
    require(bpa.is_file(), f"current T9 BPA not found: {bpa}")
    p01 = next(
        sample
        for sample in report["samples"]
        if sample["case_id"] == "P01" and sample["variant"] == "no-callback"
    )
    require(
        file_sha256(bpa) == p01["bpa_sha256"],
        "performance report base BPA digest does not match current build",
    )
    module_dir = root / "contract-examples/txplane_t9_serial_callback/security-modules/out"
    for name, expected in artifacts["security_modules_sha256"].items():
        module = module_dir / name
        require(module.is_file(), f"current security module not found: {module}")
        require(
            file_sha256(module) == expected,
            f"performance report module digest mismatch: {name}",
        )


def nearest_rank(values: list[int], percentile: float) -> int:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(percentile * len(ordered)) - 1)]


def print_summary(report_path: Path, report: dict) -> None:
    hardware = report["hardware"]
    report_digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    print(
        "T9_PERF_SUMMARY "
        f"suite={report.get('abi_suite_id')} "
        f"class={report['measurement_class']} warmup={report['warmup']} "
        f"repetitions={report['repetitions']} samples={len(report['samples'])} "
        f"cpu={hardware['cpus_allowed_list']} arch={hardware['arch']}"
    )
    print(f"T9_PERF_REPORT_SHA256 {report_digest}")
    print(f"T9_PERF_KERNEL_SHA256 {report['artifacts']['kernel_sha256']}")
    print("CASE VARIANT OUTCOME N MEDIAN_MS P95_MS INSTRUCTIONS KCALL HCALL COPIED_BYTES XDOMAIN")
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for sample in report["samples"]:
        grouped[(sample["case_id"], sample["variant"])].append(sample)
    for (case_id, variant), samples in sorted(grouped.items()):
        elapsed = [sample["elapsed_ns"] for sample in samples]
        instructions = [sample["native_instructions"] for sample in samples]
        kcalls = [sample["kcalls"] for sample in samples]
        hcalls = [sample["hcalls"] for sample in samples]
        copied = [sample["copied_bytes"] for sample in samples]
        cross_domain = [sample["cross_domain_calls"] for sample in samples]
        print(
            f"{case_id} {variant} {samples[0]['outcome']} {len(samples)} "
            f"{statistics.median(elapsed) / 1_000_000:.3f} "
            f"{nearest_rank(elapsed, 0.95) / 1_000_000:.3f} "
            f"{statistics.median(instructions):.0f} "
            f"{statistics.median(kcalls):.0f} {statistics.median(hcalls):.0f} "
            f"{statistics.median(copied):.0f} {statistics.median(cross_domain):.0f}"
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--allow-diagnostic", action="store_true")
    parser.add_argument("--current-artifacts-root", type=Path)
    parser.add_argument("--kernel", type=Path, help="Exact measured Kernel retained before the correctness build")
    parser.add_argument("--expected-suite", type=int, choices=(7,))
    parser.add_argument("--workload", action="append", type=Path, dest="workloads")
    args = parser.parse_args()
    if args.kernel is not None and args.current_artifacts_root is None:
        parser.error("--kernel requires --current-artifacts-root")
    workloads = args.workloads or list(DEFAULT_WORKLOADS)
    try:
        report = read_json(args.report)
        validate(report, expected_variants(workloads), args.allow_diagnostic, args.expected_suite)
        if args.current_artifacts_root is not None:
            validate_current_artifacts(report, args.current_artifacts_root.resolve(), args.kernel)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"T9_PERF_ORACLE_FAIL: {error}", file=sys.stderr)
        return 1
    print(
        "T9_PERF_ORACLE_PASS "
        f"report={args.report.resolve()} workloads={len(workloads)}"
    )
    print_summary(args.report, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
