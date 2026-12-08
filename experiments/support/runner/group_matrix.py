#!/usr/bin/env python3
"""Four groups of control measurements: registering R-S/O-S/R-H/O-H identities, availability, and measurement budgets.

Only the framework and identity freezing are registered. Measurements are not performed, and no performance qualification is granted. The software team has completed
loop_measure collects paired samples. The hardware group is marked not-applicable until OPT-002 backend acceptance;
The missing PMU and hardware count markers are marked as unavailable/not-applicable, so they should never be filled with zero.
"""
from __future__ import annotations

import argparse
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError:  # pragma: no cover - requires Python 3.11+ or tomli
        raise SystemExit("Python 3.11+ or tomli is required for experiments TOML.")

from t6_scan import encoded, require, sha, write_new

SCHEMA = "txplane.opt003.group-matrix.v1"
SOFTWARE = ["R-S", "O-S"]
HARDWARE = ["R-H", "O-H"]
HARDWARE_REQUIRES = "accepted-OPT-002-backend"


def load_protocol(path: Path):
    """Parse and verify the group, measurement, and build freeze fields in protocol.toml."""
    require(path.is_file() and not path.is_symlink(), "protocol.toml must be a regular file")
    with path.open("rb") as source:
        value = tomllib.load(source)
    require(value.get("schema_version") == 1, "Protocol schema_version must be 1")
    require(value.get("comparison_kind") == "paired", "The four control groups must be paired for comparison")
    groups = value.get("groups")
    require(isinstance(groups, dict), "Protocol lacks [groups]")
    require(groups.get("software") == SOFTWARE, "The software team must meet the requirements of [R-S, O-S]")
    require(groups.get("hardware") == HARDWARE, "The hardware group must be [R-H, O-H]")
    require(groups.get("hardware_requires") == HARDWARE_REQUIRES, "The hardware team must base their work on the OPT-002 backend acceptance criteria")
    require(groups.get("software_page_cache_in_hardware") == "not_applicable", "Software page storage is not specified in the hardware group label N/A")
    require(groups.get("missing_pmu") == "unavailable", "If the PMU is missing, it must be marked as “unavailable” instead of setting it to zero")
    measurement = value.get("measurement")
    require(isinstance(measurement, dict), "Protocol lacks [measurement]")
    require(type(measurement.get("pairs")) is int and measurement["pairs"] >= 7, "At least 7 pairs of serial interleaved artifacts")
    require(type(measurement.get("warmup_per_variant")) is int and measurement["warmup_per_variant"] >= 1, "The preheating is fixed and positive")
    require(measurement.get("serial") is True, "It must be done in a serial manner; measurement cannot be carried out while compiling")
    require(type(measurement.get("cpu")) is int and measurement["cpu"] >= 0, "Missing or invalid CPU constraints")
    require(isinstance(measurement.get("cpu_model"), str) and measurement["cpu_model"], "Missing CPU model information")
    build = value.get("build")
    require(isinstance(build, dict) and build.get("target"), "The protocol lacks the [build] target identity")
    require(build.get("rustc") and build.get("llvm"), "Lack of toolchain identity")
    require(isinstance(value.get("source_baseline"), str) and value["source_baseline"], "Missing source baseline submission")
    return value


def read_build(build_dir: Path):
    """Read the reference/candidate hash, head, and toolchain from the frozen paired build directory."""
    require(build_dir.is_dir() and not build_dir.is_symlink(), "The build directory must be a regular directory")
    binaries = (build_dir / "binaries.sha256").read_text().splitlines()
    by_name = {}
    for line in binaries:
        parts = line.split(None, 1)
        require(len(parts) == 2, "The line format of binaries.sha256 is invalid")
        digest, name = parts[0], parts[1].lstrip("*")
        require(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest), "Invalid SHA-256 in binaries.sha256")
        role = Path(name).name
        require(role and role not in by_name, "The binaries.sha256 key has duplicate or empty artifact names")
        by_name[role] = digest
    require("reference" in by_name and "candidate" in by_name, "Missing reference/candidate binary hash")
    head = (build_dir / "head").read_text().strip()
    require(head, "The build head is missing")
    toolchain = (build_dir / "toolchain").read_text().strip()
    require(toolchain, "Lack of toolchain identity")
    return {
        "reference_sha256": by_name["reference"],
        "candidate_sha256": by_name["candidate"],
        "head": head,
        "toolchain": toolchain,
    }


def freeze(protocol_path: Path, build_dir: Path, output: Path):
    protocol_bytes = protocol_path.read_bytes()
    value = load_protocol(protocol_path)
    build = read_build(build_dir)
    require(build["head"] == value["source_baseline"], "The head constructed is inconsistent with the protocol source_baseline")
    measurement = value["measurement"]
    result = {
        "schema": SCHEMA,
        "comparison_kind": "paired",
        "source_baseline": value["source_baseline"],
        "protocol_sha256": sha(protocol_bytes),
        "software": {"reference": SOFTWARE[0], "candidate": SOFTWARE[1], "availability": "measurable",
                     "driver": "loop-measure-paired"},
        "hardware": {"reference": HARDWARE[0], "candidate": HARDWARE[1], "availability": "not-applicable",
                     "reason": HARDWARE_REQUIRES},
        "pmu": "unavailable",
        "missing_metric_policy": "unavailable-not-zero",
        "measurement": {
            "pairs": measurement["pairs"],
            "warmup_per_variant": measurement["warmup_per_variant"],
            "order": measurement["order"],
            "serial": measurement["serial"],
            "cpu": measurement["cpu"],
            "cpu_model": measurement["cpu_model"],
        },
        "build_identity": build,
        "science_pass": False,
        "adoption_eligible": False,
    }
    write_new(output, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    freeze_parser = sub.add_parser("freeze")
    freeze_parser.add_argument("--protocol", type=Path, required=True)
    freeze_parser.add_argument("--build", type=Path, required=True)
    freeze_parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = freeze(args.protocol.resolve(), args.build.resolve(), args.output.resolve())
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"group matrix error: {error}\n")
    print(encoded(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())