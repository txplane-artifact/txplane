"""Explicit recorded-build measurement plans; never upgrade existing snapshots.

The short profiles exercise the proof pipeline with two measured transactions.
The formal profile retains its existing sequence and independent repetitions.
Neither setting declares scientific acceptance or observed path coverage.
"""
from copy import deepcopy
from importlib import import_module
import struct

from lifecycle_protocol import make_plan
from sensitive_schedule import freeze_success_sequence
from t6_scan import encoded, read, require, sha

MODE = "observed-paths-v1"
SCHEMA = "txplane.e06-measurement-plan.v1"
SOURCE = "experiments/support/runner/e06_measurement_plan.py"
SUPPORTED = {"sensitive": ("compute-1000", "ipc-commit"), "scale": ("function-b64-c1",)}
SELECTORS = {"execution_partition": "symbol-dispatch-v1", "caller_context": "verified-calls-v1",
             "deployment_proof": "deployment-v1", "mechanism_proof": MODE}
SHORT_SEQUENCE = {"warmup_transactions": 0, "measured_transactions": 2}


def prepare(workload, profile, mode=None, cells=()):
    """Validate before building; return None so default plans stay byte-identical."""
    if mode is None:
        require(not cells, "E06 cell selection requires --e06-measurement")
        return None
    require(mode == MODE, "unsupported E06 measurement mode")
    require(workload in SUPPORTED, "E06 measurement supports sensitive/scale continuous cells only")
    require(isinstance(cells, (list, tuple)) and cells and all(isinstance(c, str) for c in cells)
            and len(set(cells)) == len(cells) and set(cells) <= set(SUPPORTED[workload]),
            "unsupported, missing or duplicate E06 measurement cell")
    require(profile.get("name") in ("quick", "e06-ipc-quick", "e06-formal"),
            "E06 measurement requires quick, e06-ipc-quick or e06-formal profile")
    full = import_module(workload + "_workloads").plan(profile)
    require(set(cells) <= {c["id"] for c in full["cells"]},
            "E06 measurement cell is absent from profile; IPC requires e06-ipc-quick/e06-formal")
    selected = deepcopy(full)
    # Make the existing deadline explicit before freezing. Even a short
    # readiness pilot must reach formal preflight's sampling/attribution
    # checks; it must not acquire a mutable timeout at execution time.
    from e06_execution_budget import resolve
    selected["execution_budget"] = resolve(full)
    selected["cells"] = [c for c in selected["cells"] if c["id"] in cells]
    selected["schedule"] = [s for s in selected["schedule"] if s["cell_id"] in cells]
    for cell in selected["cells"]:
        require(cell.get("group") == "normal" and not any(key in cell for key in
                ("first_invoke_sequence", "failure_sequence", "arrival", "sampling_blocker")),
                "E06 measurement requires bounded continuous successful workload")
        if profile["name"] != "e06-formal":
            freeze_success_sequence(cell, SHORT_SEQUENCE)
        require(cell.get("success_sequence") and cell["lifecycle"] == "same-ledger-repeated-success",
                "E06 measurement requires an explicit continuous success sequence")
        schedule = cell["success_sequence"]
        # make_plan owns the receipt-ID convention. The request generator later
        # validates this exact denominator against its actual workload steps.
        roles = ["warmup"] * schedule["warmup"] + ["measure"] * schedule["measure"]
        cell["lifecycle_cost_plan"] = make_plan([{"role": role} for role in roles])
        cell.update(SELECTORS)
    from performance_stats import policy
    selected["report_policy"] = policy(selected["cells"], workload)
    if "coverage" in selected:
        selected["coverage"] = {"cells": len(selected["cells"]), "normal": len(selected["cells"]),
                                "failure_controls": 0, "expected_failures": 0,
                                "independent_sequences": len(selected["schedule"]),
                                "planned_transactions": sum(next(c["transactions"] for c in selected["cells"]
                                    if c["id"] == row["cell_id"]) for row in selected["schedule"])}
    selected["e06_measurement"] = {"schema": SCHEMA, "mode": mode, "workload": workload,
                                   "cells": [c["id"] for c in selected["cells"]],
                                   "profile": deepcopy(profile), "source_plan_sha256": sha(encoded(full)),
                                   "scope": "bounded-continuous-success", "status": "NOT_RUN"}
    return selected


def deployment_input(artifact):
    """Read the actual BPA envelope; the freezer verifies all member payloads."""
    data = artifact.read_bytes()
    require(len(data) >= 40 and data[:4] == b"BPA\0", "E06 measurement requires a BPA envelope")
    version, header, _, _, count, dep, types, directory, payload = struct.unpack_from("<9I", data, 4)
    require(version in (1, 2) and header == dep == 40
            and dep <= types <= directory <= payload <= len(data), "invalid E06 BPA header")
    from sensitive_workloads import MODULES
    require(count == len(MODULES), "E06 measurement BPA member count differs from sensitive fixture")
    return {"kind": "bpa", "member_count": count, "artifact_sha256": sha(data)}


def bind_artifact(selected, artifact):
    """Bind before freeze, after the recorded recipe builds the actual BPA."""
    identity = deployment_input(artifact)
    for cell in selected["cells"]:
        cell["deployment_input"] = deepcopy(identity)
    return selected


def artifact_cells(selected):
    """Keep IPC's validated recovery entry without scheduling an extra cell."""
    cells = selected["cells"]
    if "e06_measurement" not in selected or not any(c["family"] == "ipc" for c in cells):
        return cells
    if any(c["id"] == "minimal" for c in cells):
        return cells
    from sensitive_workloads import plan
    full = plan(selected["e06_measurement"]["profile"])
    return cells + [next(c for c in full["cells"] if c["id"] == "minimal")]


def record(selected, sources):
    require(SOURCE in sources, "E06 measurement plan helper is absent from source inventory")
    return {**deepcopy(selected["e06_measurement"]), "helper_sha256": sources[SOURCE]}


def check(bundle, build, sources):
    """Re-derive opted-in plans; legacy builds remain readable without changes."""
    selected = read(bundle / "handoff/plan.json")
    declared = build.get("e06_measurement")
    if declared is None:
        require("e06_measurement" not in selected, "measurement plan lacks recorded build opt-in")
        return
    require(isinstance(declared, dict) and declared.get("helper_sha256") == sources.get(SOURCE)
            and isinstance(declared.get("helper_sha256"), str), "measurement helper source identity changed")
    require(declared.get("workload") == build["workload"], "measurement build workload changed")
    expected = prepare(build["workload"], declared["profile"], declared["mode"], declared["cells"])
    bind_artifact(expected, bundle / "handoff/artifacts/sensitive.bpa")
    require(encoded(record(expected, sources)) == encoded(declared), "measurement build selection changed")
    require(encoded(expected) == encoded(selected), "frozen E06 measurement plan differs from recorded selection/artifact")
