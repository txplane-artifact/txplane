#!/usr/bin/env python3
"""Existing chain activation/replay probes, semantic evidence only, NOT perf.

Governance uses ordinary transactions. Historical replay is a separate
host-scheduled Kernel/FUNCTION reconstruction; it is not governance replay.
No latency quantiles or activation benefit is inferred from process duration.
"""
import argparse
import os
from pathlib import Path
import re
import sys
import time

from execution_protocol import execution_environment
from long_run import file_sha
from performance_host import exclusive, selected_cpu
from t6_build import check_build, inventory
from t6_scan import read, require, write_new


def validate(kind, text):
    prefix = "TXPLANE_GOVERNANCE_RESULT" if kind == "governance" else "TXPLANE_KERNEL_UPGRADE_RESULT"
    lines = [line for line in text.splitlines() if line.startswith(prefix+" ")]
    require(len(lines) == 1, "missing/duplicate activation result")
    fields = dict(re.findall(r"(\w+)=([^ ]+)", lines[0]))
    required = ({"status": "PASS", "unauthorized": "Rejected", "incompatible": "Rejected",
                 "function": "Committed", "security": "Committed", "kernel": "Committed",
                 "ordinary_transaction_path": "1", "activation_barrier": "PASS"}
                if kind == "governance" else
                {"status": "PASS", "compatibility_checked": "1", "incompatible_rejected": "1",
                 "historical_replay": "1", "before_workload": "Committed", "after_workload": "Committed"})
    require(all(fields.get(k) == v for k, v in required.items()), "activation/replay semantic failure")
    if kind == "historical":
        hashes = [fields.get(k, "") for k in ("before_result_digest", "after_result_digest", "replay_result_digest")]
        require(len(set(hashes)) == 1 and re.fullmatch("[0-9a-f]{64}", hashes[0]), "historical result differs")
        require(fields.get("kernel_before_sha256") != fields.get("kernel_after_sha256"), "same Kernel is not an upgrade")
    return fields


def run(build, output):
    from main import invoke
    record = check_build(build)
    require(record["workload"] == "normal", "normal recorded build required")
    require(not output.exists() and not output.is_symlink(), "new activation evidence directory required")
    common = ["--kernel", str(build/"handoff/kernel.elf"), "--kernel-upgrade", str(build/"upgrade-kernel.elf"),
              "--function-module", str(build/"handoff/function/merkle_verify.txar"),
              "--resource-limit", "5000000"]
    commands = {
        "governance": common + ["--bpa", str(build/"governance.bpa"), "--module", "kernel_governance",
            "--function", "extend_function_module", "--function-kcall-id", "100",
            "--security-module", str(build/"governance-security.txar"), "--governance-probe"],
        "historical": common + ["--bpa", str(build/"handoff/artifacts/function.bpa"),
            "--module", "function_caller", "--function", "verify_known_pair",
            "--function-kcall-id", "0x830", "--probe-before-function-activation"],
    }
    with exclusive():
        cpu = selected_cpu()
        output.mkdir(parents=True)
        write_new(output/"plan.json", {"build_sha256": file_sha(build/"build.json"), "commands": commands,
            "created_unix_ns": time.time_ns(), "repetitions": 7, "scope": __doc__, "retry": False, "cpu": cpu})
        results = []
        for repetition in range(7):
            for kind in ("governance", "historical"):
                item = output/f"{repetition}-{kind}"
                item.mkdir()
                argv = ["taskset", "-c", str(cpu), str(build/"driver"), *commands[kind]]
                code, elapsed, outcome = invoke(argv, execution_environment(), item/"stdout.log", item/"stderr.log", 120)
                write_new(item/"attempt.json", {"argv": argv, "exit_code": code, "outcome": outcome,
                    "elapsed": elapsed, "scope": "diagnostic wall time, not activation latency"})
                require(code == 0 and outcome == "finished", "activation probe failed; preserve attempt")
                results.append({"kind": kind, "repetition": repetition, "result": validate(kind, (item/"stdout.log").read_text())})
        write_new(output/"report.json", {"status": "SEMANTICS_VALIDATED", "results": results,
            "measurement_status": "DIAGNOSTIC_ONLY", "performance_admission": "NOT_APPLICABLE",
            "pending": ["governance-driven historical replay", "repeated same-kind activation with old-config replay",
                        "Kernel/FUNCTION activation long-run and tail admission"]})
        write_new(output/"checksums.json", inventory(output))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.build.resolve(), args.output.resolve())
