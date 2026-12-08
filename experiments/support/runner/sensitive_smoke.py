#!/usr/bin/env python3
"""Functional single-invoke checks only; no sequence timing or failure-cost admission."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

from normal_smoke import successful
from sensitive_workloads import check_snapshot, security_spec
from sensitive_oracle import event_payloads, expected_return
from t6_scan import read, require, sha, write_new


def invocation(cell, handoff, runner):
    require(cell["family"] not in ("updates", "early"), "RW object driver is not provided by generic runner")
    argv = [str(runner), "--bpa", str(handoff / "artifacts/sensitive.bpa"), "--kernel", str(handoff / "kernel.elf"),
            "--module", cell["module"], "--function", cell["function"], "--resource-limit", str(cell["resource_limit"])]
    for value in cell["args"]:
        argv += ["--param", str(value)]
    if cell["security"]:
        argv += ["--security-module", str(handoff / f'security/{cell["security"]}.txar'),
                 "--security-hook", security_spec(cell["security"])["hook"]]
    return argv


def accepted(cell, stdout, code):
    if cell["group"] != "failure-cost":
        result = expected_return(cell)
        payloads = []
        for kind, value in re.findall(r"^invoke: event_(hex|text)=(.+)$", stdout, re.M):
            if kind == "hex":
                payloads.append(value.removeprefix("0x"))
            else:
                try:
                    payloads.append(json.loads(value).encode().hex())
                except (ValueError, AttributeError):
                    return False
        returns = re.findall(r'txplane-suite4-result-v1;returned=([0-9a-f]+|-)(?=[";, ])', stdout)
        return (successful(stdout, code) and returns == [result or "-"]
                and payloads == event_payloads(cell, 0))
    if code == 0 or not re.search(r"^deploy: status=Committed .*instruction_verification=passed", stdout, re.M):
        return False
    lines = re.findall(r"^invoke: .+$", stdout, re.M)
    if len(lines) != 1 or not re.search(r"native_instructions=[1-9][0-9]*\b", lines[0]):
        return False
    line = lines[0]
    if cell["family"] == "depth":
        # This only establishes resource rejection + calls. It cannot attest
        # the terminal PC/frame prefix or a same-process recovery request.
        return ("status=Rejected(ResourceExhausted)" in line and '"txplane-rv32:out-of-gas"' in line
                and f'cross_domain_calls={cell["depth"] - 1} ' in line
                and f'gas={cell["resource_limit"]} ' in line)
    return "status=Rejected(" in line and "failure_code=77 " in line and '"txplane-rv32:abort"' in line


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        handoff, output = args.handoff.resolve(), args.directory.resolve()
        check_snapshot(handoff)
        selected = read(handoff / "plan.json")
        cells = [c for c in selected["cells"] if c["family"] not in ("updates", "early")]
        # Independently show recovery entry is ALLOW under each unchanged
        # guard configuration. These four calls are NOT same-ledger recovery.
        minimal = next(c for c in cells if c["id"] == "minimal")
        cells += [{**minimal, "id": f"recovery-config-{name}", "security": name}
                  for name in ("early-control", "early-reject", "late-control", "late-reject")]
        compute_cell = next(c for c in cells if c["id"] == "compute-1000")
        # Entry 1 without object bindings checks the guard rule itself, NOT
        # the missing object-scale preparation or failure+recovery sequence.
        cells += [{**compute_cell, "id": f"early-rule-{variant}", "security": f"early-{variant}",
                   "group": "failure-cost" if variant == "reject" else "normal"}
                  for variant in ("control", "reject")]
        require(not output.is_relative_to(handoff), "output must be outside the frozen input")
        require(not args.directory.exists() and not args.directory.is_symlink(), "refusing to overwrite smoke output")
        output.mkdir(parents=True, exist_ok=False)
        binary = output / "runner"
        shutil.copy2(args.runner, binary)
        rows = []
        for cell in cells:
            argv = invocation(cell, handoff, binary)
            try:
                result = subprocess.run(argv, cwd=output, capture_output=True, timeout=60)
                stdout, stderr, code = result.stdout, result.stderr, result.returncode
            except subprocess.TimeoutExpired as error:
                stdout, stderr, code = error.stdout or b"", (error.stderr or b"") + b"\nsmoke timeout\n", 124
            for suffix, content in (("stdout", stdout), ("stderr", stderr)):
                with (output / f'{cell["id"]}.{suffix}.log').open("xb") as stream:
                    stream.write(content)
            ok = accepted(cell, stdout.decode("utf-8", errors="replace"), code)
            rows.append({"cell_id": cell["id"], "status": "PASS" if ok else "FAIL", "argv": argv,
                         "exit_code": code, "expected_failure": cell["group"] == "failure-cost",
                         "stdout_sha256": sha(stdout), "stderr_sha256": sha(stderr)})
            print(f'{cell["id"]}: {rows[-1]["status"]}', flush=True)
        check_snapshot(handoff)
        result = {"schema": "txplane.sensitive.smoke.v1", "rows": rows,
                  "status": "PASS" if all(row["status"] == "PASS" for row in rows) else "FAIL",
                  "runner_sha256": sha(binary.read_bytes()), "manifest_sha256": sha((handoff / "manifest.json").read_bytes()),
                  "expected_failures": sum(row["expected_failure"] for row in rows),
                  "performance_verdict": "NOT_EVALUATED", "science_pass": False, "source_authentication": "NOT_ATTESTED",
                  "not_run": ["RW imports / continuous versions / early object-scale rejects", "same-ledger failure + recovery",
                              "terminal leaf PC/frame work / store diagnostics", "cost timing and statistics"]}
        write_new(output / "result.json", result)
        return 0 if result["status"] == "PASS" else 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"sensitive smoke error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
