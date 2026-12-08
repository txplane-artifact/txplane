#!/usr/bin/env python3
"""Functional smoke via an existing chain binary; never emits benchmark timing.

Foundation needs its own genesis/Grant input driver and is explicitly not run.
This is not the future same-process experiment adapter.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess

from normal_workloads import check_snapshot
from t6_scan import read, require, sha, write_new


def invocation(cell, handoff, runner):
    role = cell["workload"]
    require(role in ("security", "function"), "Foundation cannot use the generic runner genesis")
    argv = [str(runner), "--bpa", str(handoff / f"artifacts/{role}.bpa"),
            "--kernel", str(handoff / "kernel.elf"), "--module", cell["module"], "--function", cell["function"]]
    if role == "security":
        argv += ["--param", "5"]
        if cell["security_txar"]:
            argv += ["--security-module", str(handoff / cell["security_txar"]), "--security-hook", cell["hook"]["id"]]
            if cell["hook"]["kcall_id"] is not None:
                argv += ["--security-kcall-id", str(cell["hook"]["kcall_id"])]
    else:
        argv += ["--function-module", str(handoff / "function/merkle_verify.txar"), "--function-kcall-id", "0x830"]
    return argv


def successful(stdout, code):
    return (code == 0 and bool(re.search(r"^deploy: status=Committed .*instruction_verification=passed", stdout, re.M))
            and bool(re.search(r"^invoke: status=Committed .*native_instructions=[1-9][0-9]*\b", stdout, re.M))
            and bool(re.search(r"^TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 .*fallback_count=0\b", stdout, re.M)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", required=True, type=Path)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    args = parser.parse_args()
    try:
        handoff, directory = args.handoff.resolve(), args.directory.resolve()
        check_snapshot(handoff)
        cells = [c for c in read(handoff / "plan.json")["cells"] if c["workload"] != "foundation"]
        require(len(cells) == 10 and len({c["id"] for c in cells}) == 10
                and sum(c["workload"] == "security" for c in cells) == 9
                and sum(c["workload"] == "function" for c in cells) == 1,
                "expected exactly nine security cells and one FUNCTION cell")
        require(not directory.is_relative_to(handoff), "output must be outside the handoff")
        require(not args.directory.exists() and not args.directory.is_symlink(), "refusing to overwrite smoke evidence")
        directory.mkdir(parents=True, exist_ok=False)
        frozen_runner = directory / "runner"
        shutil.copy2(args.runner, frozen_runner)
        rows = []
        for cell in cells:
            argv = invocation(cell, handoff, frozen_runner)
            try:
                result = subprocess.run(argv, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
                stdout, stderr, code = result.stdout, result.stderr, result.returncode
            except subprocess.TimeoutExpired as error:
                stdout, stderr, code = error.stdout or b"", (error.stderr or b"") + b"\nsmoke timeout\n", 124
            with (directory / f'{cell["id"]}.stdout.log').open("xb") as stream:
                stream.write(stdout)
            with (directory / f'{cell["id"]}.stderr.log').open("xb") as stream:
                stream.write(stderr)
            ok = successful(stdout.decode("utf-8", errors="replace"), code)
            rows.append({"cell_id": cell["id"], "argv": argv, "exit_code": code,
                         "status": "PASS" if ok else "FAIL", "stdout_sha256": sha(stdout), "stderr_sha256": sha(stderr)})
            print(f'{cell["id"]}: {rows[-1]["status"]}', flush=True)
        check_snapshot(handoff)
        write_new(directory / "result.json", {"schema": "txplane.normal.smoke.v1", "rows": rows,
                  "runner_sha256": sha(frozen_runner.read_bytes()), "manifest_sha256": sha((handoff / "manifest.json").read_bytes()),
                  "status": "PASS" if all(r["status"] == "PASS" for r in rows) else "FAIL",
                  "not_run": ["Foundation (requires genesis/Grant driver)"], "science_pass": False,
                  "build_provenance": "NOT_ATTESTED", "performance_verdict": "NOT_EVALUATED"})
        return 0 if all(r["status"] == "PASS" for r in rows) else 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"normal smoke error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
