#!/usr/bin/env python3
"""Explicit scheduling adapter; installs/enables nothing, retries nothing."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import time

from t6_scan import ROOT, read
from continuous_suite import required


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tier", choices=("daily", "periodic"), required=True)
    p.add_argument("--history", type=Path)
    p.add_argument("--baseline", type=Path, required=True, help="explicit fixed performance baseline, never auto-promoted")
    p.add_argument("--memory-backend", choices=("software-mmu", "host-mmu"), default="software-mmu")
    a = p.parse_args()
    from execution_protocol import require_software_workflow
    require_software_workflow({"memory_backend": a.memory_backend}, "scheduled daily/periodic")
    tools = Path(__file__).parent
    identity = a.tier+"-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")+"-"+str(time.time_ns()%1_000_000_000)
    root = ROOT/"target"/identity
    def call(tool, *args):
        subprocess.run(list(map(str, [sys.executable, "-B", tools/tool, *args])), cwd=ROOT, check=True)
    if a.tier == "periodic":
        if not a.history: p.error("periodic requires an explicit immutable --history")
        call("periodic_cycle.py", "--directory", root, "--history", a.history.resolve(), "--baseline", a.baseline.resolve(),
             "--memory-backend", a.memory_backend)
    else:
        root.mkdir(parents=True, exist_ok=False)
        from regression_gate import check
        check(read(a.baseline))
        bindings = []
        for kind in required("daily"):
            build = root/("build-"+kind)
            call("t6_build.py", "build", "--workload", kind, "--profile", "perf", "--directory", build,
                 "--memory-backend", a.memory_backend)
            bindings += ["--build", kind+"="+str(build)]
        call("continuous_suite.py", "prepare", "--tier", "daily", "--prefix", identity,
             *bindings, "--baseline", a.baseline.resolve(), "--directory", root/"suite")
        call("continuous_suite.py", "run", "--directory", root/"suite")
    if read(root/"suite/result.json")["performance_admission"] != "ENGINEERING_CONTINUOUS_NO_REGRESSION":
        raise SystemExit(1)


if __name__ == "__main__": main()
