#!/usr/bin/env python3
"""Capacity BPA artifacts and handoff negatives only; never starts a chain/VM.

No authoritative load plan is synthesized. Expected member and entry counts
remain test oracles until compared with the chain's actual transaction input.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

FIXTURE = ROOT / "contract-examples/txplane_capacity_boundaries"
PACK_ROOT = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack"
EXPECTED_IDS = {
    "members-small-8", "members-small-9", "entries-small-16",
    "entries-small-17", "recursive-group-hole",
}


class Suite:
    def __init__(self, args):
        self.args = args
        self.env = os.environ.copy()
        if args.offline:
            self.env["CARGO_NET_OFFLINE"] = "true"
        self.logs = args.log_dir.resolve()
        self.logs.mkdir(parents=True, exist_ok=True)
        self.passed = self.expected = self.number = 0
        self.failed = []
        self.packer = PACK_ROOT / "target/debug/rust_bpa_pack"

    def run(self, label, command, failure=None):
        self.number += 1
        log = self.logs / f"{self.number:02d}-{label}.log"
        print(f"==> {label}\n    log: {log}", flush=True)
        with log.open("w") as stream:
            env = (build_environment(command, self.env, prepare=True, script_recipe=True, cwd=ROOT)
                   if Path(str(command[0])).name in ("cargo", "make") else self.env)
            result = subprocess.run([str(c) for c in command], cwd=ROOT, env=env,
                                    stdout=stream, stderr=subprocess.STDOUT)
        output = log.read_text()
        ok = bool(result.returncode != 0 and re.search(failure, output)) if failure else result.returncode == 0
        if ok:
            if failure:
                self.expected += 1
            else:
                self.passed += 1
            print("    EXPECTED_ARTIFACT_REJECTION" if failure else "    PASS", flush=True)
        else:
            self.failed.append(label)
            print("    FAIL\n" + "\n".join(output.splitlines()[-18:]), flush=True)
        return ok

    def verify(self, plan, report=None):
        command = [self.packer, "verify-capacity-handoff", "--input", plan]
        return command + (["--report", report] if report else [])

    def check(self):
        build = ["cargo", "build", "--manifest-path", PACK_ROOT / "Cargo.toml",
                 "--target-dir", PACK_ROOT / "target"]
        if self.args.offline:
            build.append("--offline")
        if not self.run("build-handoff-tool", build):
            return
        if not self.args.skip_build and not self.run("build-boundary-bpas", ["make", "-C", FIXTURE, "bpa"]):
            return
        plan_path = FIXTURE / "handoff.json"
        report = self.logs / "handoff-report.json"
        if not self.run("verify-handoff", self.verify(plan_path, report)):
            return
        actual = json.loads(report.read_text())
        if {s["scenario"]["id"] for s in actual["scenarios"]} != EXPECTED_IDS:
            raise ValueError("capacity handoff scenario coverage changed")
        for row in [actual, *actual["scenarios"]]:
            if row["chain_admission"] != "NOT_RUN" or row["chain_execution"] != "NOT_RUN":
                raise ValueError("artifact report must never claim chain admission or execution")
        original = json.loads(plan_path.read_text())
        for scenario in original["scenarios"]:
            scenario["bpa"] = str((FIXTURE / scenario["bpa"]).resolve())
        mutations = [
            ("wrong-entry-count", lambda p: p["scenarios"][2].update(expected_entry_count=15), "expected_entry_count mismatch"),
            ("wrong-domain-count", lambda p: p["scenarios"][1].update(expected_domain_count=9), "expected_domain_count mismatch"),
            ("wrong-root", lambda p: p["scenarios"][0].update(root_member="missing"), "missing root member"),
            ("wrong-entry", lambda p: p["scenarios"][0].update(function="missing"), "missing root entry"),
            ("wrong-parameters", lambda p: p["scenarios"][0].update(parameters=[1]), "capacity root must be public"),
            ("missing-dependency", lambda p: p["scenarios"][4]["expected_members"].remove("group_tail"), "expected_members differ"),
            ("load-unused-hole", lambda p: p["scenarios"][4].update(expected_members=[
                "group_root", "group_tail", "group_unused", "group_worker", "leaf_1"]), "expected_members differ"),
            ("ignore-unused-member", lambda p: p["scenarios"][4].update(required_absent_members=[]), "required_absent_members differ"),
            ("fake-group-only", lambda p: p["scenarios"][4].update(required_group_only_members=["leaf_1"]), "required_group_only_members mismatch"),
            ("false-member-reject", lambda p: p["scenarios"][1].update(expected_outcome="member_limit"), "expected_outcome contradicts"),
            ("false-entry-reject", lambda p: p["scenarios"][3].update(expected_outcome="entry_limit"), "expected_outcome contradicts"),
            ("missing-success-event", lambda p: p["scenarios"][3].update(expected_event=None), "accepted scenario requires return and event oracles"),
            ("duplicate-scenario", lambda p: p["scenarios"][1].update(id=p["scenarios"][0]["id"]), "five unique canonical IDs"),
            ("unknown-field", lambda p: p.update(chain_execution="PASS"), "unknown field.*chain_execution"),
            ("duplicate-member", lambda p: p["scenarios"][0]["expected_members"].insert(0, "leaf_1"), "sorted and unique"),
            ("missing-bpa", lambda p: p["scenarios"][0].update(bpa="missing.bpa"), "read BPA missing.bpa"),
        ]
        with tempfile.TemporaryDirectory(prefix="txplane-capacity-") as directory:
            temp = Path(directory)
            for label, change, diagnostic in mutations:
                plan = copy.deepcopy(original)
                change(plan)
                path = temp / f"{label}.json"
                path.write_text(json.dumps(plan))
                self.run(label, self.verify(path), diagnostic)
            plan = copy.deepcopy(original)
            bad = temp / "bad.bpa"
            bad.write_bytes(b"BAD!" + Path(plan["scenarios"][0]["bpa"]).read_bytes()[4:])
            plan["scenarios"][0]["bpa"] = str(bad)
            path = temp / "bad-bpa.json"
            path.write_text(json.dumps(plan))
            failure_report = temp / "failure-report.json"
            failure_report.write_bytes(report.read_bytes())
            if self.run("corrupted-packed-bpa", self.verify(path, failure_report), "invalid magic"):
                failure = json.loads(failure_report.read_text())
                if (failure["artifact_validation"] != "FAIL"
                        or failure["chain_admission"] != "NOT_RUN"
                        or failure["chain_execution"] != "NOT_RUN"
                        or "invalid magic" not in failure["error"]):
                    raise ValueError("failed verification left a stale/misleading report")

            repeat = temp / "repeat-report.json"
            if self.run("deterministic-report", self.verify(plan_path, repeat)):
                if report.read_bytes() != repeat.read_bytes():
                    raise ValueError("identical artifact inputs produced different reports")
            # Keep destructive-output tests on private copies, not source artifacts.
            protected = temp / "protected.json"
            protected.write_text(json.dumps(original))
            before = protected.read_bytes()
            self.run("report-overwrites-input", self.verify(protected, protected), "cannot overwrite handoff input")
            if protected.read_bytes() != before:
                raise ValueError("handoff input was changed by report writer")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true", help="reuse BPA files, still verify all embedded artifacts")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/capacity-contract-regression")
    suite = Suite(parser.parse_args())
    try:
        suite.check()
    except (OSError, ValueError, KeyError) as error:
        suite.failed.append(f"fixture/precondition: {error}")
    print(f"\n=== Capacity contract handoff ===\npassed checks: {suite.passed}\n"
          f"expected artifact rejections: {suite.expected}\nfailed checks: {len(suite.failed)}\n"
          "chain admission / loading / execution: NOT_RUN (handoff scenarios only)")
    for failure in suite.failed:
        print(f"- {failure}")
    return int(bool(suite.failed))


if __name__ == "__main__":
    raise SystemExit(main())
