#!/usr/bin/env python3
"""K24 artifacts and composition negatives only. Never starts a ledger/Kernel.

Negative mutations use temporary copies. Expected failures must match both a
nonzero status and a specific diagnostic. Planned chain cases remain NOT_RUN.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

FIXTURE = ROOT / "contract-examples/txplane_governed_business"
PACK_ROOT = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack"
KEY = b"txplane.contract-manifest.v1"
EXPECTED_SCENARIOS = {
    "entry-before-activation", "entry-allow", "lower-bound", "upper-bound",
    "below-bound", "above-bound", "u32-max", "different-entry-config",
    "missing-config", "short-config", "long-config", "kcall-allow", "kcall-deny",
    "kcall-before-activation", "kcall-old-frozen", "kcall-replay-old",
    "kcall-replay-active", "forbidden-entry-selection",
}


class Suite:
    def __init__(self, args):
        self.args = args
        self.env = os.environ.copy()
        if args.offline:
            self.env["CARGO_NET_OFFLINE"] = "true"
        self.logs = args.log_dir.resolve()
        self.logs.mkdir(parents=True, exist_ok=True)
        self.passed = self.expected = 0
        self.failed = []
        self.number = 0
        self.packer = PACK_ROOT / "target/debug/rust_bpa_pack"

    def run(self, label, command, failure=None):
        self.number += 1
        log = self.logs / f"{self.number:02d}-{label}.log"
        print(f"==> {label}\n    log: {log}", flush=True)
        env = (build_environment(command, self.env, prepare=True, script_recipe=True, cwd=ROOT)
               if Path(str(command[0])).name in ("cargo", "make") else self.env)
        result = subprocess.run([str(c) for c in command], cwd=ROOT, env=env,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log.write_text(result.stdout)
        ok = result.returncode != 0 and re.search(failure, result.stdout) if failure else result.returncode == 0
        if ok:
            self.passed += 1
            self.expected += bool(failure)
            print("    EXPECTED_ARTIFACT_REJECTION" if failure else "    PASS", flush=True)
        else:
            self.failed.append(label)
            print("    FAIL\n" + "\n".join(result.stdout.splitlines()[-18:]), flush=True)
        return bool(ok)

    def verify(self, path, report=None):
        cmd = [self.packer, "verify-composition", "--input", path]
        return cmd + (["--report", report] if report else [])

    def check(self):
        # Build into an explicit local target even if the caller overrides Cargo's.
        build = ["cargo", "build", "--manifest-path", PACK_ROOT / "Cargo.toml", "--target-dir", PACK_ROOT / "target"]
        if self.args.offline:
            build.append("--offline")
        if not self.run("build-composition-tool", build):
            return
        fixture_build = ["make", "-C", FIXTURE, "verify-composition"]
        if self.args.reuse_governance:
            fixture_build.append("GOVERNANCE_BUILD=0")
        if not self.args.skip_build and not self.run("build-artifact-set", fixture_build):
            return
        report = self.logs / "composition-report.json"
        if not self.run("verify-packed-composition", self.verify(FIXTURE / "composition.json", report)):
            return
        actual = json.loads(report.read_text())
        if {s["scenario"]["id"] for s in actual["scenarios"]} != EXPECTED_SCENARIOS:
            raise ValueError("canonical K24 scenario coverage changed or is missing")
        if actual["chain_execution"] != "NOT_RUN" or any(s["execution_status"] != "NOT_RUN" for s in actual["scenarios"]):
            raise ValueError("artifact report must never claim chain execution")
        original = json.loads((FIXTURE / "composition.json").read_text())
        # Explicit paths permit copying the plan without copying every good BPA.
        original["governance"]["bpa"] = str((FIXTURE / original["governance"]["bpa"]).resolve())
        for row in original["businesses"].values():
            row["bpa"] = str((FIXTURE / row["bpa"]).resolve())
        for row in original["security"].values():
            row["txar"] = str((FIXTURE / row["txar"]).resolve())

        mutations = [
            ("module-id", lambda p: p["security"]["range"].update(module_id=999), "security ModuleID mismatch"),
            ("hook-mask", lambda p: p["security"]["range"].update(hook_mask=4), "security HookMask mismatch"),
            ("error-table", lambda p: p["security"]["range"].update(error_codes=[77]), "security error table mismatch"),
            ("config-index", lambda p: p["security"]["kcall"]["kcall_bindings"][0].update(module_config_index=1), "module config index out of range"),
            ("kcall-id", lambda p: p["security"]["kcall"]["kcall_bindings"][0].update(kcall_id=100), "must bind KCALL_EVENT"),
            ("selection-authority", lambda p: p["security"]["kcall"].update(contract_selectable=True), "remain not contract-selectable"),
            ("bad-governance-entry", lambda p: p["governance"].update(entry="update_kernel"), "governance security entry signature/slots mismatch"),
            ("missing-config", lambda p: p["scenarios"][1].update(expected_config=[]), "configuration bytes differ"),
            ("wrong-parameter-count", lambda p: p["scenarios"][1].update(parameters=[]), "business signature must be u32"),
            ("false-allow-before-activation", lambda p: p["scenarios"][0].update(expected="allow"), "contradicts configuration/activation"),
            ("false-allow-outside-range", lambda p: p["scenarios"][5].update(expected="allow"), "contradicts configuration/activation"),
            ("wrong-replay-input", lambda p: p["scenarios"][15].update(parameters=[51]), "replay must preserve frozen inputs"),
            ("duplicate-scenario-id", lambda p: p["scenarios"][1].update(id=p["scenarios"][0]["id"]), "duplicate scenario ID"),
            ("unknown-field", lambda p: p.update(activate_now=True), "unknown field.*activate_now"),
            ("missing-negative", lambda p: p["businesses"]["forbidden"].update(expected_binding_error=None), "entry module is not contract-selectable"),
        ]
        with tempfile.TemporaryDirectory(prefix="txplane-k24-") as directory:
            temp = Path(directory)
            for label, change, diagnostic in mutations:
                plan = copy.deepcopy(original)
                change(plan)
                path = temp / f"{label}.json"
                path.write_text(json.dumps(plan))
                self.run(label, self.verify(path), diagnostic)

            # Corrupt the actual packed container, not just its loose .abi sidecar.
            plan = copy.deepcopy(original)
            bad = temp / "bad.bpa"
            bad.write_bytes(b"BAD!" + Path(plan["businesses"]["range"]["bpa"]).read_bytes()[4:])
            plan["businesses"]["range"]["bpa"] = str(bad)
            path = temp / "bad-bpa.json"
            path.write_text(json.dumps(plan))
            failure_report = temp / "failure-report.json"
            shutil.copy2(report, failure_report)
            if self.run("corrupted-bpa", self.verify(path, failure_report), "invalid magic"):
                failure = json.loads(failure_report.read_text())
                if (failure["artifact_validation"] != "FAIL"
                        or failure["chain_execution"] != "NOT_RUN"
                        or "invalid magic" not in failure["error"]):
                    raise ValueError("failed verification left a stale/misleading report")

            # A valid BPA with an unknown module must fail the cross-artifact gate.
            member = temp / "guarded_business"
            shutil.copytree(FIXTURE / "modules/guarded_business/out", member / "out")
            shutil.copy2(FIXTURE / "modules/guarded_business/Cargo.toml", member / "Cargo.toml")
            abi_path = member / "out/package.abi"
            abi = json.loads(abi_path.read_text())
            row = next(r for r in abi[0]["metadata"] if bytes(r["key"]) == KEY)
            envelope = json.loads(bytes(row["value"]))
            envelope["manifest"]["entries"][0]["security_bindings"][0]["module_id"] = 999
            row["value"] = list(json.dumps(envelope).encode())
            abi_path.write_text(json.dumps(abi))
            bad = temp / "unknown-module.bpa"
            if self.run("pack-unknown-module", [self.packer, "pack", "--module", member, "-o", bad]):
                plan = copy.deepcopy(original)
                plan["businesses"]["range"]["bpa"] = str(bad)
                path = temp / "unknown-module.json"
                path.write_text(json.dumps(plan))
                self.run("packed-unknown-module", self.verify(path), "entry references unknown security ModuleID")

            second = temp / "repeat-report.json"
            if self.run("deterministic-report", self.verify(FIXTURE / "composition.json", second)):
                if report.read_bytes() != second.read_bytes():
                    raise ValueError("identical artifact inputs produced different reports")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true", help="reuse existing BPA/TXAR; tool is still freshness-checked")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--reuse-governance", action="store_true", help="verify the Governance BPA already built by the component suite")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/governed-business-regression")
    suite = Suite(parser.parse_args())
    try:
        suite.check()
    except (OSError, ValueError, KeyError, StopIteration) as error:
        suite.failed.append(f"fixture/precondition: {error}")
    print(f"\n=== K24 artifact composition ===\npassed checks: {suite.passed}\n"
          f"expected artifact rejections: {suite.expected}\nfailed checks: {len(suite.failed)}\n"
          "chain governance / activation / replay: NOT_RUN (handoff scenarios only)")
    for failure in suite.failed:
        print(f"- {failure}")
    return int(bool(suite.failed))


if __name__ == "__main__":
    raise SystemExit(main())
