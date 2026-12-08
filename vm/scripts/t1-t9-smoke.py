#!/usr/bin/env python3
"""Run the T1–T9 SoftMMU smoke selection with packages built from this checkout."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
from execution_protocol import execution_environment
from performance_host import exclusive
from txplane_config.integration import project

EXAMPLES = ROOT / "contract-examples"
T9_GUARDS = ("no_reentry", "callback_topology_guard", "grant_shape_guard", "effect_commitment_guard")
SDK_GUARDS = ("decision_guard_allow", "decision_guard_deny", "system_effect_quota_guard",
              "recipient_guard", "global_transfer_policy_guard")
FIB_ELF = EXAMPLES / "txplane_fib_entry/modules/fib/out/fib.so"
GOVERNANCE = "txplane_t8_governance"
FUNCTION = EXAMPLES / "txplane_t8_function_kcall/modules/merkle_verify"
SECURITY = EXAMPLES / "txplane_t7_entryprobe_v2/security-modules"
DRIVER = "txplane-contract-runner"
NATIVE_GOVERNANCE = "real governance transaction sequence"


def sha(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def bpa(package):
    return EXAMPLES / package / "out" / (package + ".bpa")


def checked_build(run, label, command, env=None):
    path = run / (label + ".log")
    with path.open("wb") as log:
        code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, env=env).returncode
    if code:
        raise RuntimeError(f"{label} exited {code}, see {path}")
    return path


def prepare_inputs(run):
    packages = ("txplane_fib_entry", "txplane_t7_object_effect_probe", "txplane_t7_call_router",
                "txplane_t9_serial_callback")
    for package in packages:
        checked_build(run, package, ["make", "-C", EXAMPLES / package, "verify-bpa"])
    guard_dir = EXAMPLES / "txplane_t9_serial_callback/security-modules"
    sdk_dir = ROOT / "sdk-and-tools/security-modules"
    checked_build(run, "t9-modules", ["make", "-C", guard_dir, *T9_GUARDS])
    checked_build(run, "object-guards", ["make", "-C", sdk_dir, "out/decision_guard_allow.elf",
                                          "out/decision_guard_deny.elf", "stable-effect-guards"])
    checked_build(run, "governance", ["make", "-C", EXAMPLES / GOVERNANCE, "governance-bpa"])
    checked_build(run, "function", ["make", "-C", FUNCTION, "verify"])
    checked_build(run, "security", ["make", "-C", SECURITY, "out/decision_guard_deny_stable.txar"])
    fixtures = run / "chain-fixtures"
    for script in ("build-security-hooks.sh", "build-kcall-handler.sh"):
        checked_build(run, script, ["bash", ROOT / "chain/txplane-chain/scripts" / script, fixtures])
    inputs = [bpa(package) for package in (*packages, GOVERNANCE)]
    inputs.extend([FIB_ELF, FUNCTION / "out/merkle_verify.txar", SECURITY / "out/decision_guard_deny_stable.txar"])
    inputs.extend(sorted(fixtures.glob("*.elf")))
    inputs.extend(guard_dir / "out" / (name + ".txar") for name in T9_GUARDS)
    inputs.extend(sdk_dir / "out" / (name + ".elf") for name in SDK_GUARDS)
    for stem, features in (("kernel", ""), ("observed", "security-evidence"),
                           ("upgrade", "kernel-release-v2,security-evidence")):
        kernel = run / (stem + ".elf")
        checked_build(run, stem, ["make", "-C", "kernel", "ABI_SUITE=7", "FEATURES=" + features,
                                  "KERNEL_ELF=" + str(kernel), "STRIP=", "all", "check-layout"])
        inputs.append(kernel)
    if sha(run / "observed.elf") == sha(run / "upgrade.elf"):
        raise ValueError("Governance requires distinct v1 and v2 kernels")
    return inputs


def native_binaries(run, cases):
    vm = {r["cargo_target"] for r in cases if r["point"] in ("T1", "T2", "T3", "T4")}
    chain = {r["cargo_target"] for r in cases} - vm
    host = os.environ.get("TXPLANE_ACCEPTANCE_HOST_TARGET", str(ROOT / "target"))
    vm_cache = os.environ.get("TXPLANE_ACCEPTANCE_VM_TARGET", str(ROOT / "vm/tests/target"))
    vm_options = ["--manifest-path", "vm/tests/Cargo.toml", "--target-dir", vm_cache,
                  "--features", "riscv32_vm/software-mmu-only"]
    chain_options = ["-p", "txplane-chain", "--target-dir", host, "--features", "foundation-e2e,software-mmu-only"]
    env = dict(os.environ, CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    bins = {}
    for label, targets, options in (("vm", vm, vm_options), ("chain", chain, chain_options),
                                    ("driver", {DRIVER}, chain_options)):
        args = [sys.executable, "-B", "scripts/txplane-build.py", "run", "cargo"]
        if label == "driver":
            args.extend(["build", "--bin", DRIVER])
        else:
            args.extend(["test", "--no-run"])
            for target in sorted(targets):
                args.extend(["--lib"] if target == "txplane_chain" else ["--test", target])
        log = checked_build(run, "build-" + label, [*args, "--locked", "--offline", "--release",
                                                    "--message-format=json-render-diagnostics", *options], env)
        for line in log.read_text().splitlines():
            if line.startswith("{"):
                msg = json.loads(line)
                if (msg.get("reason") == "compiler-artifact" and msg.get("executable")
                        and msg["target"]["name"] in targets and msg["profile"]["test"] == (label != "driver")):
                    bins[msg["target"]["name"]] = Path(msg["executable"])
        if targets - bins.keys():
            raise ValueError(f"Missing executable for {sorted(targets - bins.keys())}, see {log}")
    return bins


def runtime(run, observed):
    manifest = run / ("runtime-diagnostic.json" if observed else "runtime.json")
    write_json(manifest, project(ROOT, recipes=("diagnostic",) if observed else ()))
    env = execution_environment(runtime_manifest=str(manifest), runtime_manifest_sha256=sha(manifest))
    kernel = str(run / ("observed.elf" if observed else "kernel.elf"))
    env.update(TXPLANE_CHAIN_FIXTURE_DIR=str(run / "chain-fixtures"), TXPLANE_KERNEL_ELF=kernel, TXPLANE_RISCV32_KERNEL=kernel,
               TXPLANE_MEMORY_BACKEND="software-mmu", TXPLANE_T9_SUITE="7", TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL="1",
               TXPLANE_FIB_BPA=str(bpa("txplane_fib_entry")), TXPLANE_CONTRACT_ELF=str(FIB_ELF))
    if observed:
        env["TXPLANE_RISCV32_KERNEL_V2"] = str(run / "upgrade.elf")
    return env


def receipt_ids(raw):
    return sorted(map(int, re.findall(r"^TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id=(\d+) bytes=53455631[0-9a-f]+$", raw, re.M)))


def libtest_ok(raw, method, observed):
    summary = re.findall(r"^test result: (\S+) (\d+) passed; (\d+) failed; (\d+) ignored;", raw, re.M)
    # Guest diagnostics can appear between the test name and libtest's final "ok".
    return (raw.splitlines().count("running 1 test") == 1
            and len(re.findall(r"^test " + re.escape(method) + r" \.\.\. ", raw, re.M)) == 1
            and summary == [("ok.", "1", "0", "0")]
            and (not observed or ("requested=software-mmu actual=software-mmu" in raw
                                  and bool(receipt_ids(raw)) and "TXPLANE_KERNEL_SECURITY_EVIDENCE_ERROR" not in raw)))


def governance_ok(raw):
    rows = re.findall(r"^TXPLANE_GOVERNANCE_RESULT (.+)$", raw, re.M)
    if len(rows) != 1:
        return False
    fields = dict(item.split("=", 1) for item in rows[0].split() if "=" in item)
    expected = dict(status="PASS", ordinary_transaction_path="1", readonly_artifacts="1", unauthorized="Rejected",
                    incompatible="Rejected", function="Committed", security="Committed", kernel="Committed",
                    version_before="1", version_after="4", schedule_count="3", activation_barrier="PASS",
                    security_binding="system")
    return (all(fields.get(k) == v for k, v in expected.items()) and receipt_ids(raw) == [2, 3, 4, 5, 6]
            and "requested=software-mmu actual=software-mmu" in raw and "TXPLANE_KERNEL_SECURITY_EVIDENCE_ERROR" not in raw)


def run_case(run, point, method, command, env, check):
    path = run / (point + "-" + method.split("::")[-1].replace(" ", "-") + ".log")
    start = time.monotonic()
    with path.open("wb") as log:
        code = subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    passed = code == 0 and check(path.read_text(errors="replace"))
    print(f"{point} {method} {'PASS' if passed else 'FAIL'}", flush=True)
    return dict(point=point, method=method, passed=passed, code=code, seconds=round(time.monotonic() - start, 3),
                raw=path.name, raw_sha256=sha(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="show exact cases without building or executing")
    options = parser.parse_args()
    with Path(__file__).with_suffix(".tsv").open() as catalog:
        cases = list(csv.DictReader(catalog, delimiter="\t"))
    if options.list:
        for case in cases:
            print(case["point"], case["method"])
        print("T8", NATIVE_GOVERNANCE)
        return 0
    os.chdir(ROOT)
    with exclusive():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run = ROOT / "experiments/results/validation" / f"t1-t9-smoke-{stamp}-{os.getpid()}"
        run.mkdir(parents=True)
        print(run, flush=True)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        with (run / "source.patch").open("wb") as patch:
            subprocess.run(["git", "diff", "--binary", "HEAD"], stdout=patch, check=True)
        (run / "git-status.txt").write_bytes(subprocess.check_output(["git", "status", "--porcelain=v1"]))
        inputs = prepare_inputs(run)
        bins = native_binaries(run, cases)
        ordinary, observed = runtime(run, False), runtime(run, True)
        inputs.extend([run / "runtime.json", run / "runtime-diagnostic.json", *bins.values()])
        write_json(run / "inputs.json", {os.path.relpath(p, ROOT): sha(p) for p in inputs})
        checks = []
        for case in cases:
            target, method = case["cargo_target"], case["method"]
            evidence = target in ("security_hook_profile", "serial_callbacks")
            env = observed if evidence or case["point"] == "T8" else ordinary
            checks.append(run_case(run, case["point"], method, [bins[target], "--exact", method, "--show-output",
                                   "--test-threads=1"], env, lambda raw: libtest_ok(raw, method, evidence)))
        args = [bins[DRIVER], "--bpa", bpa(GOVERNANCE), "--kernel", run / "observed.elf", "--module",
                "kernel_governance", "--function", "extend_function_module", "--function-module",
                FUNCTION / "out/merkle_verify.txar", "--function-kcall-id", "100", "--security-module",
                SECURITY / "out/decision_guard_deny_stable.txar", "--kernel-upgrade", run / "upgrade.elf",
                "--governance-probe", "--resource-limit", "20000000"]
        checks.append(run_case(run, "T8", NATIVE_GOVERNANCE, args, observed, governance_ok))
        passed = sum(row["passed"] for row in checks)
        write_json(run / "summary.json", dict(source=revision, backend="software-mmu", passed=passed, checks=checks))
        print(f"{passed}/{len(checks)}  {run / 'summary.json'}", flush=True)
        return int(passed != len(checks))


if __name__ == "__main__":
    sys.exit(main())
