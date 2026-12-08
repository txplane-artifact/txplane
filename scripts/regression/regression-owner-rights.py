#!/usr/bin/env python3
"""Build K23 fixtures and validate their handoff interface; chain execution NOT_RUN."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

FIXTURE = ROOT / "contract-examples/txplane_owner_rights"


def sdk_recipient_api(logs, env):
    """Compile a positive control and the removed API against the real RV32 SDK.

    A host doctest would build the no_std cdylib with the host allocator/panic
    environment. Use the contract's pinned target and require E0599 specifically.
    """
    with tempfile.TemporaryDirectory(prefix="k23-sdk-api-") as temporary:
        project = Path(temporary)
        (project / "src").mkdir()
        runtime = json.dumps(str(ROOT / "sdk-and-tools/crates/txplane-runtime"))
        (project / "Cargo.toml").write_text(
            '[package]\nname="k23-sdk-api-check"\nversion="0.0.0"\nedition="2021"\n'
            '[workspace]\n[dependencies]\ntxplane-runtime={path=' + runtime + '}\n')
        command = ["cargo", "check", "--manifest-path", str(project / "Cargo.toml"),
                   "--target", str(FIXTURE / ".platform/riscv32im-unknown-linux-musl.json"),
                   "--message-format=json"]
        build_env = dict(env, CARGO_TARGET_DIR=str(ROOT / "target/owner-rights-sdk-api"))
        build_env = build_environment(command, build_env, prepare=True, script_recipe=True, cwd=FIXTURE)
        for name, call in (("supported-address", "view.transfer_to_address(&[0; 32])"),
                           ("removed-object-recipient", "view.transfer_to_object(1)")):
            (project / "src/lib.rs").write_text(
                '#![no_std]\nuse txplane_runtime::object::ObjectHandle;\n'
                'pub fn probe(view: ObjectHandle) { ' + call + '; }\n')
            result = subprocess.run(command, cwd=FIXTURE, env=build_env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            log = logs / (name + ".log")
            log.write_text(result.stdout)
            errors = []
            for line in result.stdout.splitlines():
                try:
                    message = json.loads(line).get("message", {})
                except (ValueError, AttributeError):
                    continue
                if isinstance(message, dict) and message.get("level") == "error":
                    errors.append(message)
            if name == "supported-address":
                valid = result.returncode == 0
            else:
                valid = result.returncode != 0 and any(
                    (e.get("code") or {}).get("code") == "E0599" and
                    "transfer_to_object" in e.get("message", "") for e in errors)
            if not valid:
                print(f"FAIL: {name}; inspect {log}\n{result.stdout[-4000:]}")
                return False
            print(f"K23 SDK API {name}: PASS ({log})", flush=True)
    return True


def artifact_negatives(logs, env):
    # Corrupt temporary copies only. These are artifact/interface rejections,
    # never counted as an executed Kernel permission negative.
    mutations = (
        ("widened-test-oracle", "handoff case oracle", lambda plan, owner, peer:
         plan["object_types"][1].update(owner_access_rights=3)),
        ("duplicate-case", "handoff case oracle", lambda plan, owner, peer:
         plan["cases"][1].update(id=plan["cases"][0]["id"])),
        ("missing-short-address-probe", "handoff case oracle", lambda plan, owner, peer:
         plan.update(cases=[c for c in plan["cases"] if c["id"] != "ordinary-short-recipient"])),
        ("late-rejection-as-kcall", "handoff case oracle", lambda plan, owner, peer:
         plan["cases"][5]["expected"].update(failure_stage="effect_stage")),
        ("same-domain", "distinct protection domains", lambda plan, owner, peer:
         owner.update(domain_id=peer["domain_id"])),
        ("wrong-callback", "callback CallImport mismatch", lambda plan, owner, peer:
         peer["call_imports"][0].update(target_entry_id=0)),
        # Mutate an active declaration; deprecated USER instruction_budget may
        # be absent and no longer describes an execution limit.
        ("stale-bpa", "BPA differs from verified module artifacts", lambda plan, owner, peer:
         owner.update(heap_size=owner["heap_size"] + 4096)),
    )
    for name, diagnostic, change in mutations:
        with tempfile.TemporaryDirectory(prefix="k23-artifact-negative-") as temporary:
            fixture = Path(temporary)
            shutil.copy2(FIXTURE / "Cargo.toml", fixture)
            shutil.copy2(FIXTURE / "handoff.json", fixture)
            shutil.copytree(FIXTURE / "out", fixture / "out")
            manifests = {}
            for member in ("owner_probe", "recipient_probe"):
                src = FIXTURE / "modules" / member
                dst = fixture / "modules" / member
                dst.mkdir(parents=True)
                shutil.copy2(src / "Cargo.toml", dst)
                shutil.copytree(src / "out", dst / "out")
                path = dst / "out/package.abi"
                abi = json.loads(path.read_text())
                row = next(r for m in abi for r in m["metadata"]
                           if bytes(r["key"]) == b"txplane.contract-manifest.v1")
                envelope = json.loads(bytes(row["value"]))
                manifests[member] = (path, abi, row, envelope)
            plan = json.loads((fixture / "handoff.json").read_text())
            change(plan, manifests["owner_probe"][3]["manifest"],
                   manifests["recipient_probe"][3]["manifest"])
            (fixture / "handoff.json").write_text(json.dumps(plan, indent=2) + "\n")
            for path, abi, row, envelope in manifests.values():
                row["value"] = list(json.dumps(envelope, separators=(",", ":")).encode())
                path.write_text(json.dumps(abi))
            output = fixture / "negative-report.json"
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/acceptance/owner-rights-evidence.py"),
                                     "prepare", "--fixture", str(fixture), "--output", str(output)],
                                    cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            report = json.loads(output.read_text()) if output.exists() else {}
            (logs / (name + ".log")).write_text(result.stdout + json.dumps(report, indent=2) + "\n")
            if result.returncode == 0 or diagnostic not in report.get("reason", ""):
                print(f"FAIL: {name} did not match {diagnostic}: {report}")
                return False
            print(f"EXPECTED_ARTIFACT_REJECTION: {name}", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/owner-rights-regression")
    args = parser.parse_args()
    env = os.environ.copy()
    if args.offline:
        env["CARGO_NET_OFFLINE"] = "true"
    logs = args.log_dir.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    commands = [("interface-tests", [sys.executable, "-B", "scripts/tests/test_owner_rights_evidence.py"])]
    if not args.skip_build:
        commands += [
            ("sdk-object-api", ["cargo", "test", "--manifest-path", "sdk-and-tools/Cargo.toml",
                                "-p", "txplane-runtime", "--no-default-features", "--lib", "object::object::tests"]),
            ("runtime-abi", ["make", "-C", "sdk-and-tools/crates", "runtime-abi"]),
            ("fixture-bpa", ["make", "-C", "contract-examples/txplane_owner_rights", "verify-bpa"]),
        ]
    for name in ("handoff", "handoff-repeat"):
        commands.append((name, [sys.executable, "-B", "scripts/acceptance/owner-rights-evidence.py", "prepare",
                                "--output", str(logs / (name + ".json"))]))
    for name, command in commands:
        log = logs / (name + ".log")
        print(f"==> K23 {name}\n    log: {log}", flush=True)
        command_env = (build_environment(command, env, prepare=True, script_recipe=True)
                       if Path(str(command[0])).name in ("cargo", "make") else env)
        with log.open("w") as stream:
            result = subprocess.run(command, cwd=ROOT, env=command_env, stdout=stream, stderr=subprocess.STDOUT)
        if result.returncode:
            print("FAIL\n" + "\n".join(log.read_text().splitlines()[-20:]))
            return 1
    if not args.skip_build and not sdk_recipient_api(logs, env):
        return 1
    if (logs / "handoff.json").read_bytes() != (logs / "handoff-repeat.json").read_bytes():
        print("FAIL: non-deterministic handoff report")
        return 1
    if not artifact_negatives(logs, env):
        return 1
    print("K23 SDK/artifact/interface checks: PASS; chain execution: NOT_RUN; "
          "39 required scenarios including immediate short-address rejection")
    return 0


if __name__ == "__main__":
    sys.exit(main())
