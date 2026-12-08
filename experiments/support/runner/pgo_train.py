"""Freeze the four types of training and reference differences in PGO; do not run the validation set, and do not grant performance qualifications."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from loop_artifacts import require, transfer
from loop_pair import workload
from loop_pair_oracle import verify_pair

CASES = (
    ("loop-mix", "loop-mix.bpa", "TXPLANE_LOOP_MIX_BPA"),
    ("object-bulk", "objects.bpa", "TXPLANE_OBJECT_EFFECTS_BPA"),
    ("cross-domain", "cross-domain.bpa", "TXPLANE_CALL_ROUTER_BPA"),
    ("object-effects-security", "objects.bpa", "TXPLANE_OBJECT_EFFECTS_BPA"),
)


def check_manifest(build, repo, manifest, required):
    """Each actual consumed artifact must have a unique hash record. It is not sufficient to only verify the files that happen to be listed in the inventory."""
    require(manifest.stat().st_size <= 1024 * 1024, "The hash list is too large")
    records = {}
    for line in manifest.read_text().splitlines():
        parts = line.split("  ", 1)
        require(len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]), "Illegal hash row")
        digest, name = parts
        path = Path(name)
        path = (path if path.is_absolute() else repo / path).resolve()
        require(path.is_relative_to(build) and path not in records, "Training manifest contains a path outside the build directory or a duplicate path")
        transfer(path, digest, 128 * 1024 * 1024)
        records[path] = digest
    require(set(required) <= set(records), "Training manifest does not cover all required inputs")
    return records


def save(path, value):
    with path.open("x") as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write("\n")


def train(build, repo, output, timeout=180):
    build, repo, output = build.resolve(), repo.resolve(), output.resolve()
    require(type(timeout) is int and timeout > 0, "Illegal timeout")
    required = {build / "inputs/kernel", build / "inputs/security.txar"}
    for name, bpa, _ in CASES:
        required.update((build / "inputs" / bpa, build / "inputs" / f"opt003-{name}.json"))
    binaries = {build / "reference", build / "instrumented"}
    before_inputs = check_manifest(build, repo, build / "inputs.sha256", required)
    before_binaries = check_manifest(build, repo, build / "binaries.sha256", binaries)
    output.mkdir(exist_ok=False)
    raw = output / "raw"
    raw.mkdir()
    save(output / "identity.json", {"inputs": {str(k): v for k, v in before_inputs.items()},
         "binaries": {str(k): v for k, v in before_binaries.items()}, "timing_valid": False})
    results = []
    for name, bpa, variable in CASES:
        contract, identity = workload(build / "inputs" / f"opt003-{name}.json")
        require(contract["guest"] == ("object-effects" if name == "object-effects-security" else name),
                "The training name does not match the target artifact")
        require((contract.get("security_hook") == "call-enter") if name == "object-effects-security"
                else "security_hook" not in contract, "The training SECURITY statement does not comply")
        sample = output / name
        sample.mkdir()
        for variant, binary in (("reference", "reference"), ("candidate", "instrumented")):
            environment = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C",
                "TXPLANE_RISCV32_KERNEL": str(build / "inputs/kernel"),
                "TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL": "1", variable: str(build / "inputs" / bpa)}
            if binary == "instrumented":
                environment["LLVM_PROFILE_FILE"] = str(raw / f"{name}-%m-%p.profraw")
            command = [str(build / binary), "--quiet", "--guest", contract["guest"]]
            for key in ("count", "redeploy_every", "limit", "imports", "object_bytes"):
                command.extend(("--" + key.replace("_", "-"), str(contract[key])))
            command.extend(("--samples", str(sample / f"{variant}-resources.csv"),
                            "--semantic-samples", str(sample / f"{variant}-semantic.csv")))
            if "security_hook" in contract:
                command.extend(("--security-txar", str(build / "inputs/security.txar"),
                                "--security-hook", contract["security_hook"]))
            save(sample / f"{variant}-command.json", {"command": command, "environment": environment})
            outcome = "finished"
            with (sample / f"{variant}.log").open("xb") as log:
                try:
                    child = subprocess.run(command, cwd=sample, env=environment, stdout=log,
                                           stderr=subprocess.STDOUT, timeout=timeout, check=False)
                    code = child.returncode
                except subprocess.TimeoutExpired:
                    code, outcome = 124, "timeout"
            with (sample / f"{variant}.exit").open("x") as record:
                record.write(f"{code}\n")
            save(sample / f"{variant}-outcome.json", {"outcome": outcome, "returncode": code})
            require(outcome == "finished", "Training timed out; some evidence will be retained")
        details = verify_pair(sample, contract)
        if "security_hook" in contract:
            digest = before_inputs[build / "inputs/security.txar"]
            pattern = rf"security_measurement_module=[0-9]+ sha256={digest} hook=CALL_ENTER"
            for variant in ("reference", "candidate"):
                markers = re.findall(r"^security_measurement_module=.*$",
                                     (sample / f"{variant}.log").read_text(), re.MULTILINE)
                require(len(markers) == 1 and re.fullmatch(pattern, markers[0]), "SECURITY identity mismatch")
        results.append({"workload": name, "sha256": identity, "oracle": details})
    require(check_manifest(build, repo, build / "inputs.sha256", required) == before_inputs,
            "Input changes during training")
    require(check_manifest(build, repo, build / "binaries.sha256", binaries) == before_binaries,
            "Binary changes during training")
    profiles = sorted(raw.glob("*.profraw"))
    require(len(profiles) == len(CASES) and all(p.stat().st_size > 0 for p in profiles),
            "Missing profile or inconsistent quantity")
    for name, _, _ in CASES:
        require(sum(p.name.startswith(name + "-") for p in profiles) == 1, "The ownership of the training profile does not match")
    save(output / "profiles.json", {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in profiles})
    save(output / "summary.json", {"cases": results, "timing_valid": False,
         "adoption_eligible": False, "heldout_executed": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    train(args.build, args.repo, args.output)


if __name__ == "__main__":
    main()
