"""Merge the completed four types of PGO training; freeze the input and tool identities, and do not grant any qualifications."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from loop_artifacts import SHA256, require, transfer, unique_object
from pgo_train import CASES, save


def read_record(path):
    require(path.stat().st_size <= 1024 * 1024, "The training records are too extensive")
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def profiles(training):
    summary = read_record(training / "summary.json")
    require(isinstance(summary, dict), "Error in the training summary structure")
    cases = summary.get("cases")
    names = [case[0] for case in CASES]
    require(isinstance(cases, list) and len(cases) == len(names)
            and all(isinstance(case, dict) for case in cases)
            and [case.get("workload") for case in cases] == names,
            "Training results must cover all four training workloads")
    require(summary.get("heldout_executed") is False
            and summary.get("timing_valid") is False
            and summary.get("adoption_eligible") is False, "The training qualification markers do not match")
    records = read_record(training / "profiles.json")
    require(isinstance(records, dict) and len(records) == len(names), "The number of profiles does not match")
    result = {}
    raw = training / "raw"
    for name, digest in records.items():
        path = Path(name)
        require(path.is_absolute() and path.resolve().parent == raw
                and path.suffix == ".profraw" and not path.is_symlink(), "Invalid profile path")
        require(isinstance(digest, str) and SHA256.fullmatch(digest), "The profile hash is invalid")
        require(path.resolve() not in result, "Duplicate profile identities")
        transfer(path, digest, 128 * 1024 * 1024)
        result[path.resolve()] = digest
    require(set(raw.glob("*.profraw")) == set(result), "There are unregistered profiles")
    for name in names:
        require(sum(path.name.startswith(name + "-") for path in result) == 1,
                "The profile training does not match the admission requirements")
    return result


def merge(training, tool, output, timeout=180):
    training, tool, output = training.resolve(), tool.resolve(), output.resolve()
    require(type(timeout) is int and timeout > 0, "Illegal timeout")
    records = profiles(training)
    tool_digest = hashlib.sha256(tool.read_bytes()).hexdigest()
    output.mkdir(exist_ok=False)
    frozen = output / "raw"
    frozen.mkdir()
    inputs = []
    for path, digest in sorted(records.items()):
        target = frozen / path.name
        transfer(path, digest, 128 * 1024 * 1024, target)
        inputs.append(target)
    for name in ("summary.json", "profiles.json", "identity.json"):
        path = training / name
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        transfer(path, digest, 1024 * 1024, output / ("training-" + name))
    environment = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}
    command = [str(tool), "merge", "-o", str(output / "merged.profdata"),
               *map(str, inputs)]
    save(output / "command.json", {"command": command, "environment": environment,
         "tool_sha256": tool_digest, "training": str(training)})
    for name, arguments in (("tool-version", [str(tool), "--version"]), ("merge", command)):
        with (output / (name + ".log")).open("xb") as log:
            try:
                child = subprocess.run(arguments, cwd=output, env=environment, stdout=log,
                                       stderr=subprocess.STDOUT, timeout=timeout, check=False)
                code, outcome = child.returncode, "finished"
            except subprocess.TimeoutExpired:
                code, outcome = 124, "timeout"
        save(output / (name + "-outcome.json"), {"returncode": code, "outcome": outcome})
        require(code == 0 and outcome == "finished", "PGO tool failed; some evidence was retained")
    require(hashlib.sha256(tool.read_bytes()).hexdigest() == tool_digest, "Changes in tools during the merging process")
    require(profiles(training) == records, "Changes in training input during merging")
    for path, digest in records.items():
        transfer(frozen / path.name, digest, 128 * 1024 * 1024)
    merged = output / "merged.profdata"
    digest = hashlib.sha256(merged.read_bytes()).hexdigest()
    transfer(merged, digest, 128 * 1024 * 1024)
    save(output / "summary.json", {"profile_sha256": digest, "tool_sha256": tool_digest,
         "profile_count": len(inputs), "timing_valid": False, "adoption_eligible": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--training", type=Path, required=True)
    parser.add_argument("--llvm-profdata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    merge(args.training, args.llvm_profdata, args.output)


if __name__ == "__main__":
    main()
