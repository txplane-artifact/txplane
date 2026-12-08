"""Construct PGO candidates using the same code base and toolchain; refuse to use old training data for the modified source code."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess

from loop_artifacts import require, transfer
from pgo_merge import read_record
from pgo_train import check_manifest, save
from configured_build import environment as configured_environment

OVERRIDES = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
             "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_TARGET_DIR",
             "RUSTC", "LLVM_PROFILE_FILE")
SUFFIXES = {".rs", ".toml", ".lock", ".json", ".S", ".ld", ".sh", ".py"}


def source_manifest(repo):
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=repo)
    rows = []
    for raw in paths.split(b"\0"):
        if not raw:
            continue
        name = os.fsdecode(raw)
        path = repo / name
        if path.suffix not in SUFFIXES and not name.endswith("/config"):
            continue
        if not path.is_file():
            continue
        require("\n" not in name and "\\" not in name, "The source code path contains invalid escape characters")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(f"{digest}  {name}\n".encode())
    return b"".join(sorted(rows))


def validate(repo, build, merged):
    require(source_manifest(repo) == (build / "source_manifest").read_bytes(),
            "The source code and the trained artifact are inconsistent. It is necessary to rebuild and retrain them")
    toolchain = subprocess.check_output(["rustc", "-Vv"], cwd=repo)
    toolchain += subprocess.check_output(["cargo", "-V"], cwd=repo)
    require(toolchain == (build / "toolchain").read_bytes(), "The compilation toolchain does not match the training build")
    hosts = [line.removeprefix("host: ") for line in toolchain.decode().splitlines()
             if line.startswith("host: ")]
    require(len(hosts) == 1 and hosts[0] == (build / "target-triple").read_text().strip(),
            "The target architecture does not match the training setup")
    binaries = check_manifest(build, repo, build / "binaries.sha256",
                              {build / "reference", build / "instrumented"})
    identity = read_record(merged / "training-identity.json")
    require(isinstance(identity, dict)
            and identity.get("binaries") == {str(path): digest for path, digest in binaries.items()},
            "The merged profile is not bound to the binary for this training session")
    summary = read_record(merged / "summary.json")
    require(isinstance(summary, dict) and summary.get("profile_count") == 4
            and summary.get("adoption_eligible") is False
            and summary.get("timing_valid") is False, "The merged records are incomplete")
    digest = summary.get("profile_sha256")
    transfer(merged / "merged.profdata", digest, 128 * 1024 * 1024)
    return hosts[0], digest


def build_candidate(repo, build, merged, output, timeout=1800):
    repo, build, merged, output = (path.resolve() for path in (repo, build, merged, output))
    require(type(timeout) is int and timeout > 0, "Illegal timeout")
    require(not any(os.environ.get(name) for name in OVERRIDES), "Please clear the build override variables")
    host, digest = validate(repo, build, merged)
    output.mkdir(exist_ok=False)
    transfer(merged / "merged.profdata", digest, 128 * 1024 * 1024, output / "profile.profdata")
    names = ("source_manifest", "toolchain", "target-triple", "binaries.sha256")
    for name in names:
        with (output / name).open("xb") as record:
            record.write((build / name).read_bytes())
    environment = os.environ.copy()
    environment["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        ["-C", f"profile-use={output / 'profile.profdata'}",
         "-C", "llvm-args=-pgo-warn-missing-function"])
    # Isolate the target directory from mutable outputs of concurrent builds.
    command = ["cargo", "build", "--offline", "--locked", "--release", "--target", host,
               "--target-dir", str(output / "target"), "-p", "txplane-chain",
               "--features", "riscv32-vm,vm-execution-timing", "--bin", "txplane-ledger-loadgen"]
    environment = configured_environment(repo, command, environment)
    # This recorder is current-source code even when the build is historical.
    # Load the metadata helper from its own checkout, never require old sources
    # to contain the new policy module.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
    from build_tools.native_build_policy import effective_flags_environment
    save(output / "command.json", {"command": command,
         "CARGO_ENCODED_RUSTFLAGS": environment.get("CARGO_ENCODED_RUSTFLAGS"),
         "effective_rustflags_environment": effective_flags_environment(environment),
         "training_build": str(build), "merged": str(merged), "profile_sha256": digest})
    with (output / "build.log").open("xb") as log:
        try:
            child = subprocess.run(command, cwd=repo, env=environment, stdout=log,
                                   stderr=subprocess.STDOUT, timeout=timeout, check=False)
            code, outcome = child.returncode, "finished"
        except subprocess.TimeoutExpired:
            code, outcome = 124, "timeout"
    save(output / "outcome.json", {"returncode": code, "outcome": outcome})
    require(code == 0 and outcome == "finished", "PGO construction failed; some evidence must be retained")
    require(validate(repo, build, merged) == (host, digest), "Identity changes during construction")
    require(all((output / name).read_bytes() == (build / name).read_bytes() for name in names),
            "Record changes during the construction period")
    transfer(output / "profile.profdata", digest, 128 * 1024 * 1024)
    binary = output / "target" / host / "release/txplane-ledger-loadgen"
    binary_digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    transfer(binary, binary_digest, 128 * 1024 * 1024, output / "candidate")
    (output / "candidate").chmod(0o500)
    save(output / "summary.json", {"candidate_sha256": binary_digest, "profile_sha256": digest,
         "timing_valid": False, "adoption_eligible": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--merged", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build_candidate(args.repo, args.build, args.merged, args.output)


if __name__ == "__main__":
    main()
