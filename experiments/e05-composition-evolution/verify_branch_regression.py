"""Verify the standalone Chain run and the source-strict run accompanying a clean E05 batch."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from control_strict import only_child, verify_build
from release_index import contained, read, require, sha


CHAIN_PACKAGES = "-p txplane-chain -p chain-types -p chain-vm-api -p chain-vm-mock"
COMMANDS = (
    "cargo fmt --check",
    f"cargo clippy {CHAIN_PACKAGES} --all-targets",
    "cargo clippy -p txplane-chain --features riscv32-vm --all-targets",
    f"cargo test {CHAIN_PACKAGES}",
    "cargo test -p txplane-chain --features riscv32-vm",
)
TEST_RESULT = re.compile(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;", re.M)


def verify_chain(directory):
    log = (directory / "chain.log").read_text()
    require((directory / "chain.exit").read_text().strip() == "0", "Chain command failed")
    sections = re.split(r"^==> ([^\n]+)\n", log, flags=re.M)
    require(tuple(sections[1::2]) == COMMANDS and log.rstrip().endswith("all checks passed"),
            "incomplete Chain command sequence")
    fixtures = {}
    for line in sections[0].splitlines():
        if line:
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            require(match is not None, "invalid Chain fixture digest")
            name = Path(match[2]).name
            require(name not in fixtures and sha(directory / "fixtures" / name) == match[1],
                    "missing, duplicate or changed Chain input")
            fixtures[name] = match[1]
    require(set(fixtures) == {"kernel-v1.elf", "kernel-v2.elf", "kernel-capacity.elf", "txplane_t10_acceptance.bpa",
                              "txplane_fib_entry.bpa", "resolved.json"},
            "incomplete Chain inputs")
    t10 = only_child(only_child(directory, "strict"), "t10-results")
    artifacts = read(t10 / "artifacts/manifest.json")["artifacts"]
    require([row["sha256"] for row in artifacts if row["role"] == "kernel"] == [fixtures["kernel-capacity.elf"]],
            "Chain capacity kernel differs from strict T10")
    fixture_dir = directory / "fixtures"
    for package in ("txplane_t10_acceptance.bpa", "txplane_fib_entry.bpa"):
        provenance = read(fixture_dir / (package + ".provenance.json"))
        require(provenance["artifact_sha256"] == fixtures[package], "BPA provenance differs: " + package)
    loading = read(fixture_dir / "resolved.json")
    require(loading["schema"] == "txplane.opt010.loading.v1" and loading["kernel"]["sha256"] == fixtures["kernel-v1.elf"],
            "Chain loading fixture refers to another kernel")
    for name, digest in loading["files"].items():
        require(sha(contained(fixture_dir, name)) == digest, "loading fixture differs: " + name)
    for case in loading["security_cases"]:
        for name, digest in case["files"].items():
            member = f"workspace/modules/{case['module']}/{name}"
            require(sha(contained(fixture_dir, member)) == digest, "loading member differs: " + member)
    results = []
    for command, output in zip(COMMANDS[3:], sections[8::2]):
        runs = TEST_RESULT.findall(output)
        require(len(runs) == len(re.findall(r"^test result:", output, re.M))
                and sum(int(passed) for passed, _ in runs) > 0, "Cargo tests missing or failed: " + command)
        results.append(dict(command=command, passed=sum(int(p) for p, _ in runs),
                            ignored=sum(int(i) for _, i in runs)))
    interpreter = re.search(r"^\s*Running tests/txplane_interpreter\.rs [^\n]*\n(.*?^test result:[^\n]+)",
                            sections[-1], re.M | re.S)
    require(interpreter is not None and "4 passed; 0 failed; 0 ignored" in interpreter[1]
            and "test real_guest_simulation_observes_pre_rollback_capacity ... ok" in interpreter[1],
            "real interpreter tests missing from feature-enabled run")
    return dict(status="PASS", commands=list(COMMANDS), tests=results, fixture_sha256=fixtures,
                log_sha256=sha(directory / "chain.log"))


def verify(batch, directory):
    summary = read(batch / "summary.json")
    strict = verify_build(only_child(directory, "strict"), batch)
    commit = strict.get("validation_source_commit", strict["source_commit"])
    require(read(directory / "source.json") == {"source_commit": commit, "source_dirty": False},
            "Chain fixture checkout differs from the verified E05 batch source")
    require(summary.get("source_commit") == commit and summary.get("source_dirty") is False
            and summary["e05_complete"] and summary["seeds"] == [0, 1, 2] and summary["profile"] == "paper",
            "E05 source or matrix differs from regression")
    cases = summary["cases"]
    require(set(cases) == {"E05-COMP", "E05-EVOL-FUNC", "E05-EVOL-SEC"}
            and all(row["status"] == "PASS" for row in cases.values()), "E05 cases missing")
    checks = cases["E05-EVOL-FUNC"]["checks"]
    require(Counter(row["seed"] for row in checks) == Counter(summary["seeds"]), "FUNC seed coverage differs")
    counts = dict(comp_samples=cases["E05-COMP"]["samples"], func_transactions=sum(c["matrix_rows"] for c in checks),
                  func_historical_replays=sum(c["historical_replay_rows"] for c in checks),
                  sec_samples=cases["E05-EVOL-SEC"]["sample_count"], sec_checks=cases["E05-EVOL-SEC"]["checks"])
    require(counts == dict(comp_samples=1050, func_transactions=48, func_historical_replays=48,
                           sec_samples=15, sec_checks=219), "E05 finite matrix differs")
    return dict(source_commit=commit, run_id=summary["run_id"], e05=counts, chain=verify_chain(directory),
                strict=strict, paper_base=None, science_pass=summary["science_pass"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("regression", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.batch.resolve(), args.regression.resolve()), sort_keys=True, indent=2))
