"""Collect or replay exact production-boundary tests from a frozen R02 checkpoint."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from build_storage import verify_provenance
from control_closeout import directed_output, executable_elf
from control_inventory import require
from release_index import contained, read, sha, write
from verify_checkpoint import verify as verify_checkpoint


# Each target is credited to one case. A runtime observation cannot certify a
# similarly named PATH obligation, which also needs a complete structural audit.
VM_CALL = ("riscv32_vm", "vm/riscv32_vm/src/core/call_gate.rs", "core::call_gate::tests")
VM_ECALL = ("riscv32_vm", "vm/riscv32_vm/src/core/ecall.rs", "core::ecall::tests")
LEDGER = ("txplane_chain", "chain/txplane-chain/src/ledger_runtime.rs", "ledger_runtime::tests")
BRIDGE = ("txplane_chain", "chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs",
          "vm::backends::txplane_rv32::ledger_bridge::t10_tests")
COVER = "E04-COVER"
EFFECT = "E04-EFFECT"
TESTS = (
    (VM_ECALL, "e04_observe_repeat_preserves_dirty_watches_and_candidates", (
        (EFFECT, "effect/observe-preserves-candidate-set"), (EFFECT, "effect/observe-preserves-dirty-bitmap"))),
    (LEDGER, "e04_duplicate_stage_and_abort_after_stage_do_not_read_or_charge", (
        (EFFECT, "effect/single-stage"), (COVER, "check/effect-terminal/single-terminal"))),
    (BRIDGE, "e04_invalid_effect_source_never_reads_body_or_publishes_terminal", (
        (EFFECT, "effect/valid-source-frame"), (COVER, "check/effect-terminal/valid-source"))),
    (VM_ECALL, "default_dispatcher_routes_colliding_effect_id_to_observe", (
        (COVER, "entry/hcall/HCALL_EFFECT_OBSERVE/registered"),)),
    (LEDGER, "a_copy_the_balance_cannot_cover_is_refused_before_it_happens", (
        (COVER, "check/gas-fee/precharge"), (COVER, "exit/gas-fee/OutOfGas"))),
    (LEDGER, "out_of_gas_does_not_read_material_or_create_a_permit", (
        (COVER, "exit/effect-terminal/OOG/cleanup"),)),
    (VM_CALL, "context_uses_authoritative_active_view_permissions", (
        (COVER, "check/object-access/current-View"), (COVER, "entry/hcall/HCALL_CONTEXT/registered"),
        (COVER, "exit/kernel-hcall/CONTEXT"))),
    (VM_CALL, "synchronous_hcall_preserves_every_register_but_a0_a1", (
        (COVER, "check/kernel-hcall/ABI"), (COVER, "exit/kernel-hcall/synchronous-return"))),
    (VM_CALL, "user_kcall_writes_trap_record_and_enters_kernel", ((COVER, "check/user-kcall/USER"),)),
)


def run(checkpoint, batch, evidence, collect):
    base = verify_checkpoint(checkpoint, batch)
    report = read(checkpoint)
    table = contained(checkpoint.parent, report["checkpoint"]["target_table"])
    with table.open(encoding="utf-8", newline="") as stream:
        original = {(r["case_id"], r["target_id"]): r["status"]
                    for r in csv.DictReader(stream, delimiter="\t")}
    manifest = read(contained(batch, "directed/manifest.json"))
    source = verify_provenance(batch / "build")
    if collect:
        evidence.mkdir(parents=True, exist_ok=False)
    records, additions = {}, set()
    counts = {case: dict(values) for case, values in base["cases"].items()}
    with TemporaryDirectory() as work:
        for (package, path, module), name, targets in TESTS:
            test = module + "::" + name
            binary = contained(batch, "directed/" + package + "-test")
            binary_sha = sha(binary)
            pinned = {v["binary_sha256"] for v in manifest["tests"].values() if v["package"] == package}
            require(executable_elf(binary) and pinned == {binary_sha}, "checkpoint test executable differs")
            code = contained(batch, "directed/sources/" + path)
            require(sha(code) == source["files"][path], "checkpoint test source differs")
            result = subprocess.run([str(binary), "--exact", test, "--nocapture", "--test-threads=1"],
                                    cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=120, check=False)
            require(result.returncode == 0, "production boundary failed: " + test)
            directed_output(result.stdout.decode(), test)
            log = evidence / (name + ".log")
            if collect:
                with log.open("xb") as stream:
                    stream.write(result.stdout)
            directed_output(contained(evidence, log.name).read_text(), test)
            for case, target in targets:
                key = (case, target)
                require(original.get(key) == "unverified-in-this-run" and key not in additions,
                        "target is absent, already covered or duplicated: " + target)
                additions.add(key)
                counts[case]["directed_verified"] += 1
            records[test] = dict(package=package, source=path, source_sha256=source["files"][path],
                                 binary_sha256=binary_sha, log=log.name, log_sha256=sha(log),
                                 targets=[dict(case_id=c, target_id=t) for c, t in targets])
    original_count = base["original_targets"]
    covered = sum(row["directed_verified"] for row in counts.values())
    require(covered == base["original_targets_with_directed_evidence"] + len(additions),
            "combined checkpoint count differs")
    inputs = dict(run_id=evidence.name, checkpoint_sha256=sha(checkpoint), catalog_table_sha256=sha(table),
                  source_commit=source["base_commit"], parent_run_id=report["run_id"])
    summary = dict(schema="txplane.r02.defensive-increment.v1", **inputs, original_targets=original_count,
                   new_targets=len(additions), combined_directed_verified=covered,
                   still_unverified=original_count-covered, cases=counts, tests=records,
                   full_e04=base["full_e04"], full_c2=base["full_c2"])
    result_path = evidence / "increment.json"
    if collect:
        write(result_path, summary)
    else:
        require(read(contained(evidence, result_path.name)) == summary, "increment or transcripts differ")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("collect", "verify"))
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("batch", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--expected-sha256", help="released increment.json digest for an independent replay")
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    if args.expected_sha256:
        if args.action != "verify":
            parser.error("--expected-sha256 applies to verify")
        require(sha(contained(evidence, "increment.json")) == args.expected_sha256, "released increment differs")
    summary = run(args.checkpoint.resolve(), args.batch.resolve(), evidence, args.action == "collect")
    print(json.dumps({k: v for k, v in summary.items() if k != "tests"}, indent=2, ensure_ascii=False))
