#!/usr/bin/env python3
"""Real deploy/invoke acceptance for the first typed parameter milestone."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

EXAMPLE = ROOT / "contract-examples/txplane_parameter_types"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/parameter-types-acceptance")
    args = parser.parse_args()
    logs = args.log_dir.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    if not args.skip_build:
        for label, command in [
            ("runtime-abi", ["make", "-C", "sdk-and-tools/crates", "runtime-abi"]),
            ("kernel", ["make", "-C", "kernel"]),
            ("contracts", ["make", "-C", str(EXAMPLE), "verify-bpa"]),
            ("runner", ["cargo", "build", "--offline", "-p", "txplane-chain", "--features", "software-mmu", "--bin", "txplane-contract-runner"]),
        ]:
            with (logs / f"build-{label}.log").open("w") as output:
                subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=True,
                               env=build_environment(command, prepare=True, script_recipe=True, cwd=ROOT))

    bpa = EXAMPLE / "out/txplane_parameter_types.bpa"
    kernel = ROOT / "kernel/kernel.elf"
    runner = ROOT / "target/debug/txplane-contract-runner"
    results = []

    def run(label, module, function, parameters=(), payload=None, expected=None, diagnostic=None, nested=0, rejection_reason=None):
        command = [str(runner), "--bpa", str(bpa), "--kernel", str(kernel),
                   "--module", module, "--function", function]
        for value in parameters:
            command.extend(["--param", str(value)])
        if payload is not None:
            command.extend(["--payload-hex", payload.hex()])
        if diagnostic == "rejected":
            command.append("--expect-rejected")
        result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (logs / f"{label}.log").write_text(result.stdout)
        if diagnostic and diagnostic != "rejected":
            ok = result.returncode != 0 and diagnostic in result.stdout
        elif diagnostic == "rejected":
            ok = (result.returncode == 0 and "expected_rejected=1" in result.stdout
                  and "invoke: status=Rejected" in result.stdout
                  and 'event_text="vector count=' not in result.stdout)
            if rejection_reason:
                ok = ok and rejection_reason in result.stdout
        else:
            encoded = expected.to_bytes(4, "little").hex()
            ok = (result.returncode == 0 and "TXPLANE_CONTRACT_RUN_RESULT status=PASS" in result.stdout
                  and "invoke: status=Committed" in result.stdout and f";returned={encoded}" in result.stdout)
            if nested:
                ok = ok and re.search(rf"TXPLANE_CONTRACT_RUN_RESULT .*cross_domain_calls={nested}(?: |$)", result.stdout) is not None
        results.append({"case": label, "passed": bool(ok), "exit_code": result.returncode,
                        "command": command, "log": str(logs / f"{label}.log")})
        print(f"{'PASS' if ok else 'FAIL'} {label}", flush=True)
        if not ok:
            print(result.stdout[-3000:], flush=True)

    for count in (0, 1, 127, 128, 1024):
        values = list(range(count))
        encoded = json.dumps(values, separators=(",", ":"))
        expected = sum(values)
        run(f"root-{count}", "value_probe", "sum", [encoded], expected=expected)
        run(f"mixed-{count}", "value_probe", "sum_with_base", [7, encoded], expected=7 + expected)
        run(f"relay-{count}", "value_probe", "relay", [encoded], expected=expected, nested=3)
    run("u32-wrap", "value_probe", "sum", ["[4294967295,1]"], expected=0)
    for name, payload in {
        "empty-packet": b"", "truncated": bytes([1, 0]), "tail": bytes([0, 0]),
        "noncanonical": bytes([128, 0]), "unterminated": bytes([128]),
        "over-limit": bytes([129, 8]), "huge-count": bytes([255, 255, 255, 255, 15]),
    }.items():
        run(f"bad-root-{name}", "value_probe", "sum", payload=payload, diagnostic="rejected")
    run("mixed-truncated", "value_probe", "sum_with_base", payload=bytes([7, 0, 0, 0, 1]), diagnostic="rejected")
    run("sdk-over-limit", "value_probe", "sum", [json.dumps([0] * 1025)], diagnostic="vector element limit exceeded")
    for which in range(5):
        # Invalid entry ABI is a terminal Kernel rejection, not a resumable
        # call::invoke error. Require the precise gate before the child runs.
        reason = "entry_abi_object_slot" if which == 4 else "entry_abi_param_layout"
        run(f"bad-nested-{which}", "value_caller", "nested_invalid", [which], diagnostic="rejected", rejection_reason=reason)
    # Scalar-only entries exercise the unchanged u32 input path above. Older
    # bytes/fixed/object suites remain separate release gates, not implied here.
    summary = {"stage": "Vec<u32>", "bpa_sha256": hashlib.sha256(bpa.read_bytes()).hexdigest(),
               "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
               "results": results, "passed": sum(row["passed"] for row in results), "total": len(results)}
    (logs / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"{summary['passed']}/{summary['total']} passed; {logs / 'results.json'}", flush=True)
    return 0 if all(row["passed"] for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
