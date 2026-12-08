#!/usr/bin/env python3
"""Real ordinary-struct/String acceptance; typed object parameters are unsupported."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

EXAMPLE = ROOT / "contract-examples/txplane_struct_values"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/struct-values-acceptance")
    args = parser.parse_args()
    logs = args.log_dir.resolve(); logs.mkdir(parents=True, exist_ok=True)
    if not args.skip_build:
        for name, command in [
            ("abi", ["make", "-C", "sdk-and-tools/crates", "runtime-abi"]),
            ("kernel", ["make", "-C", "kernel"]),
            ("contracts", ["make", "-C", str(EXAMPLE), "verify-bpa"]),
            ("runner", ["cargo", "build", "--offline", "-p", "txplane-chain", "--features", "software-mmu", "--bin", "txplane-contract-runner"]),
        ]:
            with (logs / f"build-{name}.log").open("w") as output:
                subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=True,
                               env=build_environment(command, prepare=True, script_recipe=True, cwd=ROOT))
    bpa = EXAMPLE / "out/txplane_struct_values.bpa"
    kernel = ROOT / "kernel/kernel.elf"
    runner = ROOT / "target/debug/txplane-contract-runner"
    results = []

    def record(label, command, check):
        result = subprocess.run([str(value) for value in command], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (logs / f"{label}.log").write_text(result.stdout)
        ok = bool(check(result))
        results.append({"case": label, "passed": ok, "exit_code": result.returncode,
                        "command": list(map(str, command)), "log": str(logs / f"{label}.log")})
        print(f"{'PASS' if ok else 'FAIL'} {label}", flush=True)
        if not ok: print(result.stdout[-2200:], flush=True)
        return ok

    def invoke(label, function, params=(), module="struct_probe", expected=None, payload=None, rejected=False, reason=None, calls=None, rollback=False, diagnostic=None, package=None):
        command = [runner, "--bpa", package or bpa, "--kernel", kernel, "--module", module, "--function", function]
        for value in params: command += ["--param", str(value)]
        if payload is not None: command += ["--payload-hex", payload.hex()]
        if rejected: command += ["--expect-rejected"]
        def check(result):
            if diagnostic:
                return result.returncode != 0 and diagnostic in result.stdout and "invoke: status=Committed" not in result.stdout
            if result.returncode != 0 or "TXPLANE_CONTRACT_RUN_RESULT status=PASS" not in result.stdout: return False
            if rejected:
                if "invoke: status=Rejected" not in result.stdout or "event_material=" in result.stdout: return False
                return (reason is None or reason in result.stdout) and (not rollback or "failure_code=57860" in result.stdout)
            if "invoke: status=Committed" not in result.stdout or f";returned={expected.to_bytes(4, 'little').hex()}" not in result.stdout: return False
            return calls is None or f"cross_domain_calls={calls} " in result.stdout.split("TXPLANE_CONTRACT_RUN_RESULT")[-1]
        return record(label, command, check)

    patch = '{"price":7,"quantity":2}'
    invoke("fixed", "patch", [patch], expected=9)
    invoke("json-order", "patch", ['{"quantity":2,"price":7}'], expected=9)
    invoke("zero", "patch", ['{"price":0,"quantity":0}'], expected=0)
    invoke("u32-wrap", "patch", ['{"price":4294967295,"quantity":1}'], expected=0)
    invoke("mixed-fixed", "mixed", [10, patch, patch], expected=28)
    invoke("nested-fixed", "patch", [patch], module="struct_caller", expected=9, calls=2)
    invoke("relay-fixed", "relay", [patch], expected=9, calls=3)
    invoke("maximum-fields", "wide", [json.dumps({f"f{i}": i for i in range(64)})], expected=2016)
    # U+0000 is valid UTF-8; use raw bytes/JSON because argv cannot contain NUL.
    invoke("string-nul", "text", payload=bytes([1, 0]), expected=1)
    invoke("order-nul", "order", payload=bytes([7,0,0,0,1,0]), expected=8)
    invoke("sdk-order-nul", "order", ['{"id":7,"name":"\\u0000"}'], expected=8)
    for index, value in enumerate(["", "a", "a" * 127, "a" * 128, "a" * 4096, "☃🙂", "☃" * 1365, "🙂" * 1024]):
        length = len(value.encode("utf-8"))
        invoke(f"string-{index}", "text", [value], expected=length)
        invoke(f"nested-string-{index}", "text", [value], module="struct_caller", expected=length, calls=2)
        order = json.dumps({"id": 7, "name": value}, ensure_ascii=False)
        invoke(f"order-{index}", "order", [order], expected=7 + length)
        invoke(f"nested-order-{index}", "order", [order], module="struct_caller", expected=7 + length, calls=2)
    invoke("mixed-string", "patch_text", [patch, "☃🙂"], expected=16)
    for count in (0, 1, 127, 128, 1024):
        batch = json.dumps({"base": 7, "values": list(range(count))})
        invoke(f"batch-{count}", "batch", [batch], expected=7 + sum(range(count)))
        invoke(f"nested-batch-{count}", "batch", [batch], module="struct_caller", expected=7 + sum(range(count)), calls=2)
    for name, payload in {
        "empty": b"", "short": bytes([2, 0]), "tail": bytes([0, 0]), "noncanonical": bytes([128, 0]),
        "invalid": bytes([1, 255]), "overlong": bytes([2, 192, 128]), "surrogate": bytes([3, 237, 160, 128]),
        "incomplete": bytes([2, 228, 184]), "over-limit": bytes([129, 32]) + b'a' * 4097,
    }.items():
        invoke(f"bad-string-{name}", "text", payload=payload, rejected=True)
        invoke(f"bad-order-{name}", "order", payload=bytes([7, 0, 0, 0]) + payload, rejected=True)
    for size in (0, 7, 9): invoke(f"bad-fixed-{size}", "patch", payload=bytes(size), rejected=True)
    for which in range(5): invoke(f"bad-nested-{which}", "bad_text", [which], module="struct_caller", rejected=True, reason="entry_abi_param_layout")
    for label, value, diagnostic in [
        ("missing", '{"price":7}', "missing struct field"),
        ("unknown", '{"price":7,"quantity":2,"extra":0}', "unknown struct field"),
        ("duplicate", '{"price":7,"quantity":2,"price":8}', "duplicate struct field"),
        ("wrong-type", '{"price":"7","quantity":2}', "invalid type"),
        ("negative", '{"price":-1,"quantity":2}', "invalid value"),
        ("json-tail", patch + " {}", "trailing characters"),
    ]: invoke(f"sdk-{label}", "patch", [value], diagnostic=diagnostic)
    for label, value in [("ascii", "a" * 4097), ("three-byte-utf8", "☃" * 1366), ("emoji", "🙂" * 1025)]:
        invoke(f"sdk-string-limit-{label}", "text", [value], diagnostic="string byte limit exceeded")
        invoke(f"sdk-order-limit-{label}", "order", [json.dumps({"id": 7, "name": value}, ensure_ascii=False)], diagnostic="string byte limit exceeded")
    invoke("sdk-batch-limit", "batch", [json.dumps({"base": 7, "values": [0] * 1025})], diagnostic="vector element limit exceeded")
    invoke("rollback-after-nested", "rollback", [patch], module="struct_caller", rejected=True, rollback=True)

    # Mismatched identity, version, and field order must fail before execution.
    for label, schema in [("id", "struct_u32<2,1;price,quantity>"), ("version", "struct_u32<1,2;price,quantity>"), ("fields", "struct_u32<1,1;quantity,price>")]:
        with tempfile.TemporaryDirectory(prefix="txplane-struct-schema-") as directory:
            root = Path(directory)
            for member in ("struct_probe", "struct_caller"):
                (root / member).mkdir()
                shutil.copy2(EXAMPLE / "modules" / member / "Cargo.toml", root / member)
                shutil.copytree(EXAMPLE / "modules" / member / "out", root / member / "out")
            path = root / "struct_caller/out/package.abi"
            abi = json.loads(path.read_text())
            row = next(row for row in abi[0]["metadata"] if bytes(row["key"]) == b"txplane.contract-manifest.v1")
            envelope = json.loads(bytes(row["value"])); envelope["manifest"]["call_imports"][0]["parameters"] = [schema]
            row["value"] = list(json.dumps(envelope, separators=(",", ":")).encode()); path.write_text(json.dumps(abi))
            output = root / "mismatched.bpa"
            command = ["sh", ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh", "pack", "--module", root / "struct_probe", "--module", root / "struct_caller", "-o", output]
            if record(f"schema-{label}-pack", command, lambda result: result.returncode == 0):
                invoke(f"schema-{label}-rejected", "patch", [patch], package=output, diagnostic="ABI does not match its target entry")
    summary = {"stage": "ordinary structs and String", "passed": sum(row["passed"] for row in results), "total": len(results),
               "bpa_sha256": hashlib.sha256(bpa.read_bytes()).hexdigest(), "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(), "results": results}
    (logs / "results.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(f"{summary['passed']}/{summary['total']} passed; {logs / 'results.json'}", flush=True)
    return int(not all(row["passed"] for row in results))


if __name__ == "__main__":
    raise SystemExit(main())
