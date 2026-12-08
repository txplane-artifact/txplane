#!/usr/bin/env python3
"""Sequential acceptance gates for same-domain group parameters, simple to complex."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import build_environment

STAGES = [("Vec<u32>", "vector", 35), ("Struct", "struct", 20),
          ("String", "string", 31)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/group-parameters-acceptance")
    args = parser.parse_args()
    logs = args.log_dir.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_NET_OFFLINE="true",
               TXPLANE_RISCV32_KERNEL=str(ROOT / "kernel/kernel.elf"),
               TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL="1")

    def run(label, command):
        path = logs / f"{label}.log"
        with path.open("w") as out:
            result = subprocess.run(command, cwd=ROOT,
                                    env=build_environment(command, env, prepare=True, script_recipe=True, cwd=ROOT),
                                    stdout=out, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"{label} failed; see {path}")
        return path.read_text()

    if not args.skip_build:
        for label, command in [
            ("runtime", ["make", "-C", "sdk-and-tools/crates", "runtime-abi"]),
            ("kernel", ["make", "-C", "kernel"]),
            ("guest", ["make", "-C", "contract-examples/txplane_group_parameters", "verify-bpa"]),
        ]:
            run(label, command)
    stages = {}
    for name, test, expected in STAGES:
        output = run(test, ["cargo", "test", "--offline", "-p", "txplane-chain", "--features",
                           "software-mmu", "--test", "group_parameters",
                           f"group_{test}_real_acceptance", "--", "--nocapture"])
        match = re.search(f"GROUP_{test.upper()}_ACCEPTANCE passed=(\\d+) total=(\\d+)", output)
        if not match or tuple(map(int, match.groups())) != (expected, expected):
            raise RuntimeError(f"{name} acceptance gate incomplete; see {logs / (test + '.log')}")
        stages[name] = {"passed": expected, "total": expected}
        print(f"PASS {name}: {expected}/{expected}", flush=True)
    # Repack an unchanged positive control before exercising metadata rejection.
    metadata_checks = []
    for label in ("positive", "unknown-version", "legacy-new-type", "schema-id", "schema-version",
                  "field-order", "object-ref-removed", "object-mut-removed"):
        with tempfile.TemporaryDirectory(prefix="txplane-group-meta-") as directory:
            tmp = Path(directory)
            for member in ("group_values", "group_peer"):
                dest = tmp / member
                dest.mkdir()
                source = ROOT / "contract-examples/txplane_group_parameters/modules" / member
                shutil.copy2(source / "Cargo.toml", dest)
                shutil.copytree(source / "out", dest / "out")
            path = tmp / "group_values/out/package.abi"
            abi = json.loads(path.read_text())
            row = next(r for r in abi[0]["metadata"] if bytes(r["key"]) == b"txplane.contract-manifest.v1")
            envelope = json.loads(bytes(row["value"]))
            imports = envelope["manifest"]["group_imports"]
            if label in ("unknown-version", "legacy-new-type"):
                item = next(i for i in imports if i["parameters"] == ["vector<u32>"])
                item["abi_version"] = 3 if label == "unknown-version" else 1
            elif label in ("schema-id", "schema-version", "field-order"):
                item = next(i for i in imports if i["parameters"] == ["struct_u32<1,1;price,quantity>"])
                item["parameters"] = [{"schema-id": "struct_u32<2,1;price,quantity>",
                                       "schema-version": "struct_u32<1,2;price,quantity>",
                                       "field-order": "struct_u32<1,1;quantity,price>"}[label]]
            elif label in ("object-ref-removed", "object-mut-removed"):
                item = next(i for i in imports if i["parameters"] == ["struct_u32<1,1;price,quantity>"])
                role = "ref" if label == "object-ref-removed" else "mut"
                item["parameters"] = [f"object_{role}<7,1;struct_u32<11,1;price,quantity>>"]
            row["value"] = list(json.dumps(envelope, separators=(",", ":")).encode())
            path.write_text(json.dumps(abi))
            command = ["sh", str(ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"), "pack",
                       "--module", str(tmp / "group_values"), "--module", str(tmp / "group_peer"),
                       "-o", str(tmp / "check.bpa")]
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (logs / ("metadata-" + label + ".log")).write_text(result.stdout)
            diagnostic = ("unknown group ABI version" if label == "unknown-version" else
                          "legacy group ABI rejects new parameter types" if label == "legacy-new-type" else
                          "unsupported group parameter" if label in ("object-ref-removed", "object-mut-removed") else "ABI does not match")
            if (label == "positive" and result.returncode) or (label != "positive" and
                    (not result.returncode or diagnostic not in result.stdout)):
                raise RuntimeError(f"metadata {label} check failed; see {logs / ('metadata-' + label + '.log')}")
            metadata_checks.append({"case": label, "passed": True})
            print(f"PASS metadata: {label}", flush=True)
    # A successful host compile prevents unrelated SDK failures being counted as rejection.
    target = ROOT / "target/object-compile-check"
    run("compile-sdk", ["cargo", "rustc", "--offline", "--manifest-path", "sdk-and-tools/Cargo.toml",
                        "-p", "txplane-runtime", "--no-default-features", "--lib", "--crate-type", "rlib",
                        "--target-dir", str(target), "--", "--cfg", "test"])
    checks = [
        ("removed-object-ref", "use txplane_runtime::object::ObjectRef;", "unresolved import"),
        ("removed-object-mut", "use txplane_runtime::object::ObjectMut;", "unresolved import"),
        ("positive-u32", "fn check(x:&u32)->Option<usize>{txplane_runtime::group::GroupArgument::group_len(x)}", None),
        ("safe-forged-codec", "struct Fake; impl txplane_runtime::group::GroupArgument for Fake {fn group_schema()->&'static str {\"u32\"} fn group_len(&self)->Option<usize>{Some(4)} fn append_group(&self,_:&mut txplane_runtime::vector::Vec<u8>)->bool{true}}", "requires an `unsafe impl`"),
        ("unsupported-u64", "fn check(x:&u64)->Option<usize>{txplane_runtime::group::GroupArgument::group_len(x)}", "GroupArgument"),
    ]
    for name, source, diagnostic in checks:
        directory = logs / ("compile-" + name)
        directory.mkdir(exist_ok=True)
        path = directory / "check.rs"
        path.write_text(source)
        command = ["rustc", "--edition=2021", "--crate-type=lib", "--crate-name=group_check", "--emit=metadata",
                   "--extern", f"txplane_runtime={target / 'debug/libtxplane_runtime.rlib'}",
                   "-L", f"dependency={target / 'debug/deps'}", "--out-dir", str(directory), str(path)]
        result = subprocess.run(command, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (directory / "result.log").write_text(result.stdout)
        if (diagnostic is None and result.returncode) or (diagnostic is not None and
                (not result.returncode or diagnostic not in result.stdout)):
            raise RuntimeError(f"compile check {name} failed; see {directory / 'result.log'}")
        print(f"PASS compile: {name}", flush=True)
    digest = lambda p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
    summary = {"stages": stages, "metadata_checks": metadata_checks, "compile_checks": len(checks), "passed": sum(s[2] for s in STAGES),
               "total": sum(s[2] for s in STAGES),
               "kernel_sha256": digest("kernel/kernel.elf"),
               "bpa_sha256": digest("contract-examples/txplane_group_parameters/out/txplane_group_parameters.bpa"),
               "support": {"legacy_group_v1": True, "group_v2": True,
                           "dynamic_returns": False, "automatic_resize": False}}
    (logs / "results.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(f"PASS; {logs / 'results.json'}")


if __name__ == "__main__":
    main()
