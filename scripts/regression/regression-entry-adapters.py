#!/usr/bin/env python3
"""K22 toolchain + deploy/invoke comparisons; never builds or edits Kernel/VM.

Bad artifacts are copies in TemporaryDirectory, not the normal fixture outputs.
Every expected failure requires both a nonzero exit and its specific diagnostic.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
CONTRACT = ROOT / "contract-examples/txplane_entry_adapters"
MEMBERS = ("shared_probe", "independent_probe")
KEY = b"txplane.contract-manifest.v1"
PACKER = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"


def manifest(path):
    abi = json.loads(path.read_text())
    rows = [m for m in abi[0]["metadata"] if bytes(m["key"]) == KEY]
    if len(rows) != 1:
        raise ValueError(f"expected one contract manifest: {path}")
    return abi, rows[0], json.loads(bytes(rows[0]["value"]))


def mutate_manifest(path, change):
    abi, row, envelope = manifest(path)
    change(envelope["manifest"])
    row["value"] = list(json.dumps(envelope, separators=(",", ":")).encode())
    path.write_text(json.dumps(abi))


def symbols(elf):
    """ELF32 dynsym inventory for fixture checks and precise fault injection."""
    shoff = struct.unpack_from("<I", elf, 32)[0]
    stride, count = struct.unpack_from("<HH", elf, 46)
    result = {}
    for i in range(count):
        sh = struct.unpack_from("<10I", elf, shoff + i * stride)
        if sh[1] != 11:
            continue
        strings = struct.unpack_from("<10I", elf, shoff + sh[6] * stride)
        names = elf[strings[4]:strings[4] + strings[5]]
        for off in range(sh[4], sh[4] + sh[5], sh[9]):
            name, value, size, info, _, section = struct.unpack_from("<IIIBBH", elf, off)
            if section and info == 0x12:
                end = names.index(0, name)
                result[bytes(names[name:end]).decode()] = (value, off)
    return result


class Suite:
    def __init__(self, args):
        self.args = args
        self.env = os.environ.copy()
        if args.offline:
            self.env["CARGO_NET_OFFLINE"] = "true"
        self.logs = args.log_dir.resolve()
        self.logs.mkdir(parents=True, exist_ok=True)
        self.passed = self.expected = 0
        self.failures = []
        self.number = 0

    def run(self, label, command, *, failure=None, required=(), forbidden=()):
        self.number += 1
        log = self.logs / f"{self.number:02d}-{label}.log"
        print(f"==> {label}\n    log: {log}", flush=True)
        result = subprocess.run([str(c) for c in command], cwd=ROOT, env=self.env,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log.write_text(result.stdout)
        ok = (result.returncode != 0) if failure else (result.returncode == 0)
        if failure:
            ok = ok and re.search(failure, result.stdout) is not None
        ok = ok and all(re.search(pattern, result.stdout) is not None for pattern in required)
        ok = ok and all(re.search(pattern, result.stdout) is None for pattern in forbidden)
        if not ok:
            self.failures.append(label)
            print("    FAIL\n" + "\n".join(result.stdout.splitlines()[-15:]), flush=True)
            return False
        self.passed += 1
        self.expected += bool(failure)
        print("    EXPECTED_FAILURE" if failure else "    PASS", flush=True)
        return True

    def invoke(self, bpa, member, function, *params):
        command = ["bash", ROOT / "scripts/regression/regression.sh", "--bpa", bpa,
                   "--module", member, "--function", function,
                   "--kernel", self.args.kernel.resolve(), "--skip-kernel-build",
                   "--profile", self.args.profile]
        command.append("--offline" if self.args.offline else "--online")
        for param in params:
            command.extend(("--param", str(param)))
        return command

    def pack(self, root, output):
        return ["sh", PACKER, "pack", *[arg for member in MEMBERS
                for arg in ("--module", root / member)], "-o", output]

    def copies(self, root):
        for member in MEMBERS:
            destination = root / member
            destination.mkdir()
            shutil.copy2(CONTRACT / "modules" / member / "Cargo.toml", destination)
            shutil.copytree(CONTRACT / "modules" / member / "out", destination / "out")

    def check_inventory(self):
        for member in MEMBERS:
            _, _, envelope = manifest(CONTRACT / "modules" / member / "out/package.abi")
            entries = envelope["manifest"]["entries"]
            expected_entries = [
                (0, "ping", [], ["u32"]), (1, "sum", ["u32", "u32"], ["u32"]),
                (2, "call_peer", ["u32"], ["u32"])]
            if [(e["entry_id"], e["name"], e["parameters"], e["returns"]) for e in entries] != expected_entries:
                raise ValueError(f"{member}: incorrect EntryID/signature inventory")
            elf = (CONTRACT / "modules" / member / "out" / f"{member}.so").read_bytes()
            exported = symbols(elf)
            for entry in entries:
                expected = "__txplane_domain_entry" if member == "shared_probe" else f"__txplane_entry_{member}_{entry['name']}"
                if entry["rva_symbol"] != expected or expected not in exported:
                    raise ValueError(f"{member}: missing or inconsistent adapter {expected}")
            if member == "independent_probe":
                if "__txplane_domain_entry" in exported or len({exported[e["rva_symbol"]][0] for e in entries}) != 3:
                    raise ValueError("independent mode must export distinct adapters and no shared dispatcher")
        print("PASS: EntryID/signature/symbol inventory; independent RVAs are distinct", flush=True)

    def artifact_negatives(self):
        for member in MEMBERS:
            for kind in ("missing-symbol", "wrong-rva", "unaligned-rva", "non-rx"):
                with tempfile.TemporaryDirectory(prefix="txplane-k22-") as temporary:
                    root = Path(temporary)
                    self.copies(root)
                    abi_path = root / member / "out/package.abi"
                    _, _, envelope = manifest(abi_path)
                    symbol = envelope["manifest"]["entries"][1]["rva_symbol"]
                    if kind == "missing-symbol":
                        mutate_manifest(abi_path, lambda m: m["entries"][1].update(rva_symbol="__missing_external_adapter"))
                        diagnostic = "missing external entry symbol '__missing_external_adapter'"
                    else:
                        path = root / member / "out" / f"{member}.so"
                        elf = bytearray(path.read_bytes())
                        rva, off = symbols(elf)[symbol]
                        if kind == "non-rx":
                            phoff = struct.unpack_from("<I", elf, 28)[0]
                            stride, count = struct.unpack_from("<HH", elf, 42)
                            for i in range(count):
                                pos = phoff + i * stride
                                ph = struct.unpack_from("<8I", elf, pos)
                                if ph[0] == 1 and ph[2] <= rva < ph[2] + ph[5]:
                                    struct.pack_into("<I", elf, pos + 24, 4)  # R, not RX
                        else:
                            struct.pack_into("<I", elf, off + 4, 0xFFFF_FFFC if kind == "wrong-rva" else rva + 2)
                        path.write_bytes(elf)
                        # Keep provenance valid so the negative reaches the
                        # intended entry/RX check rather than the hash gate.
                        provenance_path = Path(str(path) + ".provenance.json")
                        provenance = json.loads(provenance_path.read_text())
                        provenance["artifact_sha256"] = hashlib.sha256(elf).hexdigest()
                        provenance_path.write_text(json.dumps(provenance))
                        diagnostic = "external entry.*not a defined aligned mapped export"
                    self.run(f"{member}-{kind}", self.pack(root, root / "bad.bpa"), failure=diagnostic)

    def execution(self):
        bpa = CONTRACT / "out/txplane_entry_adapters.bpa"
        for member in MEMBERS:
            for function, params, event in [("ping", (), "ping result=7"),
                                             ("sum", (40, 2), "sum result=42"),
                                             ("sum", (0xFFFFFFFF, 0), "sum result=4294967295"),
                                             ("call_peer", (41,), "peer result=42")]:
                required = [r"deploy: status=Committed", r"invoke: status=Committed", event]
                if function == "call_peer":
                    required.append(r"cross_domain_calls=1")
                self.run(f"{member}-{function}-{'-'.join(map(str, params)) or 'noargs'}",
                         self.invoke(bpa, member, function, *params), required=required)
            self.run(f"{member}-wrong-argument-count", self.invoke(bpa, member, "sum", 40),
                     failure=r"entry expects 2 parameter\(s\), received 1",
                     required=(r"deploy: status=Committed",), forbidden=(r"invoke: status=Committed",))
            for label, payload in [("short", "28000000"), ("long", "280000000200000000000000")]:
                self.run(f"{member}-{label}-payload",
                         self.invoke(bpa, member, "sum") + ["--payload-hex", payload],
                         failure=r"invoke: status=Rejected.*failure_code=61450",
                         required=(r"deploy: status=Committed", "expects two u32 arguments"),
                         forbidden=("sum result=",))

        # All target RVAs here are valid RX addresses: only the selected identity
        # is wrong. Deploy must succeed, then the SDK must reject before business code.
        for member in MEMBERS:
            with tempfile.TemporaryDirectory(prefix="txplane-k22-target-") as temporary:
                root = Path(temporary)
                self.copies(root)
                path = root / member / "out/package.abi"
                if member == "independent_probe":
                    def swap(manifest):
                        manifest["entries"][1]["rva_symbol"] = manifest["entries"][0]["rva_symbol"]
                    mutate_manifest(path, swap)
                    message, code = "entry adapter id mismatch", 61452
                else:
                    def swap(manifest):
                        manifest["entries"][0]["entry_id"] = 1
                        manifest["entries"][1]["entry_id"] = 0
                        manifest["entries"].sort(key=lambda e: e["entry_id"])
                    mutate_manifest(path, swap)
                    mutate_manifest(root / "independent_probe/out/package.abi",
                                    lambda m: m["call_imports"][0].update(target_entry_id=0))
                    message, code = "entry selector mismatch", 61451
                bad_bpa = root / "wrong-target.bpa"
                if self.run(f"{member}-wrong-target-pack", self.pack(root, bad_bpa)):
                    self.run(f"{member}-no-implicit-fallback", self.invoke(bad_bpa, member, "sum", 40, 2),
                             failure=rf"invoke: status=Rejected.*failure_code={code}",
                             required=(r"deploy: status=Committed", message),
                             forbidden=("sum result=", "ping result="))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    phases = parser.add_mutually_exclusive_group()
    phases.add_argument("--skip-execution", action="store_true", help="artifact tests only; do not claim execution coverage")
    phases.add_argument("--execution-only", action="store_true", help="do not repeat artifact negative tests")
    parser.add_argument("--kernel", type=Path, default=ROOT / "kernel/kernel.elf")
    from txplane_config.integration import project
    parser.add_argument("--profile", choices=("debug", "release", "release-lto"),
                        default=project(ROOT)["values"]["build"]["host_profile"])
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "target/entry-adapter-regression")
    suite = Suite(parser.parse_args())
    try:
        if not suite.args.skip_build:
            if not suite.run("build-sdk-abi", ["make", "-C", ROOT / "sdk-and-tools/crates", "runtime-abi"]):
                return 1
            if not suite.run("build-contract", ["make", "-C", CONTRACT, "verify-bpa"]):
                return 1
        suite.check_inventory()
        if not suite.args.execution_only:
            suite.artifact_negatives()
        if not suite.args.skip_execution:
            if not suite.args.kernel.is_file():
                raise ValueError(f"Kernel ELF does not exist: {suite.args.kernel}; build it separately")
            suite.execution()
    except (OSError, ValueError, AssertionError, KeyError, IndexError, struct.error) as error:
        suite.failures.append(f"fixture/precondition: {error}")
    print(f"\n=== K22 entry adapters ===\npassed cases (including expected failures): {suite.passed}\n"
          f"expected failures: {suite.expected}\nfailed cases: {len(suite.failures)}\n"
          f"execution: {'SKIPPED' if suite.args.skip_execution else 'REQUESTED'}")
    for failure in suite.failures:
        print(f"- {failure}")
    return int(bool(suite.failures))


if __name__ == "__main__":
    raise SystemExit(main())
