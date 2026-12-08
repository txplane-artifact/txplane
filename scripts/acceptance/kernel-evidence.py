#!/usr/bin/env python3
"""Validate kernel artifact evidence and inventory compile-time fixtures.

Consumes the existing T6-T8 artifact-manifest.json. Only a report supplied by
the actual consumer can satisfy `verify`; path hashes alone never do so.
Reading the Stable V1 release lock uses tomllib (tomli on Python 3.10).
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_document(path):
    data = Path(path).read_bytes()
    return json.loads(data, object_pairs_hook=unique_object), digest(data)


def referenced_paths(value, base):
    if isinstance(value, dict):
        if text_id(value.get("path")):
            yield (base / value["path"]).resolve()
        for nested in value.values():
            yield from referenced_paths(nested, base)
    elif isinstance(value, list):
        for nested in value:
            yield from referenced_paths(nested, base)


def text_id(value):
    return isinstance(value, str) and bool(value.strip())


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def checked_file(record, base):
    require(isinstance(record, dict), "missing artifact record")
    require(text_id(record.get("path")), "missing artifact path")
    path = Path(record["path"])
    if not path.is_absolute():
        path = base / path
    data = path.read_bytes()
    require(type(record.get("size")) is int and record["size"] == len(data) > 0,
            f"artifact size mismatch or empty: {path}")
    require(sha(record.get("sha256")) and digest(data) == record["sha256"],
            f"artifact digest mismatch: {path}")
    return data


def parse_abi_lock(data):
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    lock = tomllib.loads(data.decode("utf-8"))
    suite = lock.get("suite_id")
    require(type(suite) is int and suite > 0, "ABI lock requires an integer suite_id")
    return lock


def prepare(manifest_path, plan_path, strict=False):
    manifest_path, plan_path = Path(manifest_path), Path(plan_path)
    manifest, manifest_sha256 = read_document(manifest_path)
    plan, plan_sha256 = read_document(plan_path)
    require(type(manifest.get("schema")) is int and manifest["schema"] == 1,
            "unsupported build manifest schema")
    require(text_id(manifest.get("run_id")), "missing build run_id")
    source = manifest.get("source", {})
    require(isinstance(source.get("commit"), str)
            and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source["commit"]),
            "missing/invalid source commit")
    require(type(source.get("dirty")) is bool and type(source.get("strict")) is bool,
            "source dirty/strict must be explicit booleans")
    require(not source["strict"] or not source["dirty"], "strict source cannot be dirty")
    require(source.get("status") == ("DIRTY_RECORDED" if source["dirty"] else "PASS"),
            "source status is not valid provenance")
    require(not strict or source["strict"], "strict-source evidence required")
    require(manifest.get("build", {}).get("kernel") == "PASS", "kernel build not PASS")
    fallback = manifest.get("fallback", {})
    require(type(fallback.get("build_count")) is int and fallback["build_count"] == 0,
            "missing build fallback count or fallback used")
    require(fallback.get("runtime_count") is None
            or type(fallback["runtime_count"]) is int and fallback["runtime_count"] == 0,
            "runtime fallback used")
    abi = manifest["abi"]
    release = Path(__file__).resolve().parents[2] / "common/txplane_abi/releases/stable-v1"
    release_lock = (release / "abi-lock.toml").read_bytes()
    pinned = parse_abi_lock(release_lock)
    suite = pinned["suite_id"]
    require(type(abi.get("suite_id")) is int and abi["suite_id"] == suite,
            f"Stable V1 requires suite_id {suite}, got {abi.get('suite_id')!r}")
    for key in ("kernel_toolchain", "kernel_build_log", "kernel_release_implementation"):
        checked_file(manifest.get(key), manifest_path.parent)
    require(abi.get("release_status") == "PASS", "ABI release check not PASS")
    lock = checked_file(abi.get("lock"), manifest_path.parent)
    require(parse_abi_lock(lock)["suite_id"] == suite, "ABI lock suite_id mismatch")
    require(lock == release_lock, "ABI lock differs from this Stable release")
    wire = checked_file(abi.get("wire_manifest"), manifest_path.parent)
    suite_lines = [line for line in wire.decode("utf-8").splitlines() if line.startswith("suite.id=")]
    require(suite_lines == [f"suite.id={suite}"], "wire manifest suite.id mismatch")
    require(wire == (release / "wire-manifest.txt").read_bytes() and digest(wire) == pinned["wire_manifest_sha256"],
            "wire manifest differs from this Stable release")
    kernels = {}
    require(isinstance(manifest.get("kernels"), list) and manifest["kernels"],
            "missing kernels")
    for kernel in manifest["kernels"]:
        role = kernel.get("role")
        require(text_id(role) and role not in kernels, "missing/duplicate kernel role")
        for key in ("target", "profile", "features"):
            require(text_id(kernel.get(key)), f"missing kernel {key}")
        checked_file(kernel.get("build_command"), manifest_path.parent)
        data = checked_file(kernel, manifest_path.parent)
        # Identity check only. Full ELF/RX/admission checks remain the loader's job.
        require(len(data) >= 52 and data[:7] == b"\x7fELF\x01\x01\x01"
                and int.from_bytes(data[18:20], "little") == 243,
                f"not an ELF32 little-endian RISC-V kernel: {role}")
        kernels[role] = {key: kernel[key] for key in ("sha256", "size", "target", "profile", "features")}
    require(plan.get("schema") == "txplane.kernel-load-plan.v1", "unsupported load plan schema")
    require(plan.get("run_id") == manifest["run_id"], "load plan run_id mismatch")
    require(isinstance(plan.get("loads"), list) and plan["loads"], "empty load plan")
    loads, seen = [], set()
    for row in plan["loads"]:
        require(set(row) == {"load_id", "case_id", "kernel_role", "transaction_sha256"},
                "load plan row requires load_id/case_id/kernel_role/transaction_sha256")
        require(text_id(row["load_id"]) and row["load_id"] not in seen, "missing/duplicate load_id")
        require(text_id(row["case_id"]) and row["kernel_role"] in kernels, "unknown case/kernel role")
        require(sha(row["transaction_sha256"]), "missing frozen transaction SHA256")
        seen.add(row["load_id"])
        loads.append(dict(row, expected_kernel=kernels[row["kernel_role"]]))
    return {
        "schema": "txplane.kernel-expectations.v1", "run_id": manifest["run_id"],
        "source": source, "build_manifest_sha256": manifest_sha256,
        "load_plan_sha256": plan_sha256,
        "status": "PREPARED", "consumption_evidence": "MISSING",
        "loads": sorted(loads, key=lambda row: row["load_id"]),
    }


def verify(expected, report, *, allow_test_report=False):
    require(report.get("schema") == "txplane.kernel-consumption.v1", "unsupported consumer report schema")
    require(report.get("run_id") == expected["run_id"], "consumer run_id mismatch")
    require(report.get("source_commit") == expected["source"]["commit"], "consumer source commit mismatch")
    for key in ("build_manifest_sha256", "load_plan_sha256"):
        require(report.get(key) == expected[key], f"consumer {key} mismatch")
    require(type(report.get("test_only")) is bool, "test_only flag required")
    require(not report["test_only"] or allow_test_report, "test-only report is not runtime evidence")
    require(report.get("producer") == "vm.kernel-loader", "report must originate at VM kernel loader")
    require(report.get("measurement") == "consumed-buffer", "path/observer hash is not consumption evidence")
    require(isinstance(report.get("loads"), list), "missing consumer loads")
    by_id = {row["load_id"]: row for row in expected["loads"]}
    seen = set()
    for row in report["loads"]:
        load_id = row.get("load_id")
        require(text_id(load_id) and load_id not in seen and load_id in by_id,
                "duplicate/unplanned consumer load")
        seen.add(load_id)
        planned = by_id[load_id]
        for key in ("case_id", "kernel_role", "transaction_sha256"):
            require(row.get(key) == planned[key], f"consumer {key} mismatch: {load_id}")
        require(row.get("phase") == "elf-parse", "measurement must be at ELF consumer boundary")
        require(type(row.get("fallback_count")) is int and row["fallback_count"] == 0,
                "missing consumer fallback count or fallback used")
        require(row.get("kernel_sha256") == planned["expected_kernel"]["sha256"],
                f"consumed kernel digest mismatch: {load_id}")
        require(type(row.get("kernel_size")) is int
                and row["kernel_size"] == planned["expected_kernel"]["size"],
                f"consumed kernel size mismatch: {load_id}")
    require(seen == set(by_id), "EVIDENCE_MISSING: planned loads absent from consumer report")
    return {
        "schema": "txplane.kernel-evidence-result.v1", "run_id": expected["run_id"],
        "status": "TEST_REPORT_MATCH" if report["test_only"] else "REPORT_MATCH",
        "source_mode": "strict" if expected["source"]["strict"] else "development",
        "matched_loads": sorted(seen), "build_manifest_sha256": expected["build_manifest_sha256"],
        "load_plan_sha256": expected["load_plan_sha256"],
        "acceptance": "NOT_EVALUATED",
        "limitation": "Report consistency only; producer trust and real loader mutation tests are external prerequisites.",
    }


# Tokenize comments and strings before finding macros. This is not cfg evaluation
# or macro expansion: computed paths are explicitly unresolved, never ignored.
TOKENS = re.compile(r'//[^\n]*|/\*|r(?P<hashes>\#*)".*?"(?P=hashes)|"(?:\\.|[^"\\])*"|[A-Za-z_][A-Za-z_0-9]*|[^\s]', re.S)


def rust_tokens(source):
    offset = 0
    while match := TOKENS.search(source, offset):
        token, start = match.group(), match.start()
        offset = match.end()
        if token.startswith("//"):
            continue
        if token == "/*":
            depth = 1
            while depth:
                end = re.search(r"/\*|\*/", source[offset:])
                if end is None:
                    raise EvidenceError("unterminated Rust comment in inventory input")
                depth += 1 if end.group() == "/*" else -1
                offset += end.end()
            continue
        yield token, start


def inventory(root, scan_root):
    root = Path(root).resolve()
    scan_root = (root / scan_root).resolve()
    require(scan_root.is_relative_to(root) and scan_root.is_dir(), "invalid inventory scan root")
    tracked = set(subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z"], text=True).split("\0"))
    records = []
    for source in sorted(scan_root.rglob("*.rs")):
        content = source.read_text()
        tokens = list(rust_tokens(content))
        for i, (token, offset) in enumerate(tokens):
            if token != "include_bytes" or [t[0] for t in tokens[i+1:i+3]] not in (["!", "("], ["!", "{"], ["!", "["]):
                continue
            argument = tokens[i+3][0] if i+3 < len(tokens) else ""
            tail = i+4
            if tail < len(tokens) and tokens[tail][0] == ",":
                tail += 1
            closing = {"(": ")", "[": "]", "{": "}"}[tokens[i+2][0]]
            literal = None
            if tail < len(tokens) and tokens[tail][0] == closing:
                if argument.startswith('"'):
                    try:
                        literal = json.loads(argument)
                    except ValueError:
                        pass  # Rust-only escapes require a Rust-aware resolver.
                else:
                    raw = re.fullmatch(r'r(\#*)"(.*)"\1', argument, re.S)
                    if raw:
                        literal = raw[2]
            record = {"source": str(source.relative_to(root)),
                      "line": content.count("\n", 0, offset) + 1,
                      "use": "UNCLASSIFIED", "cfg": "NOT_EVALUATED"}
            if literal is None:
                record.update(status="UNRESOLVED", expression=content[offset:offset+160])
            else:
                path = (source.parent / literal).resolve()
                record.update(path=str(path), status="MISSING")
                record["tracked"] = path.is_relative_to(root) and str(path.relative_to(root)) in tracked
                if path.is_file():
                    data = path.read_bytes()
                    record.update(status="PRESENT", size=len(data), sha256=digest(data))
            records.append(record)
    return {"schema": "txplane.compile-fixture-inventory.v1", "scan_root": str(scan_root),
            "status": "INVENTORIED", "acceptance": "NOT_EVALUATED", "fixtures": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("prepare", "verify"):
        sub = commands.add_parser(command)
        sub.add_argument("--build-manifest", type=Path, required=True)
        sub.add_argument("--load-plan", type=Path, required=True)
        sub.add_argument("--require-strict-source", action="store_true")
        sub.add_argument("--output", type=Path, required=True)
        if command == "verify":
            sub.add_argument("--consumption", type=Path, required=True)
    sub = commands.add_parser("inventory")
    sub.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[2])
    sub.add_argument("--scan-root", default="chain/txplane-chain/src")
    sub.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    # Never overwrite any input. Write a failure result too, so a previous PASS
    # file cannot survive a failed attempt and be mistaken for the latest result.
    inputs = [getattr(args, key, None) for key in ("build_manifest", "load_plan", "consumption")]
    if args.output.resolve() in [p.resolve() for p in inputs if p is not None]:
        parser.error("output must not overwrite an input")
    if args.output.suffix != ".json":
        parser.error("output must be a .json evidence report")
    for path in inputs:
        if path is None:
            continue
        try:
            document, _ = read_document(path)
        except (OSError, ValueError):
            continue  # Main validation will produce the precise failure result.
        if args.output.resolve() in referenced_paths(document, path.parent):
            parser.error("output must not overwrite a referenced artifact")
    code = 0
    try:
        if args.command == "inventory":
            result = inventory(args.source_root, args.scan_root)
        else:
            result = prepare(args.build_manifest, args.load_plan, args.require_strict_source)
            if args.command == "verify":
                require(args.consumption.is_file(), "EVIDENCE_MISSING: consumer report not produced")
                report, report_sha256 = read_document(args.consumption)
                result = verify(result, report)
                result["consumption_report_sha256"] = report_sha256
    except (EvidenceError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        result = {"status": "EVIDENCE_MISSING" if "EVIDENCE_MISSING" in str(error) else "REJECTED",
                  "acceptance": "NOT_EVALUATED", "reason": str(error)}
        code = 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=args.output.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
            output.close()
            os.replace(temporary, args.output)
        finally:
            temporary.unlink(missing_ok=True)
    print(f'{args.command}: {result["status"]} ({args.output})')
    return code


if __name__ == "__main__":
    sys.exit(main())
