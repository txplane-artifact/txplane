#!/usr/bin/env python3
"""Check the Stable T1-T10 workspace locks before building, without repairing them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

INVENTORY = "scripts/stable-build-workspaces.json"


def workspaces(root):
    data = json.loads((root / INVENTORY).read_text())
    rows = data.get("workspaces")
    if data.get("schema") != 1 or not isinstance(rows, list) or not rows:
        raise ValueError("invalid or empty Stable workspace inventory")
    seen = set()
    for row in rows:
        manifest = Path(row["manifest"])
        if (manifest.is_absolute() or ".." in manifest.parts or manifest.name != "Cargo.toml"
                or not row.get("stage") or manifest in seen):
            raise ValueError(f"invalid or duplicate workspace: {row}")
        if not (root / manifest).resolve().is_relative_to(root.resolve()):
            raise ValueError(f"workspace outside source root: {manifest}")
        seen.add(manifest)
    return rows


def required_inputs(root):
    """Used by the existing before/after fingerprint, without rerunning Cargo."""
    inputs = {root / INVENTORY}
    for row in workspaces(root):
        manifest = root / row["manifest"]
        for path in (manifest, manifest.with_name("Cargo.lock")):
            if not path.is_file():
                raise ValueError(f"missing Stable build input: {path}")
            inputs.add(path)
        # Include inherited Cargo configuration as well as the workspace's own.
        directory = manifest.parent
        while True:
            for name in ("rust-toolchain.toml", "rust-toolchain", ".cargo/config.toml",
                         ".cargo/config", "makefile", "Makefile"):
                path = directory / name
                if path.is_file():
                    inputs.add(path)
            if directory == root:
                break
            directory = directory.parent
    return inputs


def check(root):
    root = root.resolve()
    report = {"schema": 1, "status": "FAIL", "workspaces": [], "errors": []}
    try:
        rows = workspaces(root)
    except (ValueError, KeyError, TypeError, OSError) as error:
        report["errors"].append(str(error))
        return report
    for index, item in enumerate(rows, 1):
        started = time.monotonic()
        manifest = root / item["manifest"]
        lock = manifest.with_name("Cargo.lock")
        row = dict(item, lockfile=str(lock.relative_to(root)), status="FAIL")
        try:
            if not manifest.is_file() or not lock.is_file():
                raise ValueError(f"missing manifest or Cargo.lock: {manifest.parent}")
            before = lock.read_bytes()
            row["sha256"] = hashlib.sha256(before).hexdigest()
            # cwd matters: --manifest-path alone does NOT select a workspace's
            # rustup pin or inherited Cargo configuration. Full resolution is
            # required; --no-deps can miss stale transitive lock entries.
            result = subprocess.run(
                ["cargo", "metadata", "--format-version", "1", "--offline", "--locked",
                 "--manifest-path", str(manifest)], cwd=manifest.parent,
                env=os.environ | {"RUSTUP_AUTO_INSTALL": "0", "CARGO_NET_OFFLINE": "true"},
                capture_output=True, text=True, timeout=60, check=False,
            )
            if lock.read_bytes() != before:
                raise ValueError("Cargo.lock changed during read-only preflight")
            if result.returncode:
                raise ValueError(result.stderr.strip() or f"cargo metadata exited {result.returncode}")
            metadata = json.loads(result.stdout)
            if Path(metadata["workspace_root"]).resolve() != manifest.parent.resolve():
                raise ValueError(f"unexpected workspace_root: {metadata['workspace_root']}; "
                                 "inventory must identify the actual workspace lock")
            row["status"] = "PASS"
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
            row["error"] = str(error)
        row["seconds"] = round(time.monotonic() - started, 3)
        report["workspaces"].append(row)
        print(f"Stable lock preflight {index}/{len(rows)} {row['status']} "
              f"[{row['stage']}] {row['lockfile']}", flush=True)
        if row["status"] != "PASS":
            print(row["error"], flush=True)
    if all(row["status"] == "PASS" for row in report["workspaces"]):
        report["status"] = "PASS"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = check(args.root)
    # Always replace an old PASS, including malformed inventory failures.
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    for error in report["errors"]:
        print(error, flush=True)
    print(f"Stable lock preflight: {report['status']}; report={args.output}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
