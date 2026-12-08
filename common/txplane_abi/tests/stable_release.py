"""Verify the current Stable V1 source, wire manifest and reference vectors."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

CRATE = Path(__file__).resolve().parents[1]
REPO = CRATE.parents[1]
RELEASE = CRATE / "releases/stable-v1"


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def current_source():
    names = [str(path.relative_to(CRATE)) for path in
             (CRATE / "src/protocol/stable_v1").rglob("*.rs")]
    # Support codecs and canonical key builders are part of the actual shared
    # producer surface, not untracked dependencies of the locked wire tree.
    names += [str(path.relative_to(CRATE)) for path in (CRATE / "src/support").rglob("*.rs")]
    names += ["src/lib.rs", "src/protocol/mod.rs", "src/suite/mod.rs", "Cargo.toml",
              "tests/stable_release.py", "tests/stable_v1.rs",
              "test-vectors/effect-stable-v1.vectors"]
    names += ["build.rs", "src/configuration.rs", "../../scripts/configure.py", "../../scripts/txplane-build.py"]
    names += ["../../scripts/txplane_config/" + path.name for path in (REPO / "scripts/txplane_config").iterdir() if path.suffix in (".py", ".rs")]
    # The feature-disabled framework supplies the shared ABI's memory and CSR primitives.
    names += ["../../kernel/Cargo.toml", "../../kernel/gkostd/Cargo.toml",
              "../../kernel/gkostd/build.rs", "../../kernel/gkostd/src/lib.rs"]
    shared = REPO / "kernel/gkostd/src/shared"
    names += ["../../kernel/gkostd/src/shared/" + path.relative_to(shared).as_posix()
              for path in shared.rglob("*.rs")]
    files = {name: (CRATE / name).read_bytes() for name in sorted(names)}
    sys.path.insert(0, str(REPO / "scripts"))
    from txplane_config import resolve, encoded
    # Lock the ABI projection, not comments, node-local scheduling or caches.
    files["configuration/abi-projection.json"] = encoded(resolve(env={})["projections"]["abi"])
    return files


def fingerprint(files):
    return sha(b"".join(name.encode() + b"\0" + files[name] for name in
                         sorted(files, key=lambda p: PurePosixPath(p).parts)))


def wire_manifest():
    lines = (RELEASE / "wire-manifest.txt").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def verify(files, lock):
    require(lock["suite_id"] == 7 and lock["name"] == "TxPlane Stable ABI V1", "wrong stable identity")
    require(lock["state"] == "candidate" and not any(lock[k] for k in
            ("reviewed", "frozen", "e2e_ready")), "candidate cannot self-authorize release")
    require(sorted(files) == lock["source_files"], "source inventory changed")
    require(fingerprint(files) == lock["source_digest"], "stable source digest changed")
    require(sha((RELEASE / "wire-manifest.txt").read_bytes()) == lock["wire_manifest_sha256"],
            "wire manifest changed")
    require(sha((RELEASE / "profile-vectors.txt").read_bytes()) == lock["test_vectors_sha256"],
            "test vectors changed")
    manifest = wire_manifest()
    require(manifest["suite.id"] == "7" and manifest["security.module_abi"] == "3"
            and manifest["security.helper_abi"] == "2", "wrong wire composition")
    for name, data in files.items():
        if name.startswith("src/protocol/stable_v1/"):
            require(not re.search(rb"crate::protocol::(?!stable_v1\b)", data),
                    "stable code forwards to historical implementation: " + name)


def self_test(files, lock):
    name = "src/protocol/stable_v1/mod.rs"
    for bad in ({k: v for k, v in files.items() if k != name},
                {**files, name: files[name] + b"\n// tampered\n"},
                {**files, "src/protocol/stable_v1/unregistered.rs": b""}):
        try:
            verify(bad, lock)
        except ValueError:
            continue
        raise ValueError("stable source negative check accepted tampering")
    for field, value in (("suite_id", 1), ("frozen", True), ("wire_manifest_sha256", "0" * 64),
                         ("test_vectors_sha256", "0" * 64), ("source_digest", "0" * 64)):
        try:
            verify(files, {**lock, field: value})
        except ValueError:
            continue
        raise ValueError("stable lock negative check accepted: " + field)


def main(argv=None):
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write-candidate", action="store_true")
    action.add_argument("--source-digest", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    files = current_source()
    if args.source_digest:
        print(fingerprint(files))
        return
    path = RELEASE / "abi-lock.toml"
    if args.write_candidate:
        if path.exists():
            old = tomllib.loads(path.read_text())
            require(old["state"] == "candidate" and not old["frozen"], "cannot rewrite frozen release")
        lock = dict(name="TxPlane Stable ABI V1", suite_id=7,
                    state="candidate", reviewed=False, frozen=False, e2e_ready=False,
                    source_files=sorted(files), source_digest=fingerprint(files),
                    wire_manifest_sha256=sha((RELEASE / "wire-manifest.txt").read_bytes()),
                    test_vectors_sha256=sha((RELEASE / "profile-vectors.txt").read_bytes()))
        path.write_text("\n".join(f"{key} = {json.dumps(value)}" for key, value in sorted(lock.items())) + "\n")
    lock = tomllib.loads(path.read_text())
    verify(files, lock)
    if args.self_test:
        self_test(files, lock)
    print("ABI release verification PASS: suite=7 state=candidate")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError) as error:
        raise SystemExit("ABI release verification FAIL: " + str(error))
