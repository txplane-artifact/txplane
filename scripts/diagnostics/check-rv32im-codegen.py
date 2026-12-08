#!/usr/bin/env python3
"""Verify ordinary target definitions, effective Rust cfg and M instructions."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--toolchain", default="nightly-2025-11-25")
args = parser.parse_args()
tracked = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=root, text=True).splitlines()
targets = [root / name for name in tracked if name.endswith("riscv32im-unknown-linux-musl.json")]
for path in targets:
    features = set(json.loads(path.read_text())["features"].split(","))
    assert {"+m", "-a", "-c", "-f", "-d"} <= features, path
    assert "-m" not in features and "-zmmul" not in features, path
for name in tracked:
    path = root / name
    if name.startswith(("contract-examples/", "sdk-and-tools/")) and name.endswith(".toml") and not path.is_symlink():
        for flags in re.findall(r'target-feature=([^"\s]+)', path.read_text()):
            assert "+m" in flags.split(","), (path, flags)
target = root / "contract-examples/txplane_fib_entry/.platform/riscv32im-unknown-linux-musl.json"
cfg = subprocess.check_output(["rustup", "run", args.toolchain, "rustc", "--print", "cfg", "--target", str(target), "-C", "target-feature=+m,-a,-c"], text=True)
assert 'target_feature="m"' in cfg
with tempfile.TemporaryDirectory(prefix="txplane-isa-") as temporary:
    work = Path(temporary)
    (work / "src").mkdir()
    (work / "Cargo.toml").write_text('[package]\nname="txplane-isa-check"\nversion="0.0.0"\nedition="2021"\n[workspace]\n[profile.release]\npanic="abort"\n')
    (work / "src/lib.rs").write_text('#![no_std]\n#[no_mangle] pub fn multiply(a:u32,b:u32)->u32 {a.wrapping_mul(b)}\n#[no_mangle] pub fn divide(a:u32,b:u32)->u32 {a/b}\n#[no_mangle] pub fn remainder(a:u32,b:u32)->u32 {a%b}\n')
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    subprocess.run(["cargo", "+" + args.toolchain, "rustc", "--offline", "--manifest-path", str(work / "Cargo.toml"), "-Zbuild-std=core", "--target", str(target), "--release", "--", "--emit=asm"], cwd=work, env=env, check=True)
    assembly = "\n".join(p.read_text() for p in (work / "target/riscv32im-unknown-linux-musl/release/deps").glob("txplane_isa_check*.s"))
    for instruction in ["mul", "divu", "remu"]:
        assert re.search(r"\b" + instruction + r"\b", assembly), instruction
print(f"PASS: {len(targets)} target definitions, effective M cfg, mul/divu/remu instructions")
