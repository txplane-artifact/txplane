"""Build both Coin guests in one private workspace; never switch the live SDK."""

import os
import shutil
import subprocess
from pathlib import Path

from build_workspace import _manifest, prepare_guest
from e06_business import ROOT, exact, get, put
from e06_edges import digest
from e06_kiosk import compile_guest

RUNTIME = Path("sdk-and-tools/crates/txplane-runtime")
SNAPSHOT = ("src/tx_context.rs", "src/call/coin_service.rs")


def build(out, business, cache, base):
    out.mkdir(parents=True, exist_ok=False)
    workspace = out / "guest"
    mirror = out / RUNTIME
    prepare_guest(ROOT, ROOT / "contract-examples/txplane_perf_business", workspace)
    mirror.mkdir(parents=True)
    files = subprocess.check_output(["git", "ls-files", "-z", "--", RUNTIME], cwd=ROOT).split(b"\0")
    for item in filter(None, files):
        name = Path(os.fsdecode(item))
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, out / name)
    _manifest(ROOT / RUNTIME / "Cargo.toml", mirror / "Cargo.toml", {})
    module = workspace / "modules/business_coin"
    manifest = module / "Cargo.toml"
    real = str(ROOT / RUNTIME)
    contents = manifest.read_text()
    exact(contents.count(real), 1, "original guest runtime dependency")
    manifest.write_text(contents.replace(real, str(mirror)))
    tool = get(business / "toolchains.json")["toolchains"]["metadata"]
    pinned = subprocess.check_output(["git", "rev-parse", base], cwd=ROOT, text=True).strip()
    for arm in ("before", "after"):
        dest = out / arm
        dest.mkdir()
        for name in SNAPSHOT:
            value = (
                subprocess.check_output(["git", "show", f"{pinned}:{RUNTIME / name}"], cwd=ROOT)
                if arm == "before"
                else (ROOT / RUNTIME / name).read_bytes()
            )
            (mirror / name).write_bytes(value)
            (dest / Path(name).name).write_bytes(value)
        cmds, secs = compile_guest(workspace, module, dest, cache, tool)
        abi = module / "out/package.abi"
        exact(
            abi.read_bytes(),
            (business / "handoff/members/business_coin/out/package.abi").read_bytes(),
            "frozen business_coin ABI",
        )
        shutil.copyfile(abi, dest / "package.abi")
        put(
            dest / "build.json",
            {
                "bpa": digest(dest / "smoke.bpa"),
                "abi": digest(abi),
                "snapshot": {name: digest(mirror / name) for name in SNAPSHOT},
                "baseline_revision": pinned,
                "contract": digest(module / "src/lib.rs"),
                "lock": digest(workspace / "Cargo.lock"),
                "seconds": secs,
                "commands": [[str(arg) for arg in argv] for _, argv in cmds],
            },
        )
        # The finished-module cache fingerprints the checkout SDK. These two
        # builds deliberately use a private SDK at a fixed path. Archive the
        # finished module before switching its inputs; Cargo still reuses deps.
        (module / "out").rename(dest / "module")
    if digest(out / "before/smoke.bpa") == digest(out / "after/smoke.bpa"):
        raise ValueError("Coin SDK comparison requires two distinct guest artifacts")
