"""Emit one source-built VM test artifact to stdout. Diagnostics go to stderr."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SDK = ROOT / "sdk-and-tools"
FIB = ROOT / "contract-examples/txplane_fib_entry"
MUSL = SDK / "third_party/toolchains/riscv32-musl"
TOOLCHAIN = Path(os.environ.get("RISCV_TOOLCHAIN", "/opt/riscv32g-musl-new")).resolve()
PREFIX = str(TOOLCHAIN / "bin/riscv32-linux-musl-")
CACHE = Path(os.environ.get("TXPLANE_VM_FIXTURE_BUILD_DIR", ROOT / "target/vm-test-fixtures")).resolve()


def run(*args, cwd, env=None):
    subprocess.run(args, cwd=cwd, env=env, stdout=sys.stderr, check=True)


def pic(work):
    run(PREFIX + "as", "-march=rv32im", "-mabi=ilp32", HERE / "basic_fibonacci.S",
        "-o", "fib.o", cwd=work)
    run(PREFIX + "ld", "-shared", "-z", "max-page-size=4096", "--build-id=none",
        "-T", HERE / "pic.ld", "fib.o", "-o", "fib.elf", cwd=work)
    return work / "fib.elf"


def runtime(work, env):
    # The reference rule owns and replaces PREBUILT_DIR. Give it private paths.
    # Only instructions may occupy the executable PT_LOAD of a prelinked DSO.
    env = dict(env, CARGO_TARGET_RISCV32IM_UNKNOWN_LINUX_MUSL_RUSTFLAGS=
               "-Clink-arg=-Wl,-z,separate-code -Clink-arg=-nostartfiles")
    run("make", "build", f"PREBUILT_DIR={work}/lib", f"RUNTIME_SO={work}/runtime.so",
        cwd=SDK / "reference-build", env=env)
    return work / "lib/libtxplane_runtime.so"


def bundle(work, env):
    # The pool-chain ABI enters the named SDK wrapper. The ordinary Stable
    # example builds a dispatcher instead. Build a private view of the same
    # sources so neither the example config nor its normal output is overwritten.
    for name in ("sdk-and-tools", "scripts", "common"):
        (work / name).symlink_to(ROOT / name)
    example = work / "contract-examples" / FIB.name
    shutil.copytree(FIB, example, ignore=shutil.ignore_patterns(
        ".make", "out", "deps", "target", "target-gen-meta", "__pycache__"))
    config = example / ".cargo/config.toml"
    flag = '    "--cfg=txplane_stable_entry",\n'
    flags = config.read_text()
    if flags.count(flag) != 1:
        raise ValueError("cannot select the named-entry SDK configuration")
    config.write_text(flags.replace(flag, ""))
    module = example / "modules/fib"
    # Cargo tracks workspace inheritance through the spelling of path dependencies.
    # Keep the SDK in its real workspace when building this isolated example.
    manifest = module / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("../../../../sdk-and-tools/", str(SDK) + "/"))
    # Format-only is the packer's supported mode for a named-entry prelink guest.
    driver = SDK / "crates/txplane-build/scripts/cargo_module.py"
    run("make", "strip", "meta", "TXPLANE_TARGET_PROFILE=format-only", "OUT_DIR=out",
        f'CARGO_MODULE="{sys.executable}" "{driver}"', cwd=module, env=env)
    elf = module / "out/fib.so"
    symbols = subprocess.check_output([PREFIX + "readelf", "--dyn-syms", "--wide", elf], text=True)
    if not any(line.split()[-1:] == ["entry_fib_fib_boot_with_params"]
               and " FUNC " in line and " UND " not in line for line in symbols.splitlines()):
        raise ValueError("Fib guest does not export its callable SDK entry")
    packer = SDK / "tools/source/rust_bpa_pack/run-in-tree.sh"
    output = work / "txplane_fib_entry.bpa"
    run("sh", packer, "pack", "--module", module, "-o", output, cwd=ROOT, env=env)
    run("sh", packer, "verify", "-i", output, cwd=ROOT, env=env)
    return output


def libc(work):
    # This layout fixture needs an independently loadable musl DSO. Build
    # its string functions from the same patched sources as the link kit.
    base = MUSL / "musl-cross-make-update-base.tar.xz"
    tree = "musl-cross-make-update"
    version = "musl-1.2.5"
    run("tar", "xf", base, f"{tree}/sources/{version}.tar.gz", f"{tree}/patches/{version}", cwd=work)
    run("tar", "xf", work / tree / f"sources/{version}.tar.gz", cwd=work)
    src = work / version
    for patch in sorted((work / tree / "patches" / version).glob("*.diff")):
        run("patch", "-p1", "-i", patch, cwd=src)
    # musl expands CC as shell words in configure and its generated Makefile.
    # A relative name keeps the selected toolchain exact even if its path contains spaces.
    (work / "toolchain-bin").symlink_to(TOOLCHAIN / "bin", target_is_directory=True)
    run("./configure", "--target=riscv32-linux-musl", "CC=../toolchain-bin/riscv32-linux-musl-gcc",
        "CFLAGS=-march=rv32im -mabi=ilp32", cwd=src)
    objects = [f"obj/src/string/{name}.lo" for name in ("memcmp", "memcpy", "memmove", "memset", "strlen")]
    run("make", *objects, cwd=src)
    result = work / "libc.so"
    run(PREFIX + "ld", "-shared", "-soname", "libc.so", "-z", "defs", "-z", "separate-code", "--build-id=none",
        *objects, "-o", result, cwd=src)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", choices=["basic_fibonacci.txplane.elf", "libc.so",
                                        "libtxplane_runtime.so", "txplane_fib_entry.bpa"])
    name = parser.parse_args().name
    with tempfile.TemporaryDirectory(prefix="txplane-vm-") as tmp:
        work = Path(tmp)
        if name == "basic_fibonacci.txplane.elf":
            path = pic(work)
        elif name == "libc.so":
            path = libc(work)
        else:
            env = dict(os.environ, CARGO_TARGET_DIR=str(CACHE / name), RISCV_TOOLCHAIN=str(TOOLCHAIN))
            # Cargo tests inherit the host toolchain selected by rustup. Let
            # each guest/host tool use its own rust-toolchain.toml instead.
            env.pop("RUSTUP_TOOLCHAIN", None)
            # Cargo tests may prepend the Host toolchain's real bin directory.
            # Local Rustup proxies retain each build directory's pinned role.
            rustup = shutil.which("rustup")
            if rustup is None:
                raise ValueError("source-built Rust fixtures require rustup")
            proxies = work / "rustup-bin"
            proxies.mkdir()
            for program in ("cargo", "rustc", "rustdoc"):
                (proxies / program).symlink_to(Path(rustup).resolve())
            env["PATH"] = str(proxies) + os.pathsep + env.get("PATH", os.defpath)
            path = runtime(work, env) if name == "libtxplane_runtime.so" else bundle(work, env)
        sys.stdout.buffer.write(path.read_bytes())


if __name__ == "__main__":
    main()
