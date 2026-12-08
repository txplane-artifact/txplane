# Custom compiler: build, package, install and collect

This is the maintainer procedure for the custom metadata compiler. Ordinary users follow the
[installer](../../scripts/README.md); collector usage belongs to
[gen_contract_meta](../tools/source/gen_contract_meta/README.md). The fixed sources and their license
terms are documented in [Rust source delivery](../third_party/toolchains/rustc-stage1/README.md).

## Source preparation

Run from the repository root. `resolve-source` verifies the fixed archive and prints its path.
Fetch needs network access to the pinned public inputs; assemble verifies them before use.

```bash
set -eu
source_archive=$(python3 -B scripts/environment/toolchain_assets.py resolve-source stage1)
work=$(mktemp -d)
tar --no-same-owner -xJf "$source_archive" -C "$work"
export COMPILER_SOURCE_DIR="$work/txplane-rustc-stage1-source"
cd "$COMPILER_SOURCE_DIR"
python3.11 release-support/prepare.py fetch "$work/rust-inputs"
python3.11 release-support/prepare.py assemble "$work/rust-inputs"
```

Keep the repository root in a separate shell/cwd for subsequent contract commands. The compiler
build below runs inside COMPILER_SOURCE_DIR and requires Python 3.11, the prepared vendor inputs,
Host build dependencies, LLVM and sufficient disk/CPU/RAM. Sixteen jobs is an example resource choice,
not a universal requirement. No compiler build is implied by a documentation check.

## Build and package

```bash
cd "${COMPILER_SOURCE_DIR:?set the prepared compiler source directory}"
CARGO_HOME="$COMPILER_SOURCE_DIR/build/cargo-home" CARGO_NET_OFFLINE=true ./x --config bootstrap.minimal.toml --set build.submodules=false --set build.locked-deps=true --set build.vendor=true build -j 16 --stage 1 compiler/rustc library src/tools/cargo
```

The minimal configuration limits LLVM to X86/RISCV, builds stage1 compiler, libraries and Cargo,
and places them under `build/minimal/x86_64-unknown-linux-gnu`. Select that sysroot explicitly;
do not accidentally package another full or stale stage1. The matching Cargo is in stage1-tools-bin.
ABI collection is implemented in the custom compiler; the Host CLI orchestrates it.

```bash
cd "${COMPILER_SOURCE_DIR:?set the prepared compiler source directory}"
STAGE1="$PWD/build/minimal/x86_64-unknown-linux-gnu/stage1" \
TOOLCHAIN_NAME=rustc_contract_meta-stage1 \
  ./src/bootstrap/package_stage1_toolchain.sh
```

Return to the TxPlane repository root before running the repacker. Use a new output directory.
On first packaging, calculate the exact input SHA-256 and review the generated manifest:

```bash
set -euo pipefail
SOURCE_ARCHIVE="${COMPILER_SOURCE_DIR:?}/build/releases/rustc_contract_meta-stage1.tar.gz"
SOURCE_SHA256=$(sha256sum "$SOURCE_ARCHIVE" | awk '{print $1}')
mkdir -p target
REPACK_DIR=$(mktemp -d "$PWD/target/stage1-repack-first.XXXXXX")

python3 -B sdk-and-tools/tools/scripts/repack-stage1-toolchain.py \
  --input "$SOURCE_ARCHIVE" \
  --expected-source-sha256 "$SOURCE_SHA256" \
  --output "$REPACK_DIR/$(basename "${SOURCE_ARCHIVE%.tar.gz}").tar.xz"
```

For byte reproduction of the approved distribution, use its reference manifest:

```bash
set -euo pipefail
mkdir -p target
REPACK_DIR=$(mktemp -d "$PWD/target/stage1-repack.XXXXXX")
SOURCE_ARCHIVE="${COMPILER_SOURCE_DIR:?}/build/releases/rustc_contract_meta-stage1.tar.gz"

python3 -B sdk-and-tools/tools/scripts/repack-stage1-toolchain.py \
  --input "$SOURCE_ARCHIVE" \
  --reference-manifest sdk-and-tools/prebuilt-tools/rustc_contract_meta-stage1.tar.xz.manifest.json \
  --output "$REPACK_DIR/rustc_contract_meta-stage1.tar.xz"

(cd "$REPACK_DIR" && sha256sum --check rustc_contract_meta-stage1.tar.xz.sha256)
```

A new compiler build cannot inherit the approved binary identity without matching bytes. Repacking
normalizes the archive and records retained/removed paths, digests and links. Preserve accompanying
licenses/notices. The formal distribution omits Git revision text in rustc/Cargo; build identity
uses version, host, Cargo bytes and full bin/lib tree digests, not an older source checkout.

## Install and verify

Use the Stage1 archive and matching notices from the project's remote `master` branch.
For a source-only checkout, first [prepare the toolchain assets](../../scripts/README.md#toolchain-assets-and-dependency-preparation).
From the repository root, verify the package and its notices against the catalog, then install it.

```bash
python3 -B scripts/environment/toolchain_assets.py resolve stage1
bash sdk-and-tools/tools/scripts/install_stage1_toolchain.sh \
  --channel rustc_contract_meta \
  --install-parent "$HOME/opt"
```

```bash
rustc +rustc_contract_meta -vV
rustup which --toolchain rustc_contract_meta cargo
rustc +rustc_contract_meta --print sysroot
```

The installer stages and verifies before atomic replacement. An explicit --force replacement requires
stopping users of that installation. A distinct install directory/channel avoids disturbing them.
After interruption, rerun with the same parameters, check rustup target and full identity, then
clean only the temporary path identified by the installer. `--check` on the collector checks
runnability; `scripts/build_tools/check-build-toolchains.py` checks the pinned content identity.

## Collection flow

`make meta` invokes the in-tree Host CLI, checks `rustc_contract_meta`, prepares SDK ABI dependencies,
and collects each selected member. The wrapper obtains the actual CLI from Cargo JSON, restores the
caller's cwd and executes it. It never finds a stale binary by scanning target directories.
Without `GEN_CONTRACT_META_NO_INSTALL=1`, unavailable compiler checks may invoke the installer.
Set both GEN_CONTRACT_META_RUSTC and GEN_CONTRACT_META_CARGO to use a matched source build.
Run this example from the TxPlane root after successful compiler preparation:

```bash
STAGE1_HOST_DIR="$COMPILER_SOURCE_DIR/build/minimal/x86_64-unknown-linux-gnu"
GEN_CONTRACT_META_NO_INSTALL=1 \
GEN_CONTRACT_META_RUSTC="$STAGE1_HOST_DIR/stage1/bin/rustc" \
GEN_CONTRACT_META_CARGO="$STAGE1_HOST_DIR/stage1-tools-bin/cargo" \
CARGO_NET_OFFLINE=true make -C contract-examples/txplane_fib_entry verify-bpa
```

Collection uses TXPLANE_RUSTC_COLLECT_ONLY=1, the selected package name and a member metadata target.
It emits ABI/layout and validated deployment metadata, not a linked deployable ELF. RV32IM collection
uses the packaged rust-src to build core/alloc/panic_abort when required. Do not mix source/features
between collection and final compilation. `--des abi` or `layout` selects outputs; layout may still
need ABI dependency closure. The deployment manifest and final packer validate actual symbols/types.

## Current build-input and output identity


[Artifact reuse](../crates/BUILD.md#guide-docs-artifact-reuse) documents dependency, stage-input and output hashes,
member/BPA rebuilding, sidecar checks and the limits of content-integrity evidence.
