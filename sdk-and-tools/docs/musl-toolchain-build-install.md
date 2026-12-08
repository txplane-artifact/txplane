# RV32 musl link kit: install, rebuild and repack

Ordinary SDK users install the pinned tools through the
[environment guide](../../scripts/README.md). This procedure is for selecting a separate
link kit or rebuilding and repacking it. Run all commands from the TxPlane repository root.
The [source distribution guide](../third_party/toolchains/riscv32-musl/README.md) describes the
three source archives, checksums and full toolchain build. This page adds the SDK kit packaging and
reinstallation checks. See [third-party terms](../third_party/toolchains/README.md) before distribution.

## Kit contents and build identity


The fixed kit retains GCC/ld/as/strip/objcopy/readelf/nm/objdump, linking helpers, musl/atomic static
libraries, startup objects, cc1 and stdc-predef.h for assembly tests. It omits C++, GCC LTO backend,
general headers/Linux runtime, coverage tools and manuals; Rust LLVM LTO is separate.
This is not a general C/C++ development kit. The installer verifies staged files/symlinks before
publication; select a fresh writable RISCV_TOOLCHAIN when existing contents mismatch.

The source recipe uses a new work directory and the three verified source archives. Repacking reads
19 fixed files and nine links/aliases, strips only cc1 Host debug information, normalizes tar/gzip and
checks exact identity. Independently rebuilt bytes may differ; preserve source/build/functional
verification rather than claiming the fixed binary digest. Resolve and ship matching notices too.

## Install a separate kit

Use the musl archive and matching notices from the project's remote `master` branch.
For a source-only checkout, first [prepare the toolchain assets](../../scripts/README.md#toolchain-assets-and-dependency-preparation).
The resolver checks both files against the catalog. The final kit check verifies the installed tools.

```bash
python3 -B scripts/environment/toolchain_assets.py resolve musl
export RISCV_TOOLCHAIN="$PWD/target/riscv32g-musl-txplane"
sh sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh install
sh sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh check
python3 -B scripts/txplane-build.py run make -C contract-examples/txplane_fib_entry/modules/fib build
```

## Rebuild from the fixed sources

```bash
set -eu
sources=$(python3 -B scripts/environment/toolchain_assets.py resolve-source musl)
# GCC records the build directory in its configuration. Use a neutral physical
# path without usernames or machine-specific mount names for release builds.
work=/tmp/txplane-musl-release
(umask 077 && mkdir "$work")
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
tar --no-same-owner -xJf "$sources/musl-cross-make-update-base.tar.xz" -C "$work"
builder="$work/musl-cross-make-update"
cp "$sources/gcc-14.2.0.tar.xz" "$sources/binutils-2.43.1.tar.gz" "$builder/sources/"
(cd "$builder" && sha256sum -c sources.sha256)
make -C "$builder" OUTPUT="$work/full" extract_all
make -C "$builder" -j4 OUTPUT="$work/full"
make -C "$builder" OUTPUT="$work/full" install
"$work/full/bin/riscv32-linux-musl-gcc" -dumpmachine
```

## Repack and check the rebuilt kit

Continue in the same shell to retain `work`. The repacker reads the full installation from the
previous step; the installer checks the newly produced archive and matching notices.

```bash
name=riscv32g-musl-txplane.tar.gz
mkdir "$work/repacked"
python3 -B scripts/environment/repack_musl_toolchain.py --full-root "$work/full" --output "$work/repacked/$name"
notices=$(python3 -B scripts/environment/toolchain_assets.py resolve-notices musl)
cp "$notices" "$work/repacked/$name.notices.tgz"
RISCV_TOOLCHAIN_ARCHIVE="$work/repacked/$name" RISCV_TOOLCHAIN="$work/reinstalled" \
  sh sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh install
RISCV_TOOLCHAIN="$work/reinstalled" sh sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh check
```
