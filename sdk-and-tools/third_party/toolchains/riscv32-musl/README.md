# TxPlane RV32 musl toolchain source release

This release consists of three archives, each under 100 MB. GCC and binutils are distributed as complete source archives. The base archive contains the TxPlane build configuration, patches, remaining dependencies, and checksum manifest.

| File | Size (bytes) | How to use it |
| --- | ---: | --- |
| `musl-cross-make-update-base.tar.xz` | 6,933,124 | Extract to create the `musl-cross-make-update/` source directory. |
| `gcc-14.2.0.tar.xz` | 92,306,460 | Copy the archive into `musl-cross-make-update/sources/`. |
| `binutils-2.43.1.tar.gz` | 53,034,808 | Copy the archive into the same `sources/` directory. |

## Verify and assemble the source tree

Run the checksum command in this directory. To assemble in a separate directory, copy the three archives and `SHA256SUMS` there first.

```sh
sha256sum -c SHA256SUMS
```

Once all three files report `OK`, extract the base archive and copy the GCC and binutils archives into place. Make will unpack both archives and apply the patches.

```sh
tar -xJf musl-cross-make-update-base.tar.xz &&
cp gcc-14.2.0.tar.xz binutils-2.43.1.tar.gz musl-cross-make-update/sources/ &&
cd musl-cross-make-update &&
sha256sum -c sources.sha256 &&
make extract_all
```

The second checksum check covers all eight build inputs in `sources/`: seven source archives and `config.sub`. The `make extract_all` target uses these local inputs and can run offline.

If the first check fails, obtain a fresh copy of the affected release file. If the second check reports a missing GCC or binutils archive, check its filename and location against the table above.

## Build and install (optional)

From the `musl-cross-make-update/` directory entered in the previous step, run the commands below. The build host needs native C and C++ compilers, GNU Make, binutils, patch, tar, gzip, bzip2, and xz.

```sh
make -j4 &&
make install OUTPUT="$PWD/output" &&
./output/bin/riscv32-linux-musl-gcc -dumpmachine
```

The final command should print `riscv32-linux-musl`. This example installs the complete toolchain under the local `output/` directory. Omitting `OUTPUT` uses the configured installation path, `/opt/riscv32g-musl-new`.

## Recreate the release archives (maintainers)

Start in a clean `musl-cross-make-update/` source directory. Remove generated build trees and local files before packaging. The base archive includes everything in the directory except the two source archives distributed separately. The following commands create a new sibling directory named `musl-cross-make-update-dist/`.

```bash
set -euo pipefail
sha256sum -c sources.sha256
out=../musl-cross-make-update-dist
mkdir "$out"
cp sources/gcc-14.2.0.tar.xz sources/binutils-2.43.1.tar.gz "$out/"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --exclude='musl-cross-make-update/sources/gcc-14.2.0.tar.xz' \
    --exclude='musl-cross-make-update/sources/binutils-2.43.1.tar.gz' \
    -C .. -cf - musl-cross-make-update | xz -T1 -6 > "$out/musl-cross-make-update-base.tar.xz"
(cd "$out" && sha256sum musl-cross-make-update-base.tar.xz gcc-14.2.0.tar.xz binutils-2.43.1.tar.gz > SHA256SUMS)
```

For each new release, update the sizes in this guide and the digests in `SHA256SUMS`, repeat the assembly procedure in an empty directory, and distribute the guide alongside the three archives.
