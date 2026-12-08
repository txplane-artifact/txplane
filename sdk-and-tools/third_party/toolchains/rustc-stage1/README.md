# TxPlane stage1 compiler source

This archive contains the TxPlane Rust compiler sources for the SDK stage1 toolchain. It includes the compiler, standard library sources, bootstrap configuration, locked dependencies, local Move crates, and ABI smoke test sources. Git history, previous compiler packages, build outputs, internal development notes, and the upstream compiler test suite are omitted.

## Verify and unpack

Place the source archive and its checksum in the same directory. Run these commands on Linux.

```sh
sha256sum -c txplane-rustc-stage1-source.tar.xz.sha256
tar -xJf txplane-rustc-stage1-source.tar.xz
cd txplane-rustc-stage1-source
```

## Prepare the public inputs

Use Python 3.11 or newer, GNU tar and xz. Each line in `release-support/public-inputs.tsv` records the filename, public HTTPS URL and SHA-256. The Rust 1.96.1 source distribution supplies LLVM, Cargo, backtrace and the base vendor directory. Additional registry crates are pinned by the Cargo lockfiles. The three Rust 1.95.0 binary packages bootstrap the compiler on x86_64 Linux.

```sh
python3.11 release-support/prepare.py fetch ../rust-inputs
python3.11 release-support/prepare.py assemble ../rust-inputs
```

The fetcher accepts only static.rust-lang.org and static.crates.io and rejects HTTP redirects. To build offline, copy the verified cache to the build host and run only the assemble command in a freshly extracted tree. Assembly verifies every input before extraction and checks the completed vendor directory against the four Cargo lockfiles. If a cached file fails verification, remove that file and fetch again.

## Build stage1

Install the normal Rust bootstrap prerequisites for Linux, including a host C/C++ toolchain, CMake, Ninja, pkg-config, and the RISC-V cross tools named in `bootstrap.minimal.toml`. Run from the assembled source root. Adjust the job count to available memory and CPU.

```sh
CARGO_NET_OFFLINE=true ./x --config bootstrap.minimal.toml \
  --set build.submodules=false --set build.locked-deps=true --set build.vendor=true \
  build -j 16 --stage 1 compiler/rustc library src/tools/cargo
```

The compiler is in `build/minimal/x86_64-unknown-linux-gnu/stage1` and Cargo is in `build/minimal/x86_64-unknown-linux-gnu/stage1-tools-bin/cargo`. This release configures rustc and Cargo to omit Git revision metadata from their version information. This changes the build identity relative to SDK binaries that recorded a commit.

## Contract metadata collection

Contract manifests configure the compiler through `[package.metadata.txplane]`. For explicit collection, callers pass `TXPLANE_RUSTC_*` controls, including `TXPLANE_RUSTC_ABI_COLLECT`, `TXPLANE_RUSTC_LAYOUT_COLLECT` and `TXPLANE_RUSTC_TARGET_CRATE`. The compiler's ABI and layout crates are `txplane_abi` and `txplane_layout`.

## Content checksums

The release checksum file identifies the complete archive. The build configuration and public Rust source archive have the following SHA-256 values.

| Input | SHA-256 |
| --- | --- |
| bootstrap.minimal.toml | `a121c7c1819b563b9b12924a3a5e1c342da59f8e639dd9093a451712d90692d0` |
| Rust 1.96.1 public source archive | `77a6ff3003a4ad0cb00697b043c879e3e1a15d945b1a1f63818903bfc3fa8b98` |

## Bundled Move code

The ten Move crates under `compiler/rustc_driver_impl/vendor/move/crates/` are distributed under Apache-2.0. The license text is in `LICENSE-APACHE` at the archive root. See `release-support/notices/move/COMPONENTS.tsv` for the crate list and `release-support/notices/move/NOTICES.txt` for upstream attributions.

On 2026-12-01, the TxPlane project confirmed that it had authorization from the rights holder to distribute the Move fork's modifications and additions with TxPlane under Apache-2.0. These changes cover Rust parsing and bitcode serialization in `move-binary-format` and the gas value accessor in `move-core-types`. Each changed or added file carries a change notice. The local workspace manifest documents the dependency adaptation. Upstream copyright and license notices are retained.
