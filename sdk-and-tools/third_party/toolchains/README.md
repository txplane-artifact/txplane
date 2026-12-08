# Toolchain source distributions

| Component | Source files | Build instructions |
| --- | --- | --- |
| TxPlane Rust stage1 | One source archive containing the customized compiler and local Move dependencies. The preparation script retrieves public build inputs by SHA-256. | [Verify and build rustc](rustc-stage1/README.md) |
| RV32 musl cross-toolchain | Three archives. The base contains the build recipe, patches and smaller dependencies. GCC and binutils are supplied alongside it. | [Verify, assemble and build the cross-toolchain](riscv32-musl/README.md) |

To use the prebuilt tools for contract development, follow the [SDK instructions](../../README.md). The [component notices](../../../README.md#licenses-and-third-party-notices) identify the license notices shipped with each binary distribution.

## Source licenses and notices

Each component retains its upstream license and copyright notices. The table identifies where to find those terms after unpacking the source archives.

| Source | Where to find the terms |
| --- | --- |
| Rust compiler and standard library | Start with `COPYRIGHT`, `LICENSE-MIT`, and `LICENSE-APACHE` at the archive root. See the component and file notices for exceptions. |
| Bundled Move crates | All ten crates listed in `release-support/notices/move/COMPONENTS.tsv` declare Apache-2.0. The adjacent `NOTICES.txt` records the upstream attributions. The [Move distribution notes](rustc-stage1/README.md#bundled-move-code) cover the authorized fork changes. |
| Rust build dependencies fetched during preparation | LLVM, Cargo, backtrace, and registry crates carry their own license files in the assembled source tree. The SHA-256 manifest identifies the downloads. |
| musl-cross-make build scripts and patches | The base archive's `LICENSE` and `COPYRIGHT` cover the build scripts and documentation under MIT/Expat. Its `COPYRIGHT` states that each patch follows the license of the upstream project it modifies. |
| GCC and GNU binutils | Read the `COPYING*` files in each archive and the notices in the relevant subdirectories. GCC's `COPYING.RUNTIME` gives the runtime exception for files that explicitly grant it. |
| musl, GMP, MPFR, and MPC | In the base archive's `sources/` directory, open the individual source archives. musl supplies `COPYRIGHT`. GMP, MPFR, and MPC supply `COPYING*` files. |
| Linux userspace headers and GNU config.sub | The headers in `linux-headers-4.19.88-2.tar.xz` carry per-file notices, including SPDX identifiers with the [Linux syscall exception](https://spdx.org/licenses/Linux-syscall-note.html). The license and Autoconf exception for `sources/config.sub` appear in its file header. |

For the prebuilt SDK toolchains, use the [binary notice register](../../prebuilt-tools/toolchain-notices.json) to select the matching notice bundle by filename and SHA-256.
