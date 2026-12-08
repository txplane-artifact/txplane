# TxPlane static SDK and genesis package build

The current component boundaries and supported interfaces are described in
[SDK and toolchain boundaries](#sdk-and-toolchain-boundaries).

Run `make` in this directory to publish the static SDK ABI/type catalogue and
reproduce the transitional genesis system package:

- `prebuilt/libtxplane_runtime.so` (compatibility ELF for PackageId `0x1`; ordinary contracts do not load it)
- `assets/0x1.bpa` (single-member genesis system package)

The build invokes `../reference-build` for `txplane-runtime`, then stages the
runtime plus ABI/layout metadata through `rust_bpa_pack` to create the genesis
`assets/0x1.bpa`. Contract crates consume `txplane-runtime` as an `rlib`; the
resulting Logical Module is a self-contained PIC `ET_DYN` with no `DT_NEEDED`
or strong undefined dynamic symbols. The `0x1` BPA header dependency remains
for ABI/type address resolution, not runtime loading.

## Toolchain preparation

Follow the [SDK environment guide](../README.md#prerequisites-and-current-object-abi) before building:

- Host tools use the root Rust toolchain; regular SDK RV32 builds use the SDK's
  pinned toolchain. Metadata collection uses the separate `rustc_contract_meta`.
- The RISC-V musl toolchain defaults to `/opt/riscv32g-musl-new`.
  Set `RISCV_TOOLCHAIN` to use a different installation through the Make build.
- Prepare Cargo dependencies for offline builds. The source-tool wrappers invoke
  `cargo build --offline --locked` and export `CARGO_NET_OFFLINE=true`.

Metadata toolchain installation, version selection and validation are described in
[the compiler and metadata guide](../docs/abi-toolchain-build-install-and-collect.md).
Do not replace a shared toolchain installation while builds are using it.

`make runtime-abi` uses the in-tree metadata tool by default, just like ordinary
contract builds. `GEN_CONTRACT_META` can override the command with an explicitly
selected tool; its `--check` must pass before metadata collection starts.

## Build outputs and caches

The following directories serve different purposes; setting `CARGO_TARGET_DIR`
does not redirect all of them:

| Purpose | Default / selection |
| --- | --- |
| SDK ELF compilation | Cargo workspace target directory, overridable with `CARGO_TARGET_DIR`; the reference Make build copies the artifact reported by Cargo into `reference-build/out/.cargo/` |
| Host metadata CLI | `tools/source/gen_contract_meta/target/`; its source wrapper accepts `GEN_CONTRACT_META_BUILD_TARGET_DIR` |
| Host BPA packer CLI | Its source wrapper accepts `RUST_BPA_PACK_BUILD_TARGET_DIR`; this crates Makefile instead invokes `cargo run` directly in the packer project, so Cargo configuration / `CARGO_TARGET_DIR` applies there |
| Metadata collection | `<member>/target-gen-meta/`, including `txplane-runtime/target-gen-meta/`; the CLI supports `--target-dir` or `--shared-target-dir` (mutually exclusive) |
| Published catalogue and package | `abi-deps/0x1/`, `prebuilt/` and `assets/0x1.bpa`; these are outputs, not Cargo cache directories |

Use absolute paths when selecting shared caches across nested Make/Cargo working
directories. Ordinary contract rules expose `GEN_CONTRACT_META_SHARED_TARGET_DIR`
for opt-in shared metadata caching; `reference-build/makefile` does not forward
that variable, and uses the runtime member cache by default.

`make clean` removes reference/prebuilt and runtime metadata output directories,
including the dedicated `target-gen-meta` cache. It preserves the published
`abi-deps/0x1` catalogue and shared Cargo caches, including `CARGO_TARGET_DIR`.
Removing shared Cargo caches is a separate, explicit workspace operation.

The build and `scripts/regression-sdk-contracts.sh` regenerate local
`.provenance.json` records beside the SDK and reference-build runtime libraries
and `assets/0x1.bpa`. These three records are Git-ignored build outputs. They
bind the artifact hash to the current source dependency identity (and, for
the BPA, its packing inputs); they are not compiled source inputs themselves.
Rewriting a record must not change the source identity. Member provenance
remains an explicit packing input and is still validated.

On a fresh checkout, run `make` here (or the SDK regression script) to build
and stamp the local artifacts before using build-reuse checks. A missing or
mismatching record is not accepted as a cache hit. Existing tracked assets,
such as `assets/0x1.bpa` and ABI catalogues, remain tracked: an actual change
to those artifacts still appears in `git diff`.
This policy avoids provenance-only churn; it does not hide real artifact changes
or restore files automatically after a regression run.

<a id="guide-docs-artifact-reuse"></a>

## Build inputs and artifact reuse

Compilation and packaging are separate stages. A rebuilt member does not update an existing BPA
until the packaging stage runs. Cargo freshness, build-input identity and output integrity answer
different questions; all relevant checks must pass before reuse.

```sh
python3 -B scripts/build_tools/txplane-compile-id.py id
python3 -B scripts/build_tools/txplane-compile-id.py files
```

The [compile identity tool](../../scripts/build_tools/txplane-compile-id.py) hashes selected current ABI, SDK,
source-tool, lockfile, configuration and shared build-rule paths and bytes. Uncommitted content
changes affect this identity. Generated outputs and installed tool binaries are excluded.
The identity does not cover every compiler/sysroot byte or the entire build environment; record
the selected toolchain separately. Each member also has its own source and configuration inputs.

The current provenance sidecar schema is 2:

| Field | Obligation |
| --- | --- |
| `depend_compile_id` | The selected shared dependencies match the current local build inputs. |
| `input_digest` | This stage's ordered member/configuration/packaging inputs still match. |
| `artifact_sha256` | The output bytes match the recorded output. |
| `related_sha256` for member outputs | Required ABI/layout companions are present and unchanged. |

An intact old BPA can have a matching output hash while its member inputs have changed. Conversely,
inputs can match while the output was corrupted. An output hash also cannot detect an output that
was already wrong when it was recorded. Run the packer's format/structure verifier; business
correctness requires the corresponding execution oracle.

[Shared member rules](../../scripts/txplane-module-reuse.mk) validate the sidecar and companions before
reuse. Otherwise they perform the build, strip, metadata and ABI checks. A changed dependency
identity is injected into Cargo's target configuration so Cargo can invalidate its compilation
fingerprint. If shared inputs change during the build, fail rather than publish mixed identities.

The BPA packer checks member hashes and a consistent dependency identity, then checks its own
ordered packaging inputs and output bytes. A component Make target may wrap this with a wider
input digest; digests for different stages need not be equal. The capacity fixture's
`make verify-bpa` also runs its handoff checks; building a package alone is not that acceptance.
Missing or unsupported sidecars must be regenerated by the current build flow.

Sidecars are external evidence: their fields do not alter ELF/BPA content hashes. Independent
TXAR builds use their own rules. See [toolchain operations](../docs/abi-toolchain-build-install-and-collect.md)
and [experiment protocol](../../experiments/CURRENT-PROTOCOL.md).

<a id="guide-sdk-and-tools-crates-architecture"></a>

## SDK and toolchain boundaries

The SDK targets this release's Stable ABI V1. Wire IDs, layouts, module families and rejection rules
come from the [shared ABI](../../common/txplane_abi/src/lib.rs); a familiar Rust identifier does not
make another protocol supported.

| Layer | Responsibility |
| --- | --- |
| `txplane-runtime` | Entries, object operations, events, cross-domain KCALL wrappers and same-domain group call stubs |
| `txplane-build`, metadata CLI and BPA packer | Source interface discovery, generated bindings, ABI/layout, manifest, package and link validation |
| `txplane-security-sdk` | Typed/borrowed hook contexts, configuration and canonical policy results |
| `txplane-function-sdk` | Function requests/results and allowed Host services |
| `txplane-artifact`, `txplane-kernel-module` | Current TXAR encoding, metadata bundles and ELF/loadability/target checks |

## Calls and metadata

Cross-domain calls resolve local CallImportIDs through frozen bindings. Same-domain group calls use
ImportID, GroupExportID and LinkBinding, not an external KCALL fallback. Value parameters require
matched generated signatures. The current group interface does not accept ObjectRef/ObjectMut values.
The scanner follows the actual Rust module tree and supported fixed cfg expressions, not arbitrary
macro expansion or guessed feature selections. The packer checks generated metadata against real ELF
symbols and bindings. Governance object slots are a particular interface, not a global object-slot limit.

## Modules and authority

SECURITY and FUNCTION use the current fixed binary TXAR format. Wire round-trip validity, ELF
loadability and selected-target static admission are separate checks. Packing/verifying must retain
error declarations and reject noncanonical or invalid executable structures. Match the actual typed
or borrowed SECURITY ABI to its Kernel provider; relabeling an ELF's version does not adapt its code.
Modules do not acquire ordinary contract KCALL access or become BPA user members.
Kernel/VM/chain retain authority over loading, governance, activation and execution.

The SDK supplies freestanding byte operations where needed; `bcmp` is not a constant-time secret
comparison primitive. [Build instructions](BUILD.md), [module tools](txplane-kernel-module/README.md)
and [the SECURITY SDK](txplane-security-sdk/src/lib.rs) describe concrete interfaces and checks.
Static SDK/type catalogues and genesis artifacts are not dynamically loaded contract dependencies.
