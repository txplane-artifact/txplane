# gen_contract_meta

This Host CLI orchestrates the pinned custom rustc's collect-only mode. It emits ABI JSON, layout
YAML and deployment metadata; it does not link the final contract ELF. Use the
[compiler preparation guide](../../../docs/abi-toolchain-build-install-and-collect.md) and
[public environment](../../../../scripts/README.md).

## Input and collection modes

A directory with package metadata uses single-crate collection. A workspace uses Cargo metadata,
optionally filters members with --module, orders `self` dependency mappings, collects enabled members
and merges module arrays and layouts into umbrella out/. Workspace package.abi is JSON-array merge,
not bitcode conversion. Module identity follows self_module_handle_idx → module_handles → identifiers;
duplicate/conflicting identities reject.

Absent `[package.metadata.txplane]` enables default collection. If that table exists, explicitly set
collect=true/false. `out` overrides the member output directory. Dependency mappings may select `self`
for an in-workspace module; do not invent opaque numeric IDs. Use the matching current tools/features
for both metadata and ELF. Collection-only output is not an on-chain .so or BPA.

## Installation and tool selection

The workspace example below uses the in-tree source wrapper. To install a standalone CLI as well, run from the repository root:

```bash
sdk-and-tools/tools/source/gen_contract_meta/install.sh ensure
```

The install wrapper's check is readonly, ensure installs missing tools and rejects incompatible
existing CLI, and install explicitly replaces the CLI (and unavailable compiler). It may write user
installation directories. Use a distinct writable prefix/channel when selecting another prepared
compiler; the explicit RUSTC/CARGO overrides must point to matching programs from one compiler build.
CLI check verifies runnability, not every pinned installation byte. Full identity checking uses
scripts/build_tools/check-build-toolchains.py. Offline builds require locked dependencies already prepared.

```bash
rustup which --toolchain rustc_contract_meta rustc
rustup which --toolchain rustc_contract_meta cargo
```

## Collect a workspace

From the repository root, use the [market example](../../../../contract-examples/txplane_market_front/README.md). Its [member manifest](../../../../contract-examples/txplane_market_front/modules/market_front/Cargo.toml) enables collection and maps `txplane-runtime` to PackageId `0x1`. Build the member ELF and copy its dependency catalogue first. The collector reads the ELF’s exported entry symbols when it constructs the contract manifest.

```sh
make -C contract-examples/txplane_market_front/modules/market_front strip abi-sync-runtime
```

Then collect the member and write the merged workspace ABI and layout under `target/market-front-meta/`:

```sh
python3 -B scripts/txplane-build.py run sh sdk-and-tools/tools/source/gen_contract_meta/run-in-tree.sh \
  --dir contract-examples/txplane_market_front --module modules/market_front \
  --toolchain rustc_contract_meta --des both --out "$PWD/target/market-front-meta"
```

Omit `--module` to collect all enabled workspace members. For a single crate, pass its directory to `--dir`; collection writes to the member’s configured output directory.

A shared metadata dependency cache is optional; it is not a final ELF cache. Keep collection target,
features, dependency ABI sources and current package identity in agreement; do not interpret a cache
hit as a valid mismatched result. Wrapper freshness and exact Cargo JSON output paths still apply.

## Deployment metadata

The workspace declares a local nonzero domain and participating members:

```toml
[workspace.metadata.txplane.contract_manifest]
domain_id = 70
members = ["group_callee", "group_caller"]
```

Local object type definitions are deployment-bound, not globally claimed numeric types:

```toml
[package.metadata.txplane.contract_manifest]
creatable_object_types = [7]
```

A detailed entry/object-slot fragment:

```toml
[package.metadata.txplane.contract_manifest]
schema = 1
member = "root_a"
member_index = 0
domain_id = 1
heap_size = 65536
stack_size = 65536
# instruction_budget: deprecated USER metadata; no execution limit. Transaction Gas applies.
dependencies = ["worker_b"]
creatable_object_types = [0xF007]

[[package.metadata.txplane.contract_manifest.entries]]
name = "call_worker_ro"
entry_id = 0
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = []

[[package.metadata.txplane.contract_manifest.entries.object_slots]]
position = 0
direction = "input"
policy_id = 1
source = "sender_provided"
bound_state_key = 0
layout_ref = 1
```

Source annotations own group exports/imports and ordinary entry IDs; the shared scanner respects the
actual module tree and rejects unsupported conditional/macro-generated interfaces. Do not duplicate
auto-derived IDs in Cargo. `instruction_budget` does not limit a member's execution; transaction Gas
applies. Heap/stack declarations are requests, not RSS or measured peak consumption.

## Failures and verification

Missing compiler or broken rustup alias: inspect the check and pinned installation, then explicitly
install the verified archive with matching notices. `--force` permits replacement; it is not an identity
bypass. Missing build-script execution or corrupt package cache: preserve the error, stop concurrent
users and clean only the affected metadata target before recollecting. Do not delete shared Cargo caches.
Missing ABI dependencies or unsupported layout must be corrected at their source. A partial collection
or final build failure cannot fall back to another old output.

Final validation checks the actual ELF, collected ABI, manifest and BPA. See the
[packer](../rust_bpa_pack/README.md) and [SDK build guide](../../../crates/BUILD.md).
