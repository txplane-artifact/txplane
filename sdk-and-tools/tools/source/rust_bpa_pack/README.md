# rust_bpa_pack

Packs one or more Rust contract module roots into a single `.bpa` bundle.

Start with [pack and verify commands](#commands) for a contract build. The [wire layout](#binary-layout) is for format implementers. See [verification](#verification) for what a static check covers.

A BPA contains:

- bundle header
- immediate dependency PackageIds (32-byte canonical cells; short sequential IDs use the low bytes)
- local type declarations extracted from layout YAML
- a module directory
- one payload blob per module:
  - `package.abi`
  - compressed layout YAML (`MessagePack + zlib`)
  - raw `<package>.so`

## Module input layout

Each `--module <path>` must point at a crate root that contains:

```text
<module-root>/
  Cargo.toml
  out/
    package.abi
    <package_name>_struct_layouts.yaml
    <package_name>.so
```

`package.name` from `Cargo.toml` becomes the physical `module_name` stored in the bundle
directory.

`[package.metadata.txplane.dependencies]` is optional. Entries use the shared `txplane-build` parser also consumed by `gen_contract_meta`:

- `"self"` — allowed only for a member that declares a matching versioned
  `group_import` target in its contract manifest; the edge is validated at BPA
  pack time and is never encoded as ELF `DT_NEEDED`
- `"0x1"` / `"0x10"` / any positive hexadecimal `u64` — sequential ledger PackageId
  (ABI and BPA immediate deps)
- a 64-character address cell is accepted only when its high 24 bytes are zero and its
  low 8 bytes encode the same positive `u64` PackageId

Non-sequential legacy ObjectIDs are rejected by BPA packing: deployment resolves a
dependency by PackageId first and never searches the ledger globally by library name.
An immediate dependency such as `0x1` may be an ABI/type-address dependency only;
it does not create a loader edge.

Every ordinary member ELF must be ELF32 little-endian RISC-V `ET_DYN`, self-contained,
and contain neither `DT_NEEDED` nor strong undefined dynamic symbols. A member that
declares group exports/imports additionally requires exactly one aligned, global
12-byte `__txplane_member_runtime_v1` object fully contained in a writable `PT_LOAD`.
The build Makefiles additionally require a canonical member SONAME and reject
RPATH/RUNPATH.

Dependency addresses must be declared in `[package.metadata.txplane.dependencies]`.

## Multi-member group metadata (T6 preview)

The packer validates a multi-member closed-trust-group fixture when each
member embeds the versioned `group_exports`/`group_imports` manifest. It checks
that ImportIDs and GroupExportIDs are dense and appear in canonical array
order, targets are present in the same bundle and protection domain, and
parameter/return ABI lists match. The manifest envelope/schema/package/member
identity is also checked against the module being packed. A member
may use a Cargo dependency value of `"self"` only when every such dependency
has a corresponding group import; the dependency remains metadata-only and is
never emitted as `DT_NEEDED`.

During `pack`, the tool also derives the canonical `LinkBindingV1` rows for
each protection domain. Rows are ordered by `(CallerMemberIndex, ImportID)` and
validated against the shared `txplane_abi` wire rules, including dense member
indices, complete import coverage, target range, and ABI compatibility. The
preflight output includes each domain's ordered members and each binding's
caller/import, callee/export name, and parameter/return signature. This makes a
bad group declaration diagnosable from the build log without decoding numeric
indices manually. The rows are reported rather than copied into a member ELF or
the BPA payload: the chain writes the same rows into its native
`DomainBindingRecord` during deployment.

The SDK-facing fixture is
`contract-examples/txplane_trust_group`. It currently proves the artifact
pipeline and exported RV32 symbol/MemberRuntime anchors. Actual `DomainLoadPlan`
consumption, link-table installation and `jalr` execution remain VM/kernel
work and are intentionally outside this packer.

## Commands

Explicit Stable V1 user-entry compatibility checks:

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh check-module path/to/member \
  --abi-only --target-profile stable-v1
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh pack --module path/to/member \
  --output path/to/package.bpa --target-profile stable-v1
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh preflight \
  --input path/to/package.bpa --target-profile stable-v1
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh verify \
  --input path/to/package.bpa --target-profile stable-v1
```

The optional target check uses shared Entry ABI access-plan derivation to check
exported entries and call imports, reporting type counts, combined object slots,
and encoded argument/return bytes. It requires a versioned user contract manifest;
the system runtime catalogue is outside this target mode. Normal format checks
remain available without `--target-profile`. `preflight` first verifies the BPA
itself and emits JSON; it does not write or execute the artifact.
`verify --target-profile stable-v1` performs the same integrity and target checks.
Ordinary contract Make entrypoints select this profile for metadata, packing and
verification. `TXPLANE_TARGET_PROFILE=format-only` explicitly produces format-only
negative fixtures; it must not be described as target-compatible or executable.

These are per-entry checks, not a limit on how many members or entries a package
may publish. Reports mark transaction capacity `REQUIRES_RESOLVED_TRANSACTION`
and execution `NOT_RUN`. For actual invocation capacity, use
`TransactionRunner::preflight_invoke` against the intended ledger/profile snapshot.
That API resolves the real load closure, includes group-only members, and reports
the combined entries, domains, load members, call bindings, object imports and
encoded input bytes with contributors. Runtime Frame/Grant/WriteEpoch/event use
remains `not_measured`; preflight neither queues nor executes a transaction.

Capacity contract handoff validation (from the repository root):

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh verify-capacity-handoff \
  --input contract-examples/txplane_capacity_boundaries/handoff.json \
  --report contract-examples/txplane_capacity_boundaries/out/handoff-report.json
```

This fixture-specific command reads verified BPA payloads and checks the five
capacity scenario oracles against their embedded manifests: 8/9 members,
combined 16/17 external entries, and recursive group-only members with an unused
same-domain directory member. It checks BPA-local declarations only, reusing
the existing SDK capacity limits. It does not resolve a ledger, create an
ExecutionPackage/DomainLoadPlan, or impose transaction limits on BPA publication.
Every report marks chain admission and execution `NOT_RUN`; return/event values
are expectations, not observed outputs. Only consume a report after exit 0.
See the [fixture handoff checklist](../../../../contract-examples/txplane_capacity_boundaries/README.md).

K24 offline composition preflight (from the repository root):

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh verify-composition \
  --input contract-examples/txplane_governed_business/composition.json \
  --report contract-examples/txplane_governed_business/out/composition-report.json
```

This opt-in command verifies the actual Governance/business BPA payloads and
Stable V1 SECURITY TXARs as a matched set: IDs, hooks, declared errors, entry
selection authority, config references/bytes, and scenario expectations. It
uses the existing BPA reader and SDK/common TXAR validator, not a duplicate
binary parser. Ordinary `pack`/`verify` behavior is unchanged. The JSON schema
describes this fixture's `u32_range`/`kcall_limit` handlers; it is not a new wire
version or a universal configuration language.

The deterministic report records the consumed artifacts' hashes and resolved
entry metadata. `artifact_validation=PASS` is strictly offline;
`chain_execution=NOT_RUN` remains explicit for every planned scenario.
No active catalog, ledger transaction, activation, or replay is simulated.
See the fixture README for the chain handoff sequence and the deliberately
isolated `not_contract_selectable` negative BPA.

### Report output safety

Both `verify-composition` and `verify-capacity-handoff` protect the input JSON
and every referenced BPA/TXAR before validation or report writing, including
missing artifacts. Relative/absolute paths and existing parent-directory
symlinks are resolved for conflict checking. Output leaf symlinks (including
dangling links), directories, read-only files, and Unix hard links are rejected.
Use a separate, ordinary report file; no dependency or source artifact is an
acceptable report destination.

Reports are serialized and written to an exclusively created sibling temporary
file, then renamed into place. Ordinary write failures do not leave partial
JSON. Success report bytes and offline-only semantics are unchanged. After a
manifest has been decoded and the output checked, validation failure replaces
an older report with `artifact_validation=FAIL`, the diagnostic, and
`chain_admission/chain_execution=NOT_RUN`; the command still exits nonzero.

If the manifest cannot be read/decoded, the full set of protected inputs is
unknown, so **no report is written**. Unsafe output paths likewise remain
untouched; an I/O failure may leave the previous report in place. Always require
exit 0 before treating a report as successful, never just the existence of an
old report. Do not concurrently mutate input files or output directories during
verification; this is a local build-tool guard, not an adversarial-filesystem
sandbox.

Build (from the repository root):

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline --manifest-path sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml
```

Repository Makefiles invoke `sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh`; the
wrapper builds offline and then runs the matching source-tree binary, avoiding
format drift from a stale binary installed in `$PATH`.

Pack (after building the fib fixture with its Makefile):

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh pack \
  --module contract-examples/txplane_fib_entry/modules/fib \
  -o contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
```

The packing stage reads each member's manifest, ABI, layout, ELF and provenance
once into an input snapshot (optional target preflight is a separate check).
ELF provenance is checked against the same bytes that are
packed. The ABI is decoded once for member validation and compacted by removing
whitespace outside strings; unknown fields, string contents and numeric tokens
are preserved. Source files are not rewritten by the packer.

An unchanged bundle is reused only when its content hash, member dependency
identity and input fingerprint match. The fingerprint includes packing options,
member order and the packer's compilation identity; older cache fingerprints
are rebuilt automatically.

Add `--dedup-assets` to write BPA v2 and share identical layout/ELF sections.
Shared assets are ordered by kind and SHA-256, so independent packs of identical
ordered inputs produce identical bytes. ABI content and member indices remain
per member. The default remains BPA v1.

Both formats stream to a sibling temporary file while computing the output
hash. The bundle and provenance are fully staged before publication; ordinary
publication failures restore previous outputs. Concurrent readers/writers of
the same output pair must be serialized. Publication of the pair is not a
crash-atomic transaction; consumers must still require command success and
matching provenance. If rollback itself fails, the error reports the retained
backup directory for recovery.

Ordinary unpublished packages leave `--local-package-id` at `0x0`. A reserved
genesis package whose generated layout already contains its final address uses
an explicit value such as `--local-package-id 0x1`; this affects only local-type
directory extraction and does not assign a ledger ID.

Verify:

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh verify -i contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
```

Show header:

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh header -i contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
```

List bundle contents:

```bash
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh list -i contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
```

## Binary layout

The file is laid out as:

```text
[FileHeaderV1]
[ImmediateDependenciesSection]
[LocalTypeDefinitionsSection]
[ModuleDirectorySection]
[ModuleBlob #0]
[ModuleBlob #1]
...
```

### `FileHeaderV1`

- `magic: [u8; 4] = b"BPA\0"`
- `version: u32 = 1`
- `header_size: u32 = 40`
- `dependency_count: u32`
- `type_count: u32`
- `module_count: u32`
- `dependency_offset: u32`
- `type_offset: u32`
- `directory_offset: u32`
- `module_data_offset: u32`

### `ImmediateDependenciesSection`

- `dependency_count * [u8; 32]`

### `LocalTypeDefinitionsSection`

Each `TypeDeclaration` stores:

- `owner_unit_index: u32`
- `kind: u8` (`0 = struct`, `1 = enum`)
- `reserved: [u8; 3]`
- `logic_module_name: String`
- `datatype_name: String`

Only types from layout YAML keys of the form `0x0::logic_module_name::datatype_name`
(or the equivalent all-zero 64-hex form) are included.

### `ModuleDirectorySection`

Each `ModuleEntry` stores:

- `unit_index: u32`
- `module_name: String`
- `offset: u32`
- `size: u32`
- `hash: [u8; 32]` (`SHA-256` of the full module blob)

### `ModuleBlob`

Each module blob is:

```text
[ModulePayloadHeader]
[abi_bytes]
[layout_bytes]
[elf_bytes]
```

`ModulePayloadHeader` fields:

- `unit_index: u32`
- `abi_encoding: u8` (`1 = JSON UTF-8`)
- `layout_encoding: u8` (`1 = msgpack+zlib`)
- `reserved: u16`
- `abi_len: u32`
- `layout_len: u32`
- `elf_len: u32`

## Verification

`verify` checks:

- header magic/version/offsets
- dependency/type/module section boundaries
- unique module names and unit indices
- per-module hash
- payload header consistency
- ABI decodability (JSON module list)
- layout decodability (`msgpack+zlib`)
- ELF magic
- whole-package group ImportID/GroupExportID targets and ABI equality
- group export symbols resolve to aligned functions in executable load segments
- `MemberRuntimeV1` resolves to the canonical 12-byte object in a writable load segment

Stable V1 preflight also checks the per-member creatable-type set (the current shared CREATE_TYPE_SET_CAP bound; 64 in the supplied configuration), reporting
manifest JSON storage and entry-security configuration bytes. JSON size is not the runtime
EntryMetadataBundle size. Whole-BPA member/entry totals do not define one invocation closure.
Use Chain `TransactionBuilder::build_with_preflight` for merged metadata and dependency provenance;
use `simulate_invoke` for dynamic behavior.
