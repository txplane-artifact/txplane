# SDK and toolchain design contract

This page describes Linux/x86-64 Host tools and RV32IM Guest artifacts for the current Stable ABI V1
candidate. The [release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml) remains the
release authority. Build, format verification, target checks, deployment, binding, activation and
execution are separate stages. None can be inferred from an earlier successful stage.

## Components and artifact flow

| Component | Execution location and result |
| --- | --- |
| `txplane-runtime` / derive | Static USER facade/macros; emitted code remains USER code |
| `txplane-build` | Host build.rs, source/manifest scanning and binding metadata |
| `gen_contract_meta` | Host orchestration of pinned custom rustc collect-only; JSON ABI and YAML layout, no final ELF linking |
| `rust_bpa_pack` | Host ELF/ABI/group validation and single/multi-member BPA packaging |
| `txplane-artifact` / `txplane-kernel-module` | Host codecs, module packaging and target checks → FUNCTION/SECURITY TXAR |
| FUNCTION / SECURITY SDK | no_std Kernel-domain module code, independent of USER runtime |
| reference-build | Workspace build with shared lock/profile for ABI/type and genesis artifacts |

```text
same source, dependencies and features
  ├─ pinned nightly + linker + sysroot → RV32IM PIC ET_DYN ELF
  └─ custom rustc collection → ABI + layout + manifest
USER: ELF + metadata → BPA → deployment/closure validation → frozen entry/call/group binding
module: ELF + export/fact/capability/error declarations → TXAR → admission/plan → activation
call: domain-local stub or KCALL → Kernel checks → admitted semantics → effect/ledger checks
```

Use [installation](../../scripts/README.md), [SDK recipes](../../sdk-and-tools/README.md#component-usage-recipes),
[metadata tool](../../sdk-and-tools/tools/source/gen_contract_meta/README.md) and
[packer](../../sdk-and-tools/tools/source/rust_bpa_pack/README.md) as the canonical procedural entries.

## Organization, authority and binding

An rlib shares USER authority and must satisfy RV32IM/no_std/allocator/PIC and license requirements.
Domain-local members share trust and memory; group calls need `t6-group`, matching signatures and
LinkBinding. Their current ordinary ABI is u32→u32. Cross-domain calls use frozen EntryMetadata and
CallImportID plus Kernel authorization. USER cannot choose a remote raw address or pass ancestor
private pointers as authority. A Domain, member, Frame and Slot identify different resources.

FUNCTION/SECURITY placement is a privileged semantic choice, not just another USER linkage option.
Independent modules share the trusted Kernel boundary. They need declared exports, capabilities,
budgets, target admission, publication, authorized binding and activation. A builtin also needs a
registered handler/provider. A static library cannot enforce mandatory rules on code that skips it.
Host HCALLs require explicit services and trust; normal SHA-256 is distinct from Host Coin ablation.

USER ELF is PIC ET_DYN with static dependencies, no DT_NEEDED or strong undefined dynamic symbols.
`.so` is an ELF form, not a BPA package. `e_entry` is not every public entry. Source scans, collected
metadata and actual ELF must agree. Changes to signatures, symbols or layouts require rebuilding
and rechecking the corresponding callers, metadata, deployment and bindings.

## Values, objects and scratch

Value areas encode actual ABI lengths. Object positions carry authorization descriptors; bodies use
backing. Capacity is not allocation size or proof of zero-copy. The bump allocator does not free
individual blocks. Per-call scratch can reduce temporary allocations but cannot remove required wire
copies; nested live calls need independent scratch. No global shared nested-call scratch is promised.

For linear object return, entry and CallImport `object_slots` declare `direction="return"`,
`source="sender_provided"`, `policy_id=3`, type and layout. `bound_state_key` is absent/zero, not a
caller-chosen state key. Callee encodes `ObjectHandle::return_ref()`; caller decodes the returned VIEW
with `ObjectHandle::from_returned_view()` without another LOOKUP. Representation decoding grants no
permission or extended lifetime. Kernel enforces final ownership, old-borrow revocation and return
policy; copying a Rust handle does not make linear safety disappear.

ObjectID may identify persistent data; VIEWs, Grants and private addresses cannot persist as authority.
Current CREATE is type and length with Kernel-assigned ObjectID. Use matching current SDK and tools.

## Interfaces and lifetimes

| Interface | Contract |
| --- | --- |
| Entry macros / EntryMetadataBundle | Match selector, EntryID, RVA, values and object layouts to actual ELF; no arbitrary-symbol fallback |
| `group_export` / `group_call!` | Matching local ImportID, GroupExportID and LinkBinding within a common domain; wrong type/domain rejects rather than changing to KCALL |
| `call::invoke` | Caller-local CallImportID, frozen target, entry rights, object policy and live Grants; result length is owned by the caller |
| `FunctionKCallAbiV1` | Checked request/result ranges and a0/a1 status/value under an activated capability binding |
| Typed/borrowed SECURITY | Core facts, admitted configuration and matching ABI/hook/fact provider → canonical ALLOW/DENY; malformed output is ABI failure |
| `verify` / `verify-function` | Readonly format/category checks and optional target preflight; helper validation needs the actual Kernel; no execution certificate |

USER entries may use a shared dispatcher or independent adapters. Group symbols, FUNCTION ExportID/
entry_offset/abi_ref and SECURITY hook declarations identify distinct entry contracts.

Immutable ELF/ABI/BPA/TXAR bytes can be reused only while all input identities match. A failed build
must not silently find an old target artifact. Deployment freezes local and cross-domain links;
activation fixes module/security targets; only execution obtains actual facts and Grants. Borrowed
configuration/facts end with the synchronous module call. Partial encoding is not a valid effect.
Heap state belongs to a member activation and must reset through actual private-page restoration.

## Tools, geometry and budgets

| Setting | Current contract |
| --- | --- |
| Toolchain | Root Host 1.96.1; Guest nightly-2025-11-25; metadata `rustc_contract_meta`; inspect component locks and [tool inventory](../../scripts/build-toolchains.json) |
| Guest ISA | RV32IM, no A/C; USER PIC ET_DYN |
| Link/sysroot | Explicit `RISCV_TOOLCHAIN` and component Cargo configuration; identity includes compiler path/version; wrappers preserve project flags |
| SDK release profile | opt-level=z, panic=abort, strip=true, lto=false, codegen-units=1; contract profiles remain independent |
| Heap / stack request | Metadata defaults 65,536 bytes each; actual ordinary default allocatable heap 49,136 bytes after layout/envelope/alignment |
| Heap bounds | Loader-patched `__txplane_heap_bounds_v1`; no additional 512 KiB BSS heap; unpatched anchor fails closed |
| Module stack | Packer default 1,024 bytes, stable-v1 accepts 1..=1,024; declaration is not measured peak usage |
| CALL / RETURN | 16 KiB each, 128 ABI positions and 64 object positions per direction; body budgets are separate |
| Profile / module configuration | 32 KiB / 16 KiB; admitted configuration, not mutable per-instruction settings |
| Load capacity | 64 members, domains and entries; 31 active Slots, 65 cumulative Frames; BPA publication does not imply an invocation closure fits |
| Output discovery | Use Cargo JSON artifacts; relative paths use invocation cwd, including spaces; never search stale target directories |
| Metadata cache | Member `target-gen-meta` or explicit shared dependency target; not a final ELF cache; features must match collection and compilation |

Use the [shared budgets](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs)
and actual loader, not metadata requests, to determine physical bounds. Changing runtime worker/cache
settings does not itself change Guest semantics. Changing layout, generated code, ABI or anchor
requires matching rebuild/redeployment and cache invalidation. Formal, diagnostic and ablation builds
remain separately identified. `format-only` omits target compatibility, not ELF/source checks.

## Modules and extensions

A FUNCTION uses the FUNCTION SDK, validates its four-argument entry ranges, declares ExportID,
FunctionKCallAbiV1, errors, stack and supported HCALL/Core imports, and builds the required readonly
origin-zero ET_DYN without dynamic relocations. Pack/verify, check the target and actual VM services,
publish, authorize, bind KCALL and activate. Verify success, missing binding, bad lengths/category,
illegal HCALL, OOG and module faults. This does not promise arbitrary FUNCTION dependency graphs.

A SECURITY module selects V3 typed or V4 borrowed ABI, declares hooks/facts/errors/configuration/
stack/helpers, consumes trusted facts, rejects missing configuration and returns canonical decisions.
Build, pack, verify against the final Kernel, publish, bind priority/configuration and activate at
the declared height. Test allow, deny, bad output/configuration and borrow lifetime. SECURITY cannot
issue USER KCALL. Experimental builtin registration is not a general default rule set.

Coin defaults to built-in. An independent Coin FUNCTION is explicit and uses the supported Core
leaf-service imports; Host Coin is ablation-only. Balance/Supply representation does not imply a
hosted resource backend. Regulatory deny-book/global pause, general dynamic-field/share/freeze
and unsupported Balance/Supply extensions are not implemented and gain no compatibility API.

## Verification and troubleshooting

Run [SDK component checks](../../sdk-and-tools/crates/BUILD.md) and the
[shared test guide](../../scripts/made_script/README.md#testing). A working-tree development check
is not strict release acceptance. Keep input/tool/feature/backend identity, actual artifact hashes,
commands, exit codes, failures and unexecuted cases.

Missing collector/compiler/sysroot means environment preparation failed; do not reuse an old ELF.
Mismatched features or collection dependencies require same-input recollection. ELF/ABI/group-link
rejections require fixing symbols/types, not handwritten IDs. A target-preflight PASS cannot establish
runtime HCALL support or governance authority. Module fault/deny/OOG requires typed failure and cleanup,
not fallback or a larger permission claim. Unsupported API wrappers may exist for explicit rejection;
their presence is not backend support. `instruction_budget` is USER metadata, not an independent
member limit; transaction Gas applies. USER arena base zero is not null-pointer protection.

<a id="guide-docs-configuration"></a>


## Configuration and build identity

[txplane.toml](../../txplane.toml) is the project configuration. The
[field schema](../../scripts/txplane_config/schema.py) owns types, bounds, override permissions
and component membership; it is not a second set of defaults.

```sh
python3 -B scripts/configure.py check
python3 -B scripts/configure.py explain
python3 -B scripts/configure.py generate
python3 -B scripts/configure.py explain --set chain.scheduler.workers=2
```

Unknown, missing, duplicate, incorrectly typed, out-of-range or unauthorized keys fail validation.
Local configuration is enabled explicitly with `--local-config` or `TXPLANE_LOCAL_CONFIG`.
Local and command-line overrides are limited to registered runtime scheduling, cache and engineering
concurrency fields. They cannot silently change protocol budgets or address geometry.

Use [txplane-build.py](../../scripts/txplane-build.py) or the component Make entry before Cargo.
The wrapper validates the complete configuration on every invocation, even when Cargo could reuse
its outputs. Build features must agree with the selected recipe. The wrapper's `run cargo` mode
resolves registered script recipes; it does not make an arbitrary feature combination supported.

```sh
python3 -B scripts/txplane-build.py cargo check -p txplane_abi
python3 -B scripts/txplane-build.py --recipe host cargo test -p riscv32_vm --lib --features host-mmu-only
```

Generation uses a lock and atomic publication. A pre-existing generated component directory must
match its expected bytes. A damaged directory is an error, not a successful cache hit. Component
projections separate protocol/build inputs from worker counts, CPU binding and runtime caches;
changing a runtime setting does not by itself change a Guest's execution identity.

The Kernel's `TXPLANE_EXEC_CONFIG_V1` record binds protocol budgets, layout, stack and format
capabilities. It must be unique and contained in a read-only ELF load segment, including in stripped
ELFs. VM loading, chain admission and immutable-cache reuse must check the corresponding identity.
If the identity is absent or mismatched, rebuild matching artifacts rather than bypassing validation.
Run [check-kernel-config.py](../../scripts/acceptance/check-kernel-config.py) against the resulting Kernel ELF.

A runner freezes its own runtime configuration. Simulation inherits that configuration. Cache
eviction must not invalidate a live ownership lease, and a smaller cache budget must not inherit
an oversized thread-local memo. Runtime cache availability is never authority to access an object.

Mathematical validity of a configuration is separate from functional acceptance of that combination.
Use the configuration regression entry in [test_txplane_config.py](../../scripts/tests/test_txplane_config.py),
and the explicit budget/runtime regression entries in
[regression-eng003-budgets.py](../../scripts/regression/regression-eng003-budgets.py) and
[regression-eng003-runtime.py](../../scripts/regression/regression-eng003-runtime.py).
Retain actual commands and outcomes. These tests do not establish a performance result.
