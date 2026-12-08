# Chain design and usage contract

This page describes the distributed source, not a frozen release certificate. Use the selected
[protocol descriptor](../../common/txplane_abi/src/protocol/stable_v1/mod.rs) and
[release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml).
The [Chain recipes](../../chain/README.md#component-usage-recipes) use Linux/x86-64, Stable ABI V1,
Kernel release 1 and built-in Coin. Release 2 appears only in the explicit activation example.

## Scope and architecture

The Chain owns deployment, objects, versions, ownership, configuration and fees. The Kernel owns
transaction-local authorization; VM executes it. The Chain checks the resulting effects and decides
atomic commit. Cross-domain calls remain ordered within each transaction; transaction-level
parallelism is explicitly selected.

![Chain responsibilities and execution boundaries](diagrams/chain-component-overview.svg)

| Component | Responsibility |
| --- | --- |
| [chain-types](../../chain/chain-types/src/abi/mod.rs) | Transactions, execution packages and receipts using shared wire definitions |
| [chain-vm-api](../../chain/chain-vm-api/src/lib.rs) | Factory, instance and Host interfaces consumed by the Chain |
| [chain-vm-mock](../../chain/chain-vm-mock/src/lib.rs) | Replacements and recording wrappers; synthetic results do not execute Guest code |
| [Runner](../../chain/txplane-chain/src/chain/runner.rs) | Deduplication, FIFO submission, execution and receipts |
| [ExecutionCore](../../chain/txplane-chain/src/chain/execution_core.rs) | Shared packaging, preload, verification and fees |
| [Ledger](../../chain/txplane-chain/src/chain/ledger.rs) | Authoritative records and atomic installation |
| [Parallel Runner](../../chain/txplane-chain/src/chain/parallel_runner.rs) | Independent inputs, reservations and worker-local execution |
| [VM adapter](../../chain/txplane-chain/src/vm/backends/txplane_rv32/adapter.rs) | Trusted material handoff, validated images and engine reuse |
| [Ledger port](../../vm/ledger_interface/src/lib.rs) | Services consumed by VM and implemented by the Chain |

There is no consensus, P2P network, mempool, persistent recovery or production authentication.
A Domain is a protection domain, a member is deployed code, a Frame identifies call history and
a Slot carries an active invocation. Same-domain direct calls do not allocate cross-domain Frames.
The object arena holds authorized backing, not a new ledger business type or universally zero-copy I/O.

## Design invariants

USER metadata and VM effects are requests and evidence, not persistent authority. Chain validation
checks object versions, types, ownership, bindings and effect rights; Kernel checks Frames and Grants.
Caches may retain immutable artifacts, templates and identified backing. Private writes, Gas, handles
and authorization never carry over to the next transaction. A cache hit still requires ledger checks.

The VM must materialize results and clean up its session before pending commit is processed.
Objects, ownership, bindings, deterministic identifiers and fees are validated and installed together;
a late failure must not leave partial business state. A failed executed transaction may still pay fees.

![Ordered reservations and parallel execution](diagrams/chain-parallel-runner.svg)

Parallel scheduling registers every resource in input order, including waiting requests. Readers may
share; a later reader cannot pass a waiting writer. Guest execution holds no ledger storage lock.
Commit locks shards in a fixed order, rechecks authority and installs atomically. Unrelated inputs can
finish out of order. Configuration barriers remain explicit. Potential CREATEs come from trusted
metadata; surviving results receive deterministic identifiers in input order, releasing workers while
waiting. Completion time must not determine persistent object identity.

Each `run` creates worker threads and their ExecutionCore/factory instances. Their VM, object and
domain-template caches can be reused inside that run, not assumed warm across separate runs.
Explicit warmup does not waive checks on formal inputs. A batch failure does not roll back other
transactions already committed; internal faults prohibit reusing the affected Runner.

## Interfaces and state effects

| Interface | Input and result | State and failure boundary |
| --- | --- | --- |
| `TransactionBuilder::deploy` | Artifact bytes and BPA manifest → transaction | Construction is not deployment approval |
| `build_with_preflight` | Authoritative deployment closure → transaction and report | Explicit invalid dependencies are errors |
| `preflight_invoke` | Current ledger/configuration → owned static report | No Guest execution, reservation or business state change; immutable caches may fill |
| `simulate_invoke` | Current snapshot and independent factory → simulated receipt/observations | Copy-only fees/state; pending queue is excluded; duplicate IDs reject |
| `submit_transaction` / `run_next` | Encoded transaction → stored receipt | Submission reserves its ID; successful enqueue is not commit |
| `ParallelTransactionRunner::run` | Initial snapshot plus ordered encoded transactions → results/effects | Requires complete reservations; internal failure invalidates reuse |
| Configuration plan / `set_block_height` | Authorized plan, artifacts and activation height | Preparation is not activation; failure cannot select another implementation |

The exact signatures are in [Builder](../../chain/txplane-chain/src/sdk/mod.rs),
[Runner](../../chain/txplane-chain/src/chain/runner.rs) and [Ledger](../../chain/txplane-chain/src/chain/ledger.rs).

### Deployment-bound object types

`creatable_object_types` declares local types of a code object. Deployment registers
`(code object ID, local type number)` as a unique compact u32 TypeID, binding entry/CALL metadata,
optional ELF type-reference cells and execution rules atomically. Local type 7 in different code
objects has a different identity. Deployment failure rolls back registration, numbering, directory
versions and artifacts.

A trusted genesis/Host numeric layout directory supplies layout, capacity and lifecycle templates;
it does not grant the template's identity to a new code object. This is not automatic object-layout
derivation from arbitrary Rust structures. USER declarations cannot claim `0x434f_0000/16` system
types or chain configuration types `0xffffff08/09`. Calling Coin does not require declaring Coin types.
Ordinary CREATE and direct-write eligibility use the admitted domain CreateTypeSet, not a second ACL.

`object_type_imports` names other members' definitions. A unique local number inside a package may
be inferred; ambiguous numbers require explicit provenance. Cross-package imports require deployed
code and declared package dependencies. Typed references alone grant neither CREATE nor direct W.
Query the registration with `TransactionRunner::declared_object_type(code, local)`.
`register_genesis_type_definition` is trusted initialization, not a Guest privilege interface.
See [SDK type references](../../sdk-and-tools/crates/txplane-runtime/README.md#deployment-bound-object-types)
and [registration implementation](../../chain/txplane-chain/src/chain/type_registration.rs).

The runtime directory holds final type records, not duplicated layout templates. Physical RW borrows
do not grant every domain physical W. The defining domain writes; other domains use authorized calls.
Current artifacts must be built and deployed with these bindings. Do not infer provenance from an
unqualified numeric identifier or relabel measured input bytes.

CREATE's current request is type plus length. Kernel allocates the transaction-local ObjectID;
commit assigns the persistent ID in canonical order. USER cannot choose either ID or a creation
state key. Entry/domain named bindings remain separate; a later linear handoff can carry a final
recipient key. Module families must match the descriptor; request lengths are checked at the call gate.

### Preflight, simulation and commit

![Static preflight, copy simulation and authoritative commit](diagrams/chain-invoke-comparison.svg)

These are independent entry points, not a mandatory three-step pipeline. Preflight reports static
capacity only, with dynamic values `not_measured`. Simulation executes on the current copy when
static checks allow it; it neither applies the pending queue nor reserves future authority. Formal
execution rechecks the then-current versions, configuration, Gas and permissions.

Observations identify `observation_source` and `terminal_boundary`. Cumulative consumption differs
from retained terminal events. Early OOG or absent snapshots remain unknown (`null`), never zero.
An existing field is not proof that an observation was measured.

## Execution and resource lifecycle

```text
verify deployment → freeze directory → resolve complete closure → obtain reservations
→ read current authority → preload and create session → Kernel/USER execution
→ materialize result → cleanup → validate effects, permissions, versions and fees
→ atomic installation or rejection/fee handling → release reservations and wake successors
```

Execution packages authorize only their transaction. Input versions are read after reservation.
Gas objects require current versions, ownership, balance and FeeTerms; execution-before-rejection
and pre-execution rejection have different fee paths. Frames/Grants end with their defined call or
transaction scope. Cleanup failure forbids session reuse. Pending effects do not authorize another
transaction. Cache eviction removes material, not a ledger object or a live ownership lease.

## Governed activation

Publish a matching module/Kernel, verify type, digest, ABI and capabilities, execute authorized plan
updates, submit the future height, prepare candidates, and activate at the explicit height boundary.
An event cannot replace a configuration write. Current block content remains frozen even when a
future plan changes its configuration version. Full Profile seal and active-revision digest have
different purposes: neither cache hits nor a version increment permit skipping authority checks.
`set_block_height` rejects decreasing heights or skipping multiple distinct pending activation heights.
Disabling background preparation does not disable the synchronous activation barrier.

## Configuration and resource budgets

| Choice or budget | Current contract |
| --- | --- |
| Backend | Explicit constructor or `from_environment`; ordinary `new` does not read environment. `software-mmu-only` and `host-mmu-only` reject mismatched requests |
| VM PGO | Host artifact entry defaults on; use `--no-vm-pgo` for a first untrained build. Training must match compilation inputs, toolchain and backend |
| PGO source | `target/vm-pgo/panel/<backend>/builds/pgo-self`, overridden by `--pgo-build DIR`; no RV32 Guest PGO implied |
| Runner resource limit | Config default 1; contract CLI default 5,000,000; a nonzero per-transaction admission bound, not a universal workload budget |
| Gas/fees | Transaction limit, current payment object and FeeTerms all apply |
| Object cache | Runner 64 MiB per core; the cache type's `u64::MAX` Default is not the Runner default |
| Domain-template cache | 128 identified entries per core; not a public general-purpose CLI switch |
| Candidate preparation | Factory/contract CLI defaults on; parallel benchmark disables it; `--disable-candidate-background` affects preparation only |
| Workers | Default 1, supported 1–256 |
| Window / shards | Default 64 / 64; positive window, 1–4096 shards; no active Gas locks in starting snapshot |
| CPU affinity | Unbound by default; explicit `--cpus` / `--control-cpu`; SMT siblings are not independent physical cores |
| Loaded members/domains/entries | 64 each, independent budgets; execution input 512 KiB |
| Coin | `kernel-builtin` default; independent FUNCTION explicitly built/bound; Host reference explicitly selected for ablation only |

The [shared budgets](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs)
and actual constructors own values. [Configuration projections](toolchain.md#configuration-and-build-identity)
distinguish protocol/build identity from runtime scheduling. Rebuild Host on feature changes; rebuild
and rebind Guest artifacts only when their actual protocol, layout or source inputs change.

## Extension and verification

A backend implements [VmFactory/VmInstance](../../chain/chain-vm-api/src/lib.rs), consumes trusted
`create_preloaded` material and returns typed results. Unsupported inputs must reject; cleanup
revokes private state. Parallel factories are created inside workers; do not share `Rc` instances
across threads. Verify interfaces, rejection and cleanup, then real Guest permissions, Gas and effects.

Use [Chain recipes](../../chain/README.md#component-usage-recipes) for real deployment, preflight,
simulation, FUNCTION activation and small parallel comparisons. Updated entry metadata requires
matching ELF/ABI/BPA and call-site checks. FUNCTION/SECURITY changes require target admission,
binding and activation. Kernel changes require active identity and consumer checks. Worker/cache
changes do not change authority. Content, version, Profile/layout and active configuration all
participate in cache identity; restore invalidates prior-state candidates.

`chain/scripts/regression.sh` runs formatting, Clippy, default and `riscv32-vm` tests. The
[testing guide](../../scripts/made_script/README.md#testing) distinguishes component, functional
and full acceptance; the full Stable entry includes formal performance sampling. Retain missing
artifacts, warnings, ignored cases and unexecuted combinations. A V4 assembly guard for configuration
tests is a separate artifact from the V3 introductory guard; build and record each explicitly.

| Failure | Required handling |
| --- | --- |
| `ArtifactNotFound`, invalid deployment/manifest | Rebuild matching artifacts; build errors are not runtime-rejection evidence |
| `InvalidAbi`, missing binding | Correct the actual combination and activation; never relabel or fall back |
| `ResourceLimitExceeded` | Reduce the actual closure/input or separately change and validate the shared contract |
| `ObjectVersionMismatch` | Read current authority and construct a new transaction |
| `DuplicateTransaction` | Inspect the prior receipt; new business requires a new ID |
| `ResourceExhausted` | Preserve fees and unknown observations; a larger Gas limit does not cure a permission violation |
| Guest failure / `VmExecutionFailed` | Preserve typed category, code, source Frame and trace; distinguish trusted faults |
| `InvalidEffect`, `UnsealedEffect`, `CommitFailed` | Do not bypass validation; no partial installation within one transaction |
| Backend unavailable or cleanup failure | Reject or quarantine; never silently switch backend or return a dirty session to a pool |

Use [ErrorCode](../../chain/chain-types/src/error.rs), not free-form diagnostic strings, for protocol
handling. The current USER arena begins at zero; no nonzero-base/null-page protection is promised.
Static target checks do not prove arbitrary HCALL or governance support. Different backends or
Coin placements need separately identified measurements; matching business outputs alone do not
make timing, Gas and RSS interchangeable. This prototype has no production certification.
