# Serial callbacks

This fixture executes LendingMarket.liquidate → LiquidationAdapter.execute_sale →
LendingMarket.on_liquidation_settled/read_position, with withdraw/borrow negative variants.
probe_callback shares Domain/ContractHandle with execute_sale but has another EntryID;
alt_contract shares the target Domain with another ContractHandle; alt_domain has another Domain.
These are distinct identity checks, not interchangeable caller claims.

From repository root, build with `make -C contract-examples/txplane_t9_serial_callback verify-bpa`.
The `verify-t9-chain-smoke` target exercises real calls, callback panic, readonly writes, private-stack
isolation and Slot reuse. Use the pinned LLVM tools from the installation guide. A READ callback
must attempt a write to B's settlement object, not A's position with independent RW authority;
require a real UserTrap and rollback of writes/events from both Frames.

## Functional and full acceptance

```sh
./vm/scripts/e2e-txplane-9.sh --correctness-only
./vm/scripts/e2e-txplane-9.sh
```

The first builds matching Kernel/BPA/modules and checks 38 functional cases plus ten invariants;
P01–P07 explicitly remain NOT_RUN/PERFORMANCE_SKIPPED_BY_MODE. The second adds their formal
collection (three warmup, 20 recorded samples) on one available CPU, then all 45 cases and ten
invariants. It requires clean source and records outputs under target/t9-e2e/run-* with a final
TXPLANE_E2E_SUMMARY. Reduced local warmup/repeats are diagnostic, not formal.
The shared [testing guide](../../scripts/made_script/README.md#testing) defines how these child
results contribute to functional/full joint acceptance. Inspect missing/duplicate summaries,
subprocess status, case and invariant counts; do not infer complete PASS from case count alone.

Cases, acceptance-map and invariant-map are static independent inputs, never overwritten with run
results. A PARTIAL/BLOCKED invariant cannot be hidden by all cases passing. Strict exit is 0 for
complete PASS, 1 for failed build/gate/suite/case, 3 for remaining BLOCKED/NOT_RUN.
--allow-incomplete only changes the last exit rule; it does not make incomplete coverage complete.
Keep logs explicitly when needed; a report may otherwise say logs_retained=false.

## Performance evidence

Diagnostic and formal candidates have distinct targets. Choose CPU from actual allowed idle physical
cores and choose new output paths. The following formal fragment uses CPU0 only as an example;
change it before freezing the plan if unavailable.

```bash
TXPLANE_T9_PERF_WARMUP=0 \
TXPLANE_T9_PERF_REPETITIONS=1 \
make -C contract-examples/txplane_t9_serial_callback \
  measure-t9-diagnostic
```

```bash
TXPLANE_T9_PERF_WARMUP=3 \
TXPLANE_T9_PERF_REPETITIONS=20 \
make -C contract-examples/txplane_t9_serial_callback \
  measure-t9-formal \
  TXPLANE_T9_PERF_CPU=0 \
  TXPLANE_T9_PERF_OUTPUT=/tmp/t9-perf-formal.json
```

Formal collection records 12 allow/deny variants, sample identities and Kernel/BPA/configuration/four
module digests, then invokes its independent oracle. It is not the 45-case acceptance result.
To recheck an existing report without collecting transactions:

```bash
make -C contract-examples/txplane_t9_serial_callback \
  verify-t9-performance-report \
  TXPLANE_T9_PERF_OUTPUT=/tmp/t9-perf-formal.json
```

T9_PERF_ORACLE_PASS certifies that report check; T9_PERF_REPORT_SHA256 identifies the report file.
The acceptance consumer additionally compares actual artifact bytes. Production performance Kernel
and security-evidence functional Kernel have separate identities and need not have equal digests;
BPA/modules must match their declared rebuilt counterparts. The full performance input is optional
for the acceptance runner; omitting it leaves performance cases NOT_RUN. Output must differ from
all inputs and must not already exist.

## Lifecycle and evidence requirements

Actual Kernel symbols must match the executing stripped ELF segments. Readonly observers reconcile
root/caller/ancestor, Frame bindings, typed facts, Grant/projection publication and view generation;
cleanup cannot hide an unauthorized transient publication. A missing matched symbol artifact must fail.
Root without a CALL_ENTER rule need not generate optional facts. Mid-call fail-stop is not a DENY
return. Dedicated fault-module artifacts remain distinct from the four ordinary modules.

Keep all independent cases and golden definitions, including topology/NoReentry scopes, extra-Grant,
rights/type mismatch, effect denial, leaked scalar IDs, private-stack traps, resource exhaustion,
malformed returns and reused Slots. Object rights come from Kernel-published VIEWs, not a guessed
ObjectID, ContractHandle, DomainID or encoded private address. Unexpected successful reads have
separate errors; an explicit panic cannot stand in for the required memory UserTrap.

EffectCommitment max_events counts only the activated ScopeRootFrameID subtree, using trusted
source Frame and bounded parent history; root scope covers the whole transaction. Reject cycles,
forward/invalid parents and disconnected chains. It does not change hook/wire format. NoReentry
ENTRY/CONTRACT/DOMAIN scopes are separately bound. GrantShape denial/type-fact availability are
separate typed outcomes; preserve actual evidence gates rather than a static historical label.

Functionality and performance reports must bind the actual current call graph and source/artifacts.
Read-only content equality, write attempts and object versions are separate checks. Parent RW does
not disappear merely because a child argument is READ. At final effect check, failed business objects
and events must not commit; fees follow actual terminal rules. Component checks cannot substitute
for full lifecycle, policy, consumption and performance evidence.

## Coverage requirements


The independently maintained [case requirements](contracts/case-requirements.json)
define the complete set of 45 required cases. The coverage test compares them with
[execution inputs](contracts/cases.json); adding or removing an execution case must
not silently change the requirements. The [invariant map](contracts/invariant-map.json)
assigns evidence obligations to ten correctness invariants. Catalog entries are inputs,
not execution results. A successful component check does not establish end-to-end
acceptance or a performance result.

Only Stable ABI V1 is supported by this release. Run the commands above from this
source tree; no adjacent design repository or earlier source revision is required
for the coverage check.

<a id="guide-contract-examples-txplane_t9_serial_callback-contracts-readme"></a>

## Serial callback contracts

This directory contains the executable specification for the serial-callback fixture.

- [Case requirements](contracts/case-requirements.json): independently maintained set of 45 required IDs.
- [Case inputs](contracts/cases.json): modes, expected stages, profiles, trace levels and evidence dependencies.
- [Invariant map](contracts/invariant-map.json): ten correctness invariants and their required cases and gates.
- [Object specification](contracts/objects.json): symbolic object layout and type obligations.
- [Evidence contract](README.md#guide-contract-examples-txplane_t9_serial_callback-contracts-evidence): authority, publication, rollback and observation requirements.
- [Binding configuration](README.md#guide-contract-examples-txplane_t9_serial_callback-contracts-bindings): symbolic relocation and policy configuration.

A catalog entry is not an execution receipt. NOT_RUN, BLOCKED and partial evidence must remain explicit.
The [fixture guide](README.md) provides build and execution commands. Only Stable ABI V1 is supported.

<a id="guide-contract-examples-txplane_t9_serial_callback-contracts-bindings"></a>

## Callback binding configuration

A binding may contain versioned `config_refs` to resolve package-local member identities. Do not
patch immutable deployed metadata or supply caller and ancestor identities from fixture arguments.

```json
{"version":1,"rows":[{"offset":8,"kind":"contract_handle","target":"self::liquidation_adapter"},{"offset":16,"kind":"domain_id","target":"self::liquidation_adapter"},{"offset":20,"kind":"contract_handle","target":"self::lending_market"}]}
```

Put this object in the binding's `config_refs` field. Topology configuration is a 32-byte template;
the referenced four-byte locations must initially be zero. EntryID, masks and maximum depth are
static values. A binding without relocations uses its supplied configuration bytes directly.

Only version 1 and nonempty rows are accepted. Offsets must be increasing, unique, four-byte aligned,
and wholly within the template. Kinds are `contract_handle` or `domain_id`; unknown fields and kinds
are rejected. Targets must resolve to package-local `self::member` entries. The packer validates
references; deployment resolves members to ArtifactIDs; execution preparation resolves the authoritative
Contract/Domain directory into little-endian u32 values. The persistent template remains unchanged.
The reserved `TXPLANE-CONFIG-REFS` envelope must not be used as ordinary module configuration.

NoReentry ENTRY, CONTRACT and DOMAIN scopes have distinct identity comparisons. Binding scope is
independent of policy scope. Topology checks caller, ancestor and depth; GrantShape checks count,
rights and trusted nominal type. The [case catalog](contracts/cases.json) defines required combinations and
negative cases; the [profiles](contracts/src/profiles.rs) define fixture bindings. Failed policy checks must be
distinguishable from earlier authorization failures. The [evidence contract](README.md#guide-contract-examples-txplane_t9_serial_callback-contracts-evidence) defines
publication, rollback and lifecycle obligations. Run the current fixture commands in the
[guide](README.md); only Stable ABI V1 is supported.

## Exact module configuration

The [configuration codec](contracts/src/lib.rs) uses little-endian u32 words with exact lengths.
Reject missing/trailing bytes, unknown versions/enums/mask bits and invalid depth.
NoReentry is 8 bytes: version 1, then scope ENTRY=1, CONTRACT=2 or DOMAIN=3.
Scope compares contract+entry, contract or domain respectively against trusted ancestors;
an empty root ancestor list is allowed. Scope is separate from which target entries are bound.

Topology is 32 bytes in this order: version, caller mask, caller contract, caller entry,
caller domain, required ancestor contract, required ancestor entry and maximum depth.
Mask bits are contract=1, entry=2 and domain=4. The mask must be nonzero and entry requires
contract. Disabled caller fields are zero; enabled identities and required ancestor identities
cannot use the invalid u32 sentinel. Depth is ancestor_count+1: root is 1 and A1 -> B1 -> A2 is 3.
The module accepts maximum depth 1 through 65 and scans at most 64 ancestors; this is not
a promise of 65 simultaneously resident Kernel frames.

Ancestors are ordered from caller towards root. Caller EntryID comes from the nearest
ancestor's external entry, not the target payload EntryID or an ordinary internal function call.
Resolve DomainID and ContractHandle independently; they are not interchangeable numbers.
The [profile definitions](contracts/src/profiles.rs) expand the actual binding sets, including unbound
entries. Never replace this expansion with an unconditional runtime rejection.

PolicyDenied (77), GrantShapeDenied (78), missing trusted type facts (79) and actual type
mismatch (80) are distinct outcomes. The [current fixture guide](README.md) documents
the trusted-type projection and current evidence gate. Missing facts cannot count as a
successful type-mismatch test, and old blocked receipts do not determine a new execution.

<a id="guide-contract-examples-txplane_t9_serial_callback-contracts-evidence"></a>

## Callback evidence contract

The required call shape is A1 to B1 to A2. A1 and A2 may share a Domain, but have distinct Frame,
Slot, MemoryView and frame-local Grant identities. No callback-specific call ABI or partial rollback
is introduced. The [invariant map](contracts/invariant-map.json) defines ten independent evidence obligations.

## Authority and publication

Kernel ObjectTable and candidate Grant facts must provide actual ObjectTypeID, ObjectID, rights,
parent Grant and source Frame before CALL_ENTER. Guest parameters, expected types and host fixture
lookups cannot supply trusted type facts. Missing type facts are different from a type mismatch.
Malformed versions, row strides, truncation, trailing bytes and invalid types must fail closed.
A rejected target cannot obtain a transient published Grant or View and later hide it through cleanup.

## Failure and rollback

N16 must exhaust the real execution budget after legal callback writes; an equally budgeted normal
callback must succeed. A host precheck rejection does not satisfy this case. N17 must load and call
its fault module and observe an invalid decision result; a module load failure or ordinary policy DENY
is not equivalent. N14 candidate preparation fail-stop need not emit LedgerAbort, but must leave no
business commit and no object-state changes. N07 and N08 require transaction rollback, including events.
Each negative case must isolate its intended rejection stage.

## Lifecycle and effects

A child View must be destroyed before parent resumption. Slot reuse requires a new View identity and
generation. Grant snapshots must be complete and attributed to their owning Frames; unreadable or
empty evidence cannot pass by vacuous iteration. R01 requires both sequential callbacks in one
transaction, with distinct identities despite slot reuse. LINEAGE and EFFECT traces must agree on
normalized effects and preserve actual source ownership. Observation instrumentation is read-only
and does not participate in runtime authorization.

The [case catalog](contracts/cases.json), [object specification](contracts/objects.json), and [invariant map](contracts/invariant-map.json)
are normative inputs. Results require the matching producer and oracle. A component PASS is not
end-to-end acceptance, and functional acceptance does not establish a performance claim.
