# Verification scripts

The public selector is `scripts/test.sh`; the implementation remains modular. Prepare the
[pinned environment](../README.md) and run from repository root. The public selector
`scripts/test.sh --list` works without Git; execution uses a Git checkout for source identity, shared-host coordination and isolated
snapshots. A snapshot includes staged, unstaged and untracked changes; inspect snapshot_kind and
snapshot_commit before reporting the result. Strict release evidence requires its declared clean source.

## Choose an entry

| Purpose | Entry | Scope |
| --- | --- | --- |
| Fast development check | `./scripts/made_script/verify-quick.sh` | Script contracts, functional orchestration self-test and root workspace library tests |
| One or several capabilities | `scripts/test.sh group cross-domain-calls data-authorization` | Registry-selected jobs, deduplicated |
| Root / VM / SDK regression | `verify-regression-workspace.sh`, `verify-regression-vm.sh`, `verify-regression-sdk.sh` | Separate component scopes |
| All component regressions | `verify-regression-all.sh` | Components plus paired quick-performance diagnostics, not automatically full joint acceptance |
| Host mechanisms | `verify-host-mmu-components.sh` | Nonzero anchored synthetic/component inventory and real runner builds |
| Small real-backend difference check | `verify-host-mmu-smoke.sh` | Matched Guest artifacts and seven real transactions per backend |
| Functional joint acceptance | `vm/scripts/e2e-txplane-stable-v1-functional.sh` | Explicitly skips callback performance |
| Full joint acceptance | `vm/scripts/e2e-txplane-stable-v1.sh` | Functional scope plus declared formal sampling |
| Expanded/nightly work | `run-all-test.sh` | Full E2E, components, special gates and paired quick performance |

Scripts in the table without a directory prefix live in scripts/made_script.
Quick library tests avoid integration targets requiring additional generated artifacts; they do not
cover real end-to-end execution, independent VM workspace, SDK, cache or lazy-restore fault injection.
Add the actual affected jobs rather than treating a fast check as full acceptance.

After choosing an entry, [inspect its schedule](#inspect-the-schedule), run the selected command,
then read `TXPLANE_VERIFY_SUMMARY` and `stages.tsv` in the configured
[result directory](#isolation-caches-and-results). Check failed and unexecuted stages as well as the exit code.

## Inspect the schedule

Use `--list` to preview the selected jobs. Omit it when you are ready to execute the group.

```bash
scripts/test.sh group execution-boundary --list
scripts/test.sh group address-space --list
scripts/test.sh group cross-domain-calls --list
scripts/test.sh group transaction-effects --list
scripts/test.sh group data-authorization --list
scripts/test.sh group trust-group-composition --list
scripts/test.sh group security-hooks --list
scripts/test.sh group versioned-configuration --list
scripts/test.sh group serial-callbacks --list
scripts/test.sh group functional-acceptance --list
```

```bash
scripts/test.sh group cross-domain-calls data-authorization security-hooks --list
scripts/test.sh group trust-group-composition security-hooks versioned-configuration --list
```

The [registry](verification-matrix.tsv) maps capability names to physical tasks. Shared jobs execute
once; empty selections, missing anchors, ignored/name drift and missing/duplicate summaries reject.
Inspect plans before expensive work:

```bash
./scripts/made_script/verify.sh --list
scripts/test.sh group serial-callbacks --list
./scripts/made_script/verify-regression-all.sh --list
./scripts/made_script/verify-special-all.sh --list
./scripts/made_script/verify-e2e.sh --final --list
```

## Component and Host checks

```bash
./scripts/made_script/verify-regression-workspace.sh
./scripts/made_script/verify-regression-vm.sh
./scripts/made_script/verify-regression-sdk.sh
./scripts/made_script/verify-regression-all.sh
```

```bash
./scripts/made_script/verify-special-script-contracts.sh
./scripts/made_script/verify-special-lazy-restore.sh
./scripts/made_script/verify-special-all.sh
```

Host component fixtures cover publication, canonical versions, current-view permissions, leases,
signal/fault ownership, effect accounting and reclaim; they do not replace real deployed Kernel/
security execution. The real smoke builds matching artifacts, checks cold/pool reuse, object no-write/
write/restore/panic and OOG across both backends, and compares result/Gas/effects and released resources.
Fourteen smoke transactions do not establish complete object/security/deployment or full acceptance.

```bash
./scripts/made_script/verify-host-mmu-smoke.sh

PROFILE=debug OFFLINE=1 RUST_TEST_THREADS=1 ./scripts/made_script/verify-host-mmu-components.sh

python3 -B scripts/txplane-build.py run cargo check --locked -p txplane-chain --no-default-features --features riscv32-vm,software-mmu \
  --bin txplane-contract-runner --bin txplane-node
python3 -B scripts/txplane-build.py run cargo check --locked -p riscv32_vm --no-default-features --features software-mmu,mock-ledger
```

Host dual capability defaults to software; only host-only defaults to Host. Unsupported platform,
construction, mapping or access rejects rather than falling back. The explicit software build disables
default features. Use the [VM build contract](../../docs/specification/vm.md#build-capabilities-and-selection)
for constructor/environment precedence and actual supported combinations.

## Isolation, caches and results

Snapshots preserve source inputs and prevent test-generated files polluting the developer checkout.
Only retain a failed worktree for diagnosis when needed. Cargo caches accelerate compilation; they
cannot supply undeclared inputs or replace actual assertions. Do not clear shared caches to start
an ordinary run. Pruning has a preview and requires the documented inactive-target checks.

| Variable | Default/purpose |
| --- | --- |
| TXPLANE_REPO | Explicit product checkout root |
| VERIFY_RESULTS / VERIFY_QUICK_RESULTS / RUN_ALL_RESULTS | target/verify, target/verify-quick, target/run-all-test |
| VERIFY_CARGO_TARGET_DIR | target/verify-cargo; a safely movable compilation cache |
| PROFILE / OFFLINE | release / 1 for applicable component jobs; does not override strict Stable artifact contracts |
| TXPLANE_KEEP_BUILD_WORKTREE / TXPLANE_STABLE_KEEP_WORKTREE | 0; retain private build/Stable checkout only for diagnosis |

Exit 0 means selected physical stages passed; 1 means an executed failure, with independent stages
still recorded; 2 means parameter/environment/source prerequisites failed; 130 means interruption.
Read TXPLANE_VERIFY_SUMMARY, snapshot identity and stages.tsv together. Preserve partial logs and
unexecuted cases. A scoped PASS is not full E2E PASS or release freeze.

<a id="testing"></a>


## Acceptance scopes

Run commands from the root of the distributed source. Prepare the matching toolchains using the
[installation guide](../README.md). This release supports Stable ABI V1.

## Select a verification scope

```sh
bash scripts/test.sh --help
bash scripts/test.sh --list
```

Use [Stable ABI verification](#stable-abi-verification) for native inventory checks. Even with
`--list`, that entry requires a clean committed checkout, permitted result storage and time to
compile release test binaries. The public selector above only describes the registered schedule.

The [verification registry](verification-matrix.tsv) defines scheduled checks.
The list operation describes a plan; it is not evidence that tests ran. Empty selections, missing inputs,
failed subprocesses and missing or duplicate summaries must not be reported as successful execution.

## Functional and full acceptance

```sh
bash vm/scripts/e2e-txplane-stable-v1-functional.sh
bash vm/scripts/e2e-txplane-stable-v1.sh
```

The functional entry skips the serial-callback performance cases explicitly. The full entry includes
performance sampling and requires the registered environment, resources and inputs. Neither command
may silently fall back to another memory backend. Build artifacts and execution evidence must match.
Consult [Stable ABI architecture](../../docs/integration/stable-abi-v1.md) for execution and commit boundaries.

## Serial callbacks

```sh
python3 -B scripts/txplane-build.py run cargo test --offline \
  --manifest-path contract-examples/txplane_t9_serial_callback/security-tests/Cargo.toml \
  --test case_manifest
```

This checks the 45-case catalog against independent requirements and validates mappings and rejection
stages. It does not run the guest cases. The [callback guide](../../contract-examples/txplane_t9_serial_callback/README.md)
provides the execution commands and distinguishes component, functional and performance evidence.
The ten invariants require actual execution evidence, including failures, rollback and cleanup.

## Documentation

Run `python3 -B scripts/acceptance/check-public-docs.py` and `python3 -B scripts/check-release-inputs.py`.
The second command verifies the supplied redraw inputs/frozen outputs, guest bytes, and unchanged
third-party notice/license files from their SHA-256 inventories. It does not grant scientific admission. Follow the [maintenance rules](../../docs/maintenance.md)
when changing paths or machine-readable inputs. A passing documentation check does not approve a release.

The [coverage obligations](#guide-docs-testing-coverage) explain component versus real integration evidence,
negative cases, callback lifecycle and cache boundaries. A test inventory is not an execution receipt.

<a id="guide-docs-maintenance"></a>

Documentation authors should use the [maintenance guide](../../docs/maintenance.md) for path changes,
structured inputs, source-package checks and release evidence. Test selection and result interpretation
remain on this page.

<a id="guide-docs-testing-coverage"></a>

## Execution coverage and evidence obligations

The [verification registry](verification-matrix.tsv) maps public selectors
to physical jobs. Selectors may share a job; execute that job once and retain its complete result.
Use `bash scripts/test.sh --list` to inspect current selection. This page describes obligations,
not an assertion that all jobs have passed on a release candidate.

| Scope | Required distinctions and assertions |
| --- | --- |
| Execution boundary | Trusted boot and private VM state; mode/call-gate dispatch; immutable dispatcher binding; exact request bytes; memory and Context atomicity; trap publication; gas and typed termination. |
| Address space | Frozen geometry and slot bounds; ELF/image integrity; dual-slot instantiation; current-view isolation; alias W^X; non-projectable Kernel pages; static control-flow admission and dynamic JALR checks. |
| Cross-domain calls | Root entry; CALL candidate preparation; publication only after validation; nested Frame/Slot identity; RETURN restoration; deterministic affinity; failure rollback; resource checks before effects. |
| Transaction effects | One import/initialization phase; payment/budget authority; canonical object spans and zero tails; exact OOG; synchronous STAGE deep copy; bounded failure material; write epochs; incremental fees and final ledger commit. |
| Data authorization | Current view is the access authority; read-only sharing and exclusive mutation; permissions recomputed from effective Grants; atomic batch updates; callback revocation/restoration; backing retirement and physical cleanup. |
| Real integration | The actual chain, VM, Kernel and Guest artifact execute together; deployment follows actual metadata; committed state, fees, receipts and terminal cleanup agree across those boundaries. |

For each scope preserve successful, rejected, fault and OOG paths. Check boundary values, malformed
wire bytes, stale view/Grant identities, partial publication and rollback. A component test using
a synthetic producer cannot prove interoperability with the real producer. Independent golden
wire bytes must not be generated by the encoder being tested.

The Foundation integration jobs distinguish artifact/configuration preflight from actual execution.
A real success needs the bound Kernel and BPA identities, an executed Guest entry, expected
cross-component observations, a terminal result and the final commit/cleanup outcome. Mock VM,
standalone Guest execution, a list command or a saved summary cannot substitute for that chain.

For callbacks, test A1 -> B1 -> A2 as distinct activations, exact caller/ancestor identity, read-only
and mutable Grant restrictions, NoReentry scope, bounded arguments/results, rejection before
business effects, and parent-view restoration after RETURN. The
[independent 45-case requirements](../../contract-examples/txplane_t9_serial_callback/contracts/case-requirements.json),
[case catalog](../../contract-examples/txplane_t9_serial_callback/contracts/cases.json) and
[invariant map](../../contract-examples/txplane_t9_serial_callback/contracts/invariant-map.json)
remain machine inputs. Catalog validation is separate from running those cases.

Cache tests must cover input changes, damaged/truncated entries, source/configuration/artifact
mismatch, cold and warm behavior, backend isolation, and active-lease ownership. Reuse cannot
turn a rejection into success or retain an old authorization in a new transaction. Performance
sampling uses matched business oracles and production instrumentation settings, not debug timing.

Retain selected jobs, source/artifact content identities, input manifests, executed commands,
exit codes and raw observations. Failures and skipped cases stay explicit. Empty selections,
missing summaries or duplicate conflicting summaries fail acceptance. Documentation migration
does not change the registered assertions or grant a new release PASS. See [testing](#testing)
for maintained commands and [component specifications](../../docs/specification/README.md) for mechanisms.

## Acceptance after cleanup

Distinguish prose-only changes from machine inputs and plotting dependencies. Prose-only changes
need link, command and exported-content checks after confirming no program reads the changed text.
For a moved machine input, keep independent requirements, case IDs, assertions, invariant mappings
and failure stages. Run the actual reader in a clean fixed checkout and its supported export form;
verify a missing or corrupted input is rejected. Do not use the execution catalog as its own oracle.

Test target/module names, selectors, features and backends are interfaces. Compare actual compiled
full names, ignored cases, missing/extra/duplicate entries and digests, then run the selected bodies
and rejection controls. Equal counts, a changed expected digest, a list command or skipped native
checks cannot establish execution acceptance. Use the current registered packer inventory, not a
retired inline list. Run the applicable experiment runner checks under its real parent environment.

For prose cleanup, keep ABI source inventories/digests, wire manifests and reference vectors
unchanged. Do not regenerate candidate locks or edit expected digests to hide an unexplained difference.

Pin the candidate, interpreter choices, toolchains and inputs for each receipt. Moving the candidate
requires reviewing changed dependencies before carrying results forward. Plot/input/environment
changes need the declared datasets redrawn with independent processes and compared with their
frozen outputs. Preserve original measurement identities and FAIL/HOLD/missing evidence; do not
relabel them as new measurements. Keep source-to-destination mappings, content digests, file modes,
symlink targets and actual reader exits in internal handoff records. Run affected targets and data
consumers; use all sixteen experiment groups when the affected scope cannot be bounded.



<a id="stable-abi-verification"></a>

## Stable ABI verification

The native Stable entry performs strict clean-source and result-storage preflight even in list mode.
It may compile release binaries to discover the actual test inventory, so allow build time and disk
space; listing is not a lightweight help operation. Use it only after committing the candidate and
selecting its permitted TXPLANE_STABLE_RESULTS.
For ordinary plan inspection before a commit, use scripts/test.sh --list above.

```sh
bash vm/scripts/e2e-txplane-stable-v1.sh --list
bash vm/scripts/e2e-txplane-stable-v1.sh
bash vm/scripts/e2e-txplane-stable-v1.sh host-mmu --list
bash vm/scripts/e2e-txplane-stable-v1.sh host-mmu
bash vm/scripts/e2e-txplane-stable-v1-functional.sh
bash vm/scripts/e2e-txplane-stable-v1-functional.sh host-mmu
```

The backend argument selects matching single-backend artifacts, overriding an inherited backend
request. LISTED is a plan, not PASS. The full entry runs current foundational capabilities, registered
components, all callback correctness/performance and 46 cache/object assertions in its own isolated
source directory. Cache reuse accelerates builds but does not skip actual checks.

Functional uses the same strict source/release/artifact orchestration but callback correctness-only;
it records stable_kind=functional, t9_performance=NOT_RUN and stable_final=NOT_RUN, with
FUNCTIONAL_PASS on success. It cannot stand in for full Stable acceptance or a formal callback
performance result. Early failure must emit FAIL and preserve the original error. A candidate PASS
does not automatically change reviewed/frozen/e2e-ready release-lock fields.
