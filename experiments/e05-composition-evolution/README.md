# Selected composition and governed semantic addition

**Can governed modules add an operation or restrict an existing one while preserving call order and rollback?** The December 8 run passed three cases across three seeds. The composition case tests selected bindings (C4); the other two test governed function and policy additions (C3). Arbitrary module replacement falls outside these cases. [Case results and checks](../publication/e01-e10-fadbef80-20261208/data/E05/data/e05/summary.json)

Three cases execute real RV32 Guest, deployment/governance and independent portable oracles.
Ready means wired to an executor, not a passed current run. Read the actual summary.json.

| Case | Fixed contract |
| --- | --- |
| E05-COMP | Same Guest and active modules/Profile; vary optional entry bindings on A→B→A; check context, order, rights, atomic failure, denial monotonicity and replay |
| E05-EVOL-FUNC | Same Guest/transaction bytes; governed addition of KCALL 100 at height 10; typed results, permission negatives and frozen history |
| E05-EVOL-SEC | Governed CALL_ENTER binding; allowed set is intrinsic allowance intersected with module restriction; malformed return/resource/history checks |

Source protocol inputs and oracles are frozen by [design-source](config/design-source.json).
Composition success does not substitute for evolution; governance commit does not prove Guest used
the added semantics. No arbitrary module replacement/removal, hot update, composition algebra,
parallelism or partial rollback is promised.

## Execute, reverify and export

From repository root with prepared pinned tools and offline dependencies:

```sh
./experiments/run.sh reproduce --full --target E05
./experiments/run.sh reproduce --from-archived --target E05
```

```sh
./experiments/run.sh --dry-run --profile full all E05
./experiments/run.sh --profile quick all E05 --run-id e05-quick-NEW
./experiments/run.sh --profile full all E05 --run-id e05-paper-NEW
./experiments/run.sh --profile full verify E05 --run-id e05-paper-NEW
```

```sh
python3 -B "${E05_BATCH:?set the extracted batch directory}/replay/experiments/support/runner/e05_experiment.py" verify "$E05_BATCH"
```

Use --case to select a case. Quick/debug seed 0 and full seeds 0/1/2 repeat the finite semantic matrix,
not a performance sampling profile. Full COMP requires 1,050 items; a partial 780-item supplement
cannot replace it. prepare freezes configuration/source identity/patch and offline tools; collect/
verify/plot derive from sealed evidence. Resume keeps frozen completed cases after rechecking; failed/
incomplete attempts remain and new work uses a new ID. skip-existing rechecks without new execution.
Exit 0 is selected-case success, 1 oracle counterexample, 2 input/provenance/artifact/evidence failure.

## Artifacts, observations and interpretation

The compile cache checks complete actual dependencies/options/tools and all output bytes; it does
not carry runtime state or PASS. Symbol readers come from the pinned Kernel LLVM. Observers check
actual Grant/Frame/CTT0/current candidate and module-enter/terminal typed input-output boundaries;
missing optional hook scratch must never reuse a previous invocation's data. Freeze actual KDC2,
module metadata and receipt identities; final digest equality alone is insufficient.

COMP uses a minimal liquidation callback with base/callback/NoReentry entry-contract-domain/grant/
effect/all-bound variants. The all-bound interaction is not a single-module marginal effect. System
CALL_ENTER/TX_EFFECT_CHECK remains mandatory; same-domain direct calls have no cross-domain event.
Binding changes alter BPA/deployment IDs, so logical owner comparison uses frozen module names while
retaining actual identities. Full market/router/financial applications need their own attack and
single-factor studies; they are not covered by this minimal case.

marginal_gas is whole-transaction difference including binding/layout changes, not exclusive module
instruction cost. first_call_ns is whole-transaction service of the new KCALL. Activation preparation/
switch includes Profile construction/validation. Independent module_load_ns uses the actual production
loader on three fresh caches per seed and reports cold/cached medians; it includes hashing/lookup and
cold parsing/materialization/scanning, not serialization/activation/transaction execution or OS-cold state.
Early trusted-fault receipt zero Gas/instruction fields may mean unsettled/unreported; actual observer
cost remains separately recorded, not changed settlement semantics.

Verify independently encoded phase transactions, raw governance objects, complete configuration/
activation height, module typed I/O, settled Gas/terminal balance, payment/fee objects and replay.
A local selected-contract PASS does not establish C1/C2/H0/H1/H3/H4/H6-S or full application study.
Only complete clean full three-case/three-seed evidence can compute science_pass in its stated scope.
[Scope-table export](rq5/README.md) separately supplies SOURCE_DRAFT or evidence-bound structural
material, never a replacement implementation, performance matrix or invented execution receipt.

COMP reconstructs expectations from binding, Frame, Grant and effect rules. FUNC independently
computes Merkle SHA-256 for fixed inputs; SEC derives the allowed set from Fibonacci and parameter
bounds. An independent Python decoder checks KDCF configuration bytes. Freeze case, seed and
denominator for every batch, and retain failed items.
