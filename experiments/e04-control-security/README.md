# Control closure, security attacks and the effect boundary

**Does every registered control path reach its mandatory check before effects can commit?** The E04 measurement in the December 8 campaign covered 399 of 399 fixed targets. This measures closed-world coverage for the registered operations and mutations. Full C2 has additional evidence obligations. [Frozen coverage summary (gzip)](../publication/e01-e10-fadbef80-20261208/data/E04/data/e04/summary.json.gz)

Use the [independent control/security resource plan](../control-security-scheduling.md) with scope e04-only.
First verify applicable artifacts, preparation, full raw evidence and strict acceptance, then execute
missing work. A source/document identity change alone does not require remeasurement; applicability
proof and original provenance are still mandatory. Local unit tests need no external experiment
results and cannot replace native execution. `test_control_*.py` checks frozen vectors, fixed
denominators, counterfactuals and missing-evidence rejection. Candidate mapping is in `expected/`;
after retrieving its sealed source batch, `control_vector_freeze.py` can check the candidate.
Formal acceptance uses [vectors.json](../workloads/control-security/v1/vectors.json).

## Fixed coverage and admission

| Case | Required targets |
| --- | ---: |
| E04-PATH | 151 |
| E04-COVER | 144 |
| E04-ATTACK | 51 |
| E04-EFFECT | 20 |
| E04-ATTACK-APP-SWAP | 15 |
| E04-ATTACK-APP-LIQUIDATION | 18 |

Total 399 remains fixed, including unknown/unimplemented targets. normal-draft.json is engineering
regression; frozen vectors.json is the scientific matrix. Neither reduces the other denominator.
PATH combines rustc MIR direct-call graph, explicit indirect-dispatch boundaries, BPA exports, Profile
KCallTable, actual loaded artifacts and terminal branches. Unknown indirect calls block PASS.
Mandatory and selected guards are recorded separately. Application finance is a deterministic stub
skeleton, not a production market implementation.

From repository root with pinned tools and qualified resources, set RUN_ID to a new native ID:

```sh
./experiments/run.sh --dry-run --profile full all E04
./experiments/run.sh --profile quick all E04 --run-id "${RUN_ID:?set run ID}"
./experiments/run.sh --profile full all E04 --run-id "${RUN_ID:?set run ID}"
./experiments/run.sh --resume --profile full all E04 --run-id "${RUN_ID:?set run ID}"
./experiments/run.sh --profile full verify E04 --run-id "${RUN_ID:?set run ID}"
```

Quick uses seed 0; full 0/1/2 once per configuration. A new batch constructs/verifies artifacts,
records applicable H0, engineering and four real-check ablations, and the frozen scientific matrix.
Reuse complete strict acceptance per applicable source/backend with raw provenance, not another
new run ID's label. Exit 2 means missing/incomplete evidence, not a semantic counterexample.

## Required native checks

Preserve normal fresh/snapshot paths and off/count/trace. Every attack/boundary uses its frozen
seed/binding/fresh-snapshot Cartesian coverage, actual trap location, terminal, fees and cleanup.
Old Grant checks bind the retired child view to a second invocation. HCALL OOG preserves actual
terminal/precharge and Stage/Abort, never inventing a returned HCALL event.

Four unsafe-check ablations require safe → unsafe → restored for USER HCALL mode, cross-domain
control, Grant child-right upper bound and forbidden STAGE after effect denial. For Grant widening,
root legitimately imports RW object 101, lends READ to Worker, then Worker attempts RW back to root.
Only unsafe must publish the widened child through actual suspended-parent/Grant tables and show
object +1, return 0xbad00005, event, unchanged other objects/ownership and correct fees.
Seed-complete independent counterfactual verification is required; a model-only negative is insufficient.

SWAP and liquidation attacks require selected denial, guard-removed commit, mandatory-only commit,
reverse-binding denial and actual callback/parameter boundary traces from the same prior state.
A normal application trace cannot replace attack evidence. Observe repeated reads must prove one
physical-query cache and unchanged dirty/candidate sets. Freeze actual VM Observe/Chain duplicate
stage-abort test executables and replay them inside the moved batch. Five history/cache interventions,
including stale Grant/Slot reuse, OOG and duplicate submit, retain their separate obligations.

## Build and provenance

Build current Stable ABI V1 / Suite 7 sources into independent output directories. Freeze actual
source/layout and patch identities; compilation caches do not carry experiment PASS. Check that
Effect stage/abort emits accepted events only for accepted termination; a rejected ledger submit
retains staged diagnostics without a successful-return marker. Cross-page/overflow faults must
produce MemoryAccessFault. A same-domain callback can transfer an exclusive writable mapping, so
return must republish the parent projection even when its authority stamp is unchanged; restoration
failure terminates immediately.

## Family revocation and portable verification

The family supplement executes six real paired transactions, checking restored-page rights,
old-loan rejection stage, new-owner write→stage→commit and each side's fees. Four actual Kernel tests
cover suspended views, independent same-object authority, ownership roundtrip/Slot reuse and aggregate
projection versus a reference. Freeze their executables/logs and rerun them on offline verify.
This supplement does not change the original 399 denominator.

```bash
./experiments/run.sh --profile quick --case E04-FAMILY --run-id family-local all E04
./experiments/run.sh --profile quick --case E04-FAMILY --run-id family-local verify E04
```

Resume only reuses complete sealed/reverified groups. Judged FAIL is not retried into PASS; incomplete
attempts remain preserved. collect/verify/plot do not collect new transactions, though frozen native
checking executables may run. The complete batch contains a portable replay verifier; copy the entire
batch and run its replay/experiments/support/runner/control_closeout.py verify entry, not the original
checkout or an external result directory. Tamper checks reject fake PASS, smaller schedules, removed
events with recomputed hashes, altered Gas, truncated raw and source-patch drift.

Complete local PASS requires all six denominators, science matrix, applicable H0 and strict same-source
functional/full receipt. DEV_PASS is not strict PASS. Cross-experiment H6-S and long-term artifact
publication remain separate. Keep actual errors, unknown targets and frozen output bytes. Targets for
cached quick/full/moved verification are engineering budgets (300/3,600/600 seconds), not evidence that
a full run met them; compilation and strict acceptance are separately timed.
