# Authorization across two native ledger layouts

**Can one authorization model account for the same operations under two different ledger layouts?** The December 8 run checked 152 cases and 456 samples. Across 99 paired observations the object path used 1,010 more gas than the binding path. For the registered pairs, both layouts agreed on root authority and final business state after success. On failure, each restored its own prior business state. [Authorization and accounting receipt](../publication/e01-e10-fadbef80-20261208/data/E02/data/e02/summary.json)

The current e02-equivalence-v5-grant-family-20261119 contract retains 86 native cases and 30
cross-layout pairs, plus three authorization-family pairs: 152 items. Quick executes each once;
full requires fresh, replay and history. All original rights, physical enforcement, mutation,
lifecycle, rollback and accounting checks remain mandatory.

## Comparison scope and type authority

The root input is either an existing contract binding or sender-provided by-value delivery. By-value
actually acquires ownership; the two layouts therefore do not have identical encoded transactions,
native prior state or import instruction paths. The experiment does not claim transaction/full,
arbitrary-budget terminal equality, equal total Gas or complete LINEAGE equivalence.

Each native layout independently checks authoritative ownership, binding, version, bytes, effects,
failures and fees. Cross-layout pairs begin with exactly one parentless domain-owner Grant, RW logical/
physical rights and key 1 before the first USER KCALL, reconstructed from actual Kernel tables.
All other controls are equal. life_child defines input type 61447; root imports it and defines its
own CREATE type 61448. Freeze actual deployment registration (root 0x80000000, child 0x80000001),
not unqualified local IDs. Root cannot directly write child-defined input merely because logical RW
was supplied; it calls the defining domain. Current CREATE length is eight bytes; the malformed
12-byte request case must actually observe rejection, not merely edit metadata.

## Independent outcomes, fees and family checks

Successful pairs that still hold the input execute the same final address delivery to 77 followed
by 31 zero bytes. Compare full business state, ownership/binding/version/data, object effects, returns,
events and terminal without deleting ownership material or subtracting version increments. A read
followed by delivery is not a pure readonly transaction. Failure pairs must exactly restore each
layout's own native prior state; those different absolute prior owners are not claimed equal.
Include the declared lifecycle and 16/4095/4097-byte boundaries. Declare scopes before running.

Gas uses TXPLANE_GAS_SCHEDULE_V1, budget 8,000,000 and price 1. Recompute each side's instruction,
HCALL and terminal fees exactly against gas_left, receipt and Gas object balance/version. No tolerance,
compensation or oracle-adjusted fees. Same-layout replay compares complete canonical actual Gas/Fee.
Different path costs and near-budget OOG remain visible; an unexpected failure at the fixed budget
is not an acceptable accounting difference.

family-release revokes the old loan after owner delivery, including its restored mapping.
family-successor transfers linearly to B, restores B under new-owner authority, writes 42 and delivers.
family-rejected-loan attempts a readonly CALL after delivery, requiring the exact rejection stage
and full business rollback. Independent same-object read authority is checked separately by the
control/security experiment. retained_catalog and authorization_family report original and added
obligations separately. Both groups passed in the December 8 run. The receipt lists the additional
obligations for the broader C1 claim under `c1_remaining_obligations`.

## Execute and recover

From repository root with the [pinned environment](../../scripts/README.md), sufficient
storage and 1–4 workers (default four). Set BATCH_ID before commands that select an existing batch:

```bash
./experiments/run.sh --profile full --dry-run all E02

./experiments/run.sh --profile full all E02

./experiments/run.sh --profile quick all E02

./experiments/run.sh --profile debug all E02 --case object.write-borrow

./experiments/run.sh --profile full verify E02 --batch-id "${BATCH_ID:?set batch ID}"

./experiments/run.sh --profile full --resume all E02 --batch-id "${BATCH_ID:?set batch ID}"
./experiments/run.sh --profile full --skip-existing all E02 --batch-id "${BATCH_ID:?set batch ID}"

./experiments/run.sh --profile full --overwrite --jobs 1 all E02
```

Resume runs only missing frozen items, adding oracle checks to complete raw. A judged semantic FAIL
is not retried into PASS. skip-existing rechecks complete originals; overwrite allocates a new batch.
Exit 0 means all selected obligations pass, 1 is an oracle counterexample, 2 is infrastructure or
missing evidence. Expected rejection is judged by the oracle; crashes/timeouts/absent output are not
valid counterexamples. A local family selection is not complete-group coverage.

## Evidence and tests

Each results/E02/<profile>/batches/<batch> preserves source identity/patch, frozen inputs/matrix,
matching local artifacts/tools/logs, actual deployment receipts, per-case/condition raw, append-only
checksummed records, tables and offline verification. The build cache stores compiled material only,
not runtime state or PASS. Actual generated manifests/templates/configuration participate in input
identity. Frozen source/input edits must reject; later workspace edits do not alter the recorded result.
Use the batch's frozen verifier after moving the complete batch; no another batch/cache dependency
may be assumed. Preserve incomplete attempts and original failures.

```bash
python3 -B -m unittest discover -s experiments/e02-authorization/tests -v
python3 -B experiments/e02-authorization/tests/check_execution.py
```

The first command is model/gate negative testing, not real attack evidence. check_execution is an
expensive real full parallel/serial, interruption/resume and portable-reverification check; its actual
result must be recorded separately. The result summary keeps v2_status, equivalence_scope,
accounting_status, strict_transaction_status, family and C1 coverage distinct. No old result is
relabeled by translating this maintenance page.
