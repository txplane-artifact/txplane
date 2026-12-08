# Functional execution and typed termination

**Can a transaction terminate or fail without partially committing its business effects?** The bounded H0 check exercises nine terminal and recovery classes. The December 8 oracle passed all nine (27 samples). It checks the subsequent successful call as well as the failing one. [Per-case outcomes](../publication/e01-e10-fadbef80-20261208/data/E01/data/e01/design-verification.json)

This is the H0 gate-only experiment. It uses the real transaction-driver, ordinary deployment and
TransactionRunner with an independent oracle, not a driver-generated PASS. Prepare pinned Python,
Rust/LLVM/RV32 tools and offline inputs; [reuse rules](../CURRENT-PROTOCOL.md)
check actual compilation dependencies, not unrelated document identity.

## Run and reverify

From repository root:

```bash
./experiments/run.sh --profile quick --dry-run all E01
./experiments/run.sh --profile quick all E01
./experiments/run.sh --profile full all E01
./experiments/run.sh --profile quick verify E01 --batch-id "${BATCH_ID:?set batch ID}"
```

`run` alone executes; `all` also verifies. New full uses finite-matrix-v1: nine classes, three seeds,
once per class/seed = 27 semantic samples, no performance warmup. Quick does not substitute for full.
The [source lock](../manifests/design-source.json), plan, workload and oracle are frozen per batch.
Successful build/cache lookup cannot substitute for new-sample execution or the native oracle.

## Independent checks

[plan.json](config/plan.json) fixes terminals, prior state, budget and injection points.
The [workload](../workloads/w-transaction-v2/guest.rs) exercises root/cross-domain call, object write,
event and controlled failure. [oracle.py](oracle.py) independently checks body, events, instruction/
HCALL fees, failure material and reset. In SUCCESS the initial byte is 7, root writes 17, child writes
34 and only 34 commits. Other variants change only their declared operation/fault/budget.
Business failures commit no partial objects/events; OOG cannot manufacture a successful effect HCALL
or failure material. Trusted faults cannot be normalized into ordinary USER errors.

Each terminal variant is followed by success in the same factory, then replay from the same ledger
prior state in a fresh factory. RESET aggregates those actual observations. Logical service exhaustion
is not Host physical-memory exhaustion. design-verification.json and requirements.tsv distinguish
semantic failure, missing evidence and infrastructure error.

Private readonly watch areas carry txplane-private-watch-v2 layout metadata, not authorization or
new shared wire. Actual dispatch_tx_effect_seal and stamp_authority_to_metadata_page symbol ranges
must match the executing Kernel. Success requires CHECK → successful continuation → unique successful
STAGE → cleanup → atomic commit. Compare complete write Grant/Frame lists for replay determinism;
this does not prove complete authorization lineage or C1/C2.

## Portable evidence

Prepare preserves source-content identity/patch, inputs, fixed protocol, artifacts and build logs
without copying an entire repository/toolchain. Generated results never overwrite working Kernel
or contract output. A cached build must remain independently verifiable after another batch is removed.
For a moved batch, copy its nine case directories and batches/<batch-id> under the same profile layout.
Set profile_dir to that copied profile, batch_id to its actual ID and runner_dir to a case's
config/inputs/experiments/support/runner, then run the frozen verifier:

```bash
python3 -B "$runner_dir/real_batch.py" "$profile_dir/batches/$batch_id"
```

Verify a writable copy; frozen originals stay unchanged. Current input identity, actual raw and declared
H0 scope determine the result, not an existing ready label. [Current protocol](../CURRENT-PROTOCOL.md).
