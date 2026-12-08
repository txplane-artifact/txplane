# Application fit and held-out VM PGO

**What fits the execution model, and does training on other workloads help?** On December 8 the [application table](../publication/e01-e10-fadbef80-20261208/data/E09/data/e09_apps/application-coverage.tsv) covers 28 functional items and 27 timed service operations. The [holdout summary](../publication/e01-e10-fadbef80-20261208/data/E09/data/e09_pgo/summary.json) records 22 existing or unconfirmed holdouts. The selection demonstrates these registered state transitions and input sizes; it does not estimate performance for a population of deployed applications.

The [workload register](workload-sources.tsv) connects each TxPlane implementation to its case and independent input vector. For example, the [bridge](cases/bridge/case.toml) uses two initial objects, one witness and a local two-domain model. The [liquidity pool](cases/clmm/case.toml) uses four initial objects, two preset price ranges and one-way swaps. The [smart wallet](cases/smart_wallet/case.toml) uses one initial wallet object and three active keys drawn from four test keys. Inspect each vector for state and operation counts. The [training plan](studies/pgo-holdout.toml) freezes foundation workloads and tuning exclusions before looking at holdout timings. Distinguish exclusion from training from evidence that a workload first appeared after the freeze.

| Study | Inputs and question | Outputs |
| --- | --- | --- |
| E09-APP-FIT | Actual deployed stateful transactions, events, fees, reject/recovery and explicit business simplifications | application-coverage TSV/JSON; 28 functional items and 27 service operations separately |
| E09-PGO-HOLDOUT | Host executors trained on preregistered base workloads; compare off/on for contracts excluded from training/tuning within each MMU backend | Frozen executors/cohort/raw, summary, signed per-contract/geomean intervals and equal-category aggregation |

[Case index](experiment.toml), [expected inputs](expected), [application plan](studies/app-fit.toml)
and [holdout plan](studies/pgo-holdout.toml) own actual semantics. COIN-SPLIT-MERGE is functional-only;
ordinary A/A service timing defaults to six cases; the complete service panel selects E09-APP-FIT.
Current data collection and archived redraw are separate:

```sh
./experiments/run.sh reproduce --full --target E09
./experiments/run.sh reproduce --from-archived --target E09
```

## Freeze, calibrate and collect

Run from repository root with [pinned tools/Python](../../scripts/README.md), prepared
Cargo dependencies, Matplotlib and an idle allowed physical CPU. llvm-profdata must match Host
rustc's LLVM major; --llvm-profdata selects its exact path. Use new batch/output identities:

```bash
PY="${TXPLANE_EXPERIMENT_PYTHON:-$PWD/experiments/.venv/bin/python}"
export TXPLANE_EXPERIMENT_PYTHON="$PY" TXPLANE_CONFIG_PYTHON="${TXPLANE_CONFIG_PYTHON:-$PY}"
: "${CPU:?set the allowed idle physical CPU}"
R="$PWD/target/e09-study-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$R"

./experiments/run.sh timing E09 --study E09-APP-FIT --cpu "$CPU" --output "$R/app-fit"

PLAN=experiments/e09-application/studies/pgo-holdout.toml
"$PY" -c 'import sys; from pathlib import Path; sys.path.insert(0, "experiments/support/runner"); from e09_cases import toml; print(*toml(Path(sys.argv[1]))["training"]["cases"], sep="\n")' "$PLAN" > "$R/training-ids.txt"
mapfile -t IDS < "$R/training-ids.txt"
SELECT=()
for id in "${IDS[@]}"; do SELECT+=(--case "$id"); done
"$PY" -B scripts/quick-perf.py --no-vm-pgo --memory-backend both --cpu "$CPU" \
  "${SELECT[@]}" --repetitions 1 --output "$R/training-inputs"
./experiments/run.sh timing E09 --study E09-PGO-HOLDOUT --freeze-executor \
  --training-plan "$PLAN" --training-inputs "$R/training-inputs" --cpu "$CPU" --output "$R/executors"

./experiments/run.sh timing E09 --study E09-PGO-HOLDOUT --executors "$R/executors" \
  --calibration-only --cpu "$CPU" --blocks 6 --output "$R/aa-pilot"

./experiments/run.sh timing E09 --study E09-PGO-HOLDOUT --executors "$R/executors" \
  --cpu "$CPU" --blocks 12 --warmups 2 --calibration-blocks 2 --output "$R/holdout"
./experiments/run.sh timing E09 --report "$R/holdout" --output "$R/recomputed"
```

Freeze training members/rounds/integer weights before viewing held-out effects. Calibration uses
independent identical off processes and the same service window, fixing formal repeats before
comparison. Twelve blocks above is an example chosen within the declared protocol. A smoke run
explicitly marks smoke and omits statistical intervals; it does not qualify formal sampling.

## Holdout identity and statistics

--cohort selects preregistered cases/tuning exclusions; record actual first-observed timestamps where
needed. An existing frozen case can test untrained input; only a genuinely new implementation/input
fingerprint first introduced and first observed after sealing is post-freeze new. Dynamically loaded
Guest additions may share an executor. Execution-affecting Host/runtime/Kernel changes require a
separately frozen executor, not inherited benefit labels.

Use balanced randomized independent-process order. Each pair shares Guest, prior state, complete
transaction sequence, CPU and quiet run_next window. Independent functional code verifies business
first; each production process checks against it. The main metric is total service time of predeclared
successful operations; rejected/recovery transactions remain raw and separately timed. Speedup is
off/on. Pair-bootstrap independent blocks for pointwise 95% intervals on the fixed list; multiple named
significance claims need separately preregistered multiplicity control. Preserve regressions/outliers/
failures; no automatic selective retry.

Register real service operations, business/category/simplifications, family/aliases and positive input
weights. Distinguish registered applications, some inputs accepted and all inputs accepted. Record
training/tuning/source-related or missing-timing exclusions. All inputs of one contract belong to one
batch. Combining batches requires matching executor, host, Kernel executable content/layout, backend
and sampling; retain complete per-ELF hashes and batch-specific pairing. Duplicate contracts reject.

## Production window and probe evidence

Production release opt-level3/LTO/codegen1 uses one MMU backend and no workload/Host-cost observers;
Kernel is likewise uninstrumented. Software uses quiet reference; Host bounded segments. Validate
actual backend and zero fallback. Any timing-process stdout/stderr rejects the sample. Affinity,
cooperative lock and SMT/frequency/load snapshots do not prove whole-machine isolation.

run_next includes input validation, VM, effects, memory commit, fees and cleanup. Transaction encoding/
submit, genesis/deploy, state evidence, JSON and oracle are outside. A process starts one fresh ledger
and executes the complete continuous sequence without state restore or Host substitution. Service
inverse latency is not RPC/consensus/durable-chain throughput. A/A intervals have no automatic
multiple-comparison correction. Business-specific bridge/signature/nonce/confirmation and counter
negative/recovery requirements stay in the registered independent vectors, not inferred from build.

Off/count/trace functional evidence compares complete transaction/state/event/Gas/Fee. Missing counts
stay empty. Production timing is matched to verified functional results without fabricating trace.
Derived operations.tsv separates first/steady/read/negative/recovery, windows.tsv gives actual counts/
windows, probe-overhead is diagnostic, engineering.json uses sum(commits)/sum(steady seconds) and
lineage binds raw/checker/generator/output digests. Never average per-round TPS or mix trace/rejected/
readonly rows into steady business TPS.

## Portable archive checking

After actual successful verification, archive matching runs into a new directory:

```sh
python3 -B experiments/support/runner/evidence_archive.py \
  --run experiments/results/E09/quick/payment-local-E09-TRANSFER \
  --output target/application-archive
python3 -B target/application-archive/tools/evidence_archive.py \
  --replay target/application-archive
```

Copy frozen inputs, raw, required artifacts and independent oracle. Replay each run in a fresh Python
process, compare original verification and regenerate derived tables without overwriting raw.
archive.json seals files and replay.json records this attempt's success/failure. Mutation rejects.
Python-only archive replay does not prove a clean native rebuild, new sampling or complete artifact
release. Preserve training counts/commands/merged profiles and off/on binaries with executor/cohort;
a reference link is not a portable artifact until its actual target is included.
