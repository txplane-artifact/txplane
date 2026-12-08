# E06 collection, diagnostics and archive operations

Start with the [E06 overview](README.md) for the research question, measurement policy and
admission rules. Commands below run from the repository root after
[environment preparation](../../scripts/README.md). Select the scope you need;
representative collection, STAGES campaigns and diagnostic replays have separate acceptance rules.

| Task | Procedure |
| --- | --- |
| Collect the representative sequences | [Representative collection](#representative-collection) |
| Inspect a single STAGES cell | [Build, prepare, sample and reverify](#build-prepare-sample-and-reverify-one-cell) |
| Run a declared STAGES campaign | [Freeze and execute](#freeze-and-execute-a-complete-declared-campaign) |
| Check exported evidence | [Archive and portable verify](#archive-and-portable-verify) |
| Inspect individual transaction execution | [Transaction profiling](#guide-docs-transaction-profiling) |
| Interpret timing and counters | [Measurement layers](#guide-experiments-e06-cost-breakdown-measurement) |

## Commands and new-output requirements

Use the pinned Linux/taskset environment and fresh directories/IDs. Build time is separate from
sampling. The following are specific scopes, not a requirement to run every workload for prose changes.
Empty JSON entries below illustrate structure only and are not executable complete campaigns.
Current full representative collection and older bounded STAGES tooling have distinct native gates.


## Representative collection

```sh
./experiments/run.sh all E06 --profile quick --run-id r07-stages-NEW-ID \
  --r07-resource-owner OWNER.json
```

## Build, prepare, sample and reverify one cell

```sh
python3 -B experiments/support/runner/t6_build.py build --workload sensitive \
  --profile quick --directory target/e06-build-UNIQUE
./experiments/run.sh --profile quick prepare E06 --case E06-STAGES \
  --stage-build target/e06-build-UNIQUE --stage-cell minimal
./experiments/run.sh --profile quick run E06 --case E06-STAGES \
  --stage-build target/e06-build-UNIQUE --stage-cell minimal --run-id e06-quick-UNIQUE
./experiments/run.sh --profile quick verify E06 --case E06-STAGES --run-id e06-quick-UNIQUE
./experiments/run.sh --profile quick plot E06 --case E06-STAGES --run-id e06-quick-UNIQUE
```

## Aggregate applicable independent runs

```sh
python3 -B experiments/support/runner/e06_acceptance.py accept \
  --run experiments/results/E06/perf/RUN-A \
  --run experiments/results/E06/perf/RUN-B \
  --output target/e06-archive/multi-run
```

## Freeze and execute a complete declared campaign

```json
{
  "schema": "txplane.e06-campaign-spec.v1",
  "entries": [
    {"build": "target/e06-build-UNIQUE", "cells": ["updates-1"], "comparison": "reference-aa"},
    {"build": "target/e06-build-UNIQUE", "cells": ["updates-1"], "comparison": "direct-copy"}
  ]
}
```

```sh
python3 -B experiments/support/runner/e06_campaign.py prepare \
  --spec /path/to/e06-spec.json --output target/e06-campaign-UNIQUE.json
python3 -B experiments/support/runner/e06_campaign.py execute \
  --campaign target/e06-campaign-UNIQUE.json --output target/e06-campaign-run-UNIQUE
python3 -B experiments/support/runner/e06_campaign.py archive \
  --campaign target/e06-campaign-run-UNIQUE --output target/e06-campaign-archive-UNIQUE
```

## Engineering scope and explicit acceptance selection

```json
{
  "schema": "txplane.e06-campaign-spec.v2",
  "admission_level": "engineering",
  "entries": []
}
```

```sh
./experiments/run.sh --profile perf accept E06 --case E06-STAGES \
  --run-id RUN-A --additional-run-id RUN-B \
  --e06-campaign target/e06-campaign-UNIQUE.json \
  --e06-admission-level engineering --e06-archive target/e06-archive-UNIQUE
```

## Calibrate one complete cell/comparison

```sh
python3 -B experiments/support/runner/e06_budget_calibration.py \
  --build target/e06-new-build-UNIQUE --cell early-1-reject \
  --comparison cold-rebuild --output target/e06-cold-budget-UNIQUE
```

## Cold rebuild diagnostic

```sh
./experiments/run.sh --profile quick run E06 --case E06-STAGES \
  --stage-build target/e06-build-UNIQUE --stage-comparison cold-rebuild \
  --stage-cell minimal --stage-cell late-4-reject --stage-cell depth-4-oog \
  --run-id e06-cold-quick-UNIQUE
```

## Matched readonly domain diagnostic

```sh
python3 -B experiments/support/runner/t6_build.py build --workload t6 \
  --profile quick --directory target/e06-domain-build-UNIQUE
./experiments/run.sh --profile quick run E06 --case E06-STAGES \
  --stage-build target/e06-domain-build-UNIQUE --stage-cell d2-partial-c1-b4 \
  --run-id e06-domain-quick-UNIQUE
```

## Archive and portable verify

```sh
python3 -B experiments/support/runner/e06_acceptance.py accept \
  --run experiments/results/E06/perf/NEW-RUN \
  --output target/e06-archive/NEW-RUN
python3 -B experiments/support/runner/e06_acceptance.py verify \
  --archive target/e06-archive/NEW-RUN
./experiments/run.sh --profile perf accept E06 --case E06-STAGES \
  --run-id NEW-RUN --e06-archive target/e06-archive/NEW-RUN
./experiments/run.sh --profile perf accept E06 --case E06-STAGES \
  --run-id RUN-A --additional-run-id RUN-B --e06-archive target/e06-archive/multi-run
```

## Developer checks

```sh
python3 -B -m unittest discover -s experiments/support/runner/tests
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p txplane-chain --features workload-measurement \
  --lib workloads::cost_measurement::tests
```

## Fine instruction-body/Host-service diagnostic

```sh
python3 -B experiments/support/runner/t6_build.py build --workload scale \
  --profile quick --directory target/e06-fine-native-build-NEW
./experiments/run.sh --profile quick run E06 --case E06-STAGES \
  --stage-build target/e06-fine-native-build-NEW \
  --stage-cell function-b64-c1 --stage-cell function-b1024-c4 \
  --stage-cell callback-edges-4 --run-id e06-fine-native-NEW
```

## Real transport integration

`TXPLANE_STRICT_SOURCE=0` records development evidence. The transport test includes
`workload-measurement` in the feature list so the build wrapper prepares the diagnostic VM configuration.

```sh
mkdir -p target
foundation_results=$(mktemp -d "$PWD/target/foundation-e06.XXXXXX")
TXPLANE_STRICT_SOURCE=0 TXPLANE_FOUNDATION_RESULTS="$foundation_results" \
  bash vm/scripts/e2e-txplane-foundation.sh && \
TXPLANE_STRICT_SOURCE=0 \
TXPLANE_FOUNDATION_ARTIFACT_MANIFEST="$foundation_results/artifact-manifest.json" \
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p txplane-chain --features foundation-e2e,e06-transport,workload-measurement \
  --test e06_transport_e2e -- --nocapture
```

## Inspect sensitive sampling counts

```sh
python3 -B experiments/support/runner/t6_build.py build --workload sensitive \
  --profile e06-formal --directory target/e06-sampling-build-NEW
python3 -B experiments/support/runner/e06_campaign.py sampling \
  --build target/e06-sampling-build-NEW \
  --selection experiments/e06-cost-breakdown/config/sensitive-sampling-selection.json \
  --output target/e06-sampling-preview-NEW.json
```

## IPC diagnostic pair

```sh
python3 -B experiments/support/runner/t6_build.py build --workload sensitive \
  --profile e06-ipc-quick --directory target/e06-ipc-build-NEW
python3 -B experiments/support/runner/stage_experiment.py run \
  --build target/e06-ipc-build-NEW --output target/e06-ipc-run-NEW \
  --comparison ipc-copy --cell ipc-commit --cell ipc-read-reject \
  --cell ipc-write-reject --cell ipc-oog --cell ipc-entry-reject
```

## Process-wall loop diagnostic

Five warmups and seven process pairs on a qualified CPU are descriptive-only, including process
startup/output/wait. The 60-second debug budget is not enlarged to obtain PASS; actual paired
artifacts are required. `support/runner/loop_measure_oracle.py` independently reads all 24 attempts,
CSV and logs, binds the same-artifact/workload E08 diagnostic and reruns its semantic oracle.
It checks order, warmups, CPU declaration, commands, exit status and nontiming resources. Report all
seven pairs, median, MAD and paired percentages; process wall and summed receipt latency are separate.
These diagnostics do not establish performance admission, tail latency or complete OPT-003.

```sh
bash experiments/run.sh --profile debug all E06 --case E06-LOOP-COST \
  --loop-workload reentry-32 \
  --loop-artifacts /path/to/paired/artifact-inputs.json
```

## Bounded persistent lifecycle

CPU0 and resource limits are examples to qualify/freeze for the actual machine. --stages enables diagnostics, not uninstrumented performance.

```sh
python3 -B experiments/support/runner/t6_build.py build \
  --workload lifecycle --profile quick --directory target/long-run-build-NEW
python3 -B experiments/support/runner/long_run.py prepare \
  --build target/long-run-build-NEW --output target/long-run-plan-NEW \
  --workload persistent-update --max-transactions 1000000 --max-duration-ms 3600000 \
  --max-rss-kib 1048576 --max-output-bytes 4294967296 --max-history-ids 1000001 \
  --segment-transactions 64 --cpu 0 --supervisor-grace-seconds 300 --stages
python3 -B experiments/support/runner/long_run.py run \
  --plan target/long-run-plan-NEW --output target/long-run-result-NEW
python3 -B experiments/support/runner/long_run.py verify \
  --plan target/long-run-plan-NEW --output target/long-run-result-NEW
```

## Policy and governance workload

```sh
python3 -B experiments/support/runner/t6_build.py build \
  --workload normal --profile perf --directory target/auth-build-NEW
python3 -B experiments/support/runner/authorization_workloads.py prepare \
  --build target/auth-build-NEW --profile quick --output target/auth-plan-NEW
python3 -B target/auth-plan-NEW/tools/authorization_workloads.py run \
  --plan target/auth-plan-NEW --output target/auth-run-NEW
python3 -B target/auth-plan-NEW/tools/authorization_workloads.py report \
  --plan target/auth-plan-NEW --output target/auth-run-NEW
```

<a id="guide-docs-transaction-profiling"></a>


## Transaction profiling

`txplane-explain` records actual transaction execution and VM/Kernel/Host transitions as JSONL.
Use the current locked environment and build a separate diagnostic driver from the distributed source.

```sh
python3 -B scripts/txplane-build.py run cargo build --release --locked \
  -p txplane-chain --no-default-features \
  --features software-mmu-only,transaction-breakdown --bin txplane-explain
python3 -B scripts/diagnostics/txplane-breakdown.py --help
```

Pass the normal runner's BPA/entry inputs or a complete workload sequence after the collector's `--`.
For stateful calls, retain setup, deployment and earlier transactions. A selected transaction filter
must not skip prerequisite execution. To select the Host backend, use the matching host-only build
and recipe; never infer the backend from an unrelated environment preference or silently fall back.

`--detail gates` records traps, installed contexts and synchronous Host boundaries. Function detail
uses an unstripped symbol ELF whose loadable bytes, entry and layout match the executed Kernel.
Frame identities come from authoritative runtime bindings and final FrameHistory, not a guessed Slot
number. A reused Slot can belong to different Frames. Missing runtime history remains explicit.
Use ordinal selection when business transaction IDs repeat.

The viewer supports selected transactions, Frames, stages and operations, plus CSV and Perfetto export.
Text and trace export use the Python standard library; figures require Matplotlib. Exclusive function
rows subtract direct children; the VM track and Host `vm.run_to_exit` track describe the same window
and must not be added. Nested cross-domain round trips overlap. Module registration does not prove
module execution; actual loaded addresses and transitions identify executed bodies.

Collection uses a Host monotonic clock and introduces classification/clock/readout overhead. Symbols,
encoded input and driver identities belong in the receipt. Report production latency from a separate
matching uninstrumented run and explain its composition with the diagnostic. A surrounding `run_next`
window can include record encoding that the profiler's own service clock excludes. For calibrated
Kernel stages, residual intervals and paper tables, see [E06 measurement](#guide-experiments-e06-cost-breakdown-measurement).

<a id="guide-experiments-e06-cost-breakdown-measurement"></a>

## Transaction timing and mechanism evidence

Use the current [E06 entry](README.md) and [transaction profiler](#guide-docs-transaction-profiling).
Report production service/VM latency independently from sparse and per-PC diagnostic replays.
The same artifacts, inputs, object results, events, Gas and guest work must match before comparing them.
A diagnostic's elapsed time is not a scaled estimate of production latency.

## Record the production and diagnostic layers

Production sampling uses independent process blocks, with workload order rotated as registered.
Preserve deployment, cold, warmup, measurement, failure and recovery roles and all original ordinals.
The registered E06 representative set has seven sequences: minimal, D1-eight, G4 split-use-merge,
G5-n64, G6 reuse/bypass and G3 mixed. Freeze block count and selected ordinals before looking at results.
Do not expand p99 sampling or all E07 points merely to make this bounded diagnostic complete.

Sparse replays locate actual call/return/trap/context edges in the matching ELF and maintain a stage
stack per actual Frame. Synchronous Host services are nested; shared helpers inherit the active work.
Independent per-PC replay verifies module execution and workload/frame equivalence. Unknown, overflowed
or ambiguous regions remain residual or unavailable rather than receiving guessed mechanism labels.
The symbol ELF must match loadable segments, entry and layout of the executed Kernel.

```sh
bash experiments/run.sh explain E06 --help
python3 -B scripts/e06/txplane-e06.py --help
```

Use `profile` for new collection and `replay` for a selected ordinal, Frame or phase. `case` pairs the
registered production, sparse and fine drivers; `paper-run`, `paper-collect` and `paper-plot` collect,
recompute and render the independent evidence layers. All paths must identify actual prepared inputs.

## Unclassified intervals

`transactions.csv` records `sparse_unclassified_ns` and `sparse_kernel_ns`. Their ratio describes that
diagnostic's remaining coverage gap. `unclassified-intervals.csv` lists exact endpoints, Frame, request,
adjacent stages and real control edges; interval durations must sum to the remaining amount. Compare
coverage before/after boundary classification on the same trace. Do not infer an algorithm's measured
cost solely from naming an enclosing request wrapper. Coin wrapper split and remaining work must
sum to its original exclusive interval. Rows with no VM execution retain empty fields.

## Paired domain calls and Coin payments

`panel --suite domain-payment` uses D1/D2 real requests and the payment workload. Keep Host, Kernel,
backend, CPU, ABI and workload bytes matched. Any guest variants must be explicitly built from the
current source and identified by content; this guide does not request another Git revision. Preserve
the continuous transaction window and independent balance, fee, effect and recovery oracle. A panel
TPS is successful commits divided by its measured continuous window, not an average inverse latency.
Use `panel show` for actual transaction ordinals; deployment and business invokes are distinct.

## Calibration and reporting

Only separately calibrated mechanisms may be reported as production estimates. The registered local
calibration compares stock/production, sparse-disabled, parent-window, single-mechanism and combined
variants on identical work. Whole-transaction equivalence intervals must fit ±5%; individual and
combined mechanism disturbances, normalized to the corresponding Kernel CALL/RETURN window, must fit
±2%. Freeze applicable blocks and checks in the plan; do not enlarge tolerances after measurement.

For sparse breakdowns, Guest + Kernel + Host gate must equal sparse VM, and exclusive mechanism leaves
must cover sparse Kernel. Module PC attribution must agree with the independent replay. Main-figure
representatives require unclassified/sparse-Kernel below 5%; otherwise show an engineering diagram and
retain the gap in supplementary output. Service, VM and Kernel are nested denominators, not additive.
Publish production blocks, numeric tables, per-transaction costs and plot manifests with their actual
input hashes. [Coverage limitations](README.md#measurement-policy-and-evidence-limits) do not disappear when a
single fixture passes. No throughput or release-readiness claim follows from a rendered mechanism graph.
