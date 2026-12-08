# Paper figure, table and macro pipeline

This is the maintained rendering implementation for per-experiment figures/tables/macros and optional
cross-experiment composites. It does not modify raw measurements or participate in Rust/Guest/Kernel
compilation identity. Rendering and scientific admission remain separate.

## Inputs and targets

Functional E01/E02 produce counts; E03 domain tradeoff, E04 security table, E06 cost attribution,
seven architecture groups, E08 consistency/crossover, E09 application/PGO, E10 scaling and R13 source
counts each consume their own registered input closure. See the [rendering entry](render_paper_figures.py) and the [publication manifest](../../publication/README.md) for exact
selected rounds, input files, outputs and digests. A single target cannot require another unrelated
group's raw. E08/E09 each have distinct internal studies.

All plot values, capacity rejection, crossover ranges, faster/slower labels and copy counts derive
from real input; do not hardcode benefits or clip negative/cross-zero confidence intervals.
Axes include full observations and intervals. Composites explicitly requested with --include-composites
reuse the same independent per-group renderer. R13 uses its current-source registered count input,
not a recounted historical timing batch.

## Figure and table lookup

Find the experiment title or panel topic in the table, then use its redraw target from the repository root in the [frozen plotting environment](../../publication/README.md#install-the-frozen-plotting-environment). For an overview by experiment, see the [result index](../../../README.md#find-a-paper-result).

The reference outputs below belong to the **December 8, 2026** batch. All E01–E10 inputs come from this campaign. The [input index](../../publication/e01-e10-fadbef80-20261208/paper-inputs.json) records the measurement identity; the [figure manifest](../../publication/e01-e10-fadbef80-20261208/paper/figures_manifest.json) records each input and output. Earlier datasets are no longer in the active tree.

```bash
batch=experiments/publication/e01-e10-fadbef80-20261208
target=E03
out=$(mktemp -d)
./experiments/run.sh reproduce --from-archived --dataset "$batch" --target "$target" --verify-reproducible --output "$out"
```

Choose `composites` for the three combined figures. Two identical renders establish determinism. To compare with the frozen output, use the filename in the row, for example `cmp "$out/figures/eval-e03-trust-groups.pdf" "$batch/paper/figures/eval-e03-trust-groups.pdf"` for E03.

| Artifact title or panel topic | Frozen output | Redraw target and calculation | What the supplied data lets you check |
| --- | --- | --- | --- |
| Closed trust-group external-call crossover | [eval-e03-trust-groups.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e03-trust-groups.pdf) | [`E03`](#artifact-e03) | Paired estimates and baseline p50. Grouping saves 32.0% with both calls inside and costs 11.7% with both outside. |
| Kernel cost breakdown by workload | [eval-e06-breakdown.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e06-breakdown.pdf) | [`E06`](#artifact-e06) | Diagnostic stage shares by workload. For the fan-out case, read the current frame share from the figure; residual time remains in the denominator. |
| Dirty-page-only residency reset | [eval-g1-dirty-pages.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g1-dirty-pages.pdf) | [`E07-G1`](#artifact-e07-g1) | Paired estimates. With one dirty business page on the store path, dirty-only reset saves 15.9% relative to full reset. |
| Zero-copy object handoff savings | [eval-g2-zero-copy.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g2-zero-copy.pdf) | [`E07-G2`](#artifact-e07-g2) | Paired estimates. Handoff saves 15.7% against copy in the primary case; full reads have their own comparison. |
| Security rule placement across state sizes, rounds and calls | [eval-g3-placement.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g3-placement.pdf) | [`E07-G3`](#artifact-e07-g3) | Placement medians. At 1 MiB, built-in takes 61.4 ms and Host takes 127.8 ms. Check capacity separately on the calls axis. |
| Concrete security rules (ratio to built-in) | [eval-g3-real.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g3-real.pdf) | [`E07-G3`](#artifact-e07-g3) | Scenario medians normalized to built-in. Read the current ratios and intervals in the registered concrete-rule rows. |
| Function placement across state sizes, rounds and calls | [eval-g4-placement.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g4-placement.pdf) | [`E07-G4`](#artifact-e07-g4) | Placement medians. At 1 MiB, built-in takes 58.6 ms and Host takes 149.6 ms. The point records also support a direct count of 48 committed and four capacity-rejected points across the study. |
| Coin service workloads across placements | [eval-g4-coin.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g4-coin.pdf) | [`E07-G4`](#artifact-e07-g4) | Committed Coin cases. Use the current Coin rows for absolute latency and paired comparisons. |
| Eager slot reclamation (reclaim vs. retain) | [eval-g5-slot-reclaim.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g5-slot-reclaim.pdf) | [`E07-G5`](#artifact-e07-g5) | Published job medians. At fan-out 64, reclaim takes 41.6 ms and retain takes 74.9 ms. |
| Cross-tx artifact cache ablation | [eval-g6-artifact-cache.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g6-artifact-cache.pdf) | [`E07-G6`](#artifact-e07-g6) | Recorded paired effect. Cache reuse reduces minimal-return latency by 9.3% relative to bypass; the original paired interval is retained. |
| Execution organization relative to per-frame, per-process and hybrid baselines | [eval-g7-org.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g7-org.pdf) | [`E07-G7`](#artifact-e07-g7) | Within-scene paired estimates. The transaction-level organization saves 4.6–6.5% across the plotted comparisons to the three reference modes. |
| Backend crossover by memory intensity, active working set and cross-domain calls | [eval-e08-crossover.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e08-crossover.pdf) | [`E08`](#artifact-e08-crossover) | Point estimates and intervals. On the memory-operations axis the Host/Software latency ratio goes from 1.91 to 0.56. An interval containing 1 leaves that point unresolved. |
| Application service time across memory backends | [eval-e09-apps.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e09-apps.pdf) | [`E09-APPS`](#artifact-e09-apps) | Service-time medians. Wallet takes 226.4 ms on Host and 231.5 ms on Software-MMU. |
| PGO speedup on held-out contracts | [eval-e09-pgo.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e09-pgo.pdf) | [`E09-PGO`](#artifact-e09-pgo) | Holdout speedups. The geometric mean of PGO off/on is 1.205× on Software and 1.244× on Host. |
| Parallel scaling, worker model and contention | [eval-e10-scaling.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-e10-scaling.pdf) | [`E10`](#artifact-e10) | Paired cell summaries. (a) Scaling from 1 to 32 cores. (b) Compare Host processes and threads at the same eight-core budget. (c) Use the current eight-core Software cells for the zero-to-full contention comparison. |
| Closed trust groups, zero-copy handoff, slot reclamation and dirty-page recovery | [eval-decoupling-2x2.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-decoupling-2x2.pdf) | [`composites`](#artifact-composite-decoupling-2x2) | (a) E03 grouping changes sign as calls leave the group. (b) G2 handoff saves copies. (c) G5 reclaim lowers fan-64 latency. (d) G1 dirty-only reset saves work on the store path. Read each against its own reference above. |
| Security and function placement sweeps | [eval-placement-g3-g4.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-placement-g3-g4.pdf) | [`composites`](#artifact-composite-placement-g3-g4) | Top row G3 security, bottom row G4 function. Columns (a) state bytes, (b) compute rounds, (c) normalized steps/calls. Compare placements within a row. The standalone G3/G4 rows above give the 1 MiB check. |
| Concrete security rules and Coin service workloads across placements | [eval-g3-g4-real.pdf](../../publication/e01-e10-fadbef80-20261208/paper/figures/eval-g3-g4-real.pdf) | [`composites`](#artifact-composite-g3-g4-real) | (a) G3 compares concrete security rules against built-in. (b) G4 compares Coin placements on the same service workload. Each panel reproduces its standalone comparison. |
| Closed-world security mediation and counterfactual ablation results | [table-e04-security.tex](../../publication/e01-e10-fadbef80-20261208/paper/derived/table-e04-security.tex) | [`E04`](#artifact-e04) | Across all families, the December 8 summary records coverage of 399 of 399 registered targets and counterexamples for four of four ablations. |
| Two complementary cost views on Software-MMU | [table-e06-cost-model.tex](../../publication/e01-e10-fadbef80-20261208/paper/derived/table-e06-cost-model.tex) | [`E06`](#artifact-e06) | Stage medians from separate builds. Quiet production minimal-return latency is 1.11 ms. Use the sparse replay independently for Kernel cost attribution. |

**Results reported as numbers.** The same command accepts `E01` (nine cases, 27 recorded samples), `E02` (99 cross-path pairs), `E05` (1,050 composition samples and 219 security checks), or `E08-CONSISTENCY` (six registered case groups). Each writes LaTeX macros under `derived/`. See the [frozen manifest](../../publication/e01-e10-fadbef80-20261208/paper/figures_manifest.json) for their filenames and inputs.

**Limits of a redraw.** The E02 gas differences can be recomputed from individual pairs, and G4 outcomes can be counted by point. Most latency rows start from archived medians, differences or intervals. Rendering them cannot independently reconstruct the original timing distribution or audit missing attempts. The current local native inventory has no verified anonymous download. [Check E02 and G4 with the Python standard library](../../publication/README.md#what-can-be-checked-from-the-export).

## Figure evidence by artifact

Look up the artifact key in the selected round’s `paper/figures_manifest.json` to find its exact input paths, output names and SHA-256 digests. The fields below describe the current registered input schemas. For a new batch, verify the schema, comparison baseline, units and eligibility before carrying a conclusion forward.

### Functional results and costs

| Artifact | Input fields | Calculation and units | Scope of the conclusion |
|---|---|---|---|
| <a id="artifact-e01"></a>`e01` | `design-verification.json` → `cases[].recorded_samples` | Count case rows and sum their recorded samples. | Functional and fault coverage of the registered H0 matrix. Sample counts alone do not establish that each case passed. |
| <a id="artifact-e02"></a>`e02` | `summary.json` → `retained_catalog`, `authorization_family`, `samples` | Sum the two families’ `cases`, `pairs_checked` and `replays_checked` separately. The receipt macro uses the batch sample total. | Registered authorization and replay cases only. Keep `full_c1_status` separate from these counts. |
| <a id="artifact-e03"></a>`e03` | `metrics.tsv` → baseline `wall_ns`/`p50` estimate. `paired-wall.tsv` → `delta_ns`, `ci95_low_ns`, `ci95_high_ns`. | The root routes 0, 1 or 2 of its two outgoing calls to X outside the A/B/C group (0%, 50%, 100%). For each setting, plot −100 × paired delta / baseline p50 for group and static variants. Interpolate the first group zero crossing between sampled points. | Warm calls without callbacks. The interpolated crossing is an estimate, and the static variant has different isolation semantics. |
| <a id="artifact-e04"></a>`e04` | `summary.json.gz` → case `covered`/`required` counts and counterfactual findings by mutation and seed. | Sum numerators and fixed denominators by family and check both totals. Count a fail-open mutation when it has a passing counterexample seed and no failing seed. | Coverage of registered targets. The current table uses the same campaign as the other experiments. Preserve the batch-specific denominator. |
| <a id="artifact-e05"></a>`e05` | `summary.json` → `cases.E05-COMP.samples`, `cases.E05-EVOL-SEC.checks` | Report composition samples and security checks as two separate counts. | Registered composition and evolution cases. No performance or arbitrary module-replacement claim follows from these counts. |
| <a id="artifact-e06"></a>`e06` | `kernel-costs.csv` → `ordinal`, `mechanism`, `sparse_exclusive_ns`, `paper-numbers.csv` → stage medians in ns, `operations.csv` → `operation`, `requests`, sparse kernel and host-call time. | For each plotted case, sum family costs at its last measured/sample ordinal, including residual, and plot within-workload % shares only (omitting diagnostic absolute ms from y-labels). Export quiet-production outer stage medians (`EvalESixQuietVmUs`, etc.) separately from sparse-diagnostic guest-kernel exclusive costs (`EvalESixDiagKernUs`, per-call costs). | Quiet outer medians and sparse-diagnostic kernel shares come from different builds and estimands; do not add or compare them directly. Keep residual time visible. The empty E06 lineage index records no separate scientific acceptance. |

### Architecture studies

| Artifact | Input fields | Calculation and units | Scope of the conclusion |
|---|---|---|---|
| <a id="artifact-e07-g1"></a>`e07-g1` | `costs.tsv` → `median_ns` for `full-off`, `comparisons.tsv` → `path`, `business_pages`, `delta_ns` and CI bounds. | Within each store/resident path and dirty-page count, plot −100 × paired delta / full-off median. Negate and reverse the interval endpoints. | Dirty-page reset ablation for the tested paths and page counts. Negative reductions mean higher latency. |
| <a id="artifact-e07-g2"></a>`e07-g2` | `paired.csv` → `size`, `calls`, `write_bytes`, `distinct_windows`, `baseline`, `target`, `saving_pct`, interval bounds and `confidence`, `paired.json` supplies full-read macros. | Select the matching workload and policy pair, plot its recorded saving and interval for handoff/copy, CoW/copy or handoff/CoW. | Keep primary, full-read and other window patterns separate. Use each row’s confidence level when interpreting the bars. |
| <a id="artifact-e07-g3"></a>`e07-g3` | `mixed-36-points.csv` and `real-seven-points.csv` → `placement`, `median_block_latency_ms`, capacity statuses and recorded R-axis sign-change brackets. | Vary bytes, rounds or calls one axis at a time. Compare block medians by placement, annotate the first rejected call count and the reported builtin/host crossover bracket. Group concrete rules by scenario. | Only measured rules, placements and axis ranges. A rejection marks a capacity boundary, an empty bracket supports no resolved crossover in the measured range. |
| <a id="artifact-e07-g4"></a>`e07-g4` | `sampling.csv` → `family`, `classification`, `placement`, `median_block_latency_ms`, `capacity.csv` → `N`, `paired-differences.csv` → comparison and CI in ms. | Plot committed synthetic and Coin cases separately. On the rounds axis, use signed builtin-minus-host paired intervals, if none resolve a sign, the renderer falls back to sampled median differences. | Treat a fallback sign change as descriptive. Capacity rejections are outside the successful latency series. |
| <a id="artifact-e07-g5"></a>`e07-g5` | `statistics.json` → `comparisons[].scene.slug`, `percent.estimate`, `percent.ci95`, `plan.json` jobs and matching `verification.json` → `median_ns`. | Plot reclaim versus retain as the negative of the recorded percentage change, reversing the CI endpoints. The fan-64 annotation uses the median of job medians per policy in ms. | Five registered fan-out/depth scenes. Read direction from the signed plot, the per-scene percentage macros store magnitudes. |
| <a id="artifact-e07-g6"></a>`e07-g6` | `result.json` → `paired_latency_reduction_percent`, `paired_bootstrap_95_percent_ci`, `scope`, `limitations` | Plot the recorded cache-reuse latency reduction relative to bypass and its paired bootstrap interval. | Minimal-return timing and the cache-clear oracle. Cache budget accounting does not measure process RSS. |
| <a id="artifact-e07-g7"></a>`e07-g7` | `latency.tsv` → `scene`, `mode`, `steady_block_median_ns`, `paired-differences.tsv` → `reference_minus_T_ns` and CI in ns. | For each scene and reference mode F, P or H, divide the paired difference and interval by that mode’s steady block median and multiply by 100. | Positive values favor T. The reported range spans the plotted scene–mode comparisons, it is not an overall average. |

### Backend, application and scaling studies

| Artifact | Input fields | Calculation and units | Scope of the conclusion |
|---|---|---|---|
| <a id="artifact-e08-consistency"></a>`e08-consistency` | `summary.json` → `cases`, `science_acceptance`, `science_scope` | Count the registered case groups for the consistency macro. Read acceptance separately from the batch record. | This count describes consistency coverage. Backend latency and crossover use separate inputs. |
| <a id="artifact-e08-crossover"></a>`e08-crossover` | `summary.csv` → `axis`, `x`, `ratio`, `ci95_low`, `ci95_high`, `software_ms`, `host_ms`, adjacent `summary.json` → `points` and eligibility, `environment.json` → cache slots. | For M (memory operations), P (active pages) and V (calls), plot the median of paired Host/Software latency ratios and pointwise intervals. Below 1 favors Host, above 1 favors Software. | Use the selected run’s CSV and adjacent receipt. The 11/24 crossover has no registered CSV. Report a crossing between measured points as a bracket, a CI containing 1 leaves that point unresolved. |
| <a id="artifact-e09-apps"></a>`e09-apps` | `application-coverage.tsv` → `case`, `software_service_ns`, `host_service_ns` | Select catalog cases with both measurements, convert median service ns to ms and compare within each case. Wallet reduction uses Software as the denominator. | Measured application service paths only. The two service columns cannot establish ledger throughput. |
| <a id="artifact-e09-pgo"></a>`e09-pgo` | `speedups.csv` → `backend`, `contract`, `speedup_off_over_on`, per-contract CI, `summary.json` → `aggregate[].geomean`, `ci95`. | Compare PGO off/on per holdout contract. Group by backend, using the recorded geometric mean and its interval for the backend summary. | Fixed holdout cohort. A ratio above 1 favors PGO, keep slowdowns and intervals crossing 1. |
| <a id="artifact-e10"></a>`e10` | `cells.csv` → `kind`, `workload`, `backend`, `model`, `cores`, `conflict_rate`, `tps` and CI, `comparisons.csv` → `cell`, `reference`, `speedup` and CI. | Plot TPS/1,000 by core count, 8-core threads-vs-processes worker-model diagnostic bars (using paired-block estimands from `comparisons.csv` for speedup annotations and macros), and 8-core hot-object contention separately. | Scaling covers minimal and object-update. Worker-model diagnostic and contention cover object-update at eight cores using the same PGO-enabled release build. |

### Composites and merged macros

| Artifact | Input fields | Calculation and units | Scope of the conclusion |
|---|---|---|---|
| <a id="artifact-composite-decoupling-2x2"></a>`composite-decoupling-2x2` | Fields in `e03`, `e07-g2`, `e07-g5`, `e07-g1`, the input manifest also includes the G6 paired effect for macros. | Render the four standalone panels in that order using their original baselines and intervals. | Each panel retains its own comparator. G6 supplies no fifth panel, and the four percentages have no pooled denominator. |
| <a id="artifact-composite-placement-g3-g4"></a>`composite-placement-g3-g4` | G3 mixed latency, capacity and crossover inputs, G4 sampling, capacity and paired-difference inputs. | Place G3 security and G4 functional placement sweeps in separate rows. Compare bytes, rounds and calls within each row. | Capacity and crossover annotations belong to their own workload and placement pair. |
| <a id="artifact-composite-g3-g4-real"></a>`composite-g3-g4-real` | G3 `real-seven-points.csv` → `scenario`, `placement`, G4 `sampling.csv` → Coin `point`, `placement`, `classification`, both use `median_block_latency_ms`. | Compare placements within each concrete rule or committed Coin workload, in adjacent panels. | These are distinct workload families. Adjacency supplies no paired G3-versus-G4 comparison. |
| <a id="artifact-eval-macros"></a>`eval-macros` | Per-target macro keys and values, composite macros and the union of their registered inputs in `figures_manifest.json`. | Merge named values into `derived/eval_numbers.tex`. Preserve each source macro’s unit, rounding and measurement version. | All merged experiment values come from this campaign. It supplies no independent estimate or additional samples. |

## Commands and environment

Run from the repository root with `TXPLANE_PLOT_PYTHON` set to the [final figure environment](../../publication/README.md#install-the-frozen-plotting-environment). The [checksum comparison](../../publication/README.md#redraw-and-check-the-result) tests whether the output matches the published files.
Choose fresh outputs and actual supplied datasets:

```bash
bash experiments/run.sh paper-figures E07-G2 --dataset experiments/publication/e01-e10-fadbef80-20261208 --output /tmp/txplane-paper-g2
```

```bash
./experiments/reproduce-paper.sh --from-archived --verify-reproducible

./experiments/reproduce-paper.sh --from-archived --include-composites --verify-reproducible

./experiments/run.sh paper-figures E07-G3 --g3-dir path/to/g3-report --output /tmp/paper-g3
./experiments/run.sh paper-figures E07-G2 --g2-dir path/to/g2-report --output /tmp/paper-g2
./experiments/run.sh paper-figures E08 --crossover-csv path/to/summary.csv --output /tmp/paper-e08
```

Standalone group outputs go to figures/ and derived/, including eval_numbers_<group>.tex.
The combined eval_numbers.tex uses the registered input inventory (137 distinct inputs for the
supplied current round, including eligibility receipts). All E01–E10 inputs share the recorded measurement source. Default/new R13 macros follow the registered current count boundary.
For E08 CSV rendering, preserve adjacent summary.json/environment.json so point/block/numeric and
formal_sampling_eligible checks can be made; CSV alone is visibly unverified, not an inferred PASS.

The supplied dataset's `paper/figures_manifest.json` records the current figures,
commands and input hashes. Use the per-group or combined entry points above.
Independent-process reproducibility checks output bytes, not raw authenticity,
anonymous network retrieval or a new measurement. Preserve failed/HOLD/unavailable
data and input identity.
