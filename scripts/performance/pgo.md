# VM profile-guided optimization

## Panel training

This entry trains LLVM PGO for Host VM programs and verifies real transactions. Ordinary quick-perf,
VM builds and Host-only packaging enable PGO unless `--no-vm-pgo` is selected; profile admission and
use are defined in the [canonical PGO guide](README.md#vm-pgo-build). Panel preflight and
reference explicitly disable PGO, so first training needs no existing profile. Kernel/Guest, ABI,
authorization, Gas and interpreter semantics are unchanged by this experiment.

### Run

Use repository root, pinned tools, cached Cargo dependencies, prepared quick-perf Python and
llvm-profdata matching Rust LLVM's major version. Discovery tries `llvm-profdata-<major>`;
`--llvm-profdata FILE` selects an actual installed binary. CPU must be in the process affinity.
Use two HEAD selectors for the same current source; do not introduce another source revision.
Prepare the complete current candidate before collecting evidence.

```bash
python3 -B scripts/performance/pgo_panel.py prepare --reference HEAD --candidate HEAD \
  --memory-backend both --cpu 16 --output target/vm-pgo/panel
bash scripts/performance/build-panel-pgo.sh --output target/vm-pgo/panel
bash scripts/performance/test-panel-pgo.sh --output target/vm-pgo/panel
# Verify business receipts and reconstruct CSV/Markdown without new execution.
python3 -B scripts/performance/pgo_panel.py report --output target/vm-pgo/panel
# Optional PNG/SVG rendering needs Matplotlib.
MPLCONFIGDIR="$PWD/target/quick-perf-matplotlib" target/quick-perf-venv/bin/python -B \
  scripts/performance/plot-panel-pgo.py target/vm-pgo/panel
```

Choose a qualified local CPU, not an arbitrary example number. `run` combines prepare/build/test.
Without --output, new runs go under Shanghai-date `target/Txplane-perf-record/YYYY-MM-DD/`.
Never overwrite an existing output. Backends are software-mmu/host-mmu/both. `--preflight DIR`
reuses only revalidated raw quick-perf evidence matching source, CPU, backend and all 26 scenes.

Selectors resolve to fixed snapshots; uncommitted production compilation inputs reject. The script
neither switches branches nor commits. Host/VM dependency inputs must match the candidate.
Noncompilation document/script edits do not themselves become training inputs. Programs compile
at one absolute path and are separately frozen before timing; do not time mutable Cargo targets.

### Training and measurements

Both backends use release opt3, LTO=true, codegen-units=1, panic=unwind and their single-backend
features. An explicit Host target keeps PGO flags off build scripts. Optional target-cpu=native applies
to reference, instrumented and optimized builds; record CPU cfg and report CPU portability separately.

Default training has three rounds, new process and eight calls per scene. Self training uses all 26.
The five fixed training scenes are minimal, compute-10000, memory-4-sequential-read,
d1-separate-c8-b4 and market-swap-series-8; the remaining 21 are held out. Independently verify every
business result/state/Gas/instruction count; successful process exit is not an oracle.

Uninstrumented timing has three rounds per run, with panel warmup outside timing. Order is
ref-1 → pgo-1 → heldout-1 → heldout-2 → pgo-2 → ref-2, rotating scene starts and creating a fresh
process/ledger/Factory per sequence. The shared activity lock separates builds and sampling.
Hot TPS is `5e9 / (call8.service_end_ns - call4.service_start_ns)`; combine two runs' six rounds by
median. ref-1/ref-2 use the same binary to quantify drift. Failures remain; do not delete/retry-select.

This is exploratory engineering evidence, not saturated node throughput or p95/p99. Self-training is
not generalization; effects smaller than same-binary drift need cautious interpretation. The
[refined paired protocol](#weighted-paired-measurements) is separate and must not be pooled with this panel.
A report/build PASS establishes its checks, not a benefit in every scene.

### Outputs

`REPORT.md`/`comparison.json` summarize self, five-scene training,21 holdouts and drift.
Backend comparison/heldout/drift CSVs preserve each scene. `runs/` contains requests/receipts,
commands and CPU state; `training/` stores raw/merged profiles and identity. `builds/` records frozen
programs, logs/features/flags/checksums. `protocol.json` and `sources/` bind exact source/tool inputs.
Generated/intermediate data stay under target. Existing tests:

```sh
PYTHONPATH=scripts/tests python3 -B -m unittest test_pgo_panel
```

## Weighted paired measurements

The runner consumes a verified 26-scene [base panel](#panel-training), default
`target/vm-pgo/panel` or --base DIR. It preserves the base. Reference/candidate default to HEAD;
full selected snapshots, including documents, must match each other and that base. If source or
snapshot content changes, prepare a fresh base for the current candidate. Do not borrow another
Git revision or relabel an incompatible profile to bypass identity checks.

### Run

```bash
python3 -B scripts/performance/pgo_refine.py prepare --base target/vm-pgo/panel \
  --reference HEAD --candidate HEAD --blocks 12 --output target/vm-pgo/refine
bash scripts/performance/build-panel-pgo.sh --refine --output target/vm-pgo/refine
bash scripts/performance/test-panel-pgo.sh --refine --output target/vm-pgo/refine
python3 -B scripts/performance/pgo_refine.py report --output target/vm-pgo/refine
MPLCONFIGDIR="$PWD/target/quick-perf-matplotlib" target/quick-perf-venv/bin/python -B \
  scripts/performance/plot-pgo-refine.py target/vm-pgo/refine
```

Build/screen/measure/report can be separate actions. Use a new output, retain failures, obey shared
build/sampling coordination and do not select a different winning binary per scene.

### Variants and training

| Actual variant ID | Configuration | Interpretation |
| --- | --- | --- |
| reference / aa | generic, no PGO, same binary | Measurement drift |
| old-pgo | The matched base panel's PGO binary | Measurement-method control, not an older-source requirement |
| generic-balanced | generic, all 26 weighted scenes | Profile weights |
| native-only | native, no PGO | CPU code generation |
| native-balanced | native, all 26 resampled and weighted | CPU plus full training coverage |
| native-five | native, five-scene profile | Recipe control |
| generic-hot / native-hot | Five long sequences, resampled | Hot-path weights |

Balanced weights the same TRAIN_FIVE scenes 5 and the other scenes 1. Long training uses 128 calls
for four scenes and 32 model-supported market calls, merging with weight 4. First run the plain
reference, then instrumented training; check full business results and the base panel's first eight
calls. No empty loops, precomputed answers or changed measurement window: final sequences still
have eight calls and use calls 4–8's hot window.

Native profiles are freshly sampled, not generic profiles relabeled native. Record CPU cfg;
release opt3/LTO/codegen-units/panic/checks/Gas match the panel. CPU gains and portability limits
are separate from PGO effects and cannot simply be added as percentages.

### Screening and independent measurement

Eight fixed screening scenes cover minimal/Fib/compute, private permutation writes, imported sparse
writes, cross-domain calls and two Security scenes. The floor versus reference and base-PGO is −2%;
median changes choose generic/native candidates. Screening samples are excluded from final scores.

Final comparison has six arms: reference, aa, old-pgo, pure-pgo, native-only, optimized. Default 12
blocks use Williams ordering and rotating scenes; each sequence gets a new process/ledger/Factory.
Verify requests, business results, Gas/instructions/path/build identity. Report TPS medians, paired
median changes and 10,000-resample pointwise 95% bootstrap intervals. These are not family-wise
corrected significance or concurrent node throughput.

`diagnose` separately measures minimal A/A and CPU warmup outside timing; formal panel does not
use that warmup. `revalidate-balanced` is an explicit separate software-only rerun replacing the
candidate with balanced, preserving the prior report and writing final-balanced. It is not an
automatic repair, arbitrary retry or permission to merge rounds/pick per-scene winners.

REPORT/comparison JSON and CSV contain results; screen/selection.json preserves selection;
final stores raw formal sequences; builds/profiles/training bind identities. Use selected profiles
through the [canonical build guide](README.md#vm-pgo-build). Retain negative/unmeasured
benefits; no new measurement means no new performance claim. Existing tests:

```sh
PYTHONPATH=scripts/tests python3 -B -m unittest test_pgo_refine test_pgo_panel
```
