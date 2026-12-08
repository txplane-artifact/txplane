# Experiments and paper reproduction

This directory contains the workloads, drivers and results for the paper’s E01–E10 experiments. The [December 8 publication](publication/README.md) is the single supplied dataset. Start there to inspect a measurement or redraw a figure. To repeat a measurement on your own hardware, choose an experiment below and follow the [collection protocol](CURRENT-PROTOCOL.md).

| Where to look | What you will find |
| --- | --- |
| [Publication guide](publication/README.md) | In the dated batch, `data/` and `tables/` hold plot inputs. `paper/figures/` holds PDFs and PNGs, and `paper/derived/` holds LaTeX tables and numeric macros. The complete batch also carries selected native receipts. |
| [E01–E10 index](#directory-and-claim-index) | Each study describes its workload, comparisons and acceptance criteria. E07 has seven groups. E10 lives in [`parallel/`](parallel/README.md). |
| [Plotting code](support/plot/README.md) and [workloads](workloads/README.md) | The renderer reads archived inputs. The native drivers collect fresh samples. Their output goes to the directory selected with `--output`; the examples below use `experiments/results/` for local runs. |

### Where the published results ran

| Task | Environment |
| --- | --- |
| Original native measurements, December 7–8 | Linux/x86-64 on a 32-core AMD EPYC 7502 with 256 GiB installed RAM. The E09 receipt records Linux `5.15.0-47-generic`; the E02 host compiler receipt records Rust `1.96.1` and LLVM `22.1.2`. The studies select Software-MMU or Host-MMU according to their protocol. See the [campaign timing](#full-campaign-timing-reference) and [batch inventory](publication/README.md#dataset-handoff). |
| Redraw from archived data | No RV32 compilation or dedicated measurement host is needed. Use the [final figure renderer and verification command](publication/README.md#install-the-frozen-plotting-environment) to compare PDF, PNG and LaTeX outputs byte for byte. |
| Collect on a new host | Install the [native build environment](../scripts/README.md#build-and-test-environment), reserve an idle host and check the [runtime and disk budget](#first-run-costs). Fresh runs produce a new dataset with its own machine and timing records. |

## Choose a starting point

| Goal | Start with | Expected result |
| --- | --- | --- |
| Inspect the published figures using the supplied data | [Set up the frozen plotting environment](publication/README.md#install-the-frozen-plotting-environment), then [redraw E07-G4](#first-run-costs). | Two PDF/PNG pairs and a successful byte comparison between two renders. |
| Check a reported conclusion against its inputs | [Recompute the E02 gas difference and count G4 capacity rejections](publication/README.md#what-can-be-checked-from-the-export). | Counts from individual recorded pairs and workload points. |
| Collect new measurements from this checkout | [Prepare the native environment](../scripts/README.md), then run [E01 quick](#first-run-costs). | A new campaign with its own manifest. Preview the full schedule before reserving hardware. |

[Verify the supplied current batch](publication/README.md#redraw-and-check-the-result) · [Read the claim and test identifiers](manifests/README.md#reviewer-key)

## Directory and claim index

| Directory | Question and evidence boundary |
| --- | --- |
| [Functional/termination](e01-functional/README.md) | Nine real semantic/fault classes; H0 gate scope |
| [Authorization](e02-authorization/README.md) | Native layout, rights, lifecycle and accounting; no automatic full C1 proof |
| [Domain tradeoff](e03-domain-tradeoff/README.md) | Isolation/trust versus load/call cost; fixed semantic and paired timing matrices |
| [Control/security](e04-control-security/README.md) | Mandatory interception, attack and unique-effect-exit obligations; local samples do not close all C2 |
| [Composition/evolution](e05-composition-evolution/README.md) | Selected composition and governed semantic addition, not arbitrary hot upgrade |
| [Cost breakdown](e06-cost-breakdown/README.md) | Measured stage attribution and explicit residuals |
| [Architecture ablations](e07-conditional-sharing/README.md) | Seven independently qualified mechanism/placement organizations |
| [Consistency/reproduction](e08-consistency/README.md) | A–F native checks, representatives and independent backend crossover |
| [Applications and PGO](e09-application/README.md) | Application fit and held-out compiler optimization study |
| [Parallel scaling](parallel/README.md) | Registered contention/worker scaling; not network/consensus throughput |
| [Production SLOC](#production-source-count) | Fixed counting method and independent recomputation |

`manifests/` registers claims, experiments and evidence; `profiles/` declares budgets; `workloads/`
contains semantic inputs and independent reference models; `baselines/` defines comparison scopes.
`support/` contains experiment support, not a duplicate production implementation or Cargo workspace.
[Quick performance diagnostics](../scripts/performance/README.md) remain separate from paper sampling.

## Environment and first checks

Follow the [installer](../scripts/README.md) and activate `target/txplane-env.sh`.
It supplies the pinned Python environment/constraints and required tools. Linux, Bash and Git are
required for native collection; builds additionally need matching Rust/LLVM/RV32 compilers and locked
offline dependencies. Host-MMU requires Linux/x86-64 with 4 KiB pages. No KVM is used. Fixture-only
checks do not require Guest tools, root or PMU.

### Required host conditions during experiments

**Run native experiments on a dedicated, otherwise idle machine, and keep it free of
unrelated workloads for the entire campaign.** Do not run other builds, benchmarks,
CI jobs, VM/container workloads, complex batch or scheduling tasks, backups, indexing,
or large file transfers and recursive disk scans while experiments are running.
Reserve the host for the [full runtime window](#full-campaign-timing-reference),
including preparation, formal sampling, validation and export. The experiment runner
manages its own permitted concurrency; its locks do not coordinate unrelated users
or external job schedulers.

**Competing workloads can increase latency, reduce throughput and increase measurement
variability. This can cause performance or measurement-quality gates in some experiments
to fail even when their functional checks pass.** A successful preflight does not ensure
that the machine remains idle later. CPU affinity alone does not remove contention for
shared caches, memory bandwidth, storage or power and thermal limits.

Use lightweight monitoring and retain the required system and housekeeping services.
Keep the source, toolchains and host settings fixed throughout the run. If interference
is suspected, preserve the failed attempt and inspect its evidence; after confirming
the cause and restoring an idle host, rerun the affected experiment with unchanged
acceptance criteria. Do not assume that every failure is caused by host load.

From the repository root:

```sh
./experiments/run.sh list
./experiments/run.sh check
./experiments/run.sh reproduce --full --summary
./experiments/run.sh --profile quick --case E08-HARNESS all E08
```

The final command explicitly selects a synthetic fixture. It checks the synthetic input/golden/result
pipeline, not Kernel/VM/Chain execution or performance; science_pass and paper_candidate remain false.
An unqualified `all E08` runs native work, even in quick mode. E08-SUMMARY-POLICY separately exercises
acceptance-summary rules. Neither fixture can certify a scientific claim.
`run.sh` selects TXPLANE_EXPERIMENT_PYTHON, then experiments/.venv, then a TOML-capable system Python;
it propagates that choice to build subprocesses. Python 3.10 needs the pinned backport.

## First-run costs

Start with a verified redraw to see paper figures, then select E01 quick for your first native run.
From the source root, select the [frozen plotting Python](publication/README.md#install-the-frozen-plotting-environment) for the G4 redraw.

```sh
out=$(mktemp -d)/g4
./experiments/run.sh reproduce --from-archived --target E07-G4 --verify-reproducible \
  --dataset experiments/publication/e01-e10-fadbef80-20261208 --output "$out"
```

Preview the first native workload:

```sh
./experiments/run.sh reproduce --quick --target E01 --summary
```

To execute it, use a Git checkout with the [native environment](../scripts/README.md#build-and-test-environment) installed and activated.
The default build cache is beside the checkout. If that parent directory is read-only
(for example, a checkout mounted at `/work/txplane`), set
`export TXPLANE_CACHE_ROOT="$PWD/target/reviewer-cache"` before running the command.

```sh
./experiments/run.sh reproduce --quick --target E01 --output experiments/results/reviewer/first-e01
```

Use a new output directory for collection. The redraw prints `Reproducibility verified` and writes
two PDF/PNG pairs under `figures/`. A successful E01 collection exits 0, prints
`1/1 selected groups published`, and writes `campaign.json` with status `published` and
`E01/manifest.json` under the selected output. Quick provides engineering evidence.

| Reference operation | Observed wall time | Disk or host requirement |
| --- | ---: | --- |
| Preview all 16 native groups (detailed plan) | <1 s | No build or result files |
| Verify archived E07-G4 redraw from supplied inputs | 15 s | About 0.25 MiB of final file contents, plus temporary renders and Python dependencies |
| E01 native quick, first build | No comparable cold-run time recorded here | The build checks for 8 GiB free on its output filesystem |
| Full E01–E10, recorded December 7–8 campaign | 20 h 12 min 18 s | 32 physical cores; reserve at least 24 h of exclusive host access under comparable conditions; see the [runtime reference](#full-campaign-timing-reference) |

Preview and redraw were timed on a Linux x86-64 AMD EPYC 7502 host with the environment installed.
The full-campaign row refers to the December 7–8 run detailed below. Host preparation, strict
validation, cache state and overlapping stages affect elapsed time. The largest sampled filesystem
growth was 316.14 GiB; the true peak is unknown because monitoring had a gap.
Before collection, check free space on the results, cache and temporary filesystems and follow the
[disk planning requirements](#disk-planning-for-a-full-campaign).
Use `--full --summary` for the selected groups and first scheduled jobs, or `--full --dry-run > plan.json`
for the full machine-readable plan.

## Redraw supplied paper inputs

Use the [supplied frozen dataset](publication/README.md#dataset-handoff) and verify its input hashes.
For a check beyond redrawing, [recompute E02 gas differences and count G4 rejected points](publication/README.md#what-can-be-checked-from-the-export)
from the supplied records. The same guide identifies the limits on auditing the original executions.

```sh
./experiments/reproduce-paper.sh --from-archived --include-composites --verify-reproducible \
  --dataset experiments/publication/e01-e10-fadbef80-20261208
```

The December 8 manifest lists 60 frozen outputs, including the registered R13 source-count macros. To check your files against those exact bytes, follow the [batch checksum comparison](publication/README.md#redraw-and-check-the-result).

The wrapper renders applicable figures, tables and macros and checks independent-process output
identity. See [plotting](support/plot/README.md) for per-target/native recipes, output inventories,
environment and byte-comparison limits. A group reads only its declared inputs; do not combine
separately sourced supplements into an invented single collection batch.

## Collect a current-source experiment

Use `./experiments/run.sh reproduce --full` to start a new E01–E10 campaign, or add
`--target E07-G5` to run G5 on its own. Both commands can start with empty results, archive
and build-cache directories. Keep the current source, registered workloads, expected outputs,
protocol and ABI locks, and the [build dependencies](#environment-and-first-checks). Formal sampling requires a clean
experiment source and matching configured artifacts. Strict checks allow pending edits to four
release-maintenance files: `experiments/publication/.gitignore`, `release/content-exceptions.tsv`,
`release/check-content.py`, and `release/README.md`. Receipts use the committed versions of these
files. VM and contract source, ABI and protocol locks, toolchain manifests, runner scripts and
new input paths are still checked. Keep HEAD on the same commit throughout a strict run.

The runner builds missing prerequisites and generates the required strict receipts and calibrations.
E09 and E10 can reuse a verified preparation bundle. If cleanup removed part of an indexed bundle,
the runner checks other candidates and builds a replacement when needed. Keep the active campaign's
inputs and receipts through collection, verification and any `--resume`. Use the [registry check](manifests/README.md#readonly-validation) for protocol definitions and the new batch's verification receipts for measured G5 behavior.

Quick runs bounded engineering checks. Full runs the selected native protocol.
Multiple --target options select independent units; E07 selects all seven architecture groups.

For E10, `reproduce --full` goes directly to the full matrix after preparation and
both backends' strict checks. This applies to the complete campaign and to `--target E10`.
Add `--force-quick` to run a fresh isolated quick batch first, or use `--quick --target E10`
to run just the quick batch. Resume keeps a recorded E10 choice. For older checkpoints
without that choice, pending E10 work follows the same full-only default.
Direct invocation of `experiments/parallel/run-e10-full.sh` also skips quick by default.
Its `--quick-batch` option validates only the named batch; invalid evidence fails without
starting a replacement quick run.

Both the whole campaign and individual targets use these full protocols from a fresh run:

- **E06** builds once, records the business reference and one production/sparse/fine comparison
  for each of the seven representatives, then measures seven independent production blocks per case.
- **E07-G3** builds and records all five semantic gates under `E07/paper`. Capacity and diagnostic
  gates share identical native executions. Calibration, formal measurement and archive replay use that batch.
- **E07-G5 and G7** run their functional checks and calibration, then sample the 100 G5 or 480 G7
  formal sequences. G7 checks isolation before sampling and verifies timer quality on its formal records.
- **E09** validates application behavior in the service study. Coin split/merge has a functional
  reference only. The PGO holdout still needs the inputs generated by `scripts/quick-perf.py`.

For a bounded engineering run, use the [E01 quick recipe](#first-run-costs) and select the required target. To inspect the available toolchains and test inventory:

```sh
./experiments/run.sh preflight --toolchains --output target/experiment-preflight.json
```

Preview a multi-target schedule:

```sh
./experiments/run.sh reproduce --full --target E07-G4 --target E08 --dry-run
```

On a prepared measurement host, remove `--dry-run` to collect those two targets.

INVENTORY_OK and READY concern preflight, not measured success. Toolchain preflight checks actual
active workspaces and test inventories; the first inventory may compile. Missing Cargo target
sources or changed test names/ignored state reject before formal work. For a complete diagnostic
inventory use `./experiments/run.sh preflight --continue-diagnostics --output target/experiment-preflight.json`.
Do not skip absent targets or mutate a lock to force readiness.

## Campaign, outputs and resume

Use a new empty output directory. Preview the plan before allocating the required machine:

```sh
./experiments/run.sh reproduce --full --summary
```

After reserving the measurement host for the [runtime window](#full-campaign-timing-reference),
meeting the [idle-host requirement](#required-host-conditions-during-experiments) and preparing
[E10 host access](../scripts/README.md#e10-host-access-and-topology), check the
[available disk budget](#disk-planning-for-a-full-campaign) and start the full campaign:

```sh
./experiments/run.sh reproduce --full --output experiments/results/reviewer/run-01
```

To resume an interrupted campaign, point to the same output directory:

```sh
./experiments/run.sh reproduce --full --resume --output experiments/results/reviewer/run-01
```

Each unit exports `data/`, applicable `paper/` figures/tables/macros and manifest.json under the
reviewer batch. campaign.json records unit state, inputs, allocation, stage timing and logs.
Completed units are independently usable. A failure does not erase their evidence; independent
work continues and the campaign returns nonzero. Resume checks source, configuration, host, progress
and every exported digest. Keep failed/interrupted originals; do not merge failed timing blocks.
A reboot may require a new native identity for unfinished work.

Preparation allocates from actual physical cores, cgroups and memory. With sufficient independent
resources, nontiming stages may overlap. Formal timing remains isolated unless a recorded interference
qualification authorizes the exact arrangement. `--serial` disables optional overlap, not the native
parallelism required by the scaling experiment. E10 retains its exclusive barrier and selects up to seven budgets between one and the largest usable physical-core count. The 32-core reference host retains its 42-cell matrix. The host preflight verifies housekeeping, clock control and isolation. See the [installation guide](../scripts/README.md#e10-host-access-and-topology).
See [scheduling](CURRENT-PROTOCOL.md).

Use matching qualified artifacts before rebuilding: actual compilation inputs, toolchain, effective
options/backend/role/PGO and output bytes determine reuse. README or unrelated test changes alone do
not invalidate a binary, unless actually read by its build. Strict acceptance and raw experiment
reuse are separate checks. E08-F's independent build is an explicit experiment obligation, not a cache hit.

## Production source count

The [counter](support/runner/r13_production.py) selects production source for the registered profiles and counts physical lines after wide formatting. It records the selected files, tool versions and component totals.

Full collection runs the current-source production SLOC census before timing and publishes component
counts to derived/eval_numbers.tex. To run only the count, use
`./experiments/run.sh reproduce --full --target R13`. Default paper rendering uses the current public
source's registered count input; it does not reinterpret a historical measurement as a fresh run.

## Type registration and workload counts

Generated objects/CREATE calls use deployment-bound type identities. A foreign domain with logical
RW but no defining-type eligibility calls the defining domain to write. Repeating another local
number does not grant physical W. G7 RW uses B/C→A writes, so N business operations mean 2N cross-domain
calls and 2N+1 Frames, bounded by the current 65-Frame limit (N≤32). Other placement comparisons include
the same mandatory defining-domain calls. G5 effects retain original creator and actual writing epoch.
Record business-operation, call, Frame and transaction counts separately; source updates cannot inherit
old measurements without explicit applicability proof.

## Read results and handle failures

Inspect the native receipt listed in [the protocol](CURRENT-PROTOCOL.md#evidence-layers-and-receipt-locations),
its complete denominator, science_scope and missing obligations. Build PASS, quick verification,
source draft, archive redraw and formal science acceptance are different outcomes. Preserve failures,
negative benefits, unknown measurements and unexecuted material-dependent tests. Native raw state,
fees, permissions, timers and independent oracle still decide each run. Full source reproduction,
public download verification and release certification require their own actual receipts.

## Storage and maintenance

### Disk planning for a full campaign

The December 7–8 full campaign provides the following capacity reference. GiB means
2^30 bytes; 1 TiB is 1,024 GiB.

| Observation | Recorded size | Scope |
|---|---:|---|
| Filesystem used space before / after the run | 118.27 / 421.65 GiB | Entire measurement filesystem |
| Net filesystem growth | 303.39 GiB | End minus start; not an experiment-only directory total |
| Highest sampled filesystem use / growth from start | 434.41 / 316.14 GiB | Sampled maximum; not a proven peak |
| Retained native files | 116.78 GiB; 376,606 regular files and 314 symlinks | Logical file bytes in the inventoried run roots; excludes build/cache inputs outside those roots |

The filesystem observations include all activity on that filesystem. A monitoring gap
prevents a complete peak measurement. Native file sizes do not include all shared
compiler outputs, dependency caches, temporary builds or filesystem allocation overhead.
Do not add the 116.78 GiB native-file total to the filesystem growth; they overlap.
The small published redraw package is not a full-run storage budget.

**Before starting one full campaign on a comparable prepared host, reserve at least
512 GiB of available space on the main experiment working filesystem, after the
checkout, toolchains and dependencies have been installed.** This is a conservative
planning floor based on the observed 316.14 GiB growth, leaving about 196 GiB of
headroom. It is not a measured worst-case bound or an enforced script threshold.

**Prefer 1 TiB or more of available space for cold caches, repeated attempts, additional
build variants, or archives copied onto the same filesystem.** Retaining multiple
campaigns requires further capacity for their actual data and archive copies. These
figures mean free space before launch, not the advertised size of the disk. An 8 GiB
individual-build check or a successful preflight does not establish capacity for the
entire campaign.

Results and build/cache files may occupy different mounts. Check each actual destination:
`experiments/results/`, `target/`, any configured shared cache, `CARGO_HOME`, `RUSTUP_HOME`,
and the effective temporary directory. Free space on one filesystem cannot cover a
full filesystem elsewhere. The measurements do not establish separate peak budgets
for each mount; provision them for their own outputs and temporary copies.

After environment setup, inspect the existing paths from the repository root:

```sh
df -h . experiments/results target "${TMPDIR:-/tmp}"
df -i . experiments/results target "${TMPDIR:-/tmp}"
```

Repeat these checks for external cache/toolchain locations and check any account or
project quota. Leave substantial inode headroom beyond the 376,606 retained files for
compiler outputs and temporary files; sufficient free bytes alone are not enough.
During collection, use lightweight free-space/inode monitoring and watch for unexpected
growth. Avoid recursive size scans, hashing, compression or backup jobs during timing.
Do not delete active results or caches to make room mid-run; provision enough storage
before collection and preserve original evidence when handling a capacity failure.

### Retention and cleanup

Per-run directories are the source of truth; never overwrite raw data or silently replace a failed
attempt. Use [storage and archive operations](CURRENT-PROTOCOL.md) for verified
copy/cleanup and cache management. Destructive cleanup requires exact selected targets and verified
archive bytes. The publication inventory lists the frozen inputs and checksums supplied for redraw.
Full native archives have separate storage and retrieval requirements. Frozen evidence and legal notices retain bytes.
For code/protocol/sampling/export changes, update generators, independent checks, coverage and this
English route together. [Maintenance rules](../docs/maintenance.md).

## Full-campaign timing reference

The latest [published full campaign](publication/e01-e10-fadbef80-20261208/README.md)
ran on a prepared AMD EPYC 7502 host with 32 physical cores and 64 logical CPUs.
It covered all 16 registered E01–E10 units. The observation window was **December 7,
2026, 16:03:22 to December 8, 2026, 12:15:40 (UTC+08:00)**: **20 h 12 min 18 s**.
The launch process's raw exit code was not recovered by the observer; completion is
established by the native campaign and final unit receipts.

This elapsed time includes startup/preflight, the builds and preparation performed
by the runner, applicable strict regression, formal sampling, result checks, figure
generation and local export. It excludes environment installation before launch and
later publication packaging/upload. E10 skipped quick. This is an observed run with
the artifacts and cache available at launch, not a measured fully cold installation.

**Planning requirement: reserve at least 24 uninterrupted hours of exclusive host
access for a full campaign on a comparable prepared machine with comparable cache
availability.** This allows roughly four hours beyond the recorded run; it is a
planning allowance, not a completion guarantee or a timeout. Allow additional time
for a cold cache, missing qualified artifacts, toolchain installation, slower hardware,
or retries. Keep the host reserved until final validation, export and host restoration
finish. The native scheduler controls overlap; do not launch extra experiment commands
to fill apparently idle CPUs.

| Campaign measure | Recorded time |
|---|---:|
| Observed full command window | 20:12:18 |
| Sum of 70 recorded stages | 21:05:39 |
| Startup/preflight before first recorded stage | 00:42:20 |
| E07-G1 through G7 cumulative stage time | 08:06:44 |

All table durations use `HH:MM:SS`, rounded to the nearest second.
The [full Git result package](publication/e01-e10-fadbef80-20261208/README.md#contents-and-provenance)
retains the stage counts and durations in `campaign/campaign.json`.
Cumulative stage time sums the unit's recorded stage durations, including builds,
preparation, sampling and postprocessing where performed inside those stages; it is
not CPU time. Elapsed time spans the unit's first stage start to its last stage end,
including waits for other units and exclusive measurement windows. It is not an
estimate for running that unit alone.

The per-unit times below are calculated from the completed native stages of the **December 7–8, 2026 campaign**.

| Unit | Stages | Cumulative stage time | Elapsed including scheduling gaps |
|---|---:|---:|---:|
| `E01` | 2 | 00:05:20 | 00:05:21 |
| `E02` | 2 | 00:05:31 | 00:05:31 |
| `E03` | 6 | 02:12:27 | 09:26:39 |
| `E04` | 3 | 02:17:41 | 02:17:41 |
| `E05` | 2 | 00:12:01 | 00:12:01 |
| `E06` | 5 | 00:46:00 | 09:11:21 |
| `E07-G1` | 4 | 00:20:40 | 09:06:54 |
| `E07-G2` | 4 | 00:45:59 | 09:52:51 |
| `E07-G3` | 8 | 03:59:40 | 07:55:06 |
| `E07-G4` | 8 | 01:15:21 | 12:12:42 |
| `E07-G5` | 4 | 00:39:32 | 11:27:20 |
| `E07-G6` | 4 | 00:16:24 | 11:43:42 |
| `E07-G7` | 4 | 00:49:07 | 12:32:48 |
| `E08` | 7 | 03:07:03 | 14:05:55 |
| `E09` | 5 | 01:31:26 | 07:25:34 |
| `E10` | 2 | 02:41:27 | 02:41:27 |

These are planning references from the completed campaign. Stage durations and unit
elapsed spans can overlap, so neither column should be added to predict total campaign
duration; the stage sum can exceed the full command's wall time. Operator progress
reports, monitoring records and per-stage timing files are not part of the publication
package.
