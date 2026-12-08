<a id="guide-scripts-performance"></a>

# Current-source performance diagnostics and VM PGO

See [Host-MMU diagnostics](#host-mmu-diagnostics) for per-case analysis and the [PGO protocols](pgo.md) for training and paired measurements.

This guide covers quick transaction diagnostics, matched Software/Host comparison, offline report
regeneration and current-source PGO. It supplies no production-readiness or scientific-result claim.
Use the [installation guide](../README.md), matching pinned tools/Python and prepared offline
Cargo inputs. Run from repository root. Native timing requires an allowed idle physical CPU; explicit
CPU numbers below are examples to replace before freezing the plan. Keep the shared activity lock.
Output directories must be new. For paper sampling use [experiments](../../experiments/README.md).

## Build and inspect

After installer activation, inspect available cases:

```sh
python3 -B scripts/quick-perf.py --list
python3 -B scripts/quick-perf.py --help
```

**First run, without a trained VM profile.** Use the Python environment prepared by the installer:

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py --memory-backend software-mmu --no-vm-pgo
```

**Run with a trained profile.** After [preparing a matching VM profile](#vm-pgo-build),
request the optimized driver explicitly (PGO is also the default):

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py --memory-backend software-mmu --vm-pgo
```

A missing or mismatched profile stops the optimized build. The paired collection examples below
also require matching profiles for both backends. For an untrained comparison add
`--no-vm-pgo` to each collection command and compare runs with the same setting.

## Match the two backends

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --memory-backend both --cpu 10 --repetitions 3 \
  --output target/quick-perf-pair/mmu-compare-01

target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --memory-backend both --cpu 10 \
  --case d1-separate-c8-b4 --case d2-full-c8-b4 \
  --output target/quick-perf-pair/mmu-d1-d2-01

target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --report target/quick-perf-pair/mmu-compare-01
```

The first command builds independent software-only and host-only programs and collects the declared
panel, normally three rounds per backend. Repeat --case to select a bounded subset. The last command
rechecks raw identities and redraws without executing transactions. `--no-build` requires a matching
existing build; mismatch rejects rather than using a stale executable. `--verbose` explains build/
reuse decisions. Use new output names for another attempt.

Software and Host use ComplianceFocused production paths. Software normally uses the quiet reference
loop; Host uses bounded segments. A default-backend comparison therefore includes loop differences.
To isolate the memory mechanism, explicitly select reference-with-step-quiet for both. Host with that
loop still uses Host memory; it is not a software fallback. Validate actual backend/loop and zero
fallback from receipts, not request labels. Diagnostics use separately identified programs.

## Timing and business contract

Each successful scenario deploys once and executes eight continuous transactions: first cold,
second/third warmup, fourth–eighth steady. Independent rounds start independent processes; in-process
transactions are not independent statistical repeats. Preserve state/versions across calls. CREATE
continually grows state; do not restore ledger between calls. A failed, missing or mismatched round
makes the whole scenario FAILED/N/A; do not retain only successful samples.

Service time is run_next, including normal execution and commit, excluding build/deploy/input setup.
Cold/warm service time, transaction time, diagnostics and command wall time have different boundaries.
Three rounds/five steady calls cannot establish stable p95/p99. Do not combine unrelated scenarios into
a total TPS or subtract their medians to claim one mechanism's exclusive cost. Minimal business means
an immediate-return entry, not a minimal artifact/loader.

The panel includes minimal, compute/branch/mul-div, private-memory patterns, actual object read/write/
same-value/sparse updates, object creation, events, four domain organizations, Fib guard variants,
FUNCTION SHA-256, market sequences, native Coin and shared counters. All use independent business
oracles and actual receipts/state. Fib uses the fixed Fib(10) artifact/entry for its hook comparison;
a different entry/driver's historical result is not the same call or an automatic speedup baseline.

## Native Coin and shared counters

Native Coin transactions use business_model=native-coin-v2. Amounts are minimum units, decimals=9:
1 TX = 10^9 units. Coin-object count differs from currency amount. Four scenarios transfer one
1,200-unit object, transfer three 400-unit objects, split/pay 120 from 10,000 with change (9,040 after
eight calls), or merge 40 then pay 120 (9,360 after eight). Each emits one specified business event.

Preparation converts actual funding Coin into Gas balances. Business fees use explicit FeeTerms 2,
TX_COIN_TYPE and unit price 1; the shared execution default of terms 1 is not the actual payment choice.
Deploy is uncharged in this production path (fee_settlement=None, Gas 0). Calls do not refill/reset
balances. Verify payer, Gas object/version, fee pool, registry mirror, supply identity, all business
Coin balances/ownership/versions, consumed/created objects, returns and events. Mirrors are not extra
money; current storage-deposit/staking terms remain explicitly zero/empty.

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --memory-backend both --cpu 28 --repetitions 3 \
  --case business-coin-transfer-1 --case business-coin-transfer-3 \
  --case business-coin-pay-change --case business-coin-merge-pay \
  --output target/quick-perf-pair/business-coin-01

target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --report target/quick-perf-pair/business-coin-01
```

Business reports also expose cold_transaction_ms, warm_transaction_ms, warm_transaction_tps and
warm_prepare_ms. Preparation includes version lookup/request encoding/submit. Continuous transaction
TPS includes inter-call gaps, unlike each service interval. warm_fee is native units, not fiat;
effects distinguish business Coin from actual system mirror updates. Payment/change amounts differ
from object counts and wallet balances. Endpoint fee_pool/registry.version reads occur outside each
transaction's millisecond window but inside continuous inter-call gaps. No RPC, production signature,
network, consensus or disk persistence is included. Different median components need not add exactly.

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py \
  --memory-backend both --case shared-counter-increment --case shared-counter-read \
  --output target/quick-perf-pair/shared-counter-01
```

The shared counter alternates two accounts against one bound object, with separate Gas objects;
read returns nonzero state without UPDATE and increment advances every version. Preserve actual
binding/type authority, event/return and fees. See the [counter workload](../../contract-examples/txplane_perf_counter/README.md).

## Outputs and reproducibility

report.html and analysis.html provide offline reading; overview PNG/SVG, summary CSV/JSON,
sequences.csv and transactions.csv derive from raw requests/receipts/logs and separate diagnostics.
Per-backend report ZIPs include redraw recipes and dependencies. Pair reports retain both values,
differences and percentages, not a new sampling result. summary timing_build records actual features,
commands and executable identity; sequence commands bind actual drivers. Never relabel an observation
build as uninstrumented production timing. Preserve all original evidence on failure.

The [controlled backend crossover](../../experiments/e08-consistency/README.md#backend-crossover) independently
sweeps explicit memory work, active pages and domain calls. Its complete fixed blocks and native
admission differ from a quick panel. `scripts/build_tools/software_local_layout.py` is an optional current-source
layout experiment; it does not prove a generally faster layout or a paper result.

<a id="vm-pgo-build"></a>

## VM PGO build and training

scripts/build_tools/build-vm.sh, quick-perf and the Host-only artifact packager default VM PGO on. The default
validated source is target/vm-pgo/panel/<backend>/builds/pgo-self; --pgo-build DIR selects another
matching source. --no-vm-pgo explicitly disables it. Missing profile, source/tool/backend/configuration
mismatch rejects without fallback. Training preflight explicitly disables PGO and needs no prior profile.

PGO applies LLVM profile-use to the Host Rust program containing VM; LTO may also optimize Chain code.
It does not apply Host flags to RV32 Kernel/USER/FUNCTION/SECURITY. Checks, Gas, instruction counting
and panic=unwind semantics remain mandatory. The general Cargo wrapper and Guest Make do not inject
global PGO flags.

Build an untrained release or explicit debug variant:

```bash
scripts/build_tools/build-vm.sh

scripts/build_tools/build-vm.sh --no-vm-pgo --offline --memory-backend software-mmu \
  --bin txplane-node --bin txplane-contract-runner \
  --output target/vm-builds/software-release

scripts/build_tools/build-vm.sh --debug --no-vm-pgo
```

`build-vm.sh` writes node/contract-runner plus a manifest into a fresh output. The first default command
requires prepared training. A debug build must explicitly disable PGO.
Use the [panel training procedure](pgo.md#panel-training) to prepare and verify a profile on an allowed idle physical CPU.

Reference HEAD and candidate HEAD select the same current source; no old revision is required.
Training and evaluation preserve their registered data split and native business checks. Do not claim
held-out benefit from the training measurements alone. If using an existing complete panel, set its
validated pgo-self path explicitly; relocating a directory does not waive content identity.

```bash
scripts/build_tools/build-vm.sh --release --offline --memory-backend software-mmu \
  --pgo-build target/vm-pgo/panel/software-mmu/builds/pgo-self \
  --output target/vm-builds/software-pgo

scripts/build_tools/build-vm.sh --release --offline --memory-backend host-mmu \
  --pgo-build target/vm-pgo/panel/host-mmu/builds/pgo-self \
  --bin txplane-node --bin txplane-ledger-loadgen --bin txplane-contract-runner \
  --output target/vm-builds/host-pgo
```

Host-only packaging records both profile and build-manifest identity, or explicitly disables PGO:

```bash
chain/scripts/build-host-mmu-only-artifact.sh target/host-artifact/pgo

chain/scripts/build-host-mmu-only-artifact.sh \
  --pgo-build target/vm-pgo/panel/host-mmu/builds/pgo-self \
  target/host-artifact/custom-pgo

chain/scripts/build-host-mmu-only-artifact.sh --no-vm-pgo target/host-artifact/plain
```

## Tool regression

```bash
PYTHONPATH=scripts/tests python3 -B -m unittest test_build_vm test_pgo_panel test_pgo_refine
bash -n scripts/build_tools/build-vm.sh scripts/performance/build-panel-pgo.sh scripts/performance/test-panel-pgo.sh \
  chain/scripts/build-host-mmu-only-artifact.sh
```

These checks do not run a full paper campaign. Fresh sample claims need their actual clean programs,
fixed protocol, environment, raw observations and independent acceptance. Keep failures and slower
points; do not use old reports or skipped tests to assert current performance.

## Host-MMU diagnostics

scripts/diagnostics/host_mmu_p.py uses this distributed source and independently built diagnostic/production
programs. It does not need a previous Git revision. Prepare the pinned
[environment](../README.md), matching Guest/Kernel and allowed idle physical CPU.

### Diagnose selected cases

p1 diagnose prepares required contract groups/Kernel and matching cache, builds Host-only
mmu-flow-profile diagnostics plus a separate uninstrumented program, executes each selected case
once diagnostically and the requested independent timing repetitions, and generates analysis.
No handwritten request/complete guest-root is required. A selected case may build its shared group.
Example CPU10 must be replaced by an actually allowed qualified local CPU; new outputs only:

```bash
target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose --list

target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose \
  --case d1-separate-c8-b4 --cpu 10 \
  --directory target/mmu-d1-diagnose-01

target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose \
  --case d1-separate-c8-b4 --case d2-full-c8-b4 \
  --cpu 10 --repetitions 3 --timeout 180 --rebuild \
  --directory target/mmu-d1-d2-diagnose-01

target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 hotspots \
  target/mmu-d1-diagnose-01

PYTHONPATH=scripts/tests target/quick-perf-venv/bin/python -B \
  -m unittest test_host_mmu_p.DiagnoseTests -v
```

Repeated --case selects cases. repetitions counts uninstrumented processes, not diagnostics;
timeout applies per transaction-execution process, not compilation. rebuild creates a new Guest build
record while Cargo/Make may reuse matching dependencies. Failure/overflow/business mismatch/timeout
retains raw/error.json and returns nonzero; partial success cannot generate a passed report.
COMPLETED is this diagnostic scope, not full functionality, A/A/A-B qualification or science. The entry
does not change frequency/boost. p1 hotspots reprocesses completed diagnostics, not paired-stage reports.

### Outputs, units and overlap

summary.md links cold/second/steady production timing; hotspots JSON/Markdown reports diagnostic
exclusive stages and counters; overview PNG/SVG/Markdown has timing/hotspot/operation/publication
panels; report.json binds sample identity and business equivalence. raw holds actual requests,
sequences, commands/captures/logs. builds/H and H-diagnostic retain independent executables;
guests/builds/source-files/run JSON bind actual inputs and plan.

```bash
target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 chart \
  target/mmu-d1-diagnose-01 --cohort steady

target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 chart \
  target/mmu-d1-d2-diagnose-01 --case d1-separate-c8-b4 --cohort cold
```

Chart reads original JSON and hashes, not prose values. cohort selects diagnostic cold/second/steady
(default steady), without changing the production panel's three groups. case filters display only.
Missing historic metadata stays unrecorded; do not infer it from current HEAD or mtime. Current
chart generation time differs from original test time.

Production means are from independent processes, with process points retained. Cold=call1,
second=call2, steady=call4..8 (call3 excluded). Hotspot percentages use diagnostic RunNext only,
not diagnostic/production division. Operation panels overlap hotspot parents: do not add them.
ms/tx is accumulated per-transaction cost, calls/tx entries and pages/tx cumulative processed pages,
not per-operation time or unique resident pages. Missing is N/A, actual zero is0; overflow invalidates.
Reuse counters are mechanism counts, not a global hit rate or evidence that larger is better.

Publication means admitted memory-access state; a snapshot is view state and projection is the actual
page/permission plan. Directory/leaf means write metadata, not filesystem. Binding count is not
actual stores. restore/reserve/unmap are virtual ranges, not RSS. walk includes checks/locks/accounting;
allocate_copy includes container/reference work, not malloc count. syscall includes return checking;
materialize_copy counts iovec metadata, not body memcpy. Retry/failure work may contribute.

canonical-close alias_detach, lease_scan, lease_release and lease_retire split their actual ownership/
release paths and exclude direct nested children, but remain within canonical_close_walk. Never add
parent and children. Alias locks do not include every physical-release/budget lock. An older record
without those counters stays unknown; a new native run is needed to collect them.

### Diagnostic scope and language

The current generated native diagnostic reports/plots can include localized labels. This English page
explains their units and overlapping panels; those generated observations are not edited or relabeled
as part of documentation. The source architecture SVGs and public operating route are English.
Plotting uses the pinned quick-performance dependencies/fonts and explicitly rejects missing fonts.
Offline chart changes only overview output, retaining original report/raw; it does not fit stage-pair
or arbitrary quick-perf directories. Actual counters do not by themselves prove mapping success or
release speedup. Full functional/backend acceptance and frozen A/A/A-B/business oracle remain separate.

```sh
python3 -B scripts/diagnostics/host_mmu_p.py p1 diagnose --help
python3 -B scripts/diagnostics/host_mmu_p.py p1 chart --help
```
