# Architecture mechanisms and placement experiments

## Choose a group

From the repository root, run `./experiments/run.sh reproduce --full --target E07-G1`,
substituting the target in the table. Append `--summary` to preview the plan. For a redraw
from recorded data, use `--from-archived` in place of `--full`. Each batch's `paper-inputs.json`
maps `g1_dir` through `g7_dir` to the figure inputs below, with a separate `g2_full_read` file.
See the [batch index](../publication/README.md) to choose a dataset.

| Run target | Research question | What changes between runs | Result files for the figures | Details |
| --- | --- | --- | --- | --- |
| `E07-G1` | How much reset work can dirty-page tracking save? | Restore all private pages or only dirty pages, at the same write footprint on each store/resident path. | `costs.tsv`, `comparisons.tsv` | [Reset protocol](#private-page-restoration) |
| `E07-G2` | When does passing an object without copying reduce latency? | Compare copy and share for reads, and copy, copy-on-write and handoff for writes. Vary size, calls and write locality. | `paired.csv` (write locality), `paired.json` (full read) | [Transport protocol](#object-transport-english-operating-contract) |
| `E07-G3` | Where should a security rule execute for a given workload? | Run the same decision in the contract, a Kernel builtin, a Kernel module and the Host. Sweep state size, rounds and calls, then compare concrete rules. | `mixed-36-points.csv`, `real-seven-points.csv` | [Case and controls](cases/semantic-placement-sec/case.toml) · [Reading the figures](../support/plot/README.md#artifact-e07-g3) |
| `E07-G4` | How does function placement affect synthetic work and Coin operations? | Keep the work fixed and move the function between a Kernel builtin, a FUNCTION module and the Host. | `sampling.csv`, `capacity.csv`, `paired-differences.csv` | [Function placement protocol](#g4-coin-and-function-placement-protocol) |
| `E07-G5` | How does reclaiming a frame slot on return affect later calls? | Reclaim or retain slots for the same call fan-out and depth. | `statistics.json`, `plan.json`, per-job `verification.json` | [Frame checks](#frame-reuse-fixture-validation) · [Paired comparison](../support/plot/README.md#artifact-e07-g5) |
| `E07-G6` | How much does artifact reuse save across transactions? | Reuse or bypass the read-only artifact cache for the same minimal-return workload. Check clearing and rebuilding separately. | `result.json` | [Cache controls](#collection-and-acceptance) · [Metrics and scope](../support/plot/README.md#artifact-e07-g6) |
| `E07-G7` | How much does execution organization affect whole-transaction latency? | Compare TxPlane (T) with per-frame construction (F), pooled instances (P) and a shared executor with independent frame contexts (H) on matching workloads. | `latency.tsv`, `paired-differences.tsv` | [Case and controls](cases/execution-organization/case.toml) · [Paired comparisons](../support/plot/README.md#artifact-e07-g7) |

## Results from the December 8 batch

| Group | Sampling unit | Check and observed scope | Frozen data |
| --- | --- | --- | --- |
| G1 | Independent paired blocks at a fixed store path and dirty footprint | Check restoration before timing. At one dirty business page, the store comparison reduced latency by 15.9%. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G1/data/g1/comparisons.tsv) |
| G2 | Paired blocks at a fixed size, call count and write pattern | Match the returned bytes and final writes. The primary write-locality comparison saved 15.7% against copy; the scope is the sampled window pattern. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G2/data/g2/write-locality/report/paired.csv) |
| G3 | Median block latency per rule, state size, rounds, call count and placement | Check decision agreement and retain capacity rejections. The batch timed 36 synthetic and seven concrete scenarios. The call-count sweep also recorded capacity rejections. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G3/data/g3/mixed-36-points.csv) |
| G4 | Independent blocks per point and placement | Check equal outcomes across placements. 48 of 52 distinct points committed; four capacity rejections remain in the denominator. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G4/data/g4/sampling.csv) |
| G5 | Paired blocks for each fan-out or depth scene | Verify equivalent business outcomes and correct slot reuse. At fan-out 64 the reclaim and retain medians were 41.6 and 74.9 ms. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G5/data/g5/statistics.json) |
| G6 | Ten paired blocks for cache reuse versus bypass | Check that clearing the cache forces a rebuild. Minimal-return latency fell 9.304%; the paired confidence interval is retained in the result. | [Data](../publication/e01-e10-fadbef80-20261208/data/E07-G6/data/g6/result.json) |
| G7 | 12 independent paired blocks per workload and mode comparison | Match lifecycle, authority and recovery first. Ten workloads and four modes yielded 40 distributions and 30 within-workload comparisons. | [Data](../publication/e01-e10-fadbef80-20261208/tables/g7/paired-differences.tsv) |

## Collection and acceptance

Before collecting, freeze the source, artifacts, parameters and independent oracles. The
[group protocol lock](config/r06-design-source.json) pins the case inventory and G7 measurement
scope. The [shared experiment lock](config/opt012-specification.json) pins the paper sampling
profile. Both reference files in this repository. Use the selected profile's sample counts and
keep its sampling plan through calibration. Retain failed attempts and record capacity rejections
before USER execution separately from successful timing samples. Report same-source production
controls separately from mechanism comparisons. See the [experiment protocol](../CURRENT-PROTOCOL.md).

- **G1 and G2.** For G1, keep dirty tracking on in both arms and verify the probes, rejection on reset
  and production controls before sampling. For G2, verify the complete object bytes in both the
  write-locality and full-read studies and retain pairs where the proposed route was slower.
- **G5.** Apply the same public frame, Grant and address budgets to retain and reclaim. Check that
  the ancestor can resume, effects belong to the correct frame, and failed calls roll back.
- **G6.** Time cache reuse and bypass separately from counter collection. Alternate valid artifact
  contents, clear and rebuild the cache, and check that tampered artifacts are rejected.
- **G7.** Use matching workloads, capacity limits and type rules for all four organizations. Check
  lifecycle, authorization, recovery and resource behavior before comparing latency.

Use a separate output directory for each new collection. For example,
`./experiments/run.sh reproduce --quick --target E07-G2` runs bounded G2 collection; use `--full`
for its formal protocol. Identify each batch by case, profile, input/artifact digests and sample plan.

## Private-page restoration

Freeze [input provenance](config/g1-design-source.json), plan, source and artifacts during preparation.
The [G1 independent oracle](../support/runner/e07_oracle.py) computes the checksum from business
specification, decodes receipts and checks fees, write sets, reconstructed pages and probe semantics.

The only mechanism variable is compile-time full-private-pages versus dirty-pages cleanup. Both
use the same source, USER BPA, backend, loading skeleton, templates, retention and restore boundary;
actual dirty/object-write tracking and Gas remain. Full reconstructs every resettable private writable
page before publishing a new view; dirty reconstructs its frozen dirty set. Nonzero data templates,
relocations and BSS/heap/stack recipes remain valid on both sides. Common clean-page preparation
must not first rebuild then overwrite all pages on one side.

W-PRIVATE-RESET uses 128 additional page-aligned 4 KiB nonzero data pages, writes 0/1/16/128 business
pages, and checks actual data/BSS sentinels with an independent checksum oracle. Full-slot dirty pages
include stack/envelope/runtime writes; they are not business page counts. Test store across same-Factory
transactions and resident repeat calls within one transaction separately. Compile off/count/trace
separately, with unchanged failure/OOG/UserTrap plus subsequent-success paths.

Quick has a cold and success check per point/path. Formal uses ten independent AB/BA paired blocks,
one cold, two warmup, 100 steady calls per arm, new Factory/ledger per block and a fixed qualified
physical CPU. Report raw medians/p95 and paired block median effects; bootstrap pairs with seed0,
10,000 resamples and 95% intervals. Quick supplies no tail/CI qualification. Keep preparation,
sequence wall, per-service thread CPU and process peak RSS separate. Record 128 empty brackets,
32 empty-loop iterations, clock resolution/unavailable counters; formal wall/CPU needs ten-times
calibration floor, never constant subtraction. Full sequence includes preparation/deploy/cold/warmup/
steady but not request parsing/calibration/final serialization. Do not include failed sequences in
successful amortization or call virtual reservation RSS.

## Object transport: English operating contract

The fixed [`e07_g2_object_scale.py`](../support/runner/e07_g2_object_scale.py) module is the hashed
machine design input. The case design lock pins that module for new runs and each batch seals
`g2-object-transport.json`. Archived batches identify their own protocol bytes in their frozen inputs.

A passes a complete real object to its defining domain B; B performs the declared work and A consumes
the result after every return. Compare Copy/CoW/Handoff for RW and Copy/Share for RO under matching
Kernel/BPA/prior state and transaction inputs. Copy moves two complete object bodies per round trip;
CoW materializes each first-written 4 KiB source page and discloses already-private reuse. Handoff
transport page-list allocation/rebuild/physical preflight must be zero; view authorization still occurs.
All routes begin from the same committed immutable source and disclose common ledger preparation.

| Study | Fixed semantic work | Quick / full steady transactions |
| --- | --- | --- |
| write-locality | 1 MiB, eight calls ×16 KiB, spread over eight/four/one windows; size and call sweeps freeze actual work | 10 points ×3 routes ×6 blocks ×3 =540 / 12 blocks ×10 =3,600 |
| full-read | 4/16/64/256 KiB/1 MiB; RO and RW route sets; call and 0/25/100% write-coverage sweeps | 43 configs ×3 blocks ×3 =387 / 12 blocks ×10 =5,160 |

For size sweep use eight nonoverlapping 8 KiB updates; call sweep fixes total read/write at 128 KiB
without dropping work. Full-read really scans the whole object each call: 1 MiB/eight all-write calls
read and write 8 MiB each. Main size/call plots use nonoverlapping writes and require zero exclusive-
page reuse; repeated four/one-window cases are separately reported locality sensitivity. Preserve
both studies' full/count controls, exceptions, rollback and subsequent recovery. Steady table counts
exclude cold/warmup and separate count validation (51/62 sequences). Full main comparisons use
preregistered paired bootstrap/Bonferroni intervals; no p95/p99 expansion. Keep slower/interfered points.

Use Linux/x86-64, pinned compilers and a Python environment whose python3 imports Matplotlib/NumPy
also in subprocess PATH. Select an allowed idle physical CPU and idle SMT sibling before collection.
Build and sampling are separate. Choose new IDs:

```sh
./experiments/run.sh --profile quick list E07 --case E07-SHARE-IPC
./experiments/run.sh --profile quick all E07 --case E07-SHARE-IPC --run-id g2-quick
./experiments/run.sh --profile full all E07 --case E07-SHARE-IPC --run-id g2-full
```

Default runs both studies. --e07-g2-study write-locality/full-read selects one, with a distinct ID.
prepare freezes artifacts/plan; resume reuses only sealed and reverified sequences, retaining partial
attempts. verify/collect/plot select the same profile/case/ID. g2-studies.json identifies the current
pair of studies. R06 additionally binds actual resource-owner/admission evidence:

```sh
./experiments/run.sh --profile full all E07 --case E07-SHARE-IPC --run-id g2-r06-full   --e07-r06-owner "${OWNER_JSON:?set resource-owner JSON}"   --e07-r06-admission "${ADMISSION_JSON:?set admission JSON}"
```

The collector snapshots complete object bytes/owner/type/version before/after actual calls into
preallocated buffers, deferring canonical receipt/body formatting until after the final service.
state_readback_bytes must match one post-creation plus two snapshots per actual invocation.
Independent verification decodes actual canonical receipts and compares every object byte, return,
effect, Gas/fee and recovery. Missing entire points or any required pair fails completeness.
semantic_verification and common_core_ordering are separate: valid measured slower/reversed points
retain ordering_hypothesis_supported=false without invalidating otherwise complete observations.

The primary mechanism comparison shares interpreter machine code and address layout within RO/RW
sets. A separate native-control entry can compare independently compiled backends and a --common-core
control, preserving signed differences. It changes the whole compiled program as well as transport,
so report that scope separately. Optional bounded rechecks cannot loop until a route wins. Phase-timing
boundary diagnostics are separate builds; do not add already-included first-write cost twice to service.
No default production runtime transport selector is introduced by this study. Two-study complete
material is required for consistency imports; missing locality remains a material gap, not PASS.

## Run, redraw and inspect evidence

From repository root; replace CPU examples with a qualified local choice. The final moved-batch
placeholder requires the actual copied directory:

```bash
./experiments/run.sh reproduce --from-archived \
  --target E07-G1 --target E07-G2 --target E07-G3 --target E07-G4 \
  --target E07-G5 --target E07-G6 --target E07-G7 --output /tmp/txplane-e07-figures
```

```sh
./experiments/run.sh --profile quick --dry-run all E07 --case E07-COST-CLEANUP

TXPLANE_PERF_CPU=4 ./experiments/run.sh --profile quick all E07 \
  --case E07-COST-CLEANUP --run-id e07-g1-quick

./experiments/run.sh reproduce --full --target E07-G1

./experiments/run.sh --profile quick --resume run E07 \
  --case E07-COST-CLEANUP --run-id e07-g1-quick

./experiments/run.sh --profile quick verify E07 --case E07-COST-CLEANUP --run-id e07-g1-quick
./experiments/run.sh --profile quick plot E07 --case E07-COST-CLEANUP --run-id e07-g1-quick

python3 -B "${BATCH_DIR:?set batch directory}"/replay/experiments/support/runner/e07_experiment.py verify "${BATCH_DIR:?set batch directory}"
```

Every batch preserves frozen design/source/patch/tools/configuration, actual build commands/features/
LLVM IR isolation, artifact hashes, requests, complete canonical receipts, raw counters/host/timer/
exit records and independent derived tables. Full/dirty and off/count/trace must match semantic
results/Gas; trace compares actual dirty-page identities, not just counts. Unobserved off counters
stay null. Missing/tampered raw, truncation, wrong binary or incomplete required points reject.
The frozen verifier redecodes receipts; it never trusts a prior summary's PASS. This restoration
study measures marginal restore work after tracking, not tracking net benefit or every cache/MMU/
lazy/eager optimization. Each group's science scope and downstream claims remain independently gated.

<a id="guide-experiments-e07-conditional-sharing-cases-lifetime-decoupling-validation"></a>


## Frame reuse fixture validation

The [frame-reuse fixture](../../contract-examples/txplane_frame_reuse/README.md) exercises real
A-to-B calls and private guest pages. Its P0 entry is `experiments/support/runner/e07_g5_p0.py`,
using the existing workload-sequence protocol. Inspect `--help` before preparing a new output.
The fixture is not itself the retain/reclaim comparison or a paper-performance qualification.

A invokes B sequentially; each activation touches 16 page-aligned business pages. Auxiliary A/B/C
topologies distinguish sequential call count from simultaneous depth. Each activation needs a new
Frame/View identity. Locate the data range from validated ELF symbols, then check retired USER
accesses per View: template read, page-head write, read-back order, width and value on 16 distinct
pages. A correct checksum or source loop count alone does not prove this behavior.

Freeze common configuration, artifacts, layout and budgets before running. Current limits come from
the matching shared ABI and configuration, not numbers copied from a development report. Validate
frame history, object contents, ownership/Grant snapshots, return checksum, Gas/Fee and recovery.
Check actual loaded member data/heap/stack as well as the 16 business pages; they are different scopes.
Virtual address geometry is not RSS or allocator-owned memory. Host receipt copy bytes and Kernel
CALL/RETURN resource accounting are different counters.

Record capacity success, expected rejection and same-Factory recovery separately. Do not loosen one
strategy's limits, infer retain backing implementation from ordinary storage reuse, or turn a P0
capacity observation into a general O(depth) memory claim. See the [G5 acceptance checks](#collection-and-acceptance). Interpret
mechanism results within the [cost coverage limits](../e06-cost-breakdown/README.md#measurement-policy-and-evidence-limits).

<a id="guide-experiments-e07-conditional-sharing-function-placement"></a>

## G4 Coin and function placement protocol

The current entry is `experiments/support/runner/e07_g4.py`. Compare builtin, independent FUNCTION
module and Host routes using the same business logic, object identities, budgets and inputs.
The production default is builtin Coin. Explicit comparison routes do not establish other supported
production configurations. SyntheticFunction is an experiment feature, not a default production API.

## Business and transport

Coin covers transfer, split, merge and local/cross-domain split-use-merge sequences. The receiver
uses actual CALL Grants and the caller rebinds returned objects before use. Check permissions,
stale views, forged identities, rejection after writes, rollback and same-Factory recovery.
SyntheticFunction scans four object bodies plus independent scalar work, using the shared computation
core. Each route receives the same 48-byte request; large bodies remain in object storage. Kernel
and module borrow authorized ranges; Host receives a Kernel-encoded SFN1 request with effective
length S+156 bytes. Reserved virtual buffer capacity is not the number of transmitted bytes.
The controlled 16-byte result must be visible to B, then A, then the next invocation; reading an older
committed snapshot must not pass the freshness check.

## Preparation and admission

```sh
python3 -B experiments/support/runner/e07_g4.py plan --profile full
python3 -B experiments/support/runner/e07_g4.py --help
```

Use new run IDs for `targeted`, `prepare`, `smoke`, `gates`, `probe-check`, `calibrate` and `sample`.
Heavy actions require the recorded owner and the shared activity lock. A failed/interrupted strict run
needs its explicit failure review; that review does not convert the run to PASS. Separate off timing
and trace builds. The off and trace semantic matrices each require 225 native cells (450 total).
Formal admission binds strict regression, off gates, trace build/gates and calibration to actual raw
files and the exact artifacts. Derived development-only drivers are not formal sampling artifacts.

## Capacity, sampling and reporting

Retain N=64 capacity points. Coin transfer/split/merge can exceed the public object budget;
SyntheticFunction can exhaust the shared Grant history. Verify actual rejection, rollback and recovery;
do not count those cells as successful throughput. Read limits from common configuration, without
loosening one route. The independent oracle reconstructs expected bytes, values, versions, effects,
fees and final state rather than copying returned results.

The registered 52 points, three routes and ten independent rotating blocks give 1,560 cells. Each
successful cell has one cold, two warmup and 20 steady invocations. Report Coin and SyntheticFunction
separately. Use the frozen paired-block comparisons and 95% bootstrap intervals (10,000, seed 0).
Do not add nested diagnostic windows or subtract probe time from production samples. A calibration,
quick run or successful module build cannot substitute for complete admission, formal sampling and
verified data retrieval. See the [shared collection and acceptance requirements](#collection-and-acceptance).
