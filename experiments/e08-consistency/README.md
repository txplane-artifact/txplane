# Consistency and independent reproduction

**Do two backends agree on transaction semantics, and where does their performance cross over?** The December 8 [A–F receipt](../publication/e01-e10-fadbef80-20261208/data/E08/data/e08_consistency/summary.json) records a scoped pass. Compare terminal status, receipt effects and final ledger state exactly under the declared conditions. F also rebuilds and rechecks a bounded example. The 174 representative sequences test selected paths; full-event coverage and global H6-S remain open. The separate [22-point crossover table](../publication/e01-e10-fadbef80-20261208/data/E08/data/e08_crossover/summary.csv) reports sampled performance. Compare paired estimates and uncertainty for the same workload; exact wall-clock equality is not a correctness criterion.

The current full A–F batch runs A–E once per seed (three seeds), plus one independent F rebuild.
Complete native checks/negatives determine its stated science_scope, not universal H6 or release
approval. [Current protocol](../CURRENT-PROTOCOL.md) owns sampling and receipt interpretation.
The reviewer E08 target also runs the [backend crossover](#backend-crossover). The A–F entry
records its own consistency results.

| Path | Required scope |
| --- | --- |
| A/B/C/D | Native cache, terminal, history and off/count/trace obligations |
| E | Same-input software-only/host-only complete per-transaction results and final state; no dual-backend functional image/fallback |
| F | Independent current-source rebuild and real minimal example plus frozen-raw recomputation |
| G1/G2 representatives | Recovery/rejection/reuse and both object locality/full-read paired studies, including body/receipt/transport and count/off consistency |
| Other placement/lifetime/organization representatives | 174 preregistered backend/probe sequences: large inputs, continuation, temporary writes/denial, rollback/recovery and four organizations |
| Artifact cache | Both cache policies off/count/trace and actual clear/rebuild; no invented trace from counts |
| Complete full-event/H6-S | Not established by this bounded coverage |

F allows 3,600 seconds for build/real example, 300 for the native example and 300 for archive
recomputation, with 3,900 outer bound and four compilation CPUs. Timeout/interruption is not PASS.

## Backend crossover

Run `./experiments/run.sh reproduce --quick --target E08` (or `--full`) for fresh paired Software/Host
measurements. The crossover compares memory operations, active pages and cross-domain calls.
The verifier checks the raw backend receipts and writes `summary.csv` and `summary.json` for this run.
Keep the eligibility and environment JSON beside the CSV when redrawing its ratios and intervals.

```sh
./experiments/run.sh paper-figures E08 --crossover-csv /path/to/run/summary.csv --output /path/to/figures
```

## Run and verify

From repository root with pinned tools/resources; choose new run/output IDs:

```sh
./experiments/run.sh all E08 --profile quick --batch-id r08-NEW
./experiments/run.sh verify E08 --profile quick --batch-id r08-NEW
python3 -B experiments/support/runner/e08_representatives.py plan
python3 -B experiments/support/runner/e08_representatives.py all \
  --output experiments/results/E08/quick/r08-representatives-NEW \
  --resource-owner RESOURCE_OWNER.json
python3 -B experiments/support/runner/e08_representatives.py verify \
  --output experiments/results/E08/quick/r08-representatives-NEW
```

```sh
./experiments/run.sh reproduce --from-archived --target E08
```

```sh
./experiments/run.sh --profile debug all E08 --case E08-LOOP-PAIR \
  --loop-artifacts "${LOOP_ARTIFACTS:?set the built artifact manifest}"
```

Representatives normally collect their own G1 recovery and G2 locality/full-read count/off evidence
once per semantic unit. Explicit --g1/--g2 may reverify applicable complete originals. --g2 requires
g2-studies.json or the corresponding native batch, both write-locality rw-count/rw-off and full-read
rw-count/ro-count/rw-off/ro-off. Explicit quick/full G2 performance inputs have 462/1,029 sequences,
not transactions; independent representative collection uses its own equivalence profile.
No retired touched-page-only matrix qualifies. Current G2 covers Software-MMU/common interpreter/off-
count, not unobserved Host/trace. A faster zero-copy point is not an acceptance requirement.

Artifacts, source identities, layout audits and frozen oracle are rechecked rather than trusting
summary.json. Portability preserves original request bytes/paths/digests and resolves them to copied
files; it never rewrites sealed CSV/raw. Missing arms/sequences, bad identities, substitution,
nonzero exit and business inconsistency reject. Compare full business/fees/canonical state within
each probe mode; across modes remove only predeclared observation fields and report probe fee differences.

Move complete evidence with its frozen replay tools; do not depend on build caches or original source
paths. Keep raw stdout/stderr, attempts and source/artifact hashes. Archived rendering is not new
collection. A standalone probe or loop diagnostic needs the explicit actual artifact manifest and
cannot satisfy complete-group or performance admission.

Harness checks separately read [harness.json](expected/harness.json) and
[summary-policy.json](expected/summary-policy.json) for synthetic lifecycle and summary decisions.
These independent expectations cannot be generated from the candidate output being checked.
Real Guest execution, dirty tracking and cross-backend equivalence require their own native batches.
