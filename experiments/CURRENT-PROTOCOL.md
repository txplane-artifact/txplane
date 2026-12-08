# Current experiment protocol and evidence rules

This page defines new collection and maintenance checks for the distributed source. Frozen evidence
retains its original bytes, inputs, protocol and oracle. A HOLD/FAIL cannot become PASS by changing
its label or reinterpreting it with a different protocol. Current regression does not promise old
format compatibility. No older Git checkout is a prerequisite for the public current-source route.

## Public-entry regression obligations

The public collection entry selects E01–E06, E07-G1–G7 and E08–E10: 16 native units. `--target` selects
units; quick/full controls each selected unit's declared sampling. A single-unit run must prepare,
collect, verify and export itself. Its native commands, parameters and sample counts must match the
same unit selected through the full campaign.

Protocol/workload/checksum inputs ship with the source. A cold cache builds missing qualified
artifacts; a hit verifies actual dependencies, effective configuration, backend, role, tools and bytes.
Full uses each group's registered blocks, warmup and oracle, regardless of expected performance direction.
Each completed unit exports data/CSV and applicable figures/tables/macros from its own observations,
with input/output digests. Missing required evidence is failure; independent completed units remain usable.

Changes to scheduling also test CPU allocation, exclusive windows, independent progress after failure,
resume and exported checksums using bounded subprocesses. Build-before-sampling changes retain the
same artifact identity. Replayed security blocks use their actual allocated CPUs. Extension workload
and timing obligations are separate from scheduling priorities. Keep native locks, oracle and failure
checks; do not reduce a matrix merely to make a campaign finish.

## Prepare and inspect

Follow the [environment guide](../scripts/README.md), including its pinned Python constraints.
From repository root after activation:

```sh
./experiments/run.sh preflight --toolchains --output target/experiment-preflight.json
./experiments/run.sh check
./experiments/run.sh check --full
./experiments/run.sh reproduce --full --dry-run
```

Plain preflight INVENTORY_OK is inventory/dependency/ABI checking. READY from toolchain preflight
means preparation may start, not that an experiment passed. Preflight may compile test inventories;
check runs Python/script regressions without production experiment sampling. Full check includes
conditional integration tests whose unmet material requirements must remain explicit. The selected
Python must also reach subprocess build/configuration tools; 3.10 requires its pinned TOML backport.

Formal collection uses a clean committed current source, matching artifacts, inputs, configuration
and applicable strict acceptance. A working-tree diagnostic or fixture is not formal evidence.
Source traceability and compilation dependency identity are distinct: a source identity change or
unrelated README does not independently require recompiling unchanged inputs. A Markdown actually
read by a compiler/build script remains a real dependency.

## Reuse and resources

| Material or activity | Required decision |
| --- | --- |
| Compiled artifacts | Find candidate → check real inputs/tools/options/backend/role/PGO and every output → reuse if applicable; otherwise rebuild affected components/dependencies |
| Strict functional/full evidence | Share one applicable complete receipt per source/definition/backend across groups; check coverage, raw subreceipts and artifact identity. Missing/failed tests are not complete admission |
| Plans/templates/snapshots/training | Reuse only matching semantic inputs, generator and frozen settings; preserve original identity and reuse reason |
| Measurements | Classify maintenance versus measured-system/oracle/statistical changes. Reverify applicable raw separately; new samples still execute their native oracle |
| Build/non-timing parallelism | Allocate from actual physical CPU/SMT/LLC/NUMA, cgroup allowance, RAM and I/O; independent outputs, dependency order and cache locks are mandatory |
| Timing parallelism | Retain exclusive collection unless interference qualification proves the frozen arrangement meets a predeclared equivalence test. Nonsignificance is not equivalence |
| Parallel scaling | Preserve its native worker topology and whole-machine/resource barrier, especially full-core endpoints |
| Independent rebuilding | A cached artifact is not proof that the declared independent build occurred |

Maintenance classification and actual build-dependency keys are defined in this protocol together
with the runner's compile/reuse policy.
Maintenance-only checks can supplement applicable evidence without repeating an unchanged full
matrix. Statistical/oracle/case changes require separate review. Do not claim every native entry
automatically implements every reuse optimization; missing paths are explicit implementation limits.

## Maintenance of completed native runs

Keep the source, tools and effective configuration fixed throughout active collection. A clean source
checkout means committed, unmodified source; it does not mean clearing OS caches, disabling PGO or
mixing diagnostic/count/trace programs with uninstrumented timing. Preserve each role's own identity.

A plan needs one complete applicable strict-regression receipt per backend and tested definition,
shared by its consumers. Inspect original subreceipts, coverage, actual tools and artifacts; do not
assemble partial supplements into a full PASS. The control/security entry accepts
`TXPLANE_STRICT_REUSE` only for an independently verified applicable proof. Clear or replace that
binding when its source or scope changes. A reused functional receipt never establishes that the
machine is currently idle: capture the real owner while its process is alive, then observe actual
resource release before admitting timing. Do not fabricate a PID or owner record after completion.

Across E01–E10, the applicability check retains the raw SHA-256 of each root `txplane.toml`.
When those hashes differ, it verifies both original texts and compares their parsed values.
Comments and formatting preserve applicability. Changing a key, value, type, array order or file
mode blocks reuse. The original strict run keeps its producer commit and backend.

For completed E03 measurements, use the registered maintenance-verification route described by the
[domain guide](e03-domain-tradeoff/README.md), retaining original pilot, semantic and raw evidence.
Do not launch a new full collection merely to refresh a report. If an existing pilot is accepted by
the native entry, it must still match the build, topology, warmup and protocol, and every new sample
still executes its native checks. Reporting changes cannot remove a required pilot or in-window
oracle, change a denominator, retag old samples or replace failed attempts with favorable retries.

A composite timing task that explicitly includes preparation must drain other tasks and retain its
registered exclusive-preparation barrier. It cannot be relabeled as an ordinary build task to permit
unqualified overlap. CPU/worker, memory and I/O limits are separate reservations; I/O slots do not
substitute for physical-core or compiler-job budgets. Keep the same admitted native measurement
block, comparison order and resource plan during failure, cancellation and resume. See
the native resource and qualification contract in this protocol.

## Evidence layers and receipt locations

`science_pass` applies only to the result's stated science_scope and complete registered matrix,
native oracle and sampling. Inspect science_acceptance.checks/missing. Preflight, synthetic fixtures,
dirty quick runs and partial supplements cannot obtain full-group status. Performance reports retain
paired effects, intervals, failures, capacity rejection and negative benefits. An interval crossing zero
cannot support a definite benefit, but a slower valid point remains valid evidence.

| Unit | Scientific/native result location and current denominator |
| --- | --- |
| E01 | batch design-verification.json; nine functional/fault classes × three seeds once = 27 semantic samples, no timing warmup |
| E02 | batch summary.json; 152 authorization/layout/family items; full fresh/replay/history; no full-C1 claim or forced total-fee equality |
| E03 | R07 completion.json; 193 semantic/boundary items, 98 performance configurations; current revision 3 uses 20 blocks × 50 steady samples |
| E04 | summary.json; all 399 registered targets, strict/counterfactual/physical-effect evidence; partial engineering samples are not closure |
| E05 | summary.json; all three cases, three full seeds; COMP 1,050 items cannot be replaced by a 780-item supplement |
| E06 | R07 completion.json; seven registered diagnostic sequences, measured stage attribution and explicit residuals |
| E07-G1/G5/G6 | R06 completion.json; complete native semantics and fixed paired blocks |
| E07-G2 | Both write-locality and full-read studies, real immutable CoW source, transport evidence, same interpreter and full positive/negative matrix |
| E07-G3 | final acceptance.json acceptance.science_pass; five semantic gates, calibration/retrieval and 12 blocks × 20 steady |
| E07-G4 | samples/statistics.json; 225 off + 225 trace semantic cells; Coin continuation/cross-domain obligations; 10 blocks × 20 steady |
| E07-G7 | measurement/summary.json plus archive acceptance.json; 468 semantic cells; 10 scenarios × four organizations × 12 blocks × 20 steady |
| E08 | A–F summary.json; A–E once for each of three full seeds, F one independent rebuild; representative and crossover studies have separate verification/summary |
| E08 crossover | 22 points × 12 paired blocks × two backends × (1 cold + 1 warmup + 3 measured) = 2,640 transactions; paired pointwise 95% intervals |
| E09 | Application functional summary (28 items), service timing (27 items), PGO holdout summaries; measurement_valid/formal_sampling_eligible remain separate |
| E10 | full strong-scaling summary.json; 4 cells per distinct core point + 14 controls (42 cells on the 32-core reference host), 10 blocks × 2,000 transactions per cell/block |

The group pages give actual commands and additional gates. A timing sequence can contain multiple
transactions; do not interchange their denominators. Representative/quick coverage and complete
scientific coverage remain separate. Use preflight --coverage FILE.json for explicit covered-ID checks;
it does not replace native oracles.

G7 archive-acceptance.v3 status=PASS additionally checks moved-archive verification and two independent
redraws, with portable_checks and reconstructed_files. Crossover formal_sampling_eligible distinguishes
normal full sampling from interference-calibration control data; quick reports remain pilot data.
Do not infer eligibility from a plotted curve.

## Calibration and failure recovery

Current G1/G5/G6/G7 control plans use txplane.calibration-equivalence.v3: ten independent paired
control blocks for the first three, twelve for G7. A 95% interval wholly inside [-1%, +1%] establishes
that comparison's equivalence. Crossing a boundary, faster or slower, is reported and does not suppress
formal sampling. same_source_equivalent records the separate all-controls conclusion. Fixed sample
count, pairing, semantics and timer checks remain mandatory. New controls and variants use the same
current source, Kernel and matching workload bytes.

A unit's missing samples, bad hashes, semantic/timer failures retain actual error and expected count.
Continue independent tasks. Resume rechecks export inventories and all digests; failed timing blocks
must not be spliced into a new batch. A reboot may require a new native attempt for unfinished work;
retain interrupted originals and complete applicable outputs. E09 application failure need not prevent
independent PGO work. E08 paths wait only for the inputs they actually consume.

## Machine inputs and current-source boundaries

G2 pins `experiments/support/runner/e07_g2_object_scale.py` in the case's design-source.json and
seals `g2-object-transport.json` from that module. Each run retains its own frozen protocol and
SHA-256. See the [group guide](e07-conditional-sharing/README.md).
Current G2 import requires both locality and complete-read evidence, not a retired touched-page matrix.
Current G5 controls require their declared actual retained ELF/ABI. Local tests preserve mandatory
failure/fee/rollback checks without granting native-measurement status.

Frozen reports and archive inputs describe their own run. Current maintenance instructions must
stand alone in English. Protocol changes update generators, independent oracles, coverage tests and
operation pages together; do not change a frozen input or receipt to make it satisfy a new protocol.
