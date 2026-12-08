# Protection-domain granularity and trust/cost tradeoffs

**When does placing mutually trusting contracts in a shared domain pay for its weaker isolation?** For warm, callback-free calls in the December 8 data, grouping A/B/C reduced wall time by 32.0% when both calls stayed inside and increased it by 11.7% when both went outside. Each percentage divides a 20-pair difference by the separate-domain p50. The estimated crossover interpolates between sampled points. [Paired estimates and intervals](../publication/e01-e10-fadbef80-20261208/data/E03/data/e03/paired-wall.tsv)

Compare separate domains, a closed trust group and static linkage under the same business result,
object authority and failure rules. [Workload contract](../workloads/domain-tradeoff/v1/contract.json)
and [domain_workloads.py](../support/runner/domain_workloads.py) define the matrix.

## Run or redraw

From the repository root, [activate the frozen plotting environment](../publication/README.md#install-the-frozen-plotting-environment) to redraw the archived figure:

```sh
./experiments/run.sh reproduce --from-archived --target E03 --verify-reproducible \
  --dataset experiments/publication/e01-e10-fadbef80-20261208 --output "$(mktemp -d)/e03"
```

For **new native measurements**, prepare the pinned build tools, a qualified physical CPU and a fresh output directory. Preview the full plan first:

```sh
./experiments/run.sh reproduce --full --dry-run --target E03
```

Run the bounded engineering check:

```sh
./experiments/run.sh reproduce --quick --target E03
```

To collect the full E03 matrix:

```sh
./experiments/run.sh reproduce --full --target E03
```

## Semantics and mandatory boundaries

A trust group is one protection subject. Mapped/allowed member data, heap and stack are shared;
member layout and separate call stacks are not member ACLs. Group jal/jalr calls create no new
Domain, Frame, Slot, MemoryView or cross-domain Grant. Outside-group calls use actual CallImport/KCALL.
Other-slot/private memory, Kernel, guards/unmapped pages, RO/NX, direct cross-domain jumps and
object Grants still reject. The experiment adds no Guest ABI or experimental permission bypass.

The generator uses one business.rs: 4,096-byte object, counter excluded from scan, final byte 7,
eight total scans returning 56, counter write and event. Graphs include A1→B1→A2, noncallback A/B/C
and outside-group X. Static A/B/C bodies are genuinely noninlined and checked by symbols,
disassembly and deployed executable bytes. Heap/stack are 64 KiB. Actual loader-initialized heap
avoids the 260-byte envelope; live synchronous stack buffers retain canaries.

## Matrix, artifacts and evidence

All 193 semantic/boundary items remain in quick; it reduces samples, not cases. Cover basic deployment/
callback/internal-external paths; shared data/heap/stack reads/writes; runtime RO/NX/guard/unmapped/
other-slot/Kernel/jump boundaries; post-write/event failure and recovery; and actual material-rejection
cases for members, hashes, ImportIDs, entry ABI, closure, Slot, link table and layout.

Single factors include three organizations, member/declared-member scale, call depth, external-call
ratio and cold/warm/callback strata. Use exact production manifest closures. The fixed internal
artifact pool supports scale/declaration curves without an unused X and uses one entry per member;
other boundaries use the full pool. Do not causally pair across different artifact pools or confuse
logical idle members with physically retained static code. Preserve directory holes and artifact flavor.
A's internal entry has policy_id=2 as its bound; cross-domain callback still requests READ and suspends/
restores parent Grant. B/C remain readonly. These are experiment parameters, not a new Guest ABI.

Material rejection captures a legitimate real preload input, verifies it with production validation,
changes one copy and replays the same validator. Record actual rejected layer/reason and exact bytes;
it is not evidence of an unrelated executed business failure.

## Sampling and clocks

There are 98 independent performance configurations from the 193 required items. Current full
revision 3 freezes 20 independent paired blocks, normally 50 steady samples per block (100 only if
same-artifact pilot evidence supports freezing it before collection). Report paired block mean
differences and 95% intervals; p50 describes typical time, p95 has its declared qualification.
Retain wide/cross-zero/negative intervals. No automatic p99-driven expansion or selective slow-point rerun.

The perf pilot compares performance/serial-reference and serial-reference/setup-reference
medians within each of three 20-sample blocks. Under optimization admission rule v2, wall or
process-CPU deviations above 10% are warnings, including deviations caused by host jitter.
Paper preparation prints the affected case, block, metric, medians and deviation, then continues.
The original observations and threshold results remain in the pilot summary and the frozen
optimization-pilot proof; `status=warning` is accepted by preparation and offline validation.
The `passed` count includes admitted comparisons with timing warnings; `warned` counts comparisons
with out-of-range timing independently of correctness. Semantic/deterministic mismatches, CPU
mismatches and incomplete or invalid evidence still block admission.

Warmup rule v2 also treats deviations above 10% as warnings. It retains all 64 service times
in each of the three independent blocks per warm cell. The global maximum of each block's
earliest passing candidate remains the frozen warmup count even if a different block exceeds
the threshold when rechecked at that count. If any block has no passing candidate among
0/2/4/8/16/32, the predefined fallback is 32 warmup transactions. Such evidence has
`status=warning`, `converged=false` and a concrete `warmup_transactions`; it is accepted by
preparation, execution, recollection and offline export verification. Missing, duplicate or
invalid raw observations remain errors. No block or outlier is removed and no measurement is
retried to obtain better timing.

Across E03's sampling revisions, CI width and first/last-block drift thresholds are advisory:
a complete valid population can finish without passing those numerical thresholds. Clock
resolution thresholds are advisory too. Collection prints `WARNING E03` and saves structured
`warnings` in the summary, including the frozen pilot warnings in the formal measurement.
Precision flags, diagnostic estimates and unresolved clocks keep their actual values;
warnings do not turn unqualified measurements into qualified scientific evidence.

Service wall is run_next. Process CPU encloses execute_next and its threads; it is not exclusive
Guest time. Cold samples use fresh ledger/factory/cache/object, not a controlled OS cold boot.
Off/count/trace are separately collected and calibrated against full receipts, Gas/Fee, state and
artifact/input/temperature identities. Trace-only readbacks cannot be claimed for every mode.
Production coarse stage diagnostics are separate from formal off distributions.

Actual call spans run from retired link-register call to matching return in the same view. Nested
inclusive spans are not additive or exclusive callee costs. Measure clock brackets/empty loops;
intervals below ten times measurement overhead must be merged or left unresolved, not corrected by
a guessed constant. Preserve all failed attempts and outliers; only predeclared infrastructure
block retries are allowed.

Current native processes use setarch x86_64 -R for declared address-layout control. Preserve maps,
PID/start identity/personality/load base for correctness, calibration and measurement processes;
missing/control failure is failure, not a reason to delete a point. Do not alter system-wide ASLR.

## Completion

matrix_complete is semantic/oracle completeness, not engineering/science admission. e03_complete
also requires the full frozen block/sample population and terminal decision, probe equivalence,
valid wall/CPU calibration evidence and source-bound engineering checks, including actual
cold-snapshot domain_sequence tests and their registered companion suites. Numerical threshold
warnings do not block E03 completion, execution, replay or export. Missing/invalid observations,
failed executions and correctness/provenance mismatches still do. Record statistical qualification
and unresolved clocks separately; completing a run does not approve every metric.
Scientific C2/H0/H1/H5/H6-S and independent ArtifactReady still need their
own evidence. A group need not be faster to be valid. See [reuse/operations](../CURRENT-PROTOCOL.md).

To check the published result, inspect the [paired wall-time differences and 95% confidence intervals](../publication/e01-e10-fadbef80-20261208/data/E03/data/e03/paired-wall.tsv)
or [redraw the E03 figure](#run-or-redraw) from the supplied data.

If you have a complete native E03 export, unpack it and run `python3 -B verify.py` from the directory
containing `run/` and `build/` to verify the recorded run offline. To measure the distribution on a new
machine, run the pilot and the fixed formal collection on that machine.
