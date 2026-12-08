# Transaction cost breakdown and attribution

**Where does transaction time go?** The production run measures end-to-end service time. A separate instrumented replay attributes part of the work to Kernel operations and reports the unexplained residual. The two measurements use different builds and cannot be added together.

E06 reuses production deployment,
ledger-sequence drivers, independent business oracles and matching frozen artifacts; there is no second
VM. Source paths, actual compile inputs and cache applicability follow
[the shared rules](../CURRENT-PROTOCOL.md). Functional PASS, local timing and
offline redraw do not establish optimization benefit or complete P1-Cost/H5/H6-S.

**December 8 result.** Seven representative workloads contributed 26 transactions per block over seven production blocks (49 processes). Use the [quiet production stage medians](../publication/e01-e10-fadbef80-20261208/data/E06/data/e06/paper-numbers.csv) for outer latency and the [sparse replay breakdown](../publication/e01-e10-fadbef80-20261208/data/E06/data/e06/kernel-costs.csv) for within-workload attribution. The formal STAGES matrix has its own admission rules and receipts. A verified representative or archived plot alone cannot establish full P1-Cost.

## Choose a route

| Goal | Entry | What to inspect |
| --- | --- | --- |
| Inspect the supplied paper results | [Plot guide](../support/plot/README.md) and [frozen inputs](../publication/README.md) | Figures, source inputs and recorded eligibility |
| Collect the current representative set | [Collection procedure](operations.md#representative-collection) | Native raw records, independent checks and measured stages |
| Run a declared STAGES cell or campaign | [Operations](operations.md#build-prepare-sample-and-reverify-one-cell) | Complete sequences, engineering/formal admission and missing obligations |
| Explain a transaction | [Profiler](operations.md#guide-docs-transaction-profiling) | JSONL transitions, Frames, stages and overlapping spans |
| Recheck a portable archive | [Archive verification](operations.md#archive-and-portable-verify) | Frozen raw, checksums, independent verifier and admission result |

<a id="guide-docs-transaction-profiling"></a>
<a id="guide-experiments-e06-cost-breakdown-measurement"></a>

The detailed [profiling procedure](operations.md#guide-docs-transaction-profiling) and
[measurement interpretation](operations.md#guide-experiments-e06-cost-breakdown-measurement)
are maintained in the operations manual.

## Production, sparse replay and fine diagnostics

The bounded representative set has seven sequences: minimal, eight separate-domain calls, mixed 1 MiB
security placement, eight Coin split/use/merge rounds, 64-call frame reuse, and artifact cache reuse/
bypass. Each has a sparse replay and independent per-PC check. Production timing uses independent
blocks and the same business/coarse checks. Report service/VM time separately from diagnostic clocks,
unknown residuals and wrapper work. The English [measurement contract](operations.md#guide-experiments-e06-cost-breakdown-measurement)
and [transaction profiler](operations.md#guide-docs-transaction-profiling) define actual collection.

The explain business entry replays the application workloads; panel uses its actual 26-case contracts,
entries, eight-call sequences and independent oracles. Its domain-payment suite adds matched D1/D2
calls and native Coin change. A selected transaction still executes prerequisite setup/history.
Do not treat vm.run_to_exit as Guest-only time.

## Measurement policy and evidence limits

New STAGES freezes [measurement-policy.json](config/measurement-policy.json),
[baselines.json](config/baselines.json), [formal-matrix.json](config/formal-matrix.json) and actual
build/input identity. Cover depth, failures and cold/warm strata through real entry paths. An
independent business model checks receipts/state before probe comparison. Hand-computed accounting
vectors and counterexamples are in [test_e06_cost.py](../support/runner/tests/test_e06_cost.py).
Insufficient chain-sequence capacity reports `BLOCKED_BY_CHAIN_SEQUENCE_CAPACITY` with null tails.
Each transaction preserves monotonic wall, thread CPU, VM instruction and Gas observations.
Before a process runs, record 128 empty wall/CPU brackets, 32 empty-loop samples, empty stage guards
and clock resolution. Nanosecond units are not nanosecond accuracy; never subtract a guessed constant.

Exclusive attributed stages + coarse unclassified intervals + uncovered residual must exactly equal
that transaction's service wall. Derive residual per transaction before stratifying; subtracting stage
medians is invalid. Residual ≤10%, ≤20% and >20% mean major stages explained, partial and
UNEXPLAINED_RESIDUAL respectively, not whole-experiment acceptance. Inclusive overlapping diagnostic
spans must not be added to that ledger. wall−CPU is not measured wait time. Missing PMU is unavailable;
unobserved values stay null, not zero. Intervals below ten times guard overhead are unresolved or
need a separately declared safe aggregate workload.

Preserve successful/rejected, deploy/warmup/measure/recovery and first/steady roles. Independent
processes are bootstrap clusters; at least seven are required for mean 95% intervals. p95/p99 also
require total 1,000/10,000, at least seven sequences, per-sequence 200/2,000 and between-sequence
quantile span/median ≤20%; otherwise null plus reason. These tails remain engineering diagnostics.
All outliers and expected rejections remain; failed collection invalidates its complete sequence.

## Formal and engineering admission

The frozen matrix covers declared object sizes/pages/depth/read-write ratio, supported return lengths
0/4/8/16 bytes, reference/direct/IPC, cold/warm, success/early/late/OOG and first/steady/recovery/rebuild.
It is a finite declared coverage set, not an impossible implicit Cartesian product. Missing factor
levels, dirty build, absent same-plan A/A, insufficient actual request counts or capacity blocks before
execution. A larger number written on a cell is not a sampled transaction.

Read admission_levels.engineering and formal separately. Engineering still requires the complete
declared matrix, six baselines, seven independent pairs, same-plan A/A, off/count/trace, business/
failure equivalence, stage ledger and clean source. It can retain PARTIAL mechanisms/insufficient tail;
formal additionally requires residual, tail, sampling_capacity and uncovered obligations to close.
Top-level ARCHIVED_NOT_ADMITTED remains when formal does not pass; science_pass is not silently set.
An engineering CLI exit rule cannot rewrite campaign scope or thresholds.

Formal stages, in order: clean build provenance; complete factors; six verified baselines; independent
same-build A/A; success/reject/OOG/rollback/retry matrix; qualified tails; direct lifecycle/residual
observations; full portable raw/derived/admission replay. Any failure preserves originals and blocks
formal promotion. A/A freezes maximum absolute symmetric paired mean difference 5% per cell/outcome/
role/lifecycle. off/count and off/trace are separate controls; count has no stage clock and cannot
supply zero-valued time. Transport difference is not probe overhead.

Formal execution budgets are frozen separately: 1,800 diagnostic / 3,600 timing seconds, calibration
uses at most 80% (20% headroom). They are process/JSON deadlines, not Gas/noise/tail thresholds.
Calibration executes complete actual requests, including 2,000 measurements and declared recovery,
checks CPU policy, state/Gas/OOG/receiver/reset, and never silently increases timeout. Its
CALIBRATED_NOT_ADMITTED applies only to the selected cell/comparison; it is not seven formal repeats.

## Baselines, transport and lifecycle

| Baseline | Actual scope and restrictions |
| --- | --- |
| Direct/IPC copy | Real consumed receiver and writeback/discard; full transaction/failure/lifecycle coverage still needs actual evidence |
| Same/separate domain | Matched readonly d2-partial versus d1, same object/calls/probe/seed/repeat; operation/partial only, not pure switching or security equivalence |
| Cold rebuild | Actual per-invoke cache/idle-engine teardown/rebuild inside service, retaining ledger/dedup/active configuration; no engine reuse or OS/CPU cold claim |
| Host path | Actual captured FUNCTION SHA input → same host_call implementation after the sequence, independent hash oracle; operation/partial, excludes gate/Grant/Gas/commit |

Pair full input/prior state/Gas policy and canonical business/error/receipt/events/reset/actual Gas.
Do not infer rollback/retry/stale-view safety from successful samples. The readonly domain pair must
return 7 with unchanged bytes/version/owner, no events/effects and actual declared closure/call count;
Gas, instructions, Frame/Grant/hook/security scope differ and are separately reported.
HOST-PATH requires nonempty actual calls; eight warmups and 32×32 service calls in one process are
not independent-process repeats or full-transaction confidence evidence.

Experimental e06-transport retains production Grant/WriteWatch authority. Direct-copy copies checked
KCALL input into a genuinely read receiver. IPC-copy derives actual current-view object ranges,
copies through an intermediate buffer, reacquires rights/data on every CONTEXT and writes back on
the next ECALL. OOG/fault discards unreturned windows and reclaim clears receivers. Bound is 16 MiB/
4,096 ranges; no fallback. Copies include authorized page padding and existing ABI copies remain;
no minimal-copy/zero-copy claim follows. Preserve actual receiver reads/writes, writeback/discard
and buffer high-water evidence. Only named parse/prelink diagnostic clock fields are normalized;
original receipts and other cache/Frame/Grant evidence remain.

Diagnostic events/inclusive spans come from actual trap/context/Grant/query, memory publication/
translation, resolver, stage/abort and reclaim/reset/rebuild boundaries. They do not produce exclusive
Guest wall time or hardware TLB cycles. Successful stage decomposes real read/wire/authority/watch/
event/result/object-materialization spans; stage_authority is Host final validation, not Guest Grant
cost, and materialization includes checking/copying rather than pure memcpy. Deploy does not execute
Guest VM and must not receive fabricated reset events. Symbol ELF must match every executed segment.
Instruction-body counts include faulting bodies and exclude preflight/OOG; they are not retired counts
or wall cost. Count plus unclassified bodies must equal actual Kernel body total.

Lifecycle rows separate prepare, activate, first, steady, reclaim/reset, eviction/rebuild, recovery
and amortized cost. Only actual named spans support nonservice rows. No direct activation clock means
NOT_OBSERVED/null; no declared amortization denominator means NOT_COMPUTED/null. Cache benefit,
page sharing and lazy cleanup are handed to independent architecture paired studies, not subtracted
from residual to invent explained time.

## Long sequences, failure and recovery

Formal T6 uses seven independent repeats, five warmup and 2,000 measured transactions, with actual
deploy+warmup+measure ≤4,096. Sensitive failure sequences use five same-operation failed warmups then
2,000 pairs of same-operation failure/retry plus immediate minimal recovery (4,006 including deploy).
Successful sequences use five warmup +2,000 same-operation calls (2,006 including deploy), preserving
ledger and increasing object versions through 2,005. These are steady-state, not independent first calls.
Sixty-five of 71 sensitive cells have sufficient planned length; create-1/4/8 and late-1/4/8-control
remain short with explicit growth/resource blockers. Do not reset/delete their created objects to
manufacture capacity. Sampling selection is not the complete cross-workload campaign.

IPC commit, read-before-write rejection, post-write rejection and receiver OOG require actual
copied-receiver consumption and exact rollback/version/event/retired-access evidence. CALL_ENTER
entry rejection is distinct: prove actual configured deny before receiver publication, zero receiver
counts, SemanticError77 and no stage. It is a publication-boundary case, not copy-byte cost, and
cannot replace successful/late/OOG receiver coverage or stale-view checks.

First-invoke builds fresh runner/ledger/factory for each actual deploy/first call with unique identities;
seven independent sequences of at least 2,000 measured samples remain required. Never relabel a
steady-state or prior diagnostic sample. Capacity/hidden-deployment rules belong to the versioned request.

Bounded long runs preserve one process/ledger/factory, stream receipt segments and retain dedup IDs;
there is no O(1) whole-chain-memory claim. Transaction/duration completion differs from RSS/output/
history resource stop. Limits are cooperative at transaction boundaries, not cgroup hard enforcement;
no cross-process ledger resume is promised. Service time differs from elapsed preparation/output/
verification. RSS samples are neither instantaneous peak nor exclusive VM memory. Exit 0 complete,
1 valid resource stop, 2 invalid input/evidence/infrastructure. Freeze failure mixes/recovery windows
and cache-activation cycles before running. POLICY genesis is not hot update. Governance preparation,
overlap, exposed work and wait overlap and cannot simply be added.

A campaign freezes CPU/controller allocation, deadline, free-space reserves, attempts and cooldown.
Parallel modes require actual physical/SMT separation and interference qualification, not affinity
alone. At most 1–3 complete attempts, first-complete-attempt-retain-all. A complete noisy A/A cannot
be replaced by a better run; no successful-prefix splicing. Provenance/environment/invariant drift
stops the campaign. completed.json is execution completeness, not admission.

## Delivery and unresolved evidence

Raw, frozen input, artifact identities, checksums and the actual offline verifier are required for
external reproduction. A method/index/HTML or local absolute path is not a downloadable complete package.
Compilation caches cannot recover deleted measurements. Archive generation may succeed while formal
admission remains ARCHIVED_NOT_ADMITTED; inspect both acceptance levels and missing obligations.
For a new STAGES run, inspect the paired A/A noise and tail eligibility for each stratum in its admission report before interpreting p95 or p99.
