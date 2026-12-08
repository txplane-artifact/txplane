# Collection profiles

Use `--profile full` for complete collection, `--profile quick` for bounded verification, and `--target`
for experiment selection. Native formal records identify their frozen protocol as `paper`.
The native group's plan owns sample counts; a shared `paper.toml` is not a universal denominator.
`paper_candidate=true` declares intent, not scientific or archive acceptance.

Quick/debug work is limited verification/diagnosis. Initial compilation can exceed sampling time.
Independent outer blocks differ from in-process warmup. The `perf` workload-sequence entry has its
own protocol; it does not substitute for current domain-tradeoff formal sampling. Stress executes
only when explicitly registered and admitted. [Current protocol](../CURRENT-PROTOCOL.md) and each
[group page](../README.md) define actual denominators and completion conditions.

CPU/memory/disk fields declare budgets and provenance, not OS enforcement. Timeout is enforced by
the runner. Calibrate resources, seeds, repeats and warmup before collection; defaults are not a
statistical justification. `TraceLevel` maps to `abi_trace_level` in run records.

Preparation records host, CPU affinity, free disk and selected tools without dumping the complete
environment. Check the counters and resource limits actually recorded by each batch. Keep each paired
raw sequence's identity and timing window; compute residuals per observation. Report stage wall time
and transaction service time separately. Shared statistics live in `../support/runner/performance_stats.py`;
each group's current protocol controls admission, not an additional statistics implementation.
