# Experiment records and adapter contracts

Machine configuration is TOML; registries use JSON-compatible YAML. Root-runner schema_version=1
checks minimum fields, IDs, enums, roles and evidence references, not complete scientific admission.

| Record | Required meaning |
| --- | --- |
| config/effective.json | Case/profile and complete input digests; TraceLevel→abi_trace_level mapping |
| run.json | Run/source/patch identity, execution key, case/profile/artifact identity, run_kind/fixture_kind and actual science status |
| raw attempt | Sample/seed/iteration/warmup, command, start/end, returncode/state; diagnostic command elapsed, not transaction latency |
| raw result | schema_version, case, kind, seed/iteration and typed terminal plus case-native data |
| Oracle stdout | JSON schema_version/status pass or semantic-fail/reason; exit 0 or1 respectively |
| checksums.json | Frozen inputs/prepare/run/raw/events/log bytes; later attempts cannot edit earlier evidence |
| derived/verification.json | Per-sample oracle, expected/completed counts, original checksum/sample identity and fixture boundary |
| tables/lineage.json | Run/check/sample/table digests |

Missing/crashed/invalid-JSON/schema-mismatched oracle is infrastructure failure. A nonzero adapter
with a structurally valid result may represent expected rejection, judged independently. No result
or timeout is infrastructure failure. Physical Slots/addresses/probe counters remain diagnostics,
not canonical business semantics. A synthetic fixture has no real Profile/Guest identities; use null.

[T6 source/handoff](../../workloads/t6-scan/v1/workload.json) has its own versioned plan/artifact/report
records; [measurement v2](measurement-v2.md) defines actual sequence identity, clocks and recovery.
[Normal](../../workloads/normal/v1/foundation.json) observations cover 17 business units, not an entire timing
plan; smoke is only its actual available CLI checks. [Sensitive](../../workloads/sensitive/v1/workload.json)
observations require continuous versions, rejection/rollback/recovery and actual memory evidence;
fixed/synthetic records cannot establish timing, native authenticity or science by changing labels.
These Host experiment schemas do not upgrade the chain wire.
