# Shared persistent-counter workload

Quick-perf collection on a fresh installation uses `--no-vm-pgo`. The default optimized Host driver requires a matching trained profile for each selected backend. [First run and trained runs](../../scripts/performance/README.md#build-and-inspect)

Two accounts share contract 100/key 1, binding account 42's object 101. Its 16-byte body stores
`[admin=42, value]`. Calls use actual bound authority, not sender-provided counter input. The oracle
checks caller identity from encoded transactions and Gas payer. Local declared type 7 is registered
at deployment; the driver initializes object 101 using its final type, not a guessed global number.

| Case | Initial value | Eight calls |
| --- | --- | --- |
| shared-counter-increment | 0 | Accounts 42/43 alternate; +1 each; return/event 1..8; version reaches 8 |
| shared-counter-read | 7 | Accounts alternate; return/event 7; no UPDATE; version stays 0 |

Each case creates/deploys once and preserves committed state across its eight calls. Gas objects
90/89 are separate; verify payer balance/version and the other account's unchanged balance.
The readonly business uses the declared writable Grant but does not write; no UPDATE does not mean
zero object fees. Admin remains 42. Admin set/delete, failure and concurrent contention are outside scope.

Call 1 is cold, 2–3 warmup, 4–8 steady service time/success TPS. The window is run_next. Production
release has no observation probes; endpoint reading occurs outside it. Diagnostic builds separately
read per-transaction state. Both use an independent oracle for bytes, returns, events, ownership,
versions, bindings and fees; backends also compare Gas/instructions. This is not consensus/network throughput.

From repository root:

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py --no-vm-pgo \
  --memory-backend both --case shared-counter-increment --case shared-counter-read \
  --repetitions 3 --output target/quick-perf-pair/shared-counter-01
```

Standalone build: `make -C contract-examples/txplane_perf_counter CARGO_FLAGS="--offline --locked" all`.
Output is `out/shared_counter.bpa`; entries take u32 round 0..7 and return u32.
Shared SDK rules take actual Cargo JSON artifacts, respecting absolute CARGO_TARGET_DIR including
spaces. Failed build cannot copy stale ELF. Current metadata/packing uses stable-v1 target checks;
ordinary entry markers describe metadata while `txplane_domain_entry!` performs actual dispatch.
