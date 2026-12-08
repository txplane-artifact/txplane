# Native Coin business workload

Quick-perf collection on a fresh installation uses `--no-vm-pgo`. The default optimized Host driver requires a matching trained profile for each selected backend. [First run and trained runs](../../scripts/performance/README.md#build-and-inspect)

The workload measures real Coin services, actual ledger changes and native-coin Gas settlement,
with an independent business oracle. It does not emulate transfer by changing an ordinary object's
owner or resetting balances between transactions. Amounts are smallest units: decimals=9,
`1 TX = 10^9` units; 1,200 units is 0.0000012 TX. Object count and amount are different quantities.

| Scene | Entry | Business per transaction |
| --- | --- | --- |
| business-coin-transfer-1 | coin_transfer_1 | Move one 1,200-unit Coin between accounts 42/43 |
| business-coin-transfer-3 | coin_transfer_3 | Batch three 400-unit Coins, total 1,200 |
| business-coin-pay-change | coin_pay_change | Split/pay 120 from account 42's 10,000-unit base Coin |
| business-coin-merge-pay | coin_merge_pay | Consume/merge 40 into the base, then split/pay 120 |

Deploy once and execute rounds 0–7 in order, without resetting state, versions or fees. Two funding
Coins become accounts 42/43's Gas objects; business execution pays actual native fees. Deployment is
uncharged by the current product path and is timed/snapshotted separately. Verify fixed initial supply,
fee pool, registration objects and balances independently. Storage pledge price is zero; no pledge/
refund claim is made. `tx_context::sender()` supplies trusted identity; a UID does not replace a Grant.
Only Coin service changes balances; USER readonly views cannot be written and tests do not remint.

```bash
cd contract-examples/txplane_perf_business
make CARGO_FLAGS="--offline --locked" all
```

Shared SDK rules select this build's ELF from Cargo JSON. Absolute `CARGO_TARGET_DIR` can select an
external cache, including spaces. Failed compilation must not copy a stale ELF. Metadata and BPA
require their own verification. Output `out/business_coin.bpa` supplies four `u32 round -> u32` entries;
each returns payment amount and emits one event containing round/sender/recipient/amount/change,
including the three-object batch's total 1,200.

From repository root, with a qualified reserved host and prepared environment:

```bash
target/quick-perf-venv/bin/python -B scripts/quick-perf.py --no-vm-pgo --memory-backend both --output target/quick-perf-pair/coin-business-01
```

Use a new output. Diagnostic and uninstrumented release binaries are separate, using the same
production execution path. Timing includes version read, encoding, submission, execution, in-memory
commit and Gas settlement; it excludes network/signature/consensus/durable disk and deployment.
