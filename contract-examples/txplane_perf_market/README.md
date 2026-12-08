# Existing-asset swap and liquidation workload

Quick-perf collection on a fresh installation uses `--no-vm-pgo`. The default optimized Host driver requires a matching trained profile for each selected backend. [First run and trained runs](../../scripts/performance/README.md#build-and-inspect)

A fixed-rule application benchmark using actual SDK object adapters and Kernel authorization;
it is not a production exchange or price-discovery mechanism. Before timing, the driver inserts three
existing type-7/layout-9 objects. The contract has no CREATE permission.

| Object | Owner | Little-endian u64 fields / normal initial state |
| --- | --- | --- |
| Wallet 97 | Account(42) | BASE=100, QUOTE=1200 |
| Pool 98 | Contract(100) | BASE=600, QUOTE=2000 |
| Position 99 | Contract(100) | debt=100 QUOTE, collateral=50 BASE, price=2, fee=0 |

Wallet is sender-provided RW borrowing; pool/position use domain-bound writes with fixed
policy_id=u32::MAX. Caller cannot substitute these policies. Three slots and one u32 are fixture
choices, not ABI limits; use the shared resource budget and actual Profile.

- `swap(10)` pays 21 QUOTE including fee 1 for 10 BASE. The fee remains in pool and is recorded
  in position accounting without double-counting assets. Locked collateral cannot be sold.
- `liquidate(20)` requires collateral/debt strictly below 150%; equality rejects. Repay 20 QUOTE
  for 10 BASE plus reward 1. Debt/collateral decrease together; price 2 and lot 20 avoid rounding ambiguity.
- Abort variants write/emit then panic(77). Verify complete ledger rollback, then retry normally in
  the same process/ledger. Rule rejection panic(78) covers zero, healthy debt 40 and exact 150% collateral 75.

The independent Python model checks owners, versions, BASE=700/QUOTE=3200 conservation, debt,
collateral, fees, returns/events and rollback. Gas-object/FeeSettlement checks include failed calls.
Collateral is locked pool value; debt is a liability, not an extra balance.

```bash
make -C contract-examples/txplane_perf_market all
python3 -B experiments/support/runner/t6_build.py build \
  --workload application --profile quick --directory target/application-v2-build
python3 -B experiments/support/runner/main.py all E06 \
  --case E06-APPLICATION --profile quick \
  --workload-build target/application-v2-build --run-id application-v2-quick
```

Use new directory/run ID. Genesis/deploy are outside the business timing window. The application
plan has six transfer cells and seven market cells. Quick proves scoped execution/business checks,
not formal p95/p99 or a performance benefit.
