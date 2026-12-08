# Portfolio rebalance workload

Quick-perf collection on a fresh installation uses `--no-vm-pgo`. The default optimized Host driver requires a matching trained profile for each selected backend. [First run and trained runs](../../scripts/performance/README.md#build-and-inspect)

The current source includes `rebalance_batch([u8; 8192])`, entry 3. It initializes 32 assets with
1,024 simulated price points per asset, one 4 KiB page per series. Each candidate portfolio has weights
summing to 10,000 basis points. The contract replays the series and computes maximum percentage
drawdown; among candidates satisfying the threshold it returns the smallest drawdown, breaking ties
by the earlier candidate. No qualifying candidate returns `0xffffffff`.

The [workload generator and oracle](../../experiments/support/runner/steady_workloads.py) define the
actual input prefix, checksums and memory behavior; [the contract](modules/bench/src/lib.rs) is built
from this release. No patch from another source revision is required.

```sh
python3 -B scripts/quick-perf.py --list --rebalance-sweep
python3 -B scripts/quick-perf.py --help
```

Run these commands from the source root after [environment preparation](../../scripts/README.md).
The sweep has 34 registered points: A=4/8/16/32, R=1/2/3/4/6/8/12/16/24/32, subject to A×R≤256.
The ordinary panel remains 26 scenarios; `--rebalance-sweep` selects this separate workload.
Within each comparison, retain the same input, Kernel and BPA and use explicit backend/loop/PGO
configuration with a new output directory. Select an allowed CPU on the actual host; do not copy
another machine's environment file or fixed core number.

Independent process repetitions and warmup must be chosen before measuring. The engineering
persistent-leading criterion requires at least two measured R points through the largest measured R,
with every Host repetition faster than every software repetition at each such point. It does not
establish a statistical confidence interval, a continuous crossover threshold or general performance
superiority. This page supplies no frozen measured results. Generate and preserve the actual per-point
CSV, receipts and reports for the current run, including no-winner and negative points. Follow
[performance diagnostics](../../scripts/performance/README.md#guide-scripts-performance) for locks, backends and result boundaries.
